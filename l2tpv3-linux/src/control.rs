//! L2TPv3 control connection management (RFC 3931 §3.3, §4.2, §6, §7).
//!
//! Implements the control connection state machine, reliable delivery
//! (retransmission + piggybacked/explicit acknowledgment), keepalives,
//! and session signaling (ICRQ/ICRP/ICCN, CDN).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::interval;
use tracing::{debug, error, info, warn, instrument};

use l2tpv3_codec::avp::AvpType;
use l2tpv3_codec::control::{ControlMessage, MessageType};
use l2tpv3_codec::error::{CodecError, CodecResult};

use crate::session::SessionManager;
use crate::{random_cookie, EngineEvent, UdpSocket};

/// Circuit Status AVP value: Active + New (RFC 3931 §5.4.5, §10.7).
const CIRCUIT_STATUS_ACTIVE_NEW: u16 = 0x0003;

/// Control connection states (RFC 3931 §7.2, simplified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected.
    Idle,
    /// SCCRQ sent, waiting for SCCRP.
    WaitCtlReply,
    /// SCCRP sent, waiting for SCCCN.
    WaitCtlConnect,
    /// Established.
    Established,
    /// StopCCN sent.
    Stopping,
    /// Dead/closed.
    Closed,
}

/// Control connection configuration.
#[derive(Debug, Clone)]
pub struct ControlConnectionConfig {
    /// Local control connection ID.
    pub local_ccid: u32,
    /// Peer address.
    pub peer_addr: SocketAddr,
    /// Receive window size to advertise.
    pub receive_window: u16,
    /// Hello (keepalive) interval.
    pub hello_interval: Duration,
    /// Control timeout (no traffic from peer).
    pub control_timeout: Duration,
    /// Maximum retransmissions before giving up.
    pub max_retx: u32,
    /// Base retransmission interval (exponential backoff).
    pub retx_base: Duration,
    /// Local hostname.
    pub hostname: String,
    /// Router ID.
    pub router_id: String,
    /// Tie breaker value.
    pub tie_breaker: u64,
    /// Cookie length for sessions on this connection (0, 4, or 8).
    pub cookie_len: usize,
    /// Supported pseudowire types (capabilities list).
    pub pw_types: Vec<u16>,
}

impl Default for ControlConnectionConfig {
    fn default() -> Self {
        Self {
            local_ccid: 0,
            peer_addr: "127.0.0.1:1701".parse().unwrap(),
            receive_window: 16,
            hello_interval: Duration::from_secs(60),
            control_timeout: Duration::from_secs(180),
            max_retx: 5,
            retx_base: Duration::from_secs(1),
            hostname: "l2tpv3".into(),
            router_id: "l2tpv3".into(),
            tie_breaker: rand::random(),
            cookie_len: 8,
            pw_types: vec![l2tpv3_pw_ethernet::PW_TYPE_ETHERNET],
        }
    }
}

/// A sent control message awaiting acknowledgment.
struct PendingMessage {
    msg: ControlMessage,
    sent_at: u64,
    retx_count: u32,
}

/// In-flight session call (initiator side, between ICRQ and ICRP).
#[derive(Debug, Clone, Copy)]
struct PendingCall {
    local_session_id: u32,
}

/// Current time in milliseconds since the UNIX epoch.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Circular 16-bit sequence comparison: is `a` before `b`?
/// True when `b - a` (mod 2^16) lies within the first half of the
/// sequence space (RFC 3931 Appendix C convention).
fn seq_lt(a: u16, b: u16) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < 0x8000
}

/// Control connection.
pub struct ControlConnection {
    config: ControlConnectionConfig,
    socket: Arc<UdpSocket>,
    manager: Arc<SessionManager>,
    state: RwLock<ConnectionState>,

    // Sequence numbers (16-bit on the wire; stored as u32, masked on use).
    ns: AtomicU32, // next send
    nr: AtomicU32, // next receive expected
    peer_ccid: AtomicU32,
    last_rx: AtomicU64,
    last_hello_sent: AtomicU64,

    // Sent messages awaiting acknowledgment (ns -> pending).
    pending: Mutex<HashMap<u16, PendingMessage>>,
    // In-flight ICRQ (initiator side).
    pending_call: Mutex<Option<PendingCall>>,

    event_tx: mpsc::UnboundedSender<EngineEvent>,
}

impl ControlConnection {
    /// Create a new control connection.
    pub fn new(
        config: ControlConnectionConfig,
        socket: Arc<UdpSocket>,
        manager: Arc<SessionManager>,
        event_tx: mpsc::UnboundedSender<EngineEvent>,
    ) -> Self {
        Self {
            config,
            socket,
            manager,
            state: RwLock::new(ConnectionState::Idle),
            ns: AtomicU32::new(0), // RFC 3931 §3.2.1: Ns begins at zero
            nr: AtomicU32::new(0),
            peer_ccid: AtomicU32::new(0),
            last_rx: AtomicU64::new(now_millis()),
            last_hello_sent: AtomicU64::new(now_millis()),
            pending: Mutex::new(HashMap::new()),
            pending_call: Mutex::new(None),
            event_tx,
        }
    }

    /// Get the current state.
    pub async fn state(&self) -> ConnectionState {
        *self.state.read().await
    }

    /// Get the local control connection ID.
    pub fn local_ccid(&self) -> u32 {
        self.config.local_ccid
    }

    /// Get the peer control connection ID (learned during establishment).
    pub fn peer_ccid(&self) -> u32 {
        self.peer_ccid.load(Ordering::Relaxed)
    }

    /// Get the peer address.
    pub fn peer_addr(&self) -> SocketAddr {
        self.config.peer_addr
    }

    fn next_ns(&self) -> u16 {
        (self.ns.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16
    }

    fn current_nr(&self) -> u16 {
        (self.nr.load(Ordering::Relaxed) & 0xFFFF) as u16
    }

    fn set_nr(&self, val: u32) {
        self.nr.store(val, Ordering::Relaxed);
    }

    /// Initiate a control connection (send SCCRQ).
    #[instrument(skip(self))]
    pub async fn connect(&self) -> CodecResult<()> {
        {
            let mut state = self.state.write().await;
            if *state != ConnectionState::Idle {
                return Err(CodecError::Parse("not in Idle state".into()));
            }
            *state = ConnectionState::WaitCtlReply;
        }

        let msg = ControlMessage::sccrq(
            self.config.local_ccid,
            &self.config.hostname,
            &self.config.router_id,
            self.config.tie_breaker,
            self.config.receive_window,
            &self.config.pw_types,
        );
        self.send_control_message(msg).await?;

        Ok(())
    }

    /// Accept an incoming connection (send SCCRP).
    #[instrument(skip(self, sccrq))]
    pub async fn accept(&self, sccrq: &ControlMessage) -> CodecResult<()> {
        {
            let mut state = self.state.write().await;
            if *state != ConnectionState::Idle {
                return Err(CodecError::Parse("not in Idle state".into()));
            }
            *state = ConnectionState::WaitCtlConnect;
        }

        // Learn the peer's control connection ID: messages carry the
        // recipient's ID, so the peer's ID comes from its Assigned Control
        // Connection ID AVP (RFC 3931 §3.2.1, §5.4.3).
        if let Some(peer_ccid) = sccrq.get_avp_u32(AvpType::AssignedControlConnectionId) {
            if peer_ccid != 0 {
                self.peer_ccid.store(peer_ccid, Ordering::Relaxed);
            }
        }
        self.set_nr(sccrq.header.ns.wrapping_add(1) as u32);

        let msg = ControlMessage::sccrp(
            self.config.local_ccid,
            &self.config.hostname,
            &self.config.router_id,
            self.config.receive_window,
            &self.config.pw_types,
        );
        self.send_control_message(msg).await?;

        Ok(())
    }

    /// Send a control message: assigns Ns, fills in the peer's CCID and the
    /// current Nr, and tracks the message for retransmission.
    #[instrument(skip(self, msg))]
    pub async fn send_control_message(&self, mut msg: ControlMessage) -> CodecResult<()> {
        let ns = self.next_ns();
        msg.header.ns = ns;
        msg.header.nr = self.current_nr();
        msg.header.tunnel_id = self.peer_ccid.load(Ordering::Relaxed);

        self.raw_send(&msg).await?;

        let mut pending = self.pending.lock().await;
        pending.insert(
            ns,
            PendingMessage {
                msg,
                sent_at: now_millis(),
                retx_count: 0,
            },
        );

        Ok(())
    }

    /// Encode and send a message without changing its header fields
    /// (used for retransmissions and the initial SCCRQ).
    async fn raw_send(&self, msg: &ControlMessage) -> CodecResult<()> {
        let mut buf = BytesMut::with_capacity(msg.wire_len());
        msg.encode(&mut buf);

        self.socket
            .send_to(&buf, self.config.peer_addr)
            .await
            .map_err(CodecError::Io)?;

        debug!(
            msg_type = msg.message_type.name(),
            ns = msg.header.ns,
            nr = msg.header.nr,
            "sent control message"
        );
        Ok(())
    }

    /// Remove sent messages acknowledged by the peer's Nr.
    async fn ack_pending(&self, ack_nr: u16) {
        let mut pending = self.pending.lock().await;
        pending.retain(|&ns, _| !seq_lt(ns, ack_nr));
    }

    /// Handle an incoming control message: sequence processing per
    /// RFC 3931 §4.2 (plus Appendix B), then dispatch.
    #[instrument(skip(self, msg))]
    pub async fn handle_message(&self, msg: ControlMessage) -> CodecResult<()> {
        self.last_rx.store(now_millis(), Ordering::Relaxed);

        // RFC 3931 §5.2: unrecognized mandatory AVP -> tear down.
        if msg.has_unrecognized_mandatory() {
            let is_session_msg = matches!(
                msg.message_type,
                MessageType::ICRQ
                    | MessageType::ICRP
                    | MessageType::ICCN
                    | MessageType::OCRQ
                    | MessageType::OCRP
                    | MessageType::OCCN
                    | MessageType::CDN
                    | MessageType::WEN
                    | MessageType::SLI
            );
            if is_session_msg {
                let sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
                let cdn = ControlMessage::cdn(sid, 0, 2, Some(8), Some("unrecognized mandatory AVP"));
                let _ = self.send_control_message(cdn).await;
            } else {
                let stop = ControlMessage::stopccn(
                    2,
                    Some(8),
                    Some("unrecognized mandatory AVP"),
                    Some(self.config.local_ccid),
                );
                let _ = self.send_control_message(stop).await;
                self.close_internal("unrecognized mandatory AVP", false).await;
            }
            return Ok(());
        }

        // The peer's Nr acknowledges our sent messages (RFC 3931 §4.2).
        self.ack_pending(msg.header.nr).await;

        let ns = msg.header.ns;
        let nr = self.current_nr();

        if seq_lt(ns, nr) {
            // Duplicate / retransmission of an already-processed message:
            // discard and acknowledge (RFC 3931 Appendix B.2).
            debug!(ns, "discarding duplicate control message, sending ACK");
            let _ = self
                .send_control_message(ControlMessage::ack())
                .await;
            return Ok(());
        }
        if ns != nr {
            // Out-of-order gap: discard; the peer will retransmit.
            debug!(ns, expected = nr, "discarding out-of-order control message");
            return Ok(());
        }

        // In-order: advance Nr and dispatch.
        self.set_nr(nr.wrapping_add(1) as u32);
        self.ack_pending(ns.wrapping_add(1)).await;

        let msg_type = msg.message_type;
        let mut replied = false;
        match msg_type {
            MessageType::SCCRQ => {
                replied = true;
                self.handle_sccrq().await?;
            }
            MessageType::SCCRP => {
                replied = true;
                self.handle_sccrp(msg).await?;
            }
            MessageType::SCCCN => {
                self.handle_scccn().await?;
            }
            MessageType::StopCCN => {
                replied = true;
                self.handle_stopccn(msg).await?;
            }
            MessageType::Hello => {
                self.handle_hello(msg).await?;
            }
            MessageType::ACK => {
                // Ack-only; nothing to do (Nr already advanced).
            }
            MessageType::ICRQ => {
                replied = true;
                self.handle_icrq(msg).await?;
            }
            MessageType::ICRP => {
                replied = true;
                self.handle_icrp(msg).await?;
            }
            MessageType::ICCN => {
                self.handle_iccn(msg).await?;
            }
            MessageType::CDN => {
                self.handle_cdn(msg).await?;
            }
            MessageType::WEN => {
                self.handle_wen(msg).await?;
            }
            MessageType::SLI => {
                self.handle_sli(msg).await?;
            }
            MessageType::OCRQ | MessageType::OCRP | MessageType::OCCN => {
                debug!(
                    msg_type = msg.message_type.name(),
                    "outgoing-call messages are not supported"
                );
            }
        }

        // If the message produced no reply, acknowledge it explicitly
        // (RFC 3931 §6.15, Appendix B.1).
        if !replied && msg_type != MessageType::ACK {
            let _ = self
                .send_control_message(ControlMessage::ack())
                .await;
        }

        Ok(())
    }

    /// Handle SCCRQ on an already-established connection (reject).
    async fn handle_sccrq(&self) -> CodecResult<()> {
        warn!("SCCRQ received on an existing control connection");
        let stop = ControlMessage::stopccn(3, None, None, Some(self.config.local_ccid));
        self.send_control_message(stop).await
    }

    /// Handle SCCRP (our SCCRQ was accepted).
    async fn handle_sccrp(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("received SCCRP from {}", self.config.peer_addr);

        if let Some(assigned) = msg.get_avp_u32(AvpType::AssignedControlConnectionId) {
            if assigned != 0 {
                self.peer_ccid.store(assigned, Ordering::Relaxed);
            }
        }

        // Complete the three-way handshake: SCCCN.
        let scccn = ControlMessage::scccn();
        self.send_control_message(scccn).await?;

        *self.state.write().await = ConnectionState::Established;
        let _ = self.event_tx.send(EngineEvent::ControlConnected {
            tunnel_id: self.config.local_ccid,
            peer_addr: self.config.peer_addr,
        });

        Ok(())
    }

    /// Handle SCCCN (the peer confirmed our SCCRP).
    async fn handle_scccn(&self) -> CodecResult<()> {
        info!("received SCCCN from {}", self.config.peer_addr);

        if *self.state.read().await == ConnectionState::WaitCtlConnect {
            *self.state.write().await = ConnectionState::Established;
            let _ = self.event_tx.send(EngineEvent::ControlConnected {
                tunnel_id: self.config.local_ccid,
                peer_addr: self.config.peer_addr,
            });
        }

        Ok(())
    }

    /// Handle StopCCN.
    async fn handle_stopccn(&self, msg: ControlMessage) -> CodecResult<()> {
        let (code, error_code, message) = msg.result_code().unwrap_or((0, None, None));
        warn!(result = code, ?error_code, ?message, "received StopCCN");

        self.close_internal(
            &format!("StopCCN received: result={}", code),
            false, // do not reply StopCCN; the Nr advance acks it
        )
        .await;
        Ok(())
    }

    /// Handle Hello (keepalive).
    async fn handle_hello(&self, _msg: ControlMessage) -> CodecResult<()> {
        debug!("received Hello from {}", self.config.peer_addr);
        Ok(())
    }

    /// Handle ICRQ: create an incoming session and reply with ICRP.
    async fn handle_icrq(&self, msg: ControlMessage) -> CodecResult<()> {
        let peer_sid = msg
            .get_avp_u32(AvpType::LocalSessionId)
            .ok_or(CodecError::MissingRequiredAvp(AvpType::LocalSessionId.as_u16()))?;
        let pw_type = msg.get_avp_u16(AvpType::PseudowireType).unwrap_or(0);
        let peer_cookie = msg.assigned_cookie();
        let seq_level = msg.get_avp_u16(AvpType::DataSequencing).unwrap_or(0);
        let l2ss_type = msg.get_avp_u16(AvpType::L2SpecificSublayer).unwrap_or(0);

        info!(session = peer_sid, pw_type, "received ICRQ");

        if pw_type != l2tpv3_pw_ethernet::PW_TYPE_ETHERNET {
            // Unsupported PW type -> CDN result 14 (RFC 3931 §5.4.2).
            let cdn = ControlMessage::cdn(peer_sid, 0, 14, None, None);
            return self.send_control_message(cdn).await;
        }
        if seq_level > 0 && l2ss_type != 1 {
            // Sequencing requested without the Default L2-Specific Sublayer
            // (RFC 3931 §5.4.4) -> reject.
            let cdn = ControlMessage::cdn(
                peer_sid,
                0,
                2,
                Some(3),
                Some("sequencing requested without L2SS"),
            );
            return self.send_control_message(cdn).await;
        }

        let sequencing = seq_level > 0;
        let tx_cookie = random_cookie(self.config.cookie_len).unwrap_or((0, 0));
        let tx_cookie = if self.config.cookie_len == 0 {
            (0, 0)
        } else {
            tx_cookie
        };

        let session = self
            .manager
            .create_incoming_session(peer_sid, tx_cookie, peer_cookie, sequencing, None)
            .await;
        session.set_state(crate::session::SessionState::WaitConnect).await;

        let icrp = ControlMessage::icrp(
            session.local_session_id(),
            peer_sid,
            CIRCUIT_STATUS_ACTIVE_NEW,
            Some(tx_cookie),
            Some(1), // Default L2-Specific Sublayer
            Some(if sequencing { 2 } else { 0 }),
        );
        self.send_control_message(icrp).await
    }

    /// Handle ICRP (our ICRQ was accepted): establish the session, send ICCN.
    async fn handle_icrp(&self, msg: ControlMessage) -> CodecResult<()> {
        let peer_sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
        let pending_sid = self.pending_call.lock().await.as_ref().map(|c| c.local_session_id);
        let our_sid = msg
            .get_avp_u32(AvpType::RemoteSessionId)
            .or(pending_sid)
            .unwrap_or(0);
        let peer_cookie = msg.assigned_cookie();
        let seq_level = msg.get_avp_u16(AvpType::DataSequencing).unwrap_or(0);

        info!(session = our_sid, "received ICRP");

        let session = self
            .manager
            .get_session(our_sid)
            .await
            .ok_or_else(|| {
                CodecError::Parse(format!("no pending session for ICRP (sid {})", our_sid))
            })?;

        session.set_remote_session_id(peer_sid);
        session.set_rx_params(peer_cookie, seq_level > 0);
        session.establish().await;

        *self.pending_call.lock().await = None;

        let iccn = ControlMessage::iccn(
            session.local_session_id(),
            peer_sid,
            Some(if seq_level > 0 { 2 } else { 0 }),
        );
        self.send_control_message(iccn).await
    }

    /// Handle ICCN: the peer confirmed the session — establish it.
    async fn handle_iccn(&self, msg: ControlMessage) -> CodecResult<()> {
        let peer_sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
        let our_sid = msg.get_avp_u32(AvpType::RemoteSessionId).unwrap_or(0);
        info!(session = our_sid, "received ICCN");

        // The ICCN's RemoteSessionId is our local session ID.
        let mut session = None;
        if our_sid != 0 {
            session = self.manager.get_session(our_sid).await;
        }
        if session.is_none() {
            session = self.manager.get_session_by_remote(peer_sid).await;
        }
        if let Some(session) = session {
            session.establish().await;
        }

        Ok(())
    }

    /// Handle CDN: the peer tore down a session.
    async fn handle_cdn(&self, msg: ControlMessage) -> CodecResult<()> {
        let peer_sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
        let our_sid = msg.get_avp_u32(AvpType::RemoteSessionId).unwrap_or(0);
        let (result, _, _) = msg.result_code().unwrap_or((0, None, None));
        info!(session = our_sid, result, "received CDN");

        // The CDN's LocalSessionId is the sender's session ID
        // (= our remote session ID for that session).
        if let Some(session) = self.manager.get_session_by_remote(peer_sid).await {
            let sid = session.local_session_id();
            session.close(format!("CDN: result={}", result)).await;
            self.manager.remove_session(sid).await;
        }

        Ok(())
    }

    /// Handle WEN.
    async fn handle_wen(&self, msg: ControlMessage) -> CodecResult<()> {
        let sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
        warn!(session = sid, "received WEN");
        Ok(())
    }

    /// Handle SLI.
    async fn handle_sli(&self, msg: ControlMessage) -> CodecResult<()> {
        let sid = msg.get_avp_u32(AvpType::LocalSessionId).unwrap_or(0);
        debug!(session = sid, "received SLI");
        Ok(())
    }

    /// Initiate a session call: send ICRQ and track the pending call.
    #[instrument(skip(self))]
    pub async fn send_icrq(
        &self,
        local_session_id: u32,
        cookie: Option<(u64, usize)>,
        sequencing: bool,
    ) -> CodecResult<()> {
        let serial = self.manager.next_call_serial();
        let msg = ControlMessage::icrq(
            local_session_id,
            0, // remote session ID unknown until ICRP
            serial,
            l2tpv3_pw_ethernet::PW_TYPE_ETHERNET,
            &self.config.router_id,
            CIRCUIT_STATUS_ACTIVE_NEW,
            cookie,
            Some(1), // Default L2-Specific Sublayer
            Some(if sequencing { 2 } else { 0 }),
        );

        *self.pending_call.lock().await = Some(PendingCall { local_session_id });
        self.send_control_message(msg).await
    }

    /// Notify the peer of a session teardown (CDN).
    pub async fn send_cdn(
        &self,
        local_session_id: u32,
        remote_session_id: u32,
        result_code: u16,
    ) -> CodecResult<()> {
        let msg = ControlMessage::cdn(local_session_id, remote_session_id, result_code, None, None);
        self.send_control_message(msg).await
    }

    /// Close the connection gracefully (public entry point).
    pub async fn close(&self, reason: String) {
        {
            let state = *self.state.read().await;
            if state == ConnectionState::Closed || state == ConnectionState::Stopping {
                return;
            }
        }
        self.close_internal(&reason, true).await;
    }

    /// Close the connection: send StopCCN (optional), clear sessions,
    /// emit ControlDisconnected.
    async fn close_internal(&self, reason: &str, send_stop: bool) {
        {
            let mut state = self.state.write().await;
            if *state == ConnectionState::Closed {
                return;
            }
            *state = ConnectionState::Stopping;
        }

        if send_stop {
            // StopCCN (RFC 3931 §6.4): include the Assigned CCID — required
            // when sent after SCCRQ/SCCRP, harmless otherwise.
            let stop = ControlMessage::stopccn(
                1, // general request to clear control connection
                None,
                None,
                Some(self.config.local_ccid),
            );
            let _ = self.send_control_message(stop).await;

            // Brief pause so the StopCCN can reach the peer.
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        *self.state.write().await = ConnectionState::Closed;

        // Sessions are implicitly cleared (RFC 3931 §6.4 — no CDN needed).
        self.manager.close_all("control connection closed").await;

        self.pending.lock().await.clear();

        let _ = self.event_tx.send(EngineEvent::ControlDisconnected {
            tunnel_id: self.config.local_ccid,
            reason: reason.to_string(),
        });
    }
}

/// Spawn the control connection maintenance task: retransmission of
/// unacknowledged messages with exponential backoff, Hello keepalives, and
/// peer timeout detection.
///
/// Called by the engine after `connect`/`accept` succeed.
pub fn spawn_maintenance(conn: Arc<ControlConnection>) {
    tokio::spawn(async move {
        let mut ticker = interval(conn.config.retx_base.max(Duration::from_millis(250)));

        loop {
            ticker.tick().await;

            let state = *conn.state.read().await;
            if state == ConnectionState::Closed || state == ConnectionState::Stopping {
                break;
            }

            let now = now_millis();

            // 1) Retransmit unacknowledged messages (exponential backoff,
            //    capped; RFC 3931 §4.2 recommends a full retransmission
            //    cycle of at least 31 seconds).
            let mut fatal = false;
            {
                let mut pending = conn.pending.lock().await;
                let nr = conn.current_nr();
                pending.retain(|&ns, _| !seq_lt(ns, nr)); // drop acknowledged

                let mut resend: Vec<ControlMessage> = Vec::new();
                for entry in pending.values_mut() {
                    let backoff = conn.config.retx_base
                        * 2u32.saturating_pow(entry.retx_count.min(5));
                    if now.saturating_sub(entry.sent_at) >= backoff.as_millis() as u64 {
                        if entry.retx_count >= conn.config.max_retx {
                            fatal = true;
                        } else {
                            entry.retx_count += 1;
                            entry.sent_at = now;
                            let mut m = entry.msg.clone();
                            m.header.nr = conn.current_nr(); // piggyback latest ack
                            resend.push(m);
                        }
                    }
                }
                for m in &resend {
                    if let Err(e) = conn.raw_send(m).await {
                        debug!("retransmission failed: {}", e);
                    }
                }
            }

            if fatal {
                error!("control connection retransmission limit reached");
                let _ = conn.event_tx.send(EngineEvent::ControlDisconnected {
                    tunnel_id: conn.config.local_ccid,
                    reason: "retransmission timeout".into(),
                });
                conn.close_internal("retransmission timeout", true).await;
                break;
            }

            // 2) Hello keepalive (only when established).
            if state == ConnectionState::Established {
                let hello_interval = conn.config.hello_interval.as_millis() as u64;
                if now.saturating_sub(conn.last_hello_sent.load(Ordering::Relaxed))
                    >= hello_interval
                {
                    let hello = ControlMessage::hello();
                    if conn.send_control_message(hello).await.is_ok() {
                        conn.last_hello_sent.store(now, Ordering::Relaxed);
                    }
                }

                // 3) Peer timeout: no traffic from the peer for
                //    control_timeout.
                if now.saturating_sub(conn.last_rx.load(Ordering::Relaxed))
                    > conn.config.control_timeout.as_millis() as u64
                {
                    warn!(
                        "control connection timeout (tunnel {})",
                        conn.config.local_ccid
                    );
                    let _ = conn.event_tx.send(EngineEvent::ControlDisconnected {
                        tunnel_id: conn.config.local_ccid,
                        reason: "hello timeout".into(),
                    });
                    conn.close_internal("hello timeout", true).await;
                    break;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seq_lt() {
        assert!(seq_lt(0, 1));
        assert!(seq_lt(0xFFFF, 0));
        assert!(!seq_lt(1, 1));
        assert!(!seq_lt(1, 0));
        assert!(seq_lt(0x7FFF, 0x8000));
    }

    #[test]
    fn test_connection_state_values() {
        assert_eq!(ConnectionState::Idle as u8, 0);
        assert_eq!(ConnectionState::Established as u8, 3);
    }

    #[test]
    fn test_config_default() {
        let config = ControlConnectionConfig::default();
        assert_eq!(config.cookie_len, 8);
        assert_eq!(config.pw_types, vec![l2tpv3_pw_ethernet::PW_TYPE_ETHERNET]);
    }
}