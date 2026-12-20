//! L2TPv3 data session management.
//!
//! Manages data-plane sessions for the Ethernet pseudowire: framing
//! (Ethernet PW payload), cookie validation, Default L2-Specific Sublayer
//! sequencing (RFC 3931 §4.6, Appendix C), and statistics.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, instrument};

use l2tpv3_codec::data::l2ss;
use l2tpv3_codec::{DataHeader, DataMessage};
use l2tpv3_pw_ethernet::{EthernetPw, EthernetPwConfig};

use crate::{EngineEvent, UdpSocket};

/// Data session states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Session created, not yet established.
    Created,
    /// Waiting for session confirmation (ICRP sent or received).
    WaitConnect,
    /// Established, passing traffic.
    Established,
    /// Closing.
    Closing,
    /// Closed.
    Closed,
}

/// Parameters for creating a [`DataSession`].
pub struct DataSessionParams {
    /// Tunnel (control connection) ID this session belongs to.
    pub tunnel_id: u32,
    /// Local session ID.
    pub local_session_id: u32,
    /// Remote session ID (0 until learned from the peer).
    pub remote_session_id: u32,
    /// Transmit cookie and length (None = no cookie in outgoing data).
    pub tx_cookie: Option<(u64, usize)>,
    /// Receive cookie and length to validate (None = no cookie expected).
    pub rx_cookie: Option<(u64, usize)>,
    /// Whether outgoing data must be sequenced (requested by the peer).
    pub tx_sequencing: bool,
    /// Whether incoming data is expected to be sequenced (requested by us).
    pub rx_sequencing: bool,
    /// Ethernet PW configuration.
    pub pw_config: EthernetPwConfig,
    /// Socket to send data on.
    pub socket: Arc<UdpSocket>,
    /// Peer address to send data to.
    pub peer_addr: SocketAddr,
    /// Event channel.
    pub event_tx: mpsc::UnboundedSender<EngineEvent>,
}

/// A single L2TPv3 data session (Ethernet pseudowire).
pub struct DataSession {
    tunnel_id: u32,
    local_session_id: u32,
    remote_session_id: AtomicU32,
    tx_cookie: Option<u64>,
    tx_cookie_len: AtomicU8,
    rx_cookie: AtomicU64,
    rx_cookie_len: AtomicU8,
    tx_sequencing: AtomicBool,
    rx_sequencing: bool,
    tx_seq: AtomicU32,
    rx_expected: AtomicU32,
    state: RwLock<SessionState>,
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    pw: Mutex<EthernetPw>,

    // Statistics
    rx_frames: AtomicU64,
    tx_frames: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_errors: AtomicU64,
    tx_errors: AtomicU64,
}

impl DataSession {
    /// Create a new data session.
    pub fn new(params: DataSessionParams) -> Self {
        let tx_cookie_len = params.tx_cookie.map(|(_, l)| l).unwrap_or(0);
        let (rx_cookie, rx_cookie_len) = params.rx_cookie.unwrap_or((0, 0));

        Self {
            tunnel_id: params.tunnel_id,
            local_session_id: params.local_session_id,
            remote_session_id: AtomicU32::new(params.remote_session_id),
            tx_cookie: params.tx_cookie.map(|(c, _)| c),
            tx_cookie_len: AtomicU8::new(tx_cookie_len as u8),
            rx_cookie: AtomicU64::new(rx_cookie),
            rx_cookie_len: AtomicU8::new(rx_cookie_len as u8),
            tx_sequencing: AtomicBool::new(params.tx_sequencing),
            rx_sequencing: params.rx_sequencing,
            tx_seq: AtomicU32::new(0), // RFC 3931 §4.6: sequence begins at 0
            rx_expected: AtomicU32::new(0),
            state: RwLock::new(SessionState::Created),
            socket: params.socket,
            peer_addr: params.peer_addr,
            event_tx: params.event_tx,
            pw: Mutex::new(EthernetPw::new(params.pw_config)),
            rx_frames: AtomicU64::new(0),
            tx_frames: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_errors: AtomicU64::new(0),
            tx_errors: AtomicU64::new(0),
        }
    }

    /// Get the local session ID.
    pub fn local_session_id(&self) -> u32 {
        self.local_session_id
    }

    /// Get the remote session ID (0 until learned from the peer).
    pub fn remote_session_id(&self) -> u32 {
        self.remote_session_id.load(Ordering::Relaxed)
    }

    /// Set the remote session ID (learned from ICRP).
    pub fn set_remote_session_id(&self, id: u32) {
        self.remote_session_id.store(id, Ordering::Relaxed);
    }

    /// Get the tunnel ID.
    pub fn tunnel_id(&self) -> u32 {
        self.tunnel_id
    }

    /// Get the current state.
    pub async fn state(&self) -> SessionState {
        *self.state.read().await
    }

    /// Check if the session is established.
    pub async fn is_established(&self) -> bool {
        *self.state.read().await == SessionState::Established
    }

    /// Set the state.
    pub async fn set_state(&self, state: SessionState) {
        *self.state.write().await = state;
    }

    /// Get the receive cookie length (needed to decode incoming data).
    pub fn rx_cookie_len(&self) -> usize {
        self.rx_cookie_len.load(Ordering::Relaxed) as usize
    }

    /// Get the transmit cookie length.
    pub fn tx_cookie_len(&self) -> usize {
        self.tx_cookie_len.load(Ordering::Relaxed) as usize
    }

    /// Update the receive cookie and transmit sequencing expectation
    /// (called when ICRP is received, carrying the peer's parameters).
    pub fn set_rx_params(&self, cookie: Option<(u64, usize)>, tx_sequencing: bool) {
        let (c, l) = cookie.unwrap_or((0, 0));
        self.rx_cookie.store(c, Ordering::Relaxed);
        self.rx_cookie_len.store(l as u8, Ordering::Relaxed);
        self.tx_sequencing.store(tx_sequencing, Ordering::Relaxed);
    }

    /// Mark the session as established.
    pub async fn establish(&self) {
        *self.state.write().await = SessionState::Established;
        let _ = self.event_tx.send(EngineEvent::SessionEstablished {
            session_id: self.local_session_id,
            tunnel_id: self.tunnel_id,
        });
    }

    /// Build the transmit cookie bytes.
    fn tx_cookie_bytes(&self) -> Option<Bytes> {
        let cookie = self.tx_cookie?;
        let len = self.tx_cookie_len.load(Ordering::Relaxed) as usize;
        let mut buf = BytesMut::with_capacity(len);
        match len {
            4 => buf.put_u32(cookie as u32),
            8 => buf.put_u64(cookie),
            _ => return None,
        }
        Some(buf.freeze())
    }

    /// Send an Ethernet frame through the pseudowire.
    #[instrument(skip(self, frame), fields(session = self.local_session_id))]
    pub async fn send_frame(&self, frame: Bytes) -> Result<(), String> {
        if *self.state.read().await != SessionState::Established {
            return Err("session not established".into());
        }

        let sequence = if self.tx_sequencing.load(Ordering::Relaxed) {
            Some(self.tx_seq.fetch_add(1, Ordering::Relaxed) & l2ss::SEQ_MASK)
        } else {
            None
        };

        let payload = {
            let pw = self.pw.lock().unwrap_or_else(|e| e.into_inner());
            pw.encapsulate(sequence, frame.clone())
                .map_err(|e| format!("encapsulation error: {}", e))?
        };

        let mut header =
            DataHeader::new(self.remote_session_id.load(Ordering::Relaxed));
        if let Some(cookie) = self.tx_cookie_bytes() {
            header.set_cookie(cookie);
        }
        let msg = DataMessage::new(header, payload);

        let mut buf = BytesMut::with_capacity(msg.wire_len());
        msg.encode(&mut buf);

        self.socket
            .send_to(&buf, self.peer_addr)
            .await
            .map_err(|e| format!("send error: {}", e))?;

        self.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);

        Ok(())
    }

    /// Receive and decapsulate a data message.
    ///
    /// Validates the cookie and (when sequencing is expected) the L2-Specific
    /// Sublayer sequence number, then forwards the frame as an
    /// [`EngineEvent::EthernetRx`] event.
    #[instrument(skip(self, msg))]
    pub async fn receive_message(&self, msg: DataMessage) -> Result<Option<Bytes>, String> {
        if *self.state.read().await != SessionState::Established {
            return Ok(None);
        }

        // Cookie validation (RFC 3931 §4.1: guards against misdirected
        // packets with reused session IDs).
        let rx_len = self.rx_cookie_len.load(Ordering::Relaxed) as usize;
        if rx_len > 0 {
            let expected = self.rx_cookie.load(Ordering::Relaxed);
            let got = match (&msg.header.cookie, rx_len) {
                (Some(c), 4) if c.len() == 4 => {
                    u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                }
                (Some(c), 8) if c.len() == 8 => {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(c);
                    u64::from_be_bytes(a)
                }
                _ => {
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                    return Err("cookie length mismatch".into());
                }
            };
            if got != expected {
                self.rx_errors.fetch_add(1, Ordering::Relaxed);
                return Err("cookie mismatch".into());
            }
        }

        let has_l2ss = self.rx_sequencing;
        let (frame, sequence) = {
            let pw = self.pw.lock().unwrap_or_else(|e| e.into_inner());
            pw.decapsulate(msg.payload, has_l2ss)
                .map_err(|e| format!("decapsulation error: {}", e))?
        };

        // Sequence validation (RFC 3931 Appendix C).
        if has_l2ss {
            match sequence {
                Some(seq)
                    if l2ss::seq_is_new(seq, self.rx_expected.load(Ordering::Relaxed)) =>
                {
                    self.rx_expected
                        .store((seq + 1) & l2ss::SEQ_MASK, Ordering::Relaxed);
                }
                Some(_) => {
                    // Stale or duplicate frame.
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                    debug!(session = self.local_session_id, "dropping stale/duplicate frame");
                    return Err("stale or duplicate sequence".into());
                }
                None => {
                    self.rx_errors.fetch_add(1, Ordering::Relaxed);
                    return Err("missing sequence number".into());
                }
            }
        }

        self.rx_frames.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);

        let _ = self.event_tx.send(EngineEvent::EthernetRx {
            session_id: self.local_session_id,
            frame: frame.clone(),
        });

        Ok(Some(frame))
    }

    /// Close the session locally. The peer is notified via CDN by the
    /// caller (which owns the control connection).
    pub async fn close(&self, reason: String) {
        *self.state.write().await = SessionState::Closing;
        *self.state.write().await = SessionState::Closed;

        let _ = self.event_tx.send(EngineEvent::SessionClosed {
            session_id: self.local_session_id,
            tunnel_id: self.tunnel_id,
            reason,
        });
    }

    /// Get statistics.
    pub async fn stats(&self) -> SessionStats {
        SessionStats {
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_errors: self.rx_errors.load(Ordering::Relaxed),
            tx_errors: self.tx_errors.load(Ordering::Relaxed),
        }
    }

    /// Get a clone of the pseudowire configuration.
    pub fn pw_config(&self) -> EthernetPwConfig {
        self.pw
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config()
            .clone()
    }
}

/// Session statistics snapshot.
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    /// Received frames.
    pub rx_frames: u64,
    /// Transmitted frames.
    pub tx_frames: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
}

/// Session manager — manages multiple data sessions per tunnel.
pub struct SessionManager {
    sessions: RwLock<HashMap<u32, Arc<DataSession>>>, // local_session_id -> session
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
    tunnel_id: u32,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    pw_defaults: EthernetPwConfig,
    next_session_id: AtomicU32,
    next_call_serial: AtomicU32,
}

impl SessionManager {
    /// Create a new session manager for a tunnel.
    pub fn new(
        tunnel_id: u32,
        socket: Arc<UdpSocket>,
        peer_addr: SocketAddr,
        event_tx: mpsc::UnboundedSender<EngineEvent>,
        pw_defaults: EthernetPwConfig,
    ) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            socket,
            peer_addr,
            tunnel_id,
            event_tx,
            pw_defaults,
            next_session_id: AtomicU32::new(0x1000_0000),
            next_call_serial: AtomicU32::new(1),
        }
    }

    /// Get the tunnel ID.
    pub fn tunnel_id(&self) -> u32 {
        self.tunnel_id
    }

    /// Allocate the next local session ID.
    fn allocate_session_id(&self) -> u32 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Get the next call serial number (for ICRQ).
    pub fn next_call_serial(&self) -> u32 {
        self.next_call_serial.fetch_add(1, Ordering::Relaxed)
    }

    /// Create a new outgoing session (call initiator side).
    ///
    /// The remote session ID is typically 0 (learned later from ICRP).
    pub async fn create_outgoing_session(
        &self,
        remote_session_id: u32,
        tx_cookie: Option<(u64, usize)>,
        rx_sequencing: bool,
        tx_sequencing: bool,
        pw_config: Option<EthernetPwConfig>,
    ) -> Arc<DataSession> {
        let session = Arc::new(DataSession::new(DataSessionParams {
            tunnel_id: self.tunnel_id,
            local_session_id: self.allocate_session_id(),
            remote_session_id,
            tx_cookie,
            rx_cookie: None, // learned from ICRP
            tx_sequencing,
            rx_sequencing,
            pw_config: pw_config.unwrap_or_else(|| self.pw_defaults.clone()),
            socket: self.socket.clone(),
            peer_addr: self.peer_addr,
            event_tx: self.event_tx.clone(),
        }));

        self.sessions
            .write()
            .await
            .insert(session.local_session_id(), session.clone());

        session
    }

    /// Create an incoming session (from ICRQ).
    ///
    /// `peer_tx_cookie` is the cookie the peer will use for data it sends
    /// (from the ICRQ Assigned Cookie AVP); our own transmit cookie is
    /// generated here and announced in the ICRP.
    pub async fn create_incoming_session(
        &self,
        remote_session_id: u32,
        tx_cookie: (u64, usize),
        rx_cookie: Option<(u64, usize)>,
        sequencing: bool,
        pw_config: Option<EthernetPwConfig>,
    ) -> Arc<DataSession> {
        let session = Arc::new(DataSession::new(DataSessionParams {
            tunnel_id: self.tunnel_id,
            local_session_id: self.allocate_session_id(),
            remote_session_id,
            tx_cookie: Some(tx_cookie),
            rx_cookie,
            tx_sequencing: sequencing,
            rx_sequencing: sequencing,
            pw_config: pw_config.unwrap_or_else(|| self.pw_defaults.clone()),
            socket: self.socket.clone(),
            peer_addr: self.peer_addr,
            event_tx: self.event_tx.clone(),
        }));

        self.sessions
            .write()
            .await
            .insert(session.local_session_id(), session.clone());

        session
    }

    /// Get a session by local ID.
    pub async fn get_session(&self, local_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions.read().await.get(&local_session_id).cloned()
    }

    /// Get a session by remote ID (reverse lookup).
    pub async fn get_session_by_remote(&self, remote_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions
            .read()
            .await
            .values()
            .find(|s| s.remote_session_id() == remote_session_id)
            .cloned()
    }

    /// Remove a session.
    pub async fn remove_session(&self, local_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions.write().await.remove(&local_session_id)
    }

    /// List all sessions.
    pub async fn list_sessions(&self) -> Vec<Arc<DataSession>> {
        self.sessions.read().await.values().cloned().collect()
    }

    /// Close all sessions (used when the control connection goes down;
    /// per RFC 3931 §6.4, StopCCN implicitly clears sessions — no CDN
    /// messages are sent).
    pub async fn close_all(&self, reason: &str) {
        let sessions = self.list_sessions().await;
        for session in sessions {
            let sid = session.local_session_id();
            session.close(reason.to_string()).await;
            self.remove_session(sid).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UdpSocket, UdpSocketConfig};

    fn test_manager() -> (SessionManager, tokio::sync::mpsc::UnboundedReceiver<EngineEvent>) {
        let socket = Arc::new(
            UdpSocket::bind(UdpSocketConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                ..Default::default()
            })
            .unwrap(),
        );
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mgr = SessionManager::new(
            1,
            socket,
            "127.0.0.1:1701".parse().unwrap(),
            event_tx,
            EthernetPwConfig::default(),
        );
        (mgr, event_rx)
    }

    #[test]
    fn test_session_state() {
        assert_eq!(SessionState::Created as u8, 0);
        assert_eq!(SessionState::Established as u8, 2);
    }

    #[tokio::test]
    async fn test_session_manager_create_remove() {
        let (mgr, _rx) = test_manager();

        let session = mgr
            .create_outgoing_session(0, Some((0xAABB, 8)), true, true, None)
            .await;
        assert_ne!(session.local_session_id(), 0);
        assert!(mgr.get_session(session.local_session_id()).await.is_some());

        mgr.remove_session(session.local_session_id()).await;
        assert!(mgr.get_session(session.local_session_id()).await.is_none());
    }

    #[tokio::test]
    async fn test_session_manager_incoming_lookup_by_remote() {
        let (mgr, _rx) = test_manager();

        let session = mgr
            .create_incoming_session(0x9999, (0x1234, 8), Some((0x5678, 8)), true, None)
            .await;
        assert_eq!(session.remote_session_id(), 0x9999);
        assert!(mgr.get_session_by_remote(0x9999).await.is_some());
    }
}