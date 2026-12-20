//! L2TPv3 main engine — event loop and coordination.
//!
//! Coordinates the control plane, data plane, TAP interface, and UDP
//! sockets. All inbound activity (UDP datagrams, TAP frames, control
//! messages, session events) flows through a single event channel that the
//! main loop consumes and dispatches.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{broadcast, mpsc, RwLock};
use tokio::time::interval;
use tracing::{debug, error, info, warn};

use l2tpv3_codec::{ControlMessage, DataMessage, MessageType};
use l2tpv3_pw_ethernet::EthernetPwConfig;

use crate::control::{spawn_maintenance, ControlConnection, ControlConnectionConfig};
use crate::session::{DataSession, SessionManager};
use crate::{
    random_cookie, ControlCommand, EngineConfig, EngineEvent, EngineHandle, LocalIface,
    SessionCommand, TunAdapter, TunConfig, TunInterface, UdpSocket, UdpSocketConfig,
};

/// Maximum UDP datagram size we handle (jumbo frames + overhead).
const MAX_DATAGRAM: usize = 65536;

/// Whether an I/O error is transient (signal interruption) and the
/// operation should be retried instead of aborting the reader thread.
fn is_transient_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
    )
}

/// Main L2TPv3 engine.
pub struct L2tpEngine {
    config: EngineConfig,
    socket: Arc<UdpSocket>,
    /// Local frame endpoint: a TAP interface (desktop) or a TUN adapter
    /// (Android). `None` when running without a local interface.
    local: Option<LocalIface>,
    tap_stop: Arc<AtomicBool>,

    // Control connections, keyed by local control connection ID.
    control_connections: RwLock<HashMap<u32, Arc<ControlConnection>>>,

    // Session managers, keyed by tunnel (control connection) ID.
    session_managers: RwLock<HashMap<u32, Arc<SessionManager>>>,

    // Control connections this engine initiated (for auto session setup).
    initiated: RwLock<Vec<u32>>,

    // Command channels
    control_cmd_tx: mpsc::UnboundedSender<ControlCommand>,
    control_cmd_rx: Option<mpsc::UnboundedReceiver<ControlCommand>>,
    session_cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    session_cmd_rx: Option<mpsc::UnboundedReceiver<SessionCommand>>,

    // Event channel (internal dispatch) + broadcast bus (observability).
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    event_rx: Option<mpsc::UnboundedReceiver<EngineEvent>>,
    event_bus: broadcast::Sender<EngineEvent>,

    // Shutdown
    shutdown_tx: mpsc::UnboundedSender<()>,
    shutdown_rx: Option<mpsc::UnboundedReceiver<()>>,
}

impl L2tpEngine {
    /// Create a new engine with the given config.
    ///
    /// Binds the UDP socket; creates the TAP interface when configured
    /// (requires CAP_NET_ADMIN).
    pub async fn new(config: EngineConfig) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let socket_config = UdpSocketConfig {
            bind_addr: config.bind_addr,
            recv_buffer: 4 * 1024 * 1024,
            send_buffer: 4 * 1024 * 1024,
            ..Default::default()
        };
        let socket = Arc::new(UdpSocket::bind(socket_config)?);

        // Create the local frame endpoint. An external TUN fd (Android
        // VpnService) takes precedence and is bridged to Ethernet via the TUN
        // adapter; otherwise create a TAP interface when requested. The TAP is
        // non-persistent: created now, destroyed automatically when this
        // engine (and this object) is dropped.
        let local = if let Some(fd) = config.tun_fd {
            let ip = config.tun_ip.ok_or("tun_fd requires tun_ip")?;
            let mac = config.tun_mac.ok_or("tun_fd requires tun_mac")?;
            Some(LocalIface::Tun(Arc::new(TunAdapter::new(
                fd, ip, mac,
            ))))
        } else if config.tap_name.is_some() {
            let tun_config = TunConfig {
                name: config.tap_name.clone(),
                mtu: config.tap_mtu,
                tap_mode: true,
                up: true,
                ipv4_addr: config.tap_ipv4.clone(),
                persist: false,
                owner: None,
                group: None,
            };
            Some(LocalIface::Tap(Arc::new(TunInterface::new(
                tun_config,
            )?)))
        } else {
            None
        };

        let (control_cmd_tx, control_cmd_rx) = mpsc::unbounded_channel();
        let (session_cmd_tx, session_cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (event_bus, _) = broadcast::channel(256);
        let (shutdown_tx, shutdown_rx) = mpsc::unbounded_channel();

        Ok(Self {
            config,
            socket,
            local,
            tap_stop: Arc::new(AtomicBool::new(false)),
            control_connections: RwLock::new(HashMap::new()),
            session_managers: RwLock::new(HashMap::new()),
            initiated: RwLock::new(Vec::new()),
            control_cmd_tx,
            control_cmd_rx: Some(control_cmd_rx),
            session_cmd_tx,
            session_cmd_rx: Some(session_cmd_rx),
            event_tx,
            event_rx: Some(event_rx),
            event_bus,
            shutdown_tx,
            shutdown_rx: Some(shutdown_rx),
        })
    }

    /// Get the local (bound) address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Get an engine handle for external control.
    pub fn handle(&self) -> EngineHandle {
        EngineHandle::new(
            self.control_cmd_tx.clone(),
            self.session_cmd_tx.clone(),
            self.shutdown_tx.clone(),
        )
    }

    /// Subscribe to engine events (for observability / testing).
    /// Call before [`run`](Self::run).
    pub fn subscribe_events(&self) -> broadcast::Receiver<EngineEvent> {
        self.event_bus.subscribe()
    }

    /// Pseudowire defaults derived from the engine config.
    fn pw_defaults(&self) -> EthernetPwConfig {
        EthernetPwConfig {
            mtu: self.config.session_mtu,
            sequencing: self.config.default_sequencing,
            ..Default::default()
        }
    }

    /// Run the engine main loop (consumes the engine).
    pub async fn run(
        mut self,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("starting L2TPv3 engine on {}", self.config.bind_addr);
        match &self.local {
            Some(LocalIface::Tap(t)) => match &self.config.tap_ipv4 {
                Some(ip) => info!(
                    "TAP interface {} (MTU {}, IPv4 {}) — destroyed on shutdown",
                    t.name(),
                    t.mtu(),
                    ip
                ),
                None => info!(
                    "TAP interface {} (MTU {}) — destroyed on shutdown",
                    t.name(),
                    t.mtu()
                ),
            },
            Some(LocalIface::Tun(_)) => {
                info!("TUN adapter — bridging IP (TUN fd) <-> Ethernet pseudowire");
            }
            None => info!("no local interface (frames surfaced as events only)"),
        }

        // TAP receive loop: a reader thread forwards frames into the engine
        // event channel. It polls with a timeout so the stop flag is noticed
        // promptly on shutdown; when the thread exits it drops its Arc, the
        // fd closes, and the (non-persistent) TAP interface is destroyed
        // automatically — together with its IPv4 address.
        //
        // Signal interruptions (EINTR) and WouldBlock are retried, never
        // treated as fatal: a dying reader thread would stop draining the
        // fd, overflowing the kernel TAP queue (tx_drops) and silently
        // killing all traffic in this direction.
        if let Some(local) = self.local.clone() {
            let event_tx = self.event_tx.clone();
            let stop = self.tap_stop.clone();
            std::thread::Builder::new()
                .name("l2tp-tap-rx".into())
                .spawn(move || {
                    let mut buf = vec![0u8; local.mtu().max(1518) + 64];
                    let fd = local.fd();
                    while !stop.load(Ordering::Relaxed) {
                        // Wait for readability with a 100ms timeout so the
                        // stop flag is checked regularly.
                        let mut pfd = libc::pollfd {
                            fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let pr = unsafe { libc::poll(&mut pfd, 1, 100) };
                        if pr < 0 {
                            let err = std::io::Error::last_os_error();
                            if is_transient_io_error(&err) {
                                continue; // signal interruption — retry
                            }
                            warn!("TAP reader stopped (poll): {}", err);
                            break;
                        }
                        if pr == 0 {
                            continue; // timeout — recheck the stop flag
                        }
                        match local.read(&mut buf) {
                            Ok(0) => continue,
                            Ok(n) => {
                                let frame = Bytes::copy_from_slice(&buf[..n]);
                                if event_tx.send(EngineEvent::TapRx { frame }).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                if is_transient_io_error(&err) {
                                    continue; // signal interruption — retry
                                }
                                warn!("TAP reader stopped (read): {}", err);
                                break;
                            }
                        }
                    }
                    debug!("TAP reader thread exited");
                })?;
        }

        // UDP receive loop.
        let socket = self.socket.clone();
        let event_tx = self.event_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, addr)) => {
                        let data = Bytes::copy_from_slice(&buf[..len]);
                        if event_tx.send(EngineEvent::UdpPacket { data, addr }).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        error!("UDP recv error: {}", e);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });

        // Take the receivers out of `self` so the select! loop can own them.
        let mut control_cmd_rx = self.control_cmd_rx.take().ok_or("channels already taken")?;
        let mut session_cmd_rx = self.session_cmd_rx.take().ok_or("channels already taken")?;
        let mut event_rx = self.event_rx.take().ok_or("channels already taken")?;
        let mut shutdown_rx = self.shutdown_rx.take().ok_or("channels already taken")?;

        let mut cleanup_interval = interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                // Shutdown signal
                _ = shutdown_rx.recv() => {
                    info!("shutdown signal received");
                    break;
                }

                // Control plane commands
                cmd = control_cmd_rx.recv() => {
                    match cmd {
                        Some(cmd) => self.handle_control_command(cmd).await,
                        None => break, // all handles dropped
                    }
                }

                // Session commands
                cmd = session_cmd_rx.recv() => {
                    if let Some(cmd) = cmd {
                        self.handle_session_command(cmd).await;
                    }
                }

                // Engine events (UDP packets, TAP frames, control/session events)
                evt = event_rx.recv() => {
                    match evt {
                        Some(evt) => self.handle_engine_event(evt).await,
                        None => break,
                    }
                }

                // Periodic cleanup
                _ = cleanup_interval.tick() => {
                    self.periodic_cleanup().await;
                }
            }
        }

        // Graceful shutdown
        self.shutdown_all().await;
        info!("L2TPv3 engine stopped");
        Ok(())
    }

    /// Dispatch an engine event (and mirror it to external subscribers).
    async fn handle_engine_event(&self, event: EngineEvent) {
        // Mirror to external subscribers (ignore errors if none/lagging).
        let _ = self.event_bus.send(event.clone());

        match event {
            EngineEvent::UdpPacket { data, addr } => {
                self.handle_udp_packet(data, addr).await;
            }
            EngineEvent::TapRx { frame } => {
                self.handle_tap_frame(frame).await;
            }
            EngineEvent::EthernetRx { session_id: _, frame } => {
                // Frame arrived from the tunnel -> deliver to the local
                // interface. The TUN adapter may hand back a frame to inject
                // into the tunnel (an ARP reply); the TAP simply writes it.
                if let Some(local) = &self.local {
                    match local.deliver_from_tunnel(&frame) {
                        Ok(Some(reply)) => {
                            // Inject the reply (e.g. ARP) back into the tunnel.
                            self.handle_tap_frame(reply).await;
                        }
                        Ok(None) => {}
                        Err(e) => error!("local interface write error: {}", e),
                    }
                } else {
                    debug!(len = frame.len(), "Ethernet frame received (no local interface)");
                }
            }
            EngineEvent::ControlConnected { tunnel_id, peer_addr } => {
                info!(tunnel_id, %peer_addr, "control connection established");
                if self.config.auto_session && self.is_initiated(tunnel_id).await {
                    if let Err(e) = self.initiate_session(tunnel_id, None).await {
                        error!(tunnel_id, "auto session setup failed: {}", e);
                    }
                }
            }
            EngineEvent::ControlDisconnected { tunnel_id, reason } => {
                warn!(tunnel_id, %reason, "control connection disconnected");
                self.session_managers.write().await.remove(&tunnel_id);
                self.control_connections.write().await.remove(&tunnel_id);
                self.initiated.write().await.retain(|&id| id != tunnel_id);
            }
            EngineEvent::SessionEstablished { session_id, tunnel_id } => {
                info!(session_id, tunnel_id, "session established");
            }
            EngineEvent::SessionClosed { session_id, tunnel_id, reason } => {
                info!(session_id, tunnel_id, %reason, "session closed");
            }
            EngineEvent::Error { tunnel_id, session_id, error } => {
                error!(?tunnel_id, ?session_id, %error, "engine error");
            }
        }
    }

    /// Route a received UDP datagram to the control or data plane
    /// (RFC 3931 §3.2.1: T bit distinguishes control from data).
    async fn handle_udp_packet(&self, data: Bytes, addr: SocketAddr) {
        if data.len() < 8 {
            debug!("dropping short datagram ({} bytes)", data.len());
            return;
        }

        let flags = u16::from_be_bytes([data[0], data[1]]);

        if flags & 0x8000 != 0 {
            // Control message.
            let mut buf = data;
            match ControlMessage::decode(&mut buf) {
                Ok(msg) => self.handle_control_message(addr, msg).await,
                Err(e) => debug!(%addr, "failed to decode control message: {}", e),
            }
        } else {
            // Data message: session ID at offset 4 (RFC 3931 §4.1.2.1).
            let session_id =
                u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            let Some(session) = self.find_session(session_id).await else {
                debug!(session_id, %addr, "no session for incoming data");
                return;
            };

            let cookie_len = session.rx_cookie_len();
            let mut buf = data;
            match DataMessage::decode(&mut buf, cookie_len) {
                Ok(msg) => {
                    if let Err(e) = session.receive_message(msg).await {
                        warn!(session_id, "data message rejected: {}", e);
                    }
                }
                Err(e) => debug!(session_id, "failed to decode data message: {}", e),
            }
        }
    }

    /// Handle a decoded control message.
    async fn handle_control_message(&self, addr: SocketAddr, msg: ControlMessage) {
        let ccid = msg.header.tunnel_id;

        if ccid != 0 {
            let conn = {
                let conns = self.control_connections.read().await;
                conns.get(&ccid).cloned()
            };
            if let Some(conn) = conn {
                if let Err(e) = conn.handle_message(msg).await {
                    warn!(ccid, "control message handling error: {}", e);
                }
                return;
            }
        }

        if msg.message_type == MessageType::SCCRQ {
            info!(%addr, "incoming SCCRQ, creating control connection");
            self.accept_control_connection(addr, msg).await;
        } else {
            debug!(ccid, "control message for unknown control connection, dropping");
        }
    }

    /// Accept an incoming control connection (SCCRQ).
    async fn accept_control_connection(&self, peer_addr: SocketAddr, sccrq: ControlMessage) {
        let local_ccid = self.allocate_ccid().await;

        let (conn, manager) = self.create_connection(local_ccid, peer_addr).await;

        // Register before accepting so replies can be correlated.
        self.control_connections.write().await.insert(local_ccid, conn.clone());
        self.session_managers.write().await.insert(local_ccid, manager);

        if let Err(e) = conn.accept(&sccrq).await {
            error!("failed to accept control connection: {}", e);
            self.control_connections.write().await.remove(&local_ccid);
            self.session_managers.write().await.remove(&local_ccid);
            return;
        }

        spawn_maintenance(Arc::clone(&conn));
    }

    /// Initiate a control connection to a peer.
    async fn connect_to_peer(&self, peer_addr: SocketAddr, tunnel_id: Option<u32>) {
        let local_ccid = match tunnel_id {
            Some(id) if id != 0 => id,
            _ => self.allocate_ccid().await,
        };

        if self.control_connections.read().await.contains_key(&local_ccid) {
            error!(local_ccid, "control connection {} already exists", local_ccid);
            return;
        }

        let (conn, manager) = self.create_connection(local_ccid, peer_addr).await;

        // Register before connecting so early replies can be correlated.
        self.control_connections.write().await.insert(local_ccid, conn.clone());
        self.session_managers.write().await.insert(local_ccid, manager);
        self.initiated.write().await.push(local_ccid);

        if let Err(e) = conn.connect().await {
            error!(%peer_addr, "failed to connect: {}", e);
            self.control_connections.write().await.remove(&local_ccid);
            self.session_managers.write().await.remove(&local_ccid);
            self.initiated.write().await.retain(|&id| id != local_ccid);
            return;
        }

        spawn_maintenance(Arc::clone(&conn));
    }

    /// Create a control connection + session manager pair.
    async fn create_connection(
        &self,
        local_ccid: u32,
        peer_addr: SocketAddr,
    ) -> (Arc<ControlConnection>, Arc<SessionManager>) {
        let manager = Arc::new(SessionManager::new(
            local_ccid,
            self.socket.clone(),
            peer_addr,
            self.event_tx.clone(),
            self.pw_defaults(),
        ));

        let config = ControlConnectionConfig {
            local_ccid,
            peer_addr,
            hostname: self.config.hostname.clone(),
            router_id: self.config.hostname.clone(),
            receive_window: self.config.receive_window,
            hello_interval: self.config.hello_interval,
            control_timeout: self.config.control_timeout,
            tie_breaker: rand::random(),
            cookie_len: self.config.default_cookie_len,
            ..Default::default()
        };

        let conn = Arc::new(ControlConnection::new(
            config,
            self.socket.clone(),
            Arc::clone(&manager),
            self.event_tx.clone(),
        ));

        (conn, manager)
    }

    /// Create an outgoing session on a tunnel and request it via ICRQ.
    async fn initiate_session(
        &self,
        tunnel_id: u32,
        pw_config: Option<EthernetPwConfig>,
    ) -> Result<(), String> {
        let conn = self
            .control_connections
            .read()
            .await
            .get(&tunnel_id)
            .cloned()
            .ok_or_else(|| format!("no control connection for tunnel {}", tunnel_id))?;
        let manager = self
            .session_managers
            .read()
            .await
            .get(&tunnel_id)
            .cloned()
            .ok_or_else(|| format!("no session manager for tunnel {}", tunnel_id))?;

        let cookie = random_cookie(self.config.default_cookie_len);
        let session = manager
            .create_outgoing_session(
                0, // remote session ID learned from ICRP
                cookie,
                self.config.default_sequencing, // rx sequencing (what we request)
                self.config.default_sequencing, // tx sequencing (provisional; updated from ICRP)
                pw_config,
            )
            .await;

        conn.send_icrq(session.local_session_id(), cookie, self.config.default_sequencing)
            .await
            .map_err(|e| format!("ICRQ send failed: {}", e))?;

        debug!(
            session_id = session.local_session_id(),
            tunnel_id, "ICRQ sent"
        );
        Ok(())
    }

    /// Handle a TAP frame (received from the local TAP interface).
    ///
    /// Note: proper deployments should use a MAC learning / forwarding
    /// table to pick a single session; with a single PW per TAP (the common
    /// case for this implementation) we forward to the first established
    /// session found.
    async fn handle_tap_frame(&self, frame: Bytes) {
        // Select the target session while holding the lock, then send
        // without it: a slow/dead peer must not stall the whole engine.
        let mut target: Option<Arc<DataSession>> = None;
        {
            let managers = self.session_managers.read().await;
            'outer: for mgr in managers.values() {
                let sessions = mgr.list_sessions().await;
                for session in sessions {
                    if session.is_established().await {
                        target = Some(session);
                        break 'outer;
                    }
                }
            }
        }

        match target {
            Some(session) => {
                if let Err(e) = session.send_frame(frame.clone()).await {
                    warn!(
                        session_id = session.local_session_id(),
                        len = frame.len(),
                        "TAP frame send failed: {}",
                        e
                    );
                }
            }
            None => {
                warn!(
                    len = frame.len(),
                    "TAP frame dropped: no established session"
                );
            }
        }
    }

    /// Handle a control-plane command.
    async fn handle_control_command(&self, cmd: ControlCommand) {
        match cmd {
            ControlCommand::Connect { peer_addr, tunnel_id } => {
                self.connect_to_peer(peer_addr, tunnel_id).await;
            }
            ControlCommand::Disconnect { tunnel_id } => {
                let conn = self.control_connections.write().await.remove(&tunnel_id);
                self.session_managers.write().await.remove(&tunnel_id);
                self.initiated.write().await.retain(|&id| id != tunnel_id);
                if let Some(conn) = conn {
                    conn.close("user requested disconnect".into()).await;
                }
            }
            ControlCommand::SendMessage { tunnel_id, msg } => {
                let conn = self.control_connections.read().await.get(&tunnel_id).cloned();
                if let Some(conn) = conn {
                    if let Err(e) = conn.send_control_message(msg).await {
                        warn!(tunnel_id, "failed to send control message: {}", e);
                    }
                }
            }
        }
    }

    /// Handle a session command.
    async fn handle_session_command(&self, cmd: SessionCommand) {
        match cmd {
            SessionCommand::CreateSession { tunnel_id, pw_config } => {
                if let Err(e) = self.initiate_session(tunnel_id, pw_config).await {
                    error!(tunnel_id, "session creation failed: {}", e);
                }
            }
            SessionCommand::CloseSession { session_id } => {
                if let Some(session) = self.find_session(session_id).await {
                    let local_sid = session.local_session_id();
                    let remote_sid = session.remote_session_id();
                    let tunnel_id = session.tunnel_id();

                    // Notify the peer (CDN, result 3 = administrative).
                    if let Some(conn) =
                        self.control_connections.read().await.get(&tunnel_id).cloned()
                    {
                        let _ = conn.send_cdn(local_sid, remote_sid, 3).await;
                    }

                    session.close("user requested close".into()).await;
                    if let Some(mgr) =
                        self.session_managers.read().await.get(&tunnel_id).cloned()
                    {
                        mgr.remove_session(local_sid).await;
                    }
                }
            }
            SessionCommand::SendFrame { session_id, frame } => {
                if let Some(session) = self.find_session(session_id).await {
                    if let Err(e) = session.send_frame(frame).await {
                        debug!(session_id, "send_frame failed: {}", e);
                    }
                } else {
                    debug!(session_id, "send_frame: no such session");
                }
            }
        }
    }

    /// Whether this engine initiated the given control connection.
    async fn is_initiated(&self, tunnel_id: u32) -> bool {
        self.initiated.read().await.contains(&tunnel_id)
    }

    /// Find a session by local session ID across all tunnels.
    async fn find_session(&self, session_id: u32) -> Option<Arc<DataSession>> {
        let managers = self.session_managers.read().await;
        for mgr in managers.values() {
            if let Some(session) = mgr.get_session(session_id).await {
                return Some(session);
            }
        }
        None
    }

    /// Allocate a new local control connection ID.
    async fn allocate_ccid(&self) -> u32 {
        let conns = self.control_connections.read().await;
        let mut id = 0x1000_0000u32 | (rand::random::<u32>() & 0x3FFF_FFFF);
        while conns.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        id
    }

    /// Periodic cleanup: remove sessions in the Closed state.
    async fn periodic_cleanup(&self) {
        let managers = self.session_managers.read().await;
        for mgr in managers.values() {
            let sessions = mgr.list_sessions().await;
            for session in sessions {
                if session.state().await == crate::session::SessionState::Closed {
                    mgr.remove_session(session.local_session_id()).await;
                }
        }
        }
    }

    /// Gracefully shut down all control connections.
    async fn shutdown_all(&self) {
        self.tap_stop.store(true, Ordering::Relaxed);

        let conns: Vec<Arc<ControlConnection>> =
            self.control_connections.read().await.values().cloned().collect();
        for conn in conns {
            conn.close("engine shutdown".into()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::EngineBuilder;

    #[tokio::test]
    async fn test_engine_builder() {
        let engine = EngineBuilder::new()
            .bind_addr("127.0.0.1:0".parse().unwrap())
            .hostname("test-host".into())
            .session_mtu(9000)
            .no_tap()
            .build()
            .await;

        assert!(engine.is_ok());
        let engine = engine.unwrap();
        let addr = engine.local_addr().unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
    }

    #[tokio::test]
    async fn test_engine_builder_with_tap_requires_root() {
        // TAP creation requires CAP_NET_ADMIN; the engine must surface the
        // error rather than panic.
        let engine = EngineBuilder::new()
            .bind_addr("127.0.0.1:0".parse().unwrap())
            .tap_name("l2tp-unit-test".into())
            .build()
            .await;

        if unsafe { libc::geteuid() == 0 } {
            assert!(engine.is_ok());
        } else {
            assert!(engine.is_err());
        }
    }
}