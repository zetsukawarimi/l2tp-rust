//! L2TPv3 Main Engine - Event Loop and Coordination
//! 
//! Coordinates control plane, data plane, TAP interface, and UDP sockets

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::time::{interval, timeout};
use bytes::Bytes;
use tracing::{debug, error, info, warn, instrument};
use bytes::BytesMut;

use l2tpv3_codec::{ControlMessage, DataMessage, DataHeader, DataSessionConfig, MessageType, ControlHeader};
use l2tpv3_pw_ethernet::EthernetPwConfig;
use rand::Rng;
use crate::{
    UdpSocket, UdpSocketConfig, TunInterface,
    ControlConnection, ControlConnectionConfig, ConnectionState,
    session::SessionManager, DataSession, SessionState,
    EngineConfig, EngineEvent, EngineHandle, EngineBuilder,
    ControlCommand, SessionCommand,
    StdSocketAddr,
};

/// Main L2TPv3 Engine
pub struct L2tpEngine {
    config: EngineConfig,
    socket: Arc<UdpSocket>,
    tap: Option<Arc<TunInterface>>,
    
    // Control connections (tunnel_id -> connection)
    control_connections: RwLock<HashMap<u32, Arc<ControlConnection>>>,
    
    // Session managers per tunnel
    session_managers: RwLock<HashMap<u32, Arc<SessionManager>>>,
    
    // Command channels
    control_cmd_tx: mpsc::UnboundedSender<ControlCommand>,
    control_cmd_rx: mpsc::UnboundedReceiver<ControlCommand>,
    session_cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    session_cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    
    // Event channel - sender only, can be cloned for external use
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    
    // Shutdown
    shutdown_tx: Option<oneshot::Sender<()>>,
    shutdown_rx: Option<oneshot::Receiver<()>>,
}

impl L2tpEngine {
    /// Create new engine with config
    pub async fn new(config: EngineConfig) -> Result<Self, Box<dyn std::error::Error>> {
        // Create UDP socket
        let socket_config = UdpSocketConfig {
            bind_addr: config.bind_addr,
            recv_buffer: 4 * 1024 * 1024,
            send_buffer: 4 * 1024 * 1024,
            ..Default::default()
        };
        let socket = Arc::new(UdpSocket::bind(socket_config)?);
        
        // Create TAP interface if configured
        let tap = if config.tap_name.is_some() || true { // Always create for Ethernet PW
            let tun_config = crate::TunConfig {
                name: config.tap_name.clone(),
                mtu: config.tap_mtu,
                tap_mode: true,
                up: true,
                ipv4_addr: None,
                ipv6_addr: None,
                persist: false,
                owner: None,
                group: None,
            };
            Some(Arc::new(TunInterface::new(tun_config)?))
        } else {
            None
        };
        
        let (control_cmd_tx, control_cmd_rx) = mpsc::unbounded_channel();
        let (session_cmd_tx, session_cmd_rx) = mpsc::unbounded_channel();
        let (event_tx, _event_rx) = mpsc::unbounded_channel::<EngineEvent>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        
        Ok(Self {
            config,
            socket,
            tap,
            control_connections: RwLock::new(HashMap::new()),
            session_managers: RwLock::new(HashMap::new()),
            control_cmd_tx,
            control_cmd_rx,
            session_cmd_tx,
            session_cmd_rx,
            event_tx,
            shutdown_tx: Some(shutdown_tx),
            shutdown_rx: Some(shutdown_rx),
        })
    }

    /// Get engine handle for external control
    pub fn handle(&self) -> EngineHandle {
        EngineHandle::new(self.control_cmd_tx.clone(), self.session_cmd_tx.clone())
    }

    /// Run engine main loop
    #[instrument(skip(self))]
    pub async fn run(mut self) -> Result<(), Box<dyn std::error::Error>> {
        info!("Starting L2TPv3 engine on {}", self.config.bind_addr);
        
        // Clone tap Arc before moving into spawn - this keeps the fd alive
        let tap = self.tap.clone();
        
        // Start TAP receive loop - spawn a task for each tap interface
        if let Some(ref tap_inner) = self.tap.as_ref() {
            let event_tx = self.event_tx.clone();
            let tap_clone = (*tap_inner).clone();
            tokio::task::spawn(Self::run_tap_loop(tap_clone, event_tx));
            
            // Keep the tap for storage
            self.tap = tap;
        } else {
            // No tap interface
            self.tap = None;
        }
        
        // Start UDP receive loop
        let socket_clone = self.socket.clone();
        let event_tx_clone = self.event_tx.clone();
        tokio::task::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match socket_clone.recv_from(&mut buf).await {
                    Ok((len, addr)) => {
                        let data = Bytes::copy_from_slice(&buf[..len]);
                        event_tx_clone.send(EngineEvent::UdpPacket { data, addr }).ok();
                    }
                    Err(e) => {
                        error!("UDP recv error: {}", e);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        
        let mut shutdown = self.shutdown_rx.take().ok_or("Shutdown channel already taken")?;
        
        // Periodic tasks
        let mut cleanup_interval = interval(Duration::from_secs(30));
        
        loop {
            tokio::select! {
                // Shutdown signal
                _ = &mut shutdown => {
                    info!("Shutdown signal received");
                    break;
                }
                
                // Control plane commands
                Some(cmd) = self.control_cmd_rx.recv() => {
                    self.handle_control_command(cmd).await;
                }
                
                // Session commands
                Some(cmd) = self.session_cmd_rx.recv() => {
                    self.handle_session_command(cmd).await;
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

    /// Run TAP receive loop (separate task using spawn)
    async fn run_tap_loop(tap: Arc<TunInterface>, event_tx: mpsc::UnboundedSender<EngineEvent>) {
        let fd = tap.fd();
        let mtu = tap.mtu();
        let name = tap.name();
        
        info!("TAP interface ready: fd={}, mtu={}, name={}", fd, mtu, name);
        
        // Use a channel for sending from this thread to tokio
        let (thread_tx, thread_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        
        // Reading loop in this blocking thread - tap Arc keeps fd alive
        let reader = std::thread::spawn(move || {
            loop {
                let mut buf = vec![0u8; mtu.max(1500)];
                let result = unsafe {
                    libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                
                if result > 0 {
                    buf.truncate(result as usize);
                    if thread_tx.send(buf).is_err() {
                        break;
                    }
                } else if result < 0 {
                    let err = std::io::Error::last_os_error();
                    eprintln!("TAP read error: {}", err);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        
        info!("TAP reader thread spawned, fd={}", fd);
        
        // Keep tap alive until thread ends (it will be dropped when function returns)
        let _ = reader;
        let _ = event_tx;
    }
    
    /// Handle engine event (from socket receive loop, TAP receive, control connection)
    async fn handle_engine_event(&self, event: EngineEvent) {
        match event {
            EngineEvent::UdpPacket { data, addr } => {
                self.handle_udp_packet(data, addr).await;
            }
            EngineEvent::EthernetRx { session_id: _, frame } => {
                self.handle_tap_frame(frame).await;
            }
            EngineEvent::SessionEstablished { session_id, tunnel_id } => {
                if let Some(tap) = &self.tap {
                    if let Some(mgr) = self.get_session_manager(tunnel_id).await {
                        if let Some(session) = mgr.get_session(session_id).await {
                            // Write frame from session to TAP interface
                            // Note: actual implementation needs async write to TAP
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Handle incoming UDP packet
    async fn handle_udp_packet(&self, data: Bytes, addr: SocketAddr) {
        // Try parse as control message first
        if data.len() >= 8 {
            if let Ok(mut header) = ControlHeader::decode(&mut data.clone()) {
                let flags = header.flags;
                // Check if control message (based on L2TP header format)
                // For now, check message type from first AVP
                let msg_type_byte = data.get(8);
                if let Some(&type_byte) = msg_type_byte {
                    if type_byte == 0x02 { // SCCRQ
                        if let Ok(msg) = ControlMessage::decode(&mut data.clone()) {
                            self.handle_control_message(addr, msg).await;
                            return;
                        }
                    }
                }
            }
        }
        
        // Try parse as data message
        // Need to find session to know cookie/sequence config
        // For now, try to find by tunnel/session ID in header
        if data.len() >= 12 {
            let mut buf = data.clone();
            match DataHeader::decode(&mut buf, 0) {
                Ok(header) => {
                    // Find session
                    let session_id = header.session_id;
                    let tunnel_id = header.tunnel_id;
                    
                    if let Some(session) = self.find_session_by_ids(tunnel_id, session_id).await {
                        // Re-parse with correct cookie/sequence config
                        let codec_cfg = session.codec_config();
                        let cookie_len = codec_cfg.cookie_len as usize;
                        let has_sequence = codec_cfg.sequencing;
                        
                        let mut buf2 = data;
                        match DataMessage::decode(&mut buf2, cookie_len, has_sequence) {
                            Ok(msg) => {
                                if let Some(mgr) = self.get_session_manager(tunnel_id).await {
                                    mgr.handle_data_message(msg).await;
                                }
                            }
                            Err(e) => debug!("Failed to decode data message: {}", e),
                        }
                    } else {
                        debug!("No session for tunnel={} session={}", tunnel_id, session_id);
                    }
                }
                Err(e) => debug!("Failed to decode data header: {}", e),
            }
        }
    }

    /// Handle control message
    async fn handle_control_message(&self, addr: SocketAddr, msg: ControlMessage) {
        let tunnel_id = msg.header.tunnel_id;
        
        // Find or create control connection
        let conn = {
            let conns = self.control_connections.read().await;
            conns.get(&tunnel_id).cloned()
        };
        
        if let Some(conn) = conn {
            if let Err(e) = conn.handle_message(msg).await {
                warn!("Control message handling error: {}", e);
            }
        } else if msg.message_type == MessageType::SCCRQ {
            // Incoming connection request - create new control connection
            info!("Incoming SCCRQ from {}, creating control connection", addr);
            self.accept_control_connection(addr, msg).await;
        } else {
            debug!("Received control message for unknown tunnel {}", tunnel_id);
        }
    }

    /// Accept incoming control connection
    async fn accept_control_connection(&self, peer_addr: SocketAddr, sccrq: ControlMessage) {
        let local_tunnel_id = self.allocate_tunnel_id().await;
        
        let config = ControlConnectionConfig {
            local_tunnel_id,
            peer_addr,
            hostname: self.config.hostname.clone(),
            receive_window: self.config.receive_window,
            hello_interval: self.config.hello_interval,
            control_timeout: self.config.control_timeout,
            tie_breaker: rand::random(),
            ..Default::default()
        };
        
        let conn = Arc::new(ControlConnection::new(
            config,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        // Accept the connection
        if let Err(e) = conn.accept(&sccrq).await {
            error!("Failed to accept control connection: {}", e);
            return;
        }
        
        // Create session manager for this tunnel
        let mgr = Arc::new(SessionManager::new(
            local_tunnel_id,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        // Store
        self.control_connections.write().await.insert(local_tunnel_id, conn);
        self.session_managers.write().await.insert(local_tunnel_id, mgr);
    }

    /// Handle TAP frame (outgoing to PW)
    async fn handle_tap_frame(&self, frame: Bytes) {
        // Find appropriate session to send frame
        // In a real implementation, this would use MAC learning / forwarding table
        // For now, broadcast to all established sessions
        let managers = self.session_managers.read().await;
        for mgr in managers.values() {
            let sessions = mgr.list_sessions().await;
            for session in sessions {
                if session.is_established().await {
                    if let Err(e) = session.send_frame(frame.clone()).await {
                        debug!("Failed to send frame: {}", e);
                    }
                }
            }
        }
    }

    /// Handle control plane command
    async fn handle_control_command(&self, cmd: ControlCommand) {
        match cmd {
            ControlCommand::Connect { peer_addr, tunnel_id } => {
                self.connect_to_peer(peer_addr, tunnel_id).await;
            }
            ControlCommand::Disconnect { tunnel_id } => {
                if let Some(conn) = self.control_connections.write().await.remove(&tunnel_id) {
                    conn.close("User requested disconnect".into()).await;
                }
                self.session_managers.write().await.remove(&tunnel_id);
            }
            ControlCommand::SendMessage { tunnel_id, msg } => {
                if let Some(conn) = self.control_connections.read().await.get(&tunnel_id) {
                    let _ = conn.send_control_message(msg).await;
                }
            }
        }
    }

    /// Handle session command
    async fn handle_session_command(&self, cmd: SessionCommand) {
        match cmd {
            SessionCommand::CreateSession { tunnel_id, local_session_id, remote_session_id, pw_config } => {
                if let Some(mgr) = self.session_managers.read().await.get(&tunnel_id) {
                    // For outgoing, we'd use create_outgoing_session
                    // This is for manual session creation
                    let session = mgr.create_incoming_session(local_session_id, remote_session_id, pw_config).await;
                    session.establish().await;
                }
            }
            SessionCommand::CloseSession { session_id } => {
                // Find session across all managers
                let managers = self.session_managers.read().await;
                for mgr in managers.values() {
                    if let Some(session) = mgr.get_session(session_id).await {
                        session.close("User requested close".into()).await;
                        mgr.remove_session(session_id).await;
                        break;
                    }
                }
            }
            SessionCommand::SendFrame { session_id, frame } => {
                let managers = self.session_managers.read().await;
                for mgr in managers.values() {
                    if let Some(session) = mgr.get_session(session_id).await {
                        let _ = session.send_frame(frame).await;
                        break;
                    }
                }
            }
        }
    }

    /// Initiate connection to peer
    async fn connect_to_peer(&self, peer_addr: SocketAddr, tunnel_id: Option<u32>) {
        let local_tunnel_id = tunnel_id.unwrap_or_else(|| rand::random::<u32>() | 0x80000000);
        
        let config = ControlConnectionConfig {
            local_tunnel_id,
            peer_addr,
            hostname: self.config.hostname.clone(),
            receive_window: self.config.receive_window,
            hello_interval: self.config.hello_interval,
            control_timeout: self.config.control_timeout,
            tie_breaker: rand::random(),
            ..Default::default()
        };
        
        let conn = Arc::new(ControlConnection::new(
            config,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        // Initiate connection
        if let Err(e) = conn.connect().await {
            error!("Failed to connect to {}: {}", peer_addr, e);
            return;
        }
        
        // Create session manager
        let mgr = Arc::new(SessionManager::new(
            local_tunnel_id,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        // Store
        self.control_connections.write().await.insert(local_tunnel_id, conn);
        self.session_managers.write().await.insert(local_tunnel_id, mgr);
    }

    /// Find session by tunnel and session ID
    async fn find_session_by_ids(&self, tunnel_id: u32, session_id: u32) -> Option<Arc<DataSession>> {
        let managers = self.session_managers.read().await;
        managers.get(&tunnel_id)?.get_session(session_id).await
    }

    /// Get session manager for tunnel
    async fn get_session_manager(&self, tunnel_id: u32) -> Option<Arc<SessionManager>> {
        self.session_managers.read().await.get(&tunnel_id).cloned()
    }

    /// Allocate new tunnel ID
    async fn allocate_tunnel_id(&self) -> u32 {
        let conns = self.control_connections.read().await;
        let mut id = 0x10000000;
        while conns.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        id
    }

    /// Periodic cleanup
    async fn periodic_cleanup(&self) {
        // Clean up closed sessions
        let managers = self.session_managers.read().await;
        for mgr in managers.values() {
            let sessions = mgr.list_sessions().await;
            for session in sessions {
                if !session.is_established().await {
                    mgr.remove_session(session.local_session_id()).await;
                }
            }
        }
    }

    /// Shutdown all connections
    async fn shutdown_all(&self) {
        let conns = self.control_connections.read().await;
        for conn in conns.values() {
            conn.close("Engine shutdown".into()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[tokio::test]
    async fn test_engine_builder() {
        use crate::EngineBuilder;
        let engine = EngineBuilder::new()
            .bind_addr("127.0.0.1:1701".parse().unwrap())
            .hostname("test-host".into())
            .session_mtu(9000)
            .build()
            .await;
        
        assert!(engine.is_ok());
    }
}