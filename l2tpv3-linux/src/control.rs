//! L2TPv3 Control Plane Connection Management
//! 
//! Implements control connection state machine per RFC 3931

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::time::{interval, timeout};
use bytes::{Bytes, BytesMut};
use tracing::{debug, error, info, warn, instrument};

use l2tpv3_codec::{ControlMessage, MessageType, ControlHeader, AvpList, AvpType, AvpValue, CodecError, CodecResult};
use rand::Rng;
use crate::{UdpSocket, EngineEvent, EngineConfig, ControlCommand};

/// Control connection states (RFC 3931 Section 5.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Idle, not connected
    Idle,
    /// Sent SCCRQ, waiting for SCCRP
    WaitCtlReply,
    /// Sent SCCRP, waiting for SCCCN
    WaitCtlConnect,
    /// Established
    Established,
    /// Sent StopCCN, waiting for reply/timeout
    Stopping,
    /// Dead/closed
    Closed,
}

/// Control connection configuration
#[derive(Debug, Clone)]
pub struct ControlConnectionConfig {
    /// Local tunnel ID
    pub local_tunnel_id: u32,
    /// Remote tunnel ID (0 = unknown)
    pub remote_tunnel_id: u32,
    /// Peer address
    pub peer_addr: SocketAddr,
    /// Receive window size
    pub receive_window: u16,
    /// Hello interval
    pub hello_interval: Duration,
    /// Control timeout (max time without hello)
    pub control_timeout: Duration,
    /// Max retransmissions
    pub max_retx: u32,
    /// Retransmission base interval
    pub retx_base: Duration,
    /// Local hostname
    pub hostname: String,
    /// Tie breaker value
    pub tie_breaker: u64,
}

impl Default for ControlConnectionConfig {
    fn default() -> Self {
        Self {
            local_tunnel_id: 0,
            remote_tunnel_id: 0,
            peer_addr: "127.0.0.1:1701".parse().unwrap(),
            receive_window: 16,
            hello_interval: Duration::from_secs(60),
            control_timeout: Duration::from_secs(180),
            max_retx: 5,
            retx_base: Duration::from_secs(1),
            hostname: "l2tpv3".into(),
            tie_breaker: rand::random(),
        }
    }
}

/// Pending control message awaiting response
struct PendingMessage {
    msg: ControlMessage,
    sent_at: Instant,
    retx_count: u32,
    response_tx: oneshot::Sender<ControlMessage>,
}

/// Control Connection
pub struct ControlConnection {
    config: ControlConnectionConfig,
    socket: Arc<UdpSocket>,
    state: Arc<RwLock<ConnectionState>>,
    
    // Sequence numbers - using atomic for better concurrency
    ns: std::sync::atomic::AtomicU16, // Next send
    nr: std::sync::atomic::AtomicU16, // Next receive expected
    
    // Remote assigned tunnel ID
    remote_tunnel_id: Arc<RwLock<u32>>,
    
    // Pending messages awaiting response
    pending: Arc<RwLock<HashMap<u16, PendingMessage>>>,
    
    // Event sender
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    
    // Shutdown signal
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ControlConnection {
    /// Create new control connection
    pub fn new(
        config: ControlConnectionConfig,
        socket: Arc<UdpSocket>,
        event_tx: mpsc::UnboundedSender<EngineEvent>,
    ) -> Self {
        Self {
            config,
            socket,
            state: Arc::new(RwLock::new(ConnectionState::Idle)),
            ns: std::sync::atomic::AtomicU16::new(1),
            nr: std::sync::atomic::AtomicU16::new(1),
            remote_tunnel_id: Arc::new(RwLock::new(0)),
            pending: Arc::new(RwLock::new(HashMap::new())),
            event_tx,
            shutdown_tx: None,
        }
    }

    /// Get current state
    pub async fn state(&self) -> ConnectionState {
        *self.state.read().await
    }

    /// Get local tunnel ID
    pub fn local_tunnel_id(&self) -> u32 {
        self.config.local_tunnel_id
    }

    /// Get remote tunnel ID
    pub async fn remote_tunnel_id(&self) -> u32 {
        *self.remote_tunnel_id.read().await
    }

    /// Get peer address
    pub fn peer_addr(&self) -> SocketAddr {
        self.config.peer_addr
    }

    /// Get next send sequence number
    fn next_ns(&self) -> u16 {
        self.ns.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Get next receive sequence number
    fn next_nr(&self) -> u16 {
        self.nr.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set next receive sequence number
    fn set_nr(&self, val: u16) {
        self.nr.store(val, std::sync::atomic::Ordering::Relaxed);
    }

    /// Initiate connection (send SCCRQ)
    #[instrument(skip(self))]
    pub async fn connect(&self) -> CodecResult<()> {
        let mut state = self.state.write().await;
        if *state != ConnectionState::Idle {
            return Err(CodecError::Parse("Not in Idle state".into()));
        }
        *state = ConnectionState::WaitCtlReply;
        drop(state);

        let msg = self.build_sccrq().await;
        self.send_control_message(msg).await?;
        
        // Start hello timer
        self.start_hello_timer().await;
        
        Ok(())
    }

    /// Accept incoming connection (send SCCRP)
    #[instrument(skip(self))]
    pub async fn accept(&self, sccrq: &ControlMessage) -> CodecResult<()> {
        let mut state = self.state.write().await;
        if *state != ConnectionState::Idle {
            return Err(CodecError::Parse("Not in Idle state".into()));
        }
        *state = ConnectionState::WaitCtlConnect;
        drop(state);

        // Extract peer's tunnel ID
        let peer_tunnel_id = sccrq.get_avp_u32(AvpType::AssignedTunnelId).unwrap_or(0);
        *self.remote_tunnel_id.write().await = peer_tunnel_id;

        // Update NR from SCCRQ
        self.set_nr(sccrq.header.ns.wrapping_add(1));

        let msg = self.build_sccrp(sccrq).await;
        self.send_control_message(msg).await?;
        
        self.start_hello_timer().await;
        
        Ok(())
    }

    /// Handle incoming control message
    #[instrument(skip(self, msg))]
    pub async fn handle_message(&self, msg: ControlMessage) -> CodecResult<()> {
        // Update NR from received message
        self.set_nr(msg.header.ns.wrapping_add(1));

        match msg.message_type {
            MessageType::SCCRQ => self.handle_sccrq(msg).await,
            MessageType::SCCRP => self.handle_sccrp(msg).await,
            MessageType::SCCCN => self.handle_scccn(msg).await,
            MessageType::StopCCN => self.handle_stopccn(msg).await,
            MessageType::Hello => self.handle_hello(msg).await,
            MessageType::ICRQ => self.handle_icrq(msg).await,
            MessageType::ICRP => self.handle_icrp(msg).await,
            MessageType::ICCN => self.handle_iccn(msg).await,
            MessageType::CDN => self.handle_cdn(msg).await,
            MessageType::WEN => self.handle_wen(msg).await,
            MessageType::SLI => self.handle_sli(msg).await,
        }
    }

    /// Send control message and optionally wait for response
    pub async fn send_control_message(&self, mut msg: ControlMessage) -> CodecResult<()> {
        let ns = self.next_ns();
        
        msg.header.ns = ns;
        msg.header.tunnel_id = self.config.local_tunnel_id;
        
        let remote_id = *self.remote_tunnel_id.read().await;
        if remote_id != 0 {
            msg.header.tunnel_id = remote_id; // Use remote's assigned ID
        }
        
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        
        self.socket.send_to(&buf, self.config.peer_addr).await
            .map_err(|e| CodecError::Io(e))?;
        
        debug!("Sent {} ns={} to {}", msg.message_type.name(), ns, self.config.peer_addr);
        Ok(())
    }

    /// Send message and wait for specific response type
    pub async fn send_and_wait(
        &self, 
        msg: ControlMessage, 
        expected_type: MessageType,
        timeout_dur: Duration
    ) -> CodecResult<ControlMessage> {
        let (tx, rx) = oneshot::channel();
        let ns = msg.header.ns;
        
        {
            let mut pending = self.pending.write().await;
            pending.insert(ns, PendingMessage {
                msg: msg.clone(),
                sent_at: Instant::now(),
                retx_count: 0,
                response_tx: tx,
            });
        }
        
        self.send_control_message(msg).await?;
        
        match timeout(timeout_dur, rx).await {
            Ok(Ok(response)) => {
                if response.message_type == expected_type {
                    Ok(response)
                } else {
                    Err(CodecError::Parse(format!(
                        "Expected {}, got {}",
                        expected_type.name(),
                        response.message_type.name()
                    )))
                }
            }
            Ok(Err(_)) => Err(CodecError::Parse("Response channel closed".into())),
            Err(_) => Err(CodecError::Parse("Timeout waiting for response".into())),
        }
    }

    /// Build SCCRQ
    async fn build_sccrq(&self) -> ControlMessage {
        let ns = self.next_ns();
        let nr = self.next_nr();
        ControlMessage::sccrq(
            self.config.local_tunnel_id,
            ns,
            nr,
            &self.config.hostname,
            self.config.tie_breaker,
        )
    }

    /// Build SCCRP
    async fn build_sccrp(&self, _sccrq: &ControlMessage) -> ControlMessage {
        let ns = self.next_ns();
        let nr = self.next_nr();
        ControlMessage::sccrp(
            self.config.local_tunnel_id,
            ns,
            nr,
            &self.config.hostname,
            self.config.local_tunnel_id,
        )
    }

    /// Handle SCCRQ (incoming connection request)
    async fn handle_sccrq(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received SCCRQ from {}", self.config.peer_addr);
        
        // Check if we're in a state to accept
        if *self.state.read().await != ConnectionState::Idle {
            // Send StopCCN with "Already connected"
            let stop = ControlMessage::stopccn(
                self.config.local_tunnel_id,
                self.next_ns(),
                self.next_nr(),
                4, // Already connected
                None,
                None,
            );
            self.send_control_message(stop).await?;
            return Ok(());
        }
        
        // Accept connection
        self.accept(&msg).await
    }

    /// Handle SCCRP (reply to our SCCRQ)
    async fn handle_sccrp(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received SCCRP from {}", self.config.peer_addr);
        
        // Extract assigned tunnel ID
        if let Some(assigned_id) = msg.get_avp_u32(AvpType::AssignedTunnelId) {
            *self.remote_tunnel_id.write().await = assigned_id;
        }
        
        // Update NR from SCCRQ
        self.set_nr(msg.header.nr.wrapping_add(1));
        
        // Send SCCCN
        let scccn = ControlMessage::scccn(
            self.config.local_tunnel_id,
            self.next_ns(),
            self.next_nr(),
        );
        
        self.send_control_message(scccn).await?;
        
        // Transition to established
        *self.state.write().await = ConnectionState::Established;
        
        // Notify event
        let _ = self.event_tx.send(EngineEvent::ControlConnected {
            tunnel_id: self.config.local_tunnel_id,
            peer_addr: self.config.peer_addr,
        });
        
        Ok(())
    }

    /// Handle SCCCN (connection confirmed)
    async fn handle_scccn(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received SCCCN from {}", self.config.peer_addr);
        
        // Update NR from SCCCN
        self.set_nr(msg.header.nr.wrapping_add(1));
        
        if *self.state.read().await == ConnectionState::WaitCtlConnect {
            *self.state.write().await = ConnectionState::Established;
            
            let _ = self.event_tx.send(EngineEvent::ControlConnected {
                tunnel_id: self.config.local_tunnel_id,
                peer_addr: self.config.peer_addr,
            });
        }
        
        Ok(())
    }

    /// Handle StopCCN
    async fn handle_stopccn(&self, msg: ControlMessage) -> CodecResult<()> {
        let result = msg.get_avp_u16(AvpType::ResultCode).unwrap_or(0);
        let error = msg.get_avp_u16(AvpType::ErrorCode);
        let cause = msg.get_avp_string(AvpType::CauseCode);
        
        warn!("Received StopCCN: result={}, error={:?}, cause={:?}", result, error, cause);
        
        self.close(format!("StopCCN received: result={}", result)).await
    }

    /// Handle Hello (keepalive)
    async fn handle_hello(&self, _msg: ControlMessage) -> CodecResult<()> {
        debug!("Received Hello from {}", self.config.peer_addr);
        // Update NR from Hello
        self.set_nr(_msg.header.nr.wrapping_add(1));
        Ok(())
    }

    /// Handle ICRQ (incoming call request)
    async fn handle_icrq(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received ICRQ for session {}", msg.header.session_id);
        
        // Forward to session manager via event
        let _ = self.event_tx.send(EngineEvent::EthernetRx {
            session_id: msg.header.session_id,
            frame: Bytes::new(), // Placeholder - session manager handles this
        });
        
        // Update NR
        self.set_nr(msg.header.nr.wrapping_add(1));
        
        // For now, auto-accept with ICRP
        let icrp = ControlMessage::icrp(
            self.config.local_tunnel_id,
            self.next_ns(),
            self.next_nr(),
            msg.header.session_id,
            msg.header.session_id, // Use same session ID
            0x0005, // Ethernet PW
        );
        
        self.send_control_message(icrp).await
    }

    /// Handle ICRP (incoming call reply)
    async fn handle_icrp(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received ICRP for session {}", msg.header.session_id);
        
        // Check pending
        let ns = msg.header.nr.wrapping_sub(1); // Our NS that this acknowledges
        let mut pending = self.pending.write().await;
        if let Some(p) = pending.remove(&ns) {
            let _ = p.response_tx.send(msg);
        }
        
        Ok(())
    }

    /// Handle ICCN (incoming call connected)
    async fn handle_iccn(&self, msg: ControlMessage) -> CodecResult<()> {
        info!("Received ICCN for session {}", msg.header.session_id);
        
        let _ = self.event_tx.send(EngineEvent::SessionEstablished {
            session_id: msg.header.session_id,
            tunnel_id: self.config.local_tunnel_id,
        });
        
        // Check pending
        let ns = msg.header.nr.wrapping_sub(1);
        let mut pending = self.pending.write().await;
        if let Some(p) = pending.remove(&ns) {
            let _ = p.response_tx.send(msg);
        }
        
        Ok(())
    }

    /// Handle CDN (call disconnect)
    async fn handle_cdn(&self, msg: ControlMessage) -> CodecResult<()> {
        let result = msg.get_avp_u16(AvpType::ResultCode).unwrap_or(0);
        let cause = msg.get_avp_string(AvpType::CauseCode);
        
        info!("Received CDN for session {}: result={}, cause={:?}", 
              msg.header.session_id, result, cause);
        
        let _ = self.event_tx.send(EngineEvent::SessionClosed {
            session_id: msg.header.session_id,
            tunnel_id: self.config.local_tunnel_id,
            reason: format!("CDN: result={}", result),
        });
        
        Ok(())
    }

    /// Handle WEN (WAN error notify)
    async fn handle_wen(&self, msg: ControlMessage) -> CodecResult<()> {
        let error = msg.get_avp_u16(AvpType::ErrorCode).unwrap_or(0);
        warn!("Received WEN for session {}: error={}", msg.header.session_id, error);
        Ok(())
    }

    /// Handle SLI (set link info)
    async fn handle_sli(&self, msg: ControlMessage) -> CodecResult<()> {
        let rx = msg.get_avp_u32(AvpType::RxConnectSpeed).unwrap_or(0);
        let tx = msg.get_avp_u32(AvpType::TxConnectSpeed).unwrap_or(0);
        debug!("Received SLI for session {}: rx={}, tx={}", msg.header.session_id, rx, tx);
        Ok(())
    }

    /// Start hello timer
    async fn start_hello_timer(&self) {
        let socket = self.socket.clone();
        let config = self.config.clone();
        let state = self.state.clone();
        let ns = Arc::new(std::sync::atomic::AtomicU16::new(1));
        let nr = Arc::new(std::sync::atomic::AtomicU16::new(1));
        let event_tx = self.event_tx.clone();
        let tunnel_id = self.config.local_tunnel_id;
        let peer_addr = self.config.peer_addr;
        let hello_interval = self.config.hello_interval;
        let control_timeout = self.config.control_timeout;
        
        tokio::spawn(async move {
            let mut hello_timer = interval(hello_interval);
            let mut last_hello = Instant::now();
            
            loop {
                hello_timer.tick().await;
                
                // Check if connection still alive
                if *state.read().await != ConnectionState::Established {
                    break;
                }
                
                // Check timeout
                if last_hello.elapsed() > control_timeout {
                    warn!("Control connection timeout for tunnel {}", tunnel_id);
                    let _ = event_tx.send(EngineEvent::ControlDisconnected {
                        tunnel_id,
                        reason: "Hello timeout".into(),
                    });
                    break;
                }
                
                // Send Hello
                let hello = ControlMessage::hello(
                    config.local_tunnel_id,
                    ns.load(std::sync::atomic::Ordering::Relaxed),
                    nr.load(std::sync::atomic::Ordering::Relaxed),
                );
                
                let mut buf = BytesMut::new();
                hello.encode(&mut buf);
                
                if socket.send_to(&buf, peer_addr).await.is_ok() {
                    debug!("Sent Hello for tunnel {}", tunnel_id);
                    last_hello = Instant::now();
                } else {
                    error!("Failed to send Hello");
                }
            }
        });
    }

    /// Close connection gracefully
    pub async fn close(&self, reason: String) -> Result<(), CodecError> {
        let mut state = self.state.write().await;
        if *state == ConnectionState::Closed || *state == ConnectionState::Stopping {
            return Ok(());
        }
        *state = ConnectionState::Stopping;
        drop(state);
        
        // Send StopCCN
        let stop = ControlMessage::stopccn(
            self.config.local_tunnel_id,
            self.next_ns(),
            self.next_nr(),
            1, // General request to close
            None,
            Some(reason.clone()),
        );
        
        let _ = self.send_control_message(stop).await;
        
        // Wait a bit for response
        tokio::time::sleep(Duration::from_secs(1)).await;
        
        *self.state.write().await = ConnectionState::Closed;
        
        let _ = self.event_tx.send(EngineEvent::ControlDisconnected {
            tunnel_id: self.config.local_tunnel_id,
            reason,
        });
        
        Ok(())
    }

    /// Initiate incoming call (send ICRQ)
    pub async fn initiate_call(
        &self,
        session_id: u32,
        call_serial: u32,
        pw_type: u16,
    ) -> CodecResult<ControlMessage> {
        let msg = ControlMessage::icrq(
            self.config.local_tunnel_id,
            self.next_ns(),
            self.next_nr(),
            session_id,
            call_serial,
            pw_type,
        );
        
        self.send_and_wait(msg, MessageType::ICRP, Duration::from_secs(10)).await
    }

    /// Wait for incoming call (ICRQ) - returns session ID
    pub async fn wait_for_call(&self, timeout_dur: Duration) -> CodecResult<u32> {
        // This would be implemented with a channel for incoming ICRQ
        // For now, placeholder
        tokio::time::sleep(timeout_dur).await;
        Err(CodecError::Parse("Not implemented".into()))
    }
}

/// Helper: Build AvpList for SCCRQ
pub fn build_sccrq_avps(config: &ControlConnectionConfig) -> AvpList {
    let mut avps = AvpList::new();
    avps.push_mandatory(AvpType::MessageType, AvpValue::U16(MessageType::SCCRQ as u16));
    avps.push_mandatory(AvpType::ProtocolVersion, AvpValue::U32(0x00030000));
    avps.push_mandatory(AvpType::HostName, AvpValue::String(config.hostname.clone()));
    avps.push_mandatory(AvpType::FramingCapabilities, AvpValue::U32(0x00000001));
    avps.push_mandatory(AvpType::BearerCapabilities, AvpValue::U32(0x00000000));
    avps.push_mandatory(AvpType::TieBreaker, AvpValue::U64(config.tie_breaker));
    avps.push_mandatory(AvpType::ReceiveWindowSize, AvpValue::U16(config.receive_window));
    avps.push_mandatory(AvpType::AssignedTunnelId, AvpValue::U32(config.local_tunnel_id));
    avps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn test_connection_state_transitions() {
        assert_eq!(ConnectionState::Idle as u8, 0);
        assert_eq!(ConnectionState::Established as u8, 3);
    }

    #[test]
    fn test_build_sccrq_avps() {
        let config = ControlConnectionConfig::default();
        let avps = build_sccrq_avps(&config);
        assert_eq!(avps.len(), 7);
    }
}