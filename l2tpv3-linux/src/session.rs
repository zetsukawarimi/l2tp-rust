//! L2TPv3 Data Session Management
//! 
//! Manages data plane sessions for Ethernet pseudowire

use std::collections::HashMap;
use std::sync::{Arc, atomic::{AtomicU16, Ordering}};
use std::time::Duration;

use tokio::sync::{mpsc, RwLock};
use bytes::{Bytes, BytesMut};
use tracing::{debug, error, info, warn, instrument};

use l2tpv3_codec::{DataMessage, DataHeader, DataSessionConfig as CodecDataSessionConfig};
use l2tpv3_pw_ethernet::{EthernetPw, EthernetPwConfig};
use rand::Rng;
use crate::{EngineEvent, UdpSocket};

/// Data session states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Session created, not yet established
    Created,
    /// Waiting for ICCN (after ICRP sent)
    WaitConnect,
    /// Established, passing traffic
    Established,
    /// Closing
    Closing,
    /// Closed
    Closed,
}

/// Data session
pub struct DataSession {
    config: EthernetPwConfig,
    codec_config: CodecDataSessionConfig,
    // Use atomic for thread-safe sequence number access
    next_ns: AtomicU16,
    next_nr: AtomicU16,
    state: RwLock<SessionState>,
    socket: Arc<UdpSocket>,
    tunnel_id: u32,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    
    // Statistics
    rx_frames: RwLock<u64>,
    tx_frames: RwLock<u64>,
    rx_bytes: RwLock<u64>,
    tx_bytes: RwLock<u64>,
    rx_errors: RwLock<u64>,
    tx_errors: RwLock<u64>,
}

impl DataSession {
    /// Create new data session
    pub fn new(
        tunnel_id: u32,
        local_session_id: u32,
        remote_session_id: u32,
        pw_config: EthernetPwConfig,
        socket: Arc<UdpSocket>,
        event_tx: mpsc::UnboundedSender<EngineEvent>,
    ) -> Self {
        let codec_config = CodecDataSessionConfig::new(local_session_id, remote_session_id)
            .with_sequencing() // Default to sequencing
            .with_cookie(rand::random(), 8); // Default 8-byte cookie
        
        let next_ns = AtomicU16::new(codec_config.next_ns);
        let next_nr = AtomicU16::new(codec_config.next_nr);
        
        let pw = EthernetPw::new(pw_config.clone(), codec_config.clone());
        
        Self {
            config: pw_config,
            codec_config,
            next_ns,
            next_nr,
            state: RwLock::new(SessionState::Created),
            socket,
            tunnel_id,
            event_tx,
            rx_frames: RwLock::new(0),
            tx_frames: RwLock::new(0),
            rx_bytes: RwLock::new(0),
            tx_bytes: RwLock::new(0),
            rx_errors: RwLock::new(0),
            tx_errors: RwLock::new(0),
        }
    }

    /// Get local session ID
    pub fn local_session_id(&self) -> u32 {
        self.codec_config.local_session_id
    }

    /// Get remote session ID
    pub fn remote_session_id(&self) -> u32 {
        self.codec_config.remote_session_id
    }

    /// Get tunnel ID
    pub fn tunnel_id(&self) -> u32 {
        self.tunnel_id
    }

    /// Get current state
    pub async fn state(&self) -> SessionState {
        *self.state.read().await
    }

    /// Check if session is established
    pub async fn is_established(&self) -> bool {
        *self.state.read().await == SessionState::Established
    }

    /// Set state
    pub async fn set_state(&self, state: SessionState) {
        *self.state.write().await = state;
    }

    /// Mark session as established (after ICCN)
    pub async fn establish(&self) {
        *self.state.write().await = SessionState::Established;
        let _ = self.event_tx.send(EngineEvent::SessionEstablished {
            session_id: self.local_session_id(),
            tunnel_id: self.tunnel_id,
        });
    }

    /// Send Ethernet frame through PW
    #[instrument(skip(self, frame))]
    pub async fn send_frame(&self, frame: Bytes) -> Result<(), String> {
        if *self.state.read().await != SessionState::Established {
            return Err("Session not established".into());
        }

        // Create PW processor with current sequence
        let mut pw = EthernetPw::new(self.config.clone(), self.codec_config.clone());
        pw.session_mut().next_ns = self.next_ns.load(Ordering::Relaxed);
        pw.session_mut().next_nr = self.next_nr.load(Ordering::Relaxed);

        let msg = pw.encapsulate(self.tunnel_id, frame.clone())
            .map_err(|e| format!("Encapsulation error: {}", e))?;

        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        self.socket.send_to(&buf, self.socket.config().bind_addr).await
            .map_err(|e| format!("Send error: {}", e))?;

        // Increment sequence number
        self.next_ns.fetch_add(1, Ordering::Relaxed);

        *self.tx_frames.write().await += 1;
        *self.tx_bytes.write().await += frame.len() as u64;

        Ok(())
    }

    /// Receive and decapsulate data message
    #[instrument(skip(self, msg))]
    pub async fn receive_message(&self, msg: DataMessage) -> Result<Option<Bytes>, String> {
        if *self.state.read().await != SessionState::Established {
            return Ok(None);
        }

        let mut pw = EthernetPw::new(self.config.clone(), self.codec_config.clone());
        
        match pw.decapsulate(msg) {
            Ok(frame) => {
                *self.rx_frames.write().await += 1;
                *self.rx_bytes.write().await += frame.len() as u64;
                
                // Forward to TAP/event
                let _ = self.event_tx.send(EngineEvent::EthernetRx {
                    session_id: self.local_session_id(),
                    frame: frame.clone(),
                });
                
                Ok(Some(frame))
            }
            Err(e) => {
                *self.rx_errors.write().await += 1;
                Err(format!("Decapsulation error: {}", e))
            }
        }
    }

    /// Close session gracefully
    pub async fn close(&self, reason: String) {
        *self.state.write().await = SessionState::Closing;
        
        // Send CDN via control plane (would need control connection ref)
        // For now just mark closed
        *self.state.write().await = SessionState::Closed;
        
        let _ = self.event_tx.send(EngineEvent::SessionClosed {
            session_id: self.local_session_id(),
            tunnel_id: self.tunnel_id,
            reason,
        });
    }

    /// Get statistics
    pub async fn stats(&self) -> SessionStats {
        SessionStats {
            rx_frames: *self.rx_frames.read().await,
            tx_frames: *self.tx_frames.read().await,
            rx_bytes: *self.rx_bytes.read().await,
            tx_bytes: *self.tx_bytes.read().await,
            rx_errors: *self.rx_errors.read().await,
            tx_errors: *self.tx_errors.read().await,
        }
    }

    /// Get PW config
    pub fn pw_config(&self) -> &EthernetPwConfig {
        &self.config
    }

    /// Get codec config
    pub fn codec_config(&self) -> &CodecDataSessionConfig {
        &self.codec_config
    }
}

/// Session statistics
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// Session Manager - manages multiple data sessions per tunnel
pub struct SessionManager {
    sessions: RwLock<HashMap<u32, Arc<DataSession>>>, // local_session_id -> session
    socket: Arc<UdpSocket>,
    tunnel_id: u32,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    next_call_serial: RwLock<u32>,
}

impl SessionManager {
    pub fn new(
        tunnel_id: u32,
        socket: Arc<UdpSocket>,
        event_tx: mpsc::UnboundedSender<EngineEvent>,
    ) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            socket,
            tunnel_id,
            event_tx,
            next_call_serial: RwLock::new(1),
        }
    }

    /// Create new outgoing session (initiate call)
    pub async fn create_outgoing_session(
        &self,
        remote_session_id: u32,
        pw_config: EthernetPwConfig,
    ) -> Arc<DataSession> {
        let local_session_id = self.allocate_session_id().await;
        let call_serial = self.next_call_serial().await;
        
        let session = Arc::new(DataSession::new(
            self.tunnel_id,
            local_session_id,
            remote_session_id,
            pw_config,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        self.sessions.write().await.insert(local_session_id, session.clone());
        
        // Session will be established after ICRP/ICCN
        session
    }

    /// Create incoming session (from ICRQ)
    pub async fn create_incoming_session(
        &self,
        local_session_id: u32,
        remote_session_id: u32,
        pw_config: EthernetPwConfig,
    ) -> Arc<DataSession> {
        let session = Arc::new(DataSession::new(
            self.tunnel_id,
            local_session_id,
            remote_session_id,
            pw_config,
            self.socket.clone(),
            self.event_tx.clone(),
        ));
        
        self.sessions.write().await.insert(local_session_id, session.clone());
        session
    }

    /// Get session by local ID
    pub async fn get_session(&self, local_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions.read().await.get(&local_session_id).cloned()
    }

    /// Get session by remote ID (reverse lookup)
    pub async fn get_session_by_remote(&self, remote_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions.read().await.values()
            .find(|s| s.remote_session_id() == remote_session_id)
            .cloned()
    }

    /// Remove session
    pub async fn remove_session(&self, local_session_id: u32) -> Option<Arc<DataSession>> {
        self.sessions.write().await.remove(&local_session_id)
    }

    /// Handle incoming data message
    pub async fn handle_data_message(&self, msg: DataMessage) {
        let session_id = msg.header.session_id;
        
        // Try to find session by remote session ID (peer's local)
        if let Some(session) = self.get_session_by_remote(session_id).await {
            if let Ok(Some(frame)) = session.receive_message(msg).await {
                // Frame forwarded via event
            }
        } else {
            debug!("No session for remote session ID {}", session_id);
        }
    }

    /// List all sessions
    pub async fn list_sessions(&self) -> Vec<Arc<DataSession>> {
        self.sessions.read().await.values().cloned().collect()
    }

    /// Allocate new local session ID
    async fn allocate_session_id(&self) -> u32 {
        // Simple allocation - in production use better strategy
        let sessions = self.sessions.read().await;
        let mut id = 0x10000000; // Start range
        while sessions.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        id
    }

    /// Get next call serial number
    async fn next_call_serial(&self) -> u32 {
        let mut serial = self.next_call_serial.write().await;
        let val = *serial;
        *serial = serial.wrapping_add(1);
        val.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn test_session_state() {
        assert_eq!(SessionState::Created as u8, 0);
        assert_eq!(SessionState::Established as u8, 2);
    }

    #[tokio::test]
    async fn test_session_manager() {
        // Would need mock socket
    }
}