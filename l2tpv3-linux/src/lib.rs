//! L2TPv3 Linux Userspace Transport
//! 
//! Provides:
//! - UDP socket management (IPv4/IPv6)
//! - TUN/TAP interface for Ethernet PW
//! - Control plane connection management
//! - Data plane session management
//! - Main event loop with tokio

#![warn(missing_docs, rust_2018_idioms)]

pub mod socket;
pub mod tun;
pub mod control;
pub mod session;
pub mod engine;

// Re-export core types from l2tpv3_codec for convenience
pub use l2tpv3_codec::{ControlMessage, MessageType, DataMessage, DataHeader, DataSessionConfig as CodecDataSessionConfig, ControlHeader, AvpList, AvpType, AvpValue, CodecError, CodecResult};
pub use l2tpv3_pw_ethernet::{EthernetPw, EthernetPwConfig, PwMode};
pub use bytes::{Bytes, BytesMut};
pub use tracing::instrument;
pub use std::time::Duration;
pub use tokio::sync::mpsc;
pub use std::net::SocketAddr as StdSocketAddr;

// Socket types
pub use socket::{UdpSocket, UdpSocketConfig};

// TUN/TAP types - our own config and interface
pub use crate::tun::TunConfig;
pub use crate::tun::TunInterface;

// Control connection types
pub use control::{ControlConnection, ControlConnectionConfig, ConnectionState};

// Data session types
pub use session::DataSession;
pub use session::SessionManager;
pub use session::SessionState;

// Engine types (defined here for proper ordering)
pub use engine::L2tpEngine;

/// Engine events
#[derive(Debug)]
pub enum EngineEvent {
    /// Control connection established
    ControlConnected { tunnel_id: u32, peer_addr: StdSocketAddr },
    /// Control connection closed
    ControlDisconnected { tunnel_id: u32, reason: String },
    /// Data session established
    SessionEstablished { session_id: u32, tunnel_id: u32 },
    /// Data session closed
    SessionClosed { session_id: u32, tunnel_id: u32, reason: String },
    /// Received Ethernet frame from PW (for TAP write)
    EthernetRx { session_id: u32, frame: Bytes },
    /// Received UDP packet (for internal routing)
    UdpPacket { data: Bytes, addr: StdSocketAddr },
    /// Error occurred
    Error { tunnel_id: Option<u32>, session_id: Option<u32>, error: String },
}

/// Configuration for L2TPv3 engine
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Local bind address for UDP
    pub bind_addr: StdSocketAddr,
    /// Local hostname for control connection
    pub hostname: String,
    /// Local tunnel ID (0 = auto-assign)
    pub local_tunnel_id: u32,
    /// Receive window size
    pub receive_window: u16,
    /// Hello interval
    pub hello_interval: Duration,
    /// Control connection timeout
    pub control_timeout: Duration,
    /// Default session MTU
    pub session_mtu: usize,
    /// Enable sequencing by default
    pub default_sequencing: bool,
    /// Default cookie length (0, 4, 8)
    pub default_cookie_len: usize,
    /// TUN/TAP interface name (None = auto)
    pub tap_name: Option<String>,
    /// TAP MTU
    pub tap_mtu: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:1701".parse().unwrap(),
            hostname: hostname::get().unwrap_or_default().to_string_lossy().into_owned(),
            local_tunnel_id: 0,
            receive_window: 16,
            hello_interval: Duration::from_secs(60),
            control_timeout: Duration::from_secs(180),
            session_mtu: 9000,
            default_sequencing: true,
            default_cookie_len: 8,
            tap_name: None,
            tap_mtu: 9000,
        }
    }
}

/// Handle to running engine
#[derive(Debug, Clone)]
pub struct EngineHandle {
    /// Send control commands
    pub control_tx: mpsc::UnboundedSender<ControlCommand>,
    /// Send session commands
    pub session_tx: mpsc::UnboundedSender<SessionCommand>,
}

impl EngineHandle {
    /// Create a new handle
    pub fn new(control_tx: mpsc::UnboundedSender<ControlCommand>, session_tx: mpsc::UnboundedSender<SessionCommand>) -> Self {
        Self { control_tx, session_tx }
    }
}

/// Commands for control plane
#[derive(Debug)]
pub enum ControlCommand {
    Connect { peer_addr: StdSocketAddr, tunnel_id: Option<u32> },
    Disconnect { tunnel_id: u32 },
    SendMessage { tunnel_id: u32, msg: ControlMessage },
}

/// Commands for data sessions
#[derive(Debug)]
pub enum SessionCommand {
    CreateSession {
        tunnel_id: u32,
        local_session_id: u32,
        remote_session_id: u32,
        pw_config: EthernetPwConfig,
    },
    CloseSession { session_id: u32 },
    SendFrame { session_id: u32, frame: Bytes },
}

/// Engine builder for fluent configuration
pub struct EngineBuilder {
    config: EngineConfig,
}

impl EngineBuilder {
    pub fn new() -> Self {
        Self { config: EngineConfig::default() }
    }
    
    pub fn bind_addr(mut self, addr: StdSocketAddr) -> Self {
        self.config.bind_addr = addr;
        self
    }
    
    pub fn hostname(mut self, hostname: String) -> Self {
        self.config.hostname = hostname;
        self
    }
    
    pub fn tap_name(mut self, name: String) -> Self {
        self.config.tap_name = Some(name);
        self
    }
    
    pub fn tap_mtu(mut self, mtu: usize) -> Self {
        self.config.tap_mtu = mtu;
        self
    }
    
    pub fn session_mtu(mut self, mtu: usize) -> Self {
        self.config.session_mtu = mtu;
        self
    }
    
    pub fn hello_interval(mut self, interval: Duration) -> Self {
        self.config.hello_interval = interval;
        self
    }
    
    pub fn control_timeout(mut self, timeout: Duration) -> Self {
        self.config.control_timeout = timeout;
        self
    }
    
    pub fn default_sequencing(mut self, enabled: bool) -> Self {
        self.config.default_sequencing = enabled;
        self
    }
    
    pub fn default_cookie_len(mut self, len: usize) -> Self {
        self.config.default_cookie_len = len;
        self
    }
    
    pub async fn build(self) -> Result<L2tpEngine, Box<dyn std::error::Error>> {
        L2tpEngine::new(self.config).await
    }
}

impl Default for EngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}