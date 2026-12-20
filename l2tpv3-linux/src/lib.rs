//! L2TPv3 Linux userspace transport.
//!
//! Provides:
//! - UDP socket management (IPv4/IPv6)
//! - TUN/TAP interface for Ethernet pseudowire termination
//! - Control connection management (RFC 3931: reliable delivery, retransmission, keepalives)
//! - Data session management (Ethernet PW, IANA PW type 0x0005)
//! - Main event loop on tokio

#![warn(missing_docs, rust_2018_idioms)]

pub mod control;
pub mod engine;
pub mod session;
pub mod socket;
pub mod tun;
pub mod tun_adapter;

// Re-export core codec types for convenience.
pub use bytes::{Bytes, BytesMut};
pub use l2tpv3_codec::{
    avp::{AvpList, AvpType, AvpValue},
    control::{ControlHeader, ControlMessage, MessageType},
    data::{DataHeader, DataMessage, DataSessionConfig},
    error::{CodecError, CodecResult},
};
pub use l2tpv3_pw_ethernet::{EthernetPw, EthernetPwConfig, PwMode, VlanHandling};
pub use std::net::SocketAddr as StdSocketAddr;
pub use std::time::Duration;
pub use tokio::sync::mpsc;

// Socket types.
pub use crate::socket::{UdpSocket, UdpSocketConfig};

// TUN/TAP types.
pub use crate::tun::{LocalIface, TunConfig, TunInterface};
pub use crate::tun_adapter::TunAdapter;

// Control connection types.
pub use crate::control::{ControlConnection, ControlConnectionConfig, ConnectionState};

// Data session types.
pub use crate::session::{DataSession, SessionManager, SessionState, SessionStats};

// Engine types.
pub use crate::engine::L2tpEngine;

/// Generate a random cookie of the given length (4 or 8 bytes).
/// Returns `None` for any other length (0 = cookies disabled).
pub fn random_cookie(len: usize) -> Option<(u64, usize)> {
    match len {
        4 => Some((rand::random::<u32>() as u64, 4)),
        8 => Some((rand::random(), 8)),
        _ => None,
    }
}

/// Engine events, emitted to the internal event loop and mirrored to
/// external subscribers ([`L2tpEngine::subscribe_events`]).
#[derive(Debug, Clone)]
pub enum EngineEvent {
    /// Control connection established.
    ControlConnected {
        /// Local control connection (tunnel) ID.
        tunnel_id: u32,
        /// Peer address.
        peer_addr: StdSocketAddr,
    },
    /// Control connection closed.
    ControlDisconnected {
        /// Local control connection (tunnel) ID.
        tunnel_id: u32,
        /// Why it closed.
        reason: String,
    },
    /// Data session established.
    SessionEstablished {
        /// Local session ID.
        session_id: u32,
        /// Tunnel ID.
        tunnel_id: u32,
    },
    /// Data session closed.
    SessionClosed {
        /// Local session ID.
        session_id: u32,
        /// Tunnel ID.
        tunnel_id: u32,
        /// Why it closed.
        reason: String,
    },
    /// Ethernet frame received from the tunnel (to be written to the TAP
    /// interface).
    EthernetRx {
        /// Session the frame arrived on.
        session_id: u32,
        /// The Ethernet frame.
        frame: Bytes,
    },
    /// Ethernet frame received from the local TAP interface (to be
    /// forwarded into the tunnel).
    TapRx {
        /// The Ethernet frame.
        frame: Bytes,
    },
    /// UDP packet received (internal routing).
    UdpPacket {
        /// Raw datagram.
        data: Bytes,
        /// Source address.
        addr: StdSocketAddr,
    },
    /// An error occurred.
    Error {
        /// Tunnel ID, if known.
        tunnel_id: Option<u32>,
        /// Session ID, if known.
        session_id: Option<u32>,
        /// Error description.
        error: String,
    },
}

/// Configuration for the L2TPv3 engine.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Local bind address for UDP.
    pub bind_addr: StdSocketAddr,
    /// Local hostname for the control connection.
    pub hostname: String,
    /// Local tunnel (control connection) ID; 0 = auto-assign.
    pub local_tunnel_id: u32,
    /// Receive window size to advertise.
    pub receive_window: u16,
    /// Hello (keepalive) interval.
    pub hello_interval: Duration,
    /// Control connection timeout (no traffic from peer).
    pub control_timeout: Duration,
    /// Default session MTU (Ethernet PW payload).
    pub session_mtu: usize,
    /// Whether to enable data sequencing by default.
    pub default_sequencing: bool,
    /// Default cookie length (0, 4, or 8).
    pub default_cookie_len: usize,
    /// TUN/TAP interface name (None = no TAP interface).
    pub tap_name: Option<String>,
    /// TAP MTU.
    pub tap_mtu: usize,
    /// IPv4 address assigned to the TAP interface (CIDR notation,
    /// e.g. "10.0.0.1/24"). Removed automatically when the engine stops.
    pub tap_ipv4: Option<String>,
    /// External TUN file descriptor (IP-only), as provided by Android's
    /// `VpnService`. When set, the engine bridges this fd to the Ethernet
    /// pseudowire via the TUN adapter instead of creating a TAP interface.
    /// Takes precedence over `tap_name`.
    pub tun_fd: Option<std::os::fd::RawFd>,
    /// This end's IPv4 address for the TUN adapter (used for ARP replies and
    /// as the Ethernet source). Required when `tun_fd` is set.
    pub tun_ip: Option<[u8; 4]>,
    /// This end's MAC address for the TUN adapter. Required when `tun_fd` is set.
    pub tun_mac: Option<[u8; 6]>,
    /// Automatically establish a session after initiating a control
    /// connection (the connecting side sends ICRQ).
    pub auto_session: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:1701".parse().unwrap(),
            hostname: hostname::get()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            local_tunnel_id: 0,
            receive_window: 16,
            hello_interval: Duration::from_secs(60),
            control_timeout: Duration::from_secs(180),
            session_mtu: 9000,
            default_sequencing: true,
            default_cookie_len: 8,
            tap_name: None,
            tap_mtu: 9000,
            tap_ipv4: None,
            tun_fd: None,
            tun_ip: None,
            tun_mac: None,
            auto_session: true,
        }
    }
}

/// Handle to a running engine (cheap to clone).
#[derive(Debug, Clone)]
pub struct EngineHandle {
    /// Send control-plane commands.
    pub control_tx: mpsc::UnboundedSender<ControlCommand>,
    /// Send session commands.
    pub session_tx: mpsc::UnboundedSender<SessionCommand>,
    /// Signal the engine to shut down gracefully.
    pub shutdown_tx: mpsc::UnboundedSender<()>,
}

impl EngineHandle {
    /// Create a new handle.
    pub fn new(
        control_tx: mpsc::UnboundedSender<ControlCommand>,
        session_tx: mpsc::UnboundedSender<SessionCommand>,
        shutdown_tx: mpsc::UnboundedSender<()>,
    ) -> Self {
        Self {
            control_tx,
            session_tx,
            shutdown_tx,
        }
    }
}

/// Commands for the control plane.
#[derive(Debug)]
pub enum ControlCommand {
    /// Initiate a control connection to a peer.
    Connect {
        /// Peer address.
        peer_addr: StdSocketAddr,
        /// Local tunnel ID to use (None = auto-assign).
        tunnel_id: Option<u32>,
    },
    /// Disconnect a control connection.
    Disconnect {
        /// Local tunnel ID.
        tunnel_id: u32,
    },
    /// Send a raw control message on an established connection.
    SendMessage {
        /// Local tunnel ID.
        tunnel_id: u32,
        /// Message to send.
        msg: ControlMessage,
    },
}

/// Commands for data sessions.
#[derive(Debug)]
pub enum SessionCommand {
    /// Create a new session on a tunnel and request it via ICRQ.
    CreateSession {
        /// Tunnel ID.
        tunnel_id: u32,
        /// Pseudowire configuration override (None = engine defaults).
        pw_config: Option<EthernetPwConfig>,
    },
    /// Close a session (sends CDN to the peer).
    CloseSession {
        /// Local session ID.
        session_id: u32,
    },
    /// Send an Ethernet frame on a session.
    SendFrame {
        /// Local session ID.
        session_id: u32,
        /// The Ethernet frame.
        frame: Bytes,
    },
}

/// Engine builder for fluent configuration.
pub struct EngineBuilder {
    config: EngineConfig,
}

impl EngineBuilder {
    /// Create a new builder with default configuration.
    pub fn new() -> Self {
        Self {
            config: EngineConfig::default(),
        }
    }

    /// Set the UDP bind address.
    pub fn bind_addr(mut self, addr: StdSocketAddr) -> Self {
        self.config.bind_addr = addr;
        self
    }

    /// Set the local hostname.
    pub fn hostname(mut self, hostname: String) -> Self {
        self.config.hostname = hostname;
        self
    }

    /// Set the TAP interface name (creates a TAP interface).
    pub fn tap_name(mut self, name: String) -> Self {
        self.config.tap_name = Some(name);
        self
    }

    /// Run without a TAP interface.
    pub fn no_tap(mut self) -> Self {
        self.config.tap_name = None;
        self
    }

    /// Set the TAP MTU.
    pub fn tap_mtu(mut self, mtu: usize) -> Self {
        self.config.tap_mtu = mtu;
        self
    }

    /// Assign an IPv4 address (CIDR notation, e.g. "10.0.0.1/24") to the
    /// TAP interface. The address is removed automatically when the engine
    /// stops (the non-persistent interface is destroyed).
    pub fn tap_ipv4(mut self, cidr: String) -> Self {
        self.config.tap_ipv4 = Some(cidr);
        self
    }

    /// Terminate the pseudowire on an external TUN file descriptor (IP-only),
    /// bridging it to Ethernet via the TUN adapter. This is the Android path:
    /// `VpnService` owns the interface and hands us the fd. `ip` and `mac`
    /// identify this end (used for ARP replies and the Ethernet source).
    pub fn tun_fd(
        mut self,
        fd: std::os::fd::RawFd,
        ip: [u8; 4],
        mac: [u8; 6],
    ) -> Self {
        self.config.tun_fd = Some(fd);
        self.config.tun_ip = Some(ip);
        self.config.tun_mac = Some(mac);
        self
    }

    /// Set the session (PW payload) MTU.
    pub fn session_mtu(mut self, mtu: usize) -> Self {
        self.config.session_mtu = mtu;
        self
    }

    /// Set the hello (keepalive) interval.
    pub fn hello_interval(mut self, interval: Duration) -> Self {
        self.config.hello_interval = interval;
        self
    }

    /// Set the control connection timeout.
    pub fn control_timeout(mut self, timeout: Duration) -> Self {
        self.config.control_timeout = timeout;
        self
    }

    /// Set the receive window size to advertise.
    pub fn receive_window(mut self, window: u16) -> Self {
        self.config.receive_window = window;
        self
    }

    /// Enable or disable data sequencing by default.
    pub fn default_sequencing(mut self, enabled: bool) -> Self {
        self.config.default_sequencing = enabled;
        self
    }

    /// Set the default cookie length (0, 4, or 8).
    pub fn default_cookie_len(mut self, len: usize) -> Self {
        self.config.default_cookie_len = len;
        self
    }

    /// Automatically establish a session after initiating a control
    /// connection.
    pub fn auto_session(mut self, enabled: bool) -> Self {
        self.config.auto_session = enabled;
        self
    }

    /// Build the engine (binds the UDP socket; creates the TAP interface
    /// when configured).
    pub async fn build(self) -> Result<L2tpEngine, Box<dyn std::error::Error + Send + Sync>> {
        L2tpEngine::new(self.config).await
    }
}

impl Default for EngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}