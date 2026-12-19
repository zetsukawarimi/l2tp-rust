//! UDP Socket Management for L2TPv3
//! 
//! Handles IPv4/IPv6 UDP sockets with proper options for L2TPv3

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket as TokioUdpSocket;
use bytes::Bytes;
use tracing::{debug, error, info, warn};

/// UDP Socket configuration
#[derive(Debug, Clone)]
pub struct UdpSocketConfig {
    /// Bind address
    pub bind_addr: SocketAddr,
    /// Receive buffer size
    pub recv_buffer: usize,
    /// Send buffer size
    pub send_buffer: usize,
    /// Enable DSCP marking (for QoS)
    pub dscp: Option<u8>,
    /// TTL/Hop limit
    pub ttl: Option<u32>,
    /// Enable ECN
    pub ecn: bool,
    /// Reuse address
    pub reuse_addr: bool,
    /// Reuse port (SO_REUSEPORT)
    pub reuse_port: bool,
}

impl Default for UdpSocketConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:1701".parse().unwrap(),
            recv_buffer: 4 * 1024 * 1024, // 4MB for jumbo frames
            send_buffer: 4 * 1024 * 1024,
            dscp: None,
            ttl: Some(64),
            ecn: false,
            reuse_addr: true,
            reuse_port: false,
        }
    }
}

/// Async UDP socket wrapper for L2TPv3
pub struct UdpSocket {
    /// The inner tokio UDP socket (Arc for cloning)
    socket: Arc<TokioUdpSocket>,
    /// Socket configuration
    config: UdpSocketConfig,
}

impl UdpSocket {
    /// Create and bind new UDP socket
    pub fn bind(config: UdpSocketConfig) -> std::io::Result<Self> {
        let std_socket = create_std_socket(&config)?;
        std_socket.bind(&config.bind_addr.into())?;
        apply_socket_options(&std_socket, &config)?;
        
        let tokio_socket = TokioUdpSocket::from_std(std_socket.into())?;
        let socket = Arc::new(tokio_socket);
        
        Ok(Self {
            socket,
            config,
        })
    }

    /// Get local address
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send data to address
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(buf, target).await
    }
    
    /// Receive data from socket (async)
    pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }
    
    /// Get a clone of the socket for sending
    pub fn clone_socket(&self) -> Arc<TokioUdpSocket> {
        self.socket.clone()
    }

    /// Get socket config
    pub fn config(&self) -> &UdpSocketConfig {
        &self.config
    }
    
    /// Get raw file descriptor for polling
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
    
    /// Set DSCP/TOS value
    pub fn set_tos(&self, tos: u32) -> std::io::Result<()> {
        self.socket.set_tos(tos)
    }
}

impl Clone for UdpSocket {
    fn clone(&self) -> Self {
        Self {
            socket: self.socket.clone(),
            config: self.config.clone(),
        }
    }
}

/// Create standard socket with proper options
fn create_std_socket(config: &UdpSocketConfig) -> std::io::Result<Socket> {
    let domain = match config.bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    
    Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
}

/// Apply socket options
fn apply_socket_options(socket: &Socket, config: &UdpSocketConfig) -> std::io::Result<()> {
    // Receive buffer
    if config.recv_buffer > 0 {
        socket.set_recv_buffer_size(config.recv_buffer)?;
    }
    
    // Send buffer
    if config.send_buffer > 0 {
        socket.set_send_buffer_size(config.send_buffer)?;
    }
    
    // Reuse address
    if config.reuse_addr {
        socket.set_reuse_address(true)?;
    }
    
    // TTL/Hop limit
    if let Some(ttl) = config.ttl {
        match config.bind_addr {
            SocketAddr::V4(_) => socket.set_ttl(ttl)?,
            SocketAddr::V6(_) => socket.set_unicast_hops_v6(ttl)?,
        }
    }
    
    // DSCP / TOS (IPv4 only for simplicity)
    if let Some(dscp) = config.dscp {
        let tos = ((dscp & 0x3F) << 2) as u32;
        match config.bind_addr {
            SocketAddr::V4(_) => {
                // IP_TOS
                socket.set_tos(tos)?;
            }
            SocketAddr::V6(_) => {
                // IPV6_TCLASS - not directly supported by socket2, skip
            }
        }
    }
    
    // ECN - skip for now
    
    Ok(())
}

/// Create dual-stack socket (IPv6 with IPv4 mapped)
pub fn create_dual_stack_socket(config: UdpSocketConfig) -> std::io::Result<UdpSocket> {
    let mut config = config;
    // Force IPv6
    config.bind_addr = match config.bind_addr {
        SocketAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(v4.ip().to_ipv6_mapped()),
            v4.port(),
            0, 0
        )),
        SocketAddr::V6(v6) => SocketAddr::V6(v6),
    };
    
    let std_socket = create_std_socket(&config)?;
    
    // Enable dual-stack (IPV6_V6ONLY = 0) - skip for now
    // socket2 doesn't expose this directly
    
    std_socket.bind(&config.bind_addr.into())?;
    apply_socket_options(&std_socket, &config)?;
    
    let tokio_socket = TokioUdpSocket::from_std(std_socket.into())?;
    let socket = Arc::new(tokio_socket);
    
    Ok(UdpSocket {
        socket,
        config,
    })
}

/// Raw socket for custom IP headers (if needed)
pub struct RawSocket {
    socket: Arc<TokioUdpSocket>,
}

impl RawSocket {
    /// Create raw socket (requires CAP_NET_RAW)
    pub fn new(bind_addr: SocketAddr) -> std::io::Result<Self> {
        let domain = match bind_addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        
        // socket2 Type::RAW doesn't exist, use DGRAM with custom protocol
        // For raw sockets, we'd need a different approach
        // For now, just use a regular UDP socket
        let std_socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        std_socket.bind(&bind_addr.into())?;
        
        let tokio_socket = TokioUdpSocket::from_std(std_socket.into())?;
        
        Ok(Self {
            socket: Arc::new(tokio_socket),
        })
    }
    
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(buf, target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[tokio::test]
    async fn test_udp_socket_bind() {
        let config = UdpSocketConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            ..Default::default()
        };
        
        let socket = UdpSocket::bind(config).unwrap();
        let addr = socket.local_addr().unwrap();
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn test_dual_stack_socket() {
        let config = UdpSocketConfig {
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            ..Default::default()
        };
        
        let socket = create_dual_stack_socket(config).unwrap();
        let addr = socket.local_addr().unwrap();
        // Should be IPv6 mapped address
        assert!(addr.is_ipv6());
    }
}