//! UDP socket management for L2TPv3.
//!
//! Handles IPv4/IPv6 UDP sockets with options appropriate for L2TPv3
//! (jumbo-frame buffers, optional DSCP marking, dual-stack binding).

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket as TokioUdpSocket;

/// UDP socket configuration.
#[derive(Debug, Clone)]
pub struct UdpSocketConfig {
    /// Bind address.
    pub bind_addr: SocketAddr,
    /// Receive buffer size (0 = leave system default).
    pub recv_buffer: usize,
    /// Send buffer size (0 = leave system default).
    pub send_buffer: usize,
    /// DSCP marking (0-63); applied as IP_TOS for IPv4.
    pub dscp: Option<u8>,
    /// TTL / hop limit.
    pub ttl: Option<u32>,
    /// SO_REUSEADDR.
    pub reuse_addr: bool,
    /// Bind an IPv6 socket with V6ONLY disabled (dual-stack: accepts
    /// IPv4-mapped connections as well).
    pub dual_stack: bool,
}

impl Default for UdpSocketConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:1701".parse().unwrap(),
            recv_buffer: 4 * 1024 * 1024, // 4MB for jumbo frames
            send_buffer: 4 * 1024 * 1024,
            dscp: None,
            ttl: Some(64),
            reuse_addr: true,
            dual_stack: false,
        }
    }
}

/// Async UDP socket wrapper for L2TPv3.
#[derive(Clone)]
pub struct UdpSocket {
    /// The inner tokio UDP socket (Arc for sharing).
    socket: Arc<TokioUdpSocket>,
    /// Socket configuration.
    config: UdpSocketConfig,
}

impl UdpSocket {
    /// Create and bind a new UDP socket.
    ///
    /// The socket is registered with tokio in non-blocking mode.
    pub fn bind(config: UdpSocketConfig) -> std::io::Result<Self> {
        // Dual-stack: bind an IPv6 socket (IPv4-mapped) with V6ONLY off.
        let config = if config.dual_stack {
            let mut c = config;
            c.bind_addr = match c.bind_addr {
                SocketAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(v4.ip().to_ipv6_mapped()),
                    v4.port(),
                    0,
                    0,
                )),
                v6 => v6,
            };
            c
        } else {
            config
        };

        let std_socket = create_std_socket(&config)?;
        if config.dual_stack {
            std_socket.set_only_v6(false)?;
        }
        std_socket.bind(&config.bind_addr.into())?;
        apply_socket_options(&std_socket, &config)?;

        // Tokio requires the fd to be in non-blocking mode before
        // registration (tokio-rs/tokio#7172).
        std_socket.set_nonblocking(true)?;

        let tokio_socket = TokioUdpSocket::from_std(std_socket.into())?;
        let socket = Arc::new(tokio_socket);

        Ok(Self { socket, config })
    }

    /// Get the local address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Send data to an address.
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(buf, target).await
    }

    /// Receive data and the source address.
    pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }

    /// Get a clone of the inner tokio socket.
    pub fn clone_socket(&self) -> Arc<TokioUdpSocket> {
        self.socket.clone()
    }

    /// Get the socket configuration.
    pub fn config(&self) -> &UdpSocketConfig {
        &self.config
    }

    /// Get the raw file descriptor (for polling / external integration).
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

/// Create a standard UDP socket for the bind address family.
fn create_std_socket(config: &UdpSocketConfig) -> std::io::Result<Socket> {
    let domain = match config.bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
}

/// Apply socket options.
fn apply_socket_options(socket: &Socket, config: &UdpSocketConfig) -> std::io::Result<()> {
    if config.recv_buffer > 0 {
        socket.set_recv_buffer_size(config.recv_buffer)?;
    }
    if config.send_buffer > 0 {
        socket.set_send_buffer_size(config.send_buffer)?;
    }
    if config.reuse_addr {
        socket.set_reuse_address(true)?;
    }
    if let Some(ttl) = config.ttl {
        match config.bind_addr {
            SocketAddr::V4(_) => socket.set_ttl(ttl)?,
            SocketAddr::V6(_) => socket.set_unicast_hops_v6(ttl)?,
        }
    }
    if let Some(dscp) = config.dscp {
        let tos = ((dscp & 0x3F) << 2) as u32;
        if let SocketAddr::V4(_) = config.bind_addr {
            // IP_TOS (IPv4 only for now).
            socket.set_tos(tos)?;
        }
    }
    Ok(())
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
            dual_stack: true,
            ..Default::default()
        };

        let socket = UdpSocket::bind(config).unwrap();
        let addr = socket.local_addr().unwrap();
        // Should be an IPv6 (mapped) address.
        assert!(addr.is_ipv6());
    }

    #[tokio::test]
    async fn test_send_recv_loopback() {
        let a = UdpSocket::bind(UdpSocketConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .unwrap();
        let b = UdpSocket::bind(UdpSocketConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .unwrap();

        let b_addr = b.local_addr().unwrap();
        let a_addr = a.local_addr().unwrap();

        a.send_to(b"ping", b_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from, a_addr);
    }
}