//! TUN/TAP Interface Management for L2TPv3 Ethernet PW
//! 
//! Creates and manages TAP interfaces for Ethernet pseudowire termination
//!
//! Uses manual TUN/TAP setup via ioctl for full control.

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::Duration;

use bytes::Bytes;
use tracing::{debug, error, info, warn};

/// TAP Interface configuration
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name (None = auto-generate)
    pub name: Option<String>,
    /// MTU (supports jumbo frames > 4000 bytes)
    pub mtu: usize,
    /// Bring interface up
    pub up: bool,
    /// IPv4 address (CIDR)
    pub ipv4_addr: Option<(Ipv4Addr, u8)>,
    /// IPv6 address (CIDR) - not directly supported by tun crate
    pub ipv6_addr: Option<String>,
    /// Enable MAC address (TAP mode = true for Ethernet PW)
    pub tap_mode: bool,
    /// Persist interface (survive process death)
    pub persist: bool,
    /// User/group ownership
    pub owner: Option<u32>,
    pub group: Option<u32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            mtu: 9000, // Jumbo frames for L2TPv3
            up: true,
            ipv4_addr: None,
            ipv6_addr: None,
            tap_mode: true, // TAP mode for Ethernet PW (RFC 4448)
            persist: false,
            owner: None,
            group: None,
        }
    }
}

/// TAP interface wrapper
pub struct TunInterface {
    /// File descriptor for the TUN/TAP device
    fd: i32,
    /// Configuration
    config: TunConfig,
    /// Interface name
    name: String,
}

impl TunInterface {
    /// Create new TAP interface
    pub fn new(config: TunConfig) -> io::Result<Self> {
        let (fd, name) = Self::create_device(&config)?;
        
        Ok(Self {
            fd,
            config,
            name,
        })
    }

    /// Create the underlying TUN/TAP device using ioctl
    fn create_device(config: &TunConfig) -> io::Result<(i32, String)> {
        // Constants from linux/if_tun.h
        const IFNAMSIZ: usize = 16;
        const TUNSETIFF: i32 = 0x400454ca;
        const IFF_TUN: i32 = 0x0001;
        const IFF_TAP: i32 = 0x0002;
        const IFF_NO_PI: i32 = 0x1000;
        
        // Open /dev/net/tun
        let tundev = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to open /dev/net/tun: {} (requires CAP_NET_ADMIN). Hint: run with sudo or check kernel module.", e)
            ))?;
        
        let fd = tundev.as_raw_fd();
        
        // Prepare ifreq structure for ioctl
        let if_name = config.name.as_deref().unwrap_or("l2tp%d");
        let mut name_bytes = [0u8; IFNAMSIZ];
        let name_cstr = if_name.as_bytes();
        let copy_len = name_bytes.len().min(name_cstr.len());
        name_bytes[..copy_len].copy_from_slice(&name_cstr[..copy_len]);
        
        // Flags: TAP mode, no packet info header
        // ifreq.ifr_flags is 16-bit
        let flags: i16 = (if config.tap_mode { IFF_TAP } else { IFF_TUN } | IFF_NO_PI) as i16;
        
        // Build ifreq structure (16 bytes name + 2 bytes flags + padding)
        let mut ifreq = [0u8; 40]; // sizeof(struct ifreq) is typically 40 bytes on x86_64
        ifreq[..IFNAMSIZ].copy_from_slice(&name_bytes);
        ifreq[IFNAMSIZ..IFNAMSIZ+2].copy_from_slice(&flags.to_le_bytes());
        
        // Perform ioctl TUNSETIFF
        let request: libc::c_ulong = TUNSETIFF as libc::c_ulong;
        let ret = unsafe { libc::ioctl(fd, request, ifreq.as_mut_ptr() as *mut libc::c_void) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        
        // Extract actual name (may be different when auto-generated)
        let actual_name = String::from_utf8_lossy(&ifreq[..IFNAMSIZ]).trim_end_matches('\0').to_string();
        
        // Bring interface up using netlink or ip command
        if config.up {
            Self::set_up(&actual_name)?;
        }
        
        // Set MTU using ip command
        if config.mtu > 0 {
            Self::set_mtu(&actual_name, config.mtu)?;
        }
        
        // Set persistent if requested
        if config.persist {
            Self::set_persistent(fd, true)?;
        }
        
        // Set owner/group
        if let Some(uid) = config.owner {
            Self::set_owner(fd, uid, config.group.unwrap_or(0))?;
        }
        
        Ok((fd, actual_name))
    }
    
    /// Set interface up using ip command
    fn set_up(name: &str) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(["link", "set", name, "up"])
            .output()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        
        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Failed to bring interface up: {}", String::from_utf8_lossy(&output.stderr))
            ));
        }
        
        Ok(())
    }
    
    /// Set MTU using ip command
    fn set_mtu(name: &str, mtu: usize) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(["link", "set", name, "mtu", &mtu.to_string()])
            .output()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        
        if !output.status.success() {
            warn!("Failed to set MTU on {}: {}", name, String::from_utf8_lossy(&output.stderr));
        }
        
        Ok(())
    }

    /// Get interface name
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// Get MTU
    pub fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Get raw file descriptor - returns the fd for use with std::fs::File
    pub fn fd(&self) -> i32 {
        self.fd
    }
    
    /// Read data from the TAP interface
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut file = unsafe { std::fs::File::from_raw_fd(self.fd) };
        let result = file.read(buf);
        // Don't close the file - the fd is still valid
        std::mem::forget(file);
        result
    }
    
    /// Write data to the TAP interface
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let mut file = unsafe { std::fs::File::from_raw_fd(self.fd) };
        let result = file.write(buf);
        std::mem::forget(file);
        result
    }
    
    /// Set TAP interface persistent
    fn set_persistent(fd: i32, persist: bool) -> io::Result<()> {
        // TUNSETPERSIST = 0x400454cb (from linux/if_tun.h)
        const TUNSETPERSIST: u64 = 0x400454cb;
        let persist_val = if persist { 1i32 } else { 0i32 };
        let ret = unsafe { libc::ioctl(fd, TUNSETPERSIST, persist_val) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Set TAP interface owner
    fn set_owner(fd: i32, uid: u32, gid: u32) -> io::Result<()> {
        // TUNSETOWNER = 0x400454cc, TUNSETGROUP = 0x400454cd
        const TUNSETOWNER: u64 = 0x400454cc;
        const TUNSETGROUP: u64 = 0x400454cd;
        let ret = unsafe { libc::ioctl(fd, TUNSETOWNER, uid as std::os::raw::c_ulong) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let ret = unsafe { libc::ioctl(fd, TUNSETGROUP, gid as std::os::raw::c_ulong) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for TunInterface {
    fn drop(&mut self) {
        // Close the file descriptor
        let _ = unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_tun_config_default() {
        let config = TunConfig::default();
        assert_eq!(config.mtu, 9000);
        assert!(config.tap_mode);
        assert!(config.up);
    }

    #[test]
    fn test_tun_config_jumbo() {
        let config = TunConfig {
            mtu: 9000, // Jumbo frame support
            ..Default::default()
        };
        assert_eq!(config.mtu, 9000);
    }

    fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[tokio::test]
    async fn test_create_tap() {
        // Requires root/CAP_NET_ADMIN - skip in CI
        if !is_root() {
            return;
        }
        
        let config = TunConfig {
            name: Some("l2tp-test".into()),
            mtu: 9000,
            ..Default::default()
        };
        
        let tap = TunInterface::new(config).unwrap();
        assert_eq!(tap.name(), "l2tp-test");
        assert_eq!(tap.mtu(), 9000);
    }
}