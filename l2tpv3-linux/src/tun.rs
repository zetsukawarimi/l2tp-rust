//! TUN/TAP interface management for L2TPv3 Ethernet PW termination.
//!
//! Creates and manages TAP interfaces via manual ioctl setup
//! (TUNSETIFF etc., constants from linux/if_tun.h).
//!
//! The interface is destroyed when the [`TunInterface`] object is dropped
//! (unless `persist` was set in the config).

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

use tracing::warn;

/// TAP interface configuration.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Interface name (None = kernel auto-assigns, e.g. "tap0").
    pub name: Option<String>,
    /// MTU (supports jumbo frames > 4000 bytes).
    pub mtu: usize,
    /// Bring the interface up (requires the `ip` command).
    pub up: bool,
    /// IPv4 address to assign in CIDR notation (e.g. "10.0.0.1/24").
    /// The address disappears automatically with the interface.
    pub ipv4_addr: Option<String>,
    /// TAP mode (Ethernet) vs TUN mode (IP). TAP is required for
    /// Ethernet pseudowires.
    pub tap_mode: bool,
    /// Persist the interface after the owning process exits.
    /// Keep this false so the interface is destroyed automatically
    /// when the engine stops (fd close).
    pub persist: bool,
    /// Owner UID (TUNSETOWNER).
    pub owner: Option<u32>,
    /// Group GID (TUNSETGROUP).
    pub group: Option<u32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            mtu: 9000, // Jumbo frames for L2TPv3
            up: true,
            ipv4_addr: None,
            tap_mode: true, // TAP mode for Ethernet PW
            persist: false,
            owner: None,
            group: None,
        }
    }
}

/// TAP interface wrapper.
///
/// Owns the underlying `/dev/net/tun` file descriptor; the interface is
/// destroyed when this object is dropped (unless `persist` was set).
pub struct TunInterface {
    /// The /dev/net/tun file (owns the fd; dropped -> interface gone).
    file: File,
    /// Configuration used to create the interface.
    config: TunConfig,
    /// Actual interface name (as assigned by the kernel).
    name: String,
}

impl TunInterface {
    /// Create a new TAP interface. Requires CAP_NET_ADMIN (root).
    pub fn new(config: TunConfig) -> io::Result<Self> {
        let (file, name) = Self::create_device(&config)?;

        Ok(Self { file, config, name })
    }

    /// Create the underlying TUN/TAP device using ioctl.
    fn create_device(config: &TunConfig) -> io::Result<(File, String)> {
        // Constants from linux/if_tun.h
        const IFNAMSIZ: usize = 16;
        const TUNSETIFF: libc::c_ulong = 0x400454CA; // _IOWR('t', 201, struct ifreq)
        const TUNSETPERSIST: libc::c_ulong = 0x400454CB;
        const TUNSETOWNER: libc::c_ulong = 0x400454CC;
        const TUNSETGROUP: libc::c_ulong = 0x400454CD;
        const IFF_TUN: i16 = 0x0001;
        const IFF_TAP: i16 = 0x0002;
        const IFF_NO_PI: i16 = 0x1000;

        // Open /dev/net/tun. The File is kept alive for the lifetime of the
        // interface — dropping it closes the fd and destroys a non-persistent
        // TAP device.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!(
                        "failed to open /dev/net/tun: {} (requires root or CAP_NET_ADMIN; check that the tun kernel module is loaded)",
                        e
                    ),
                )
            })?;
        let fd = file.as_raw_fd();

        // Build struct ifreq: ifr_name[16] + ifr_flags (short, native endian).
        let mut ifreq = [0u8; 40];
        let name = config.name.as_deref().unwrap_or("");
        let copy_len = name.len().min(IFNAMSIZ - 1);
        ifreq[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);

        // TAP mode, no packet-info header (raw Ethernet frames).
        let flags: i16 = if config.tap_mode { IFF_TAP } else { IFF_TUN } | IFF_NO_PI;
        ifreq[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags.to_ne_bytes());

        // ioctl TUNSETIFF — also assigns the actual interface name.
        let ret = unsafe {
            libc::ioctl(
                fd,
                TUNSETIFF,
                ifreq.as_mut_ptr().cast::<libc::c_void>(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let actual_name = String::from_utf8_lossy(&ifreq[..IFNAMSIZ])
            .trim_end_matches('\0')
            .to_string();

        // Bring the interface up (requires the `ip` command / iproute2).
        if config.up {
            Self::set_up(&actual_name)?;
        }

        // Set MTU (supports jumbo frames).
        if config.mtu > 0 {
            Self::set_mtu(&actual_name, config.mtu)?;
        }

        // Assign IPv4 address (CIDR notation), e.g. "10.0.0.1/24".
        if let Some(ip) = &config.ipv4_addr {
            Self::set_ipv4(&actual_name, ip)?;
        }

        // Persist if requested.
        if config.persist {
            let ret = unsafe { libc::ioctl(fd, TUNSETPERSIST, 1i32) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // Owner / group.
        if let Some(uid) = config.owner {
            let ret = unsafe { libc::ioctl(fd, TUNSETOWNER, uid as libc::c_ulong) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if let Some(gid) = config.group {
            let ret = unsafe { libc::ioctl(fd, TUNSETGROUP, gid as libc::c_ulong) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        Ok((file, actual_name))
    }

    /// Bring the interface up using the `ip` command.
    fn set_up(name: &str) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(["link", "set", name, "up"])
            .output()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "failed to bring interface up: {}",
                    String::from_utf8_lossy(&output.stderr)
                ),
            ));
        }

        Ok(())
    }

    /// Assign an IPv4 address (CIDR notation) using the `ip` command.
    /// The address is removed automatically when the (non-persistent)
    /// interface is destroyed.
    fn set_ipv4(name: &str, cidr: &str) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(["addr", "add", cidr, "dev", name])
            .output()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "failed to assign {} to {}: {}",
                    cidr,
                    name,
                    String::from_utf8_lossy(&output.stderr)
                ),
            ));
        }

        Ok(())
    }

    /// Set the MTU using the `ip` command (warning only on failure).
    fn set_mtu(name: &str, mtu: usize) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(["link", "set", name, "mtu", &mtu.to_string()])
            .output()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

        if !output.status.success() {
            warn!(
                "failed to set MTU on {}: {}",
                name,
                String::from_utf8_lossy(&output.stderr)
            );
        }

        Ok(())
    }

    /// Get the interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the configured MTU.
    pub fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Get the raw file descriptor (kept alive by this object).
    pub fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// Read one frame from the TAP interface (blocking).
    ///
    /// Uses raw `libc::read` on the owned fd so the call works through
    /// shared references (`Arc<TunInterface>`); the `File` keeps the fd
    /// open for the lifetime of this object.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let ret = unsafe {
            libc::read(
                self.file.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    /// Write one frame to the TAP interface (blocking).
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let ret = unsafe {
            libc::write(
                self.file.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_create_tap() {
        // Requires root/CAP_NET_ADMIN — skip otherwise.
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