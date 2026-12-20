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
use std::sync::Arc;

use bytes::Bytes;
use tracing::warn;

use crate::tun_adapter::TunAdapter;

// ioctl constants from linux/if_tun.h. The request type differs per libc:
// glibc uses `c_ulong`, Android (bionic) uses `c_int`.
#[cfg(target_os = "android")]
type IoctlReq = libc::c_int;
#[cfg(not(target_os = "android"))]
type IoctlReq = libc::c_ulong;

const IFNAMSIZ: usize = 16;
const TUNSETIFF: IoctlReq = 0x400454CA; // _IOW('T', 202, int)
const TUNSETPERSIST: IoctlReq = 0x400454CB; // _IOW('T', 203, int)
const TUNSETOWNER: IoctlReq = 0x400454CC; // _IOW('T', 204, int)
const TUNSETGROUP: IoctlReq = 0x400454CD; // _IOW('T', 206, int)
const IFF_TUN: i16 = 0x0001;
const IFF_TAP: i16 = 0x0002;
const IFF_NO_PI: i16 = 0x1000;

/// Ethernet minimum frame size (octets, sans FCS).
///
/// Physical Ethernet hardware never emits a frame smaller than this. The
/// kernel's TAP receive path tolerates shorter frames, but
/// [`TunInterface::write`] pads anyway so injected frames look exactly like
/// what a physical NIC would deliver and stay robust across kernel versions.
const ETH_ZLEN: usize = 60;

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

    /// Check whether a network interface with the given name exists.
    fn interface_exists(name: &str) -> bool {
        std::process::Command::new("ip")
            .args(["link", "show", name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Create the underlying TUN/TAP device using ioctl.
    fn create_device(config: &TunConfig) -> io::Result<(File, String)> {
        // Pre-check: refuse to start if the interface already exists.
        // This happens when another instance is still running, or when a
        // persistent interface was left behind by an earlier run. Catching
        // it here produces an actionable error instead of a confusing
        // failure deep in the setup (e.g. "Address already assigned").
        let requested_name = config.name.as_deref().unwrap_or("");
        let requested_name = &requested_name[..requested_name.len().min(IFNAMSIZ - 1)];
        if !requested_name.is_empty() && Self::interface_exists(requested_name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "interface '{}' already exists — a previous instance may still be \
                     running, or a persistent interface was left behind by an earlier \
                     run. Remove it with:  sudo ip link del {}   (or pick a different \
                     --tap name)",
                    requested_name, requested_name
                ),
            ));
        }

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
        ifreq[..requested_name.len()].copy_from_slice(requested_name.as_bytes());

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
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EBUSY) && !requested_name.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "TUNSETIFF failed: interface '{}' is already in use — remove it \
                         with:  sudo ip link del {}   (or pick a different --tap name)",
                        requested_name, requested_name
                    ),
                ));
            }
            if err.raw_os_error() == Some(libc::EPERM) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "TUNSETIFF failed: {} — creating a TAP interface requires root \
                         or CAP_NET_ADMIN (run with sudo)",
                        err
                    ),
                ));
            }
            return Err(err);
        }

        let actual_name = String::from_utf8_lossy(&ifreq[..IFNAMSIZ])
            .trim_end_matches('\0')
            .to_string();

        // Establish the desired persistence state explicitly. A fresh device
        // is non-persistent by default, so this is normally a no-op; writing
        // it unconditionally guarantees the interface will be destroyed when
        // we close the fd — even if something else flipped the flag.
        let persist_val = if config.persist { 1i32 } else { 0i32 };
        let ret = unsafe { libc::ioctl(fd, TUNSETPERSIST, persist_val) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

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

        // Relax the kernel's martian-source check on this interface so ARP
        // from the tunnel peer is not dropped when both tunnel ends share one
        // network namespace (the single-host test setup). Best-effort.
        Self::set_accept_local(&actual_name);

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

    /// Relax the kernel's martian-source check on this interface.
    ///
    /// When the L2TP server and client TAPs live in the same network namespace
    /// on the same subnet (the single-host test setup), each side's IP address
    /// is "local" from the kernel's point of view. By default the kernel treats
    /// a frame whose source is a local address configured on a *different*
    /// interface as a martian and silently drops it — including the ARP
    /// requests used to resolve the peer, so name resolution never completes
    /// and ping fails with 100% loss even though the tunnel itself is up.
    ///
    /// Setting `accept_local` on the TAP disables that check for this interface
    /// only, letting the kernel process ARP (and IP) sourced from the peer.
    /// This is best-effort: if the write fails we only warn, because the
    /// operator can apply the equivalent sysctl manually or run the two ends in
    /// separate network namespaces (where the issue does not arise).
    fn set_accept_local(name: &str) {
        let path = format!("/proc/sys/net/ipv4/conf/{}/accept_local", name);
        if let Err(e) = std::fs::write(&path, b"1") {
            warn!(
                "could not set accept_local=1 on {} ({}); if both tunnel ends share one \
                 network namespace the kernel may drop the peer's ARP and ping will fail. \
                 Apply manually:  sudo sysctl -w net.ipv4.conf.default.accept_local=1",
                name, e
            );
        }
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
    ///
    /// Frames shorter than [`ETH_ZLEN`] are zero-padded so they look like
    /// frames a physical NIC would deliver. The IP/ARP layers parse by
    /// EtherType and header fields (not frame size), so padding is invisible
    /// to them; it just keeps the TAP behaving like real Ethernet hardware.
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let padded;
        let data: &[u8] = if buf.len() < ETH_ZLEN {
            let mut v = Vec::with_capacity(ETH_ZLEN);
            v.extend_from_slice(buf);
            v.resize(ETH_ZLEN, 0);
            padded = v;
            &padded
        } else {
            buf
        };

        let ret = unsafe {
            libc::write(
                self.file.as_raw_fd(),
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

/// The engine's local frame endpoint: either a TAP interface (Ethernet frames,
/// as on desktop Linux) or a TUN file descriptor bridged to Ethernet (as
/// provided by Android's `VpnService`, which yields IP packets).
///
/// The engine treats both uniformly: it reads tunnel-bound frames with
/// [`read`](Self::read) and delivers tunnel frames with
/// [`deliver_from_tunnel`](Self::deliver_from_tunnel).
#[derive(Clone)]
pub enum LocalIface {
    /// A TAP interface carrying Ethernet frames (desktop Linux).
    Tap(Arc<TunInterface>),
    /// A TUN fd bridged to Ethernet via [`TunAdapter`] (Android).
    Tun(Arc<TunAdapter>),
}

impl LocalIface {
    /// The fd the engine polls for readability.
    pub fn fd(&self) -> RawFd {
        match self {
            LocalIface::Tap(t) => t.fd(),
            LocalIface::Tun(a) => a.fd(),
        }
    }

    /// Read one tunnel-bound frame into `buf`; returns its length.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            LocalIface::Tap(t) => t.read(buf),
            LocalIface::Tun(a) => a.read_frame(buf),
        }
    }

    /// Deliver a frame received from the tunnel to the local side.
    ///
    /// Returns `Some(frame)` when a frame should be injected back into the
    /// tunnel (currently only an ARP reply from the TUN adapter); the TAP just
    /// writes the frame and returns `None`.
    pub fn deliver_from_tunnel(&self, frame: &[u8]) -> io::Result<Option<Bytes>> {
        match self {
            LocalIface::Tap(t) => t.write(frame).map(|_| None),
            LocalIface::Tun(a) => a.deliver_from_tunnel(frame),
        }
    }

    /// MTU used to size the reader buffer.
    pub fn mtu(&self) -> usize {
        match self {
            LocalIface::Tap(t) => t.mtu(),
            // The TUN MTU is chosen by the peer (VpnService); size the reader
            // for jumbo frames so nothing is truncated.
            LocalIface::Tun(_) => 9000,
        }
    }

    /// Human-readable description for logs.
    pub fn describe(&self) -> String {
        match self {
            LocalIface::Tap(t) => format!("TAP {}", t.name()),
            LocalIface::Tun(_) => "TUN adapter (Android)".to_string(),
        }
    }
}

impl Drop for TunInterface {
    fn drop(&mut self) {
        // Defensively clear the persist flag before the fd closes: the
        // kernel destroys the interface on the last close — but only when
        // it is not persistent. The flag could have been flipped by an
        // outside actor while we were running (observed in the field:
        // orphaned persistent interfaces blocking subsequent runs);
        // clearing it here upholds the "interface disappears on stop"
        // contract no matter what.
        if !self.config.persist {
            let _ = unsafe { libc::ioctl(self.file.as_raw_fd(), TUNSETPERSIST, 0i32) };
        }
        // `self.file` is dropped next, closing the fd; the kernel then
        // destroys the (non-persistent) interface together with its
        // addresses.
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