//! Ethernet <-> IP adaptation layer.
//!
//! The L2TPv3 Ethernet pseudowire carries Ethernet frames (layer 2), but
//! Android's `VpnService` hands us a TUN file descriptor that carries raw IP
//! packets (layer 3). [`TunAdapter`] bridges the two worlds so the existing
//! Ethernet-PW engine can terminate on a TUN interface:
//!
//! * **local -> tunnel:** read an IP packet from the TUN fd and wrap it in an
//!   Ethernet header (the engine then forwards it as an ordinary TAP frame).
//! * **tunnel -> local:** inspect each Ethernet frame from the tunnel. ARP
//!   requests for our own address are answered with a reply (fed back into the
//!   tunnel); IPv4 frames have their Ethernet header stripped and the IP
//!   packet written to the TUN fd.
//!
//! The framing/ARP helpers are free functions so they can be unit-tested
//! without a kernel TUN device.

use std::io;
use std::os::fd::RawFd;

use bytes::Bytes;
use tracing::{debug, trace};

/// Ethernet header size (dst MAC + src MAC + EtherType), excluding FCS.
pub const ETH_HLEN: usize = 14;
/// EtherType: IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType: ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// Minimum valid IPv4 packet length (header only, no options).
pub const IPV4_MIN_LEN: usize = 20;
/// Broadcast Ethernet address.
pub const BROADCAST_MAC: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

/// A parsed ARP packet (only the fields this layer needs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    /// Sender protocol address (IPv4).
    pub spa: [u8; 4],
    /// Sender hardware address (MAC).
    pub sha: [u8; 6],
    /// Target protocol address (IPv4).
    pub tpa: [u8; 4],
    /// Opcode (1 = request, 2 = reply).
    pub opcode: u16,
}

/// Wrap a raw IPv4 packet in an Ethernet frame.
///
/// `dst` is the destination MAC. A TAP interface delivers broadcast frames to
/// the network stack regardless of the destination MAC, and a TUN peer has no
/// real MAC to ARP for up-front, so callers typically pass [`BROADCAST_MAC`].
pub fn wrap_ip_in_ethernet(ip: &[u8], src: &[u8; 6], dst: &[u8; 6]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HLEN + ip.len());
    frame.extend_from_slice(dst);
    frame.extend_from_slice(src);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(ip);
    frame
}

/// Return the Ethernet II EtherType of `frame`, or `None` if it is too short.
pub fn parse_ethertype(frame: &[u8]) -> Option<u16> {
    if frame.len() < ETH_HLEN {
        return None;
    }
    Some(u16::from_be_bytes([frame[12], frame[13]]))
}

/// Parse the ARP message carried in an Ethernet frame.
///
/// Returns `None` when the frame is too short, is not ARP, or does not use the
/// Ethernet + IPv4 addressing this layer supports.
pub fn parse_arp(frame: &[u8]) -> Option<ArpPacket> {
    // Ethernet(14) + ARP(28) = 42 bytes minimum.
    if frame.len() < ETH_HLEN + 28 {
        return None;
    }
    if parse_ethertype(frame)? != ETHERTYPE_ARP {
        return None;
    }
    let a = &frame[ETH_HLEN..];
    // Layout: htype(2) ptype(2) hlen(1) plen(1) oper(2) sha(6) spa(4) tha(6) tpa(4)
    let htype = u16::from_be_bytes([a[0], a[1]]);
    let ptype = u16::from_be_bytes([a[2], a[3]]);
    let hlen = a[4];
    let plen = a[5];
    let opcode = u16::from_be_bytes([a[6], a[7]]);
    if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
        return None;
    }
    let mut sha = [0u8; 6];
    sha.copy_from_slice(&a[8..14]);
    let mut spa = [0u8; 4];
    spa.copy_from_slice(&a[14..18]);
    let mut tpa = [0u8; 4];
    tpa.copy_from_slice(&a[24..28]);
    Some(ArpPacket { spa, sha, tpa, opcode })
}

/// Build an ARP reply answering `req` (an ARP request for `our_ip`).
///
/// The reply is a full Ethernet + ARP frame addressed back to the requester.
pub fn build_arp_reply(req: &ArpPacket, our_mac: &[u8; 6], our_ip: &[u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HLEN + 28);
    // Ethernet header: reply goes back to the requester's MAC.
    frame.extend_from_slice(&req.sha); // dst = requester MAC
    frame.extend_from_slice(our_mac); // src = our MAC
    frame.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    // ARP header: opcode 2 (reply); sender = us, target = requester.
    frame.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // ptype: IPv4
    frame.push(6); // hlen
    frame.push(4); // plen
    frame.extend_from_slice(&2u16.to_be_bytes()); // opcode: reply
    frame.extend_from_slice(our_mac); // sender MAC
    frame.extend_from_slice(our_ip); // sender IP
    frame.extend_from_slice(&req.sha); // target MAC (requester)
    frame.extend_from_slice(&req.spa); // target IP (requester)
    frame
}

/// True if `req` is an ARP request asking "who has `our_ip`".
pub fn is_arp_request_for(req: &ArpPacket, our_ip: &[u8; 4]) -> bool {
    req.opcode == 1 && req.tpa == *our_ip
}

/// Bridges a TUN file descriptor (IP packets) with Ethernet frames for the
/// L2TPv3 Ethernet pseudowire.
///
/// The fd is **borrowed**, not owned: the caller (e.g. the JNI bridge around
/// Android's `VpnService`) is responsible for keeping it open for the adapter's
/// lifetime and closing it afterwards.
pub struct TunAdapter {
    fd: RawFd,
    /// Our (this end's) IPv4 address, e.g. `[10, 0, 0, 2]`.
    our_ip: [u8; 4],
    /// Our (this end's) MAC, used as the Ethernet source and in ARP replies.
    our_mac: [u8; 6],
    /// Destination MAC for outbound frames. Broadcast works because a TAP
    /// delivers broadcast frames to the stack and the far end has no MAC we
    /// could learn before the first exchange.
    dst_mac: [u8; 6],
}

impl TunAdapter {
    /// Create an adapter over an already-open TUN fd.
    pub fn new(fd: RawFd, our_ip: [u8; 4], our_mac: [u8; 6]) -> Self {
        Self {
            fd,
            our_ip,
            our_mac,
            dst_mac: BROADCAST_MAC,
        }
    }

    /// This end's IPv4 address.
    pub fn our_ip(&self) -> [u8; 4] {
        self.our_ip
    }

    /// The fd the engine polls for readability.
    pub fn fd(&self) -> RawFd {
        self.fd
    }

    /// Read one IP packet from the TUN fd and wrap it in an Ethernet frame,
    /// writing the result into `buf`. Returns the frame length, or `0` when
    /// nothing was read / the data was not a usable IP packet.
    pub fn read_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() <= ETH_HLEN + IPV4_MIN_LEN {
            return Ok(0);
        }
        // Read the IP packet into buf just past where the Ethernet header goes.
        let ret = unsafe {
            libc::read(
                self.fd,
                buf.as_mut_ptr().add(ETH_HLEN).cast::<libc::c_void>(),
                buf.len() - ETH_HLEN,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let ip_len = ret as usize;
        if ip_len < IPV4_MIN_LEN {
            trace!(ip_len, "ignoring short/non-IP packet from TUN");
            return Ok(0);
        }
        // Prepend the Ethernet header.
        buf[0..6].copy_from_slice(&self.dst_mac);
        buf[6..12].copy_from_slice(&self.our_mac);
        buf[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        Ok(ETH_HLEN + ip_len)
    }

    /// Deliver a frame received from the tunnel to the local side.
    ///
    /// Returns `Some(frame)` when the adapter wants to inject a frame back into
    /// the tunnel (currently only an ARP reply); `None` otherwise. IPv4 frames
    /// are stripped of their Ethernet header and written to the TUN fd.
    pub fn deliver_from_tunnel(&self, frame: &[u8]) -> io::Result<Option<Bytes>> {
        match parse_ethertype(frame) {
            Some(ETHERTYPE_ARP) => {
                if let Some(req) = parse_arp(frame) {
                    if is_arp_request_for(&req, &self.our_ip) {
                        let reply = build_arp_reply(&req, &self.our_mac, &self.our_ip);
                        debug!("answering ARP request for {}", fmt_ip(&self.our_ip));
                        return Ok(Some(Bytes::from(reply)));
                    }
                }
                Ok(None)
            }
            Some(ETHERTYPE_IPV4) => {
                if frame.len() > ETH_HLEN {
                    let ip = &frame[ETH_HLEN..];
                    let ret = unsafe {
                        libc::write(
                            self.fd,
                            ip.as_ptr().cast::<libc::c_void>(),
                            ip.len(),
                        )
                    };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(None)
            }
            Some(other) => {
                trace!(ethertype = other, "dropping non-IPv4/ARP frame from tunnel");
                Ok(None)
            }
            None => Ok(None),
        }
    }
}

fn fmt_ip(ip: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ip() -> Vec<u8> {
        // Minimal IPv4 header + a byte of payload.
        let mut ip = vec![0u8; 28];
        ip[0] = 0x45; // version 4, IHL 5
        ip[2..4].copy_from_slice(&(28u16).to_be_bytes()); // total length
        ip[9] = 1; // TTL
        ip[12..16].copy_from_slice(&[10, 0, 0, 2]); // src
        ip[16..20].copy_from_slice(&[10, 0, 0, 1]); // dst
        ip
    }

    #[test]
    fn wrap_ip_produces_valid_ethernet_frame() {
        let ip = sample_ip();
        let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let frame = wrap_ip_in_ethernet(&ip, &src, &BROADCAST_MAC);
        assert_eq!(frame.len(), ETH_HLEN + ip.len());
        assert_eq!(&frame[0..6], &BROADCAST_MAC);
        assert_eq!(&frame[6..12], &src);
        assert_eq!(parse_ethertype(&frame), Some(ETHERTYPE_IPV4));
        assert_eq!(&frame[ETH_HLEN..], &ip[..]);
    }

    #[test]
    fn parse_ethertype_rejects_short_frames() {
        assert_eq!(parse_ethertype(&[0u8; 13]), None);
        let mut f = vec![0u8; ETH_HLEN];
        f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        assert_eq!(parse_ethertype(&f), Some(ETHERTYPE_ARP));
    }

    fn arp_request(target: [u8; 4], sender: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&BROADCAST_MAC); // dst
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]); // src
        frame.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes()); // htype
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // ptype
        frame.push(6);
        frame.push(4);
        frame.extend_from_slice(&1u16.to_be_bytes()); // opcode: request
        frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]); // sha
        frame.extend_from_slice(&sender); // spa
        frame.extend_from_slice(&[0; 6]); // tha
        frame.extend_from_slice(&target); // tpa
        assert_eq!(frame.len(), ETH_HLEN + 28);
        frame
    }

    #[test]
    fn parse_arp_extracts_fields() {
        let req = arp_request([10, 0, 0, 1], [10, 0, 0, 2]);
        let arp = parse_arp(&req).expect("should parse");
        assert_eq!(arp.opcode, 1);
        assert_eq!(arp.tpa, [10, 0, 0, 1]);
        assert_eq!(arp.spa, [10, 0, 0, 2]);
        assert!(is_arp_request_for(&arp, &[10, 0, 0, 1]));
        assert!(!is_arp_request_for(&arp, &[10, 0, 0, 9]));
    }

    #[test]
    fn arp_reply_is_well_formed_and_answers_request() {
        let req_frame = arp_request([10, 0, 0, 1], [10, 0, 0, 2]);
        let req = parse_arp(&req_frame).unwrap();
        let our_mac = [0x02, 0, 0, 0, 0, 2];
        let our_ip = [10, 0, 0, 2];
        let reply = build_arp_reply(&req, &our_mac, &our_ip);
        assert_eq!(reply.len(), ETH_HLEN + 28);
        assert_eq!(parse_ethertype(&reply), Some(ETHERTYPE_ARP));
        // Reply is sent back to the requester's MAC.
        assert_eq!(&reply[0..6], &[0x02, 0, 0, 0, 0, 2]);

        let r = parse_arp(&reply).expect("reply parses");
        assert_eq!(r.opcode, 2);
        assert_eq!(r.spa, our_ip);
        assert_eq!(r.spa, our_ip);
        assert_eq!(r.tpa, [10, 0, 0, 2]); // the requester
        assert_eq!(r.sha, our_mac);
    }

    #[test]
    fn parse_arp_rejects_non_arp() {
        let ip = sample_ip();
        let frame = wrap_ip_in_ethernet(&ip, &[0; 6], &BROADCAST_MAC);
        assert!(parse_arp(&frame).is_none());
    }
}