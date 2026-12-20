//! Ethernet pseudowire payload processing for L2TPv3.
//!
//! PW type 0x0005 (IANA pseudowire types registry; see RFC 3931 §10.6).
//! The tunneled payload is a raw Ethernet frame; when sequencing is enabled
//! for the session, the Default L2-Specific Sublayer (RFC 3931 §4.6)
//! precedes the frame.
//!
//! Header/cookie/session-ID handling lives in `l2tpv3_codec::data`; this
//! crate deals only with the pseudowire payload side: validation, VLAN
//! processing, MAC learning, and the L2-Specific Sublayer.

#![warn(missing_docs, rust_2018_idioms)]

use std::sync::Mutex;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use l2tpv3_codec::{
    data::l2ss,
    error::{CodecError, CodecResult},
};

/// Ethernet pseudowire type (IANA pseudowire types registry).
pub const PW_TYPE_ETHERNET: u16 = 0x0005;

/// Maximum standard Ethernet frame size (including FCS).
pub const ETH_MAX_FRAME: usize = 1518;

/// Jumbo Ethernet frame size.
pub const ETH_JUMBO_FRAME: usize = 9000;

/// Minimum Ethernet frame size on physical media (without FCS).
///
/// NOT enforced for virtual interfaces: TAP/veth carry unpadded short
/// frames — e.g. ARP requests are 42 bytes there. Physical NICs pad to
/// this size on transmit; virtual interfaces do not, so enforcing the wire
/// minimum would drop all ARP traffic.
pub const ETH_MIN_FRAME: usize = 60;

/// Ethernet header size (dst MAC + src MAC + EtherType).
pub const ETH_HEADER_SIZE: usize = 14;

/// VLAN tag size (TPID + TCI).
pub const VLAN_TAG_SIZE: usize = 4;

/// Pseudowire mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PwMode {
    /// Port mode — raw Ethernet frames, no VLAN tag processing.
    Port,
    /// VLAN mode — preserve VLAN tags.
    Vlan,
}

/// VLAN handling for Ethernet PW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanHandling {
    /// Pass all frames through unchanged.
    PassThrough,
    /// Strip a single VLAN tag.
    StripSingle,
    /// Strip double VLAN tags (QinQ).
    StripDouble,
    /// Add/rewrite a VLAN tag.
    Rewrite {
        /// VLAN ID to write.
        vlan_id: u16,
        /// PCP priority.
        priority: u8,
        /// Drop eligible indicator.
        cfi: bool,
    },
}

/// Ethernet PW configuration.
#[derive(Debug, Clone)]
pub struct EthernetPwConfig {
    /// PW mode.
    pub mode: PwMode,
    /// VLAN handling.
    pub vlan_handling: VlanHandling,
    /// MTU for the PW (maximum payload frame size).
    pub mtu: usize,
    /// Whether to include FCS in the payload.
    pub include_fcs: bool,
    /// Whether sequencing is enabled (Default L2-Specific Sublayer).
    pub sequencing: bool,
    /// Local MAC address (incoming frames not addressed to it — except
    /// broadcast/multicast — are rejected).
    pub local_mac: Option<[u8; 6]>,
    /// Enable MAC address learning.
    pub mac_learning: bool,
    /// Maximum number of MAC addresses to learn.
    pub max_mac_entries: usize,
}

impl Default for EthernetPwConfig {
    fn default() -> Self {
        Self {
            mode: PwMode::Port,
            vlan_handling: VlanHandling::PassThrough,
            mtu: ETH_JUMBO_FRAME, // Jumbo frames (> 4000) supported
            include_fcs: false,
            sequencing: true,
            local_mac: None,
            mac_learning: true,
            max_mac_entries: 1024,
        }
    }
}

impl EthernetPwConfig {
    /// Config for port mode with jumbo frames.
    pub fn port_mode_jumbo() -> Self {
        Self {
            mtu: ETH_JUMBO_FRAME,
            ..Default::default()
        }
    }

    /// Config for VLAN mode.
    pub fn vlan_mode(mtu: usize) -> Self {
        Self {
            mode: PwMode::Vlan,
            mtu,
            ..Default::default()
        }
    }

    /// Validate an Ethernet frame.
    ///
    /// The lower bound is the Ethernet header size (14 bytes), not the
    /// physical-layer minimum of 60: virtual interfaces such as TAP do not
    /// pad short frames (ARP requests are 42 bytes on them), so enforcing
    /// the wire minimum would drop all ARP traffic.
    pub fn validate_frame(&self, frame: &[u8]) -> CodecResult<()> {
        if frame.len() < ETH_HEADER_SIZE {
            return Err(CodecError::InvalidAvp(format!(
                "frame too small: {} < {}",
                frame.len(),
                ETH_HEADER_SIZE
            )));
        }
        if frame.len() > self.mtu {
            return Err(CodecError::InvalidAvp(format!(
                "frame too large: {} > {}",
                frame.len(),
                self.mtu
            )));
        }
        Ok(())
    }
}

/// A learned MAC address entry.
#[derive(Debug, Clone)]
pub struct MacEntry {
    /// Source MAC address.
    pub mac: [u8; 6],
    /// When it was last seen.
    pub last_seen: std::time::Instant,
}

/// Ethernet pseudowire processor.
///
/// Handles the payload side of an Ethernet PW: validation, VLAN processing,
/// MAC learning, and the Default L2-Specific Sublayer (sequencing).
/// Sequence numbers are supplied by the caller (the session owns the
/// transmit/receive sequence state).
pub struct EthernetPw {
    config: EthernetPwConfig,
    mac_table: Mutex<Vec<MacEntry>>,
}

impl EthernetPw {
    /// Create a new Ethernet PW processor.
    pub fn new(config: EthernetPwConfig) -> Self {
        Self {
            config,
            mac_table: Mutex::new(Vec::new()),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &EthernetPwConfig {
        &self.config
    }

    /// Encapsulate an Ethernet frame into a PW payload:
    /// `[Default L2-Specific Sublayer (if sequence is Some)] + [processed frame]`.
    pub fn encapsulate(&self, sequence: Option<u32>, frame: Bytes) -> CodecResult<Bytes> {
        self.config.validate_frame(&frame)?;

        if self.config.mac_learning && frame.len() >= 12 {
            self.learn_mac(&frame[6..12]);
        }

        let processed = self.process_egress_vlan(frame)?;

        let mut payload = BytesMut::with_capacity(
            if sequence.is_some() { l2ss::SIZE } else { 0 } + processed.len(),
        );
        if let Some(seq) = sequence {
            l2ss::encode(&mut payload, seq);
        }
        payload.put_slice(&processed);
        Ok(payload.freeze())
    }

    /// Decapsulate a PW payload into an Ethernet frame.
    ///
    /// `has_l2ss` indicates whether the Default L2-Specific Sublayer is
    /// present (known from session negotiation). Returns the frame and the
    /// received sequence number (if the sublayer was present and valid).
    pub fn decapsulate(&self, payload: Bytes, has_l2ss: bool) -> CodecResult<(Bytes, Option<u32>)> {
        let mut buf = payload;
        let mut sequence = None;

        if has_l2ss {
            if buf.remaining() < l2ss::SIZE {
                return Err(CodecError::BufferTooSmall {
                    need: l2ss::SIZE,
                    have: buf.remaining(),
                });
            }
            let (valid, seq) = l2ss::decode(&mut buf)?;
            if valid {
                sequence = Some(seq);
            }
        }

        let frame = buf.copy_to_bytes(buf.remaining());
        self.config.validate_frame(&frame)?;

        if self.config.mac_learning && frame.len() >= 12 {
            self.learn_mac(&frame[6..12]);
        }

        // Validate destination MAC if configured.
        if let Some(local_mac) = self.config.local_mac {
            if frame.len() >= 6 && frame[..6] != local_mac {
                let dst = &frame[..6];
                let is_broadcast = dst.iter().all(|&b| b == 0xFF);
                let is_multicast = (dst[0] & 0x01) != 0;
                if !is_broadcast && !is_multicast {
                    return Err(CodecError::InvalidAvp(
                        "frame not addressed to local MAC".into(),
                    ));
                }
            }
        }

        let processed = self.process_ingress_vlan(frame)?;
        Ok((processed, sequence))
    }

    /// Process VLAN tags on egress (outgoing to the PW).
    fn process_egress_vlan(&self, frame: Bytes) -> CodecResult<Bytes> {
        match self.config.vlan_handling {
            VlanHandling::PassThrough => Ok(frame),
            VlanHandling::StripSingle => self.strip_vlan(frame, 1),
            VlanHandling::StripDouble => self.strip_vlan(frame, 2),
            VlanHandling::Rewrite {
                vlan_id,
                priority,
                cfi,
            } => self.rewrite_vlan(frame, vlan_id, priority, cfi),
        }
    }

    /// Process VLAN tags on ingress (incoming from the PW).
    fn process_ingress_vlan(&self, frame: Bytes) -> CodecResult<Bytes> {
        // Ingress processing mirrors the egress configuration; port mode
        // and VLAN mode pass frames through unchanged.
        Ok(frame)
    }

    /// Strip N VLAN tags from a frame.
    fn strip_vlan(&self, frame: Bytes, count: usize) -> CodecResult<Bytes> {
        if frame.len() < ETH_HEADER_SIZE + count * VLAN_TAG_SIZE {
            return Err(CodecError::InvalidAvp(
                "frame too small for VLAN strip".into(),
            ));
        }

        let ethertype_offset = 12;
        let mut ethertype =
            u16::from_be_bytes([frame[ethertype_offset], frame[ethertype_offset + 1]]);

        let mut tags_stripped = 0;
        let mut offset = ethertype_offset;

        for _ in 0..count {
            if ethertype == 0x8100 || ethertype == 0x88A8 {
                // C-VLAN or S-VLAN
                tags_stripped += 1;
                offset += VLAN_TAG_SIZE;
                if frame.len() <= offset + 1 {
                    break;
                }
                ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
            } else {
                break;
            }
        }

        if tags_stripped == 0 {
            return Ok(frame);
        }

        // Rebuild the frame without the VLAN tags.
        let mut new_frame =
            BytesMut::with_capacity(frame.len() - tags_stripped * VLAN_TAG_SIZE);
        new_frame.put_slice(&frame[0..ethertype_offset]); // dst + src MAC
        new_frame.put_slice(&frame[offset..]); // payload after VLAN tags

        Ok(new_frame.freeze())
    }

    /// Rewrite the VLAN tag (strip one, add a new one).
    fn rewrite_vlan(&self, frame: Bytes, vlan_id: u16, priority: u8, cfi: bool) -> CodecResult<Bytes> {
        let stripped = self.strip_vlan(frame, 1)?;

        if stripped.len() < ETH_HEADER_SIZE {
            return Err(CodecError::InvalidAvp(
                "frame too small after strip".into(),
            ));
        }

        let mut new_frame = BytesMut::with_capacity(stripped.len() + VLAN_TAG_SIZE);
        new_frame.put_slice(&stripped[0..12]); // dst + src MAC

        // VLAN tag: PCP(3) | CFI(1) | VLAN ID(12)
        let tci = ((priority as u16 & 0x7) << 13) | ((cfi as u16 & 0x1) << 12) | (vlan_id & 0xFFF);
        new_frame.put_u16(0x8100); // TPID for C-VLAN
        new_frame.put_u16(tci);

        new_frame.put_slice(&stripped[12..]); // original EtherType + payload

        Ok(new_frame.freeze())
    }

    /// Learn a source MAC address.
    fn learn_mac(&self, mac: &[u8]) {
        if mac.len() != 6 {
            return;
        }
        let mac_array: [u8; 6] = match mac.try_into() {
            Ok(m) => m,
            Err(_) => return,
        };

        let mut table = self
            .mac_table
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if let Some(entry) = table.iter_mut().find(|e| e.mac == mac_array) {
            entry.last_seen = std::time::Instant::now();
            return;
        }

        if table.len() >= self.config.max_mac_entries {
            // Simple FIFO eviction (production use: LRU with aging).
            table.remove(0);
        }

        table.push(MacEntry {
            mac: mac_array,
            last_seen: std::time::Instant::now(),
        });
    }

    /// Snapshot of the MAC table (for debugging).
    pub fn mac_table(&self) -> Vec<MacEntry> {
        self.mac_table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BufMut;

    /// Build a valid Ethernet frame (>= 60 octets, no FCS).
    fn test_frame(ethertype: u16, fill: u8) -> Bytes {
        let mut frame = BytesMut::new();
        frame.put_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // broadcast
        frame.put_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // src MAC
        frame.put_u16(ethertype);
        frame.put_slice(&[0x45, 0x00, 0x00, 0x14]); // minimal IPv4 header
        while frame.len() < ETH_MIN_FRAME {
            frame.put_u8(fill);
        }
        frame.freeze()
    }

    #[test]
    fn test_ethernet_pw_encapsulate_decapsulate() {
        let pw = EthernetPw::new(EthernetPwConfig::port_mode_jumbo());
        let frame = test_frame(0x0800, 0);

        let payload = pw.encapsulate(Some(0), frame.clone()).unwrap();
        assert_eq!(payload.len(), ETH_MIN_FRAME + l2ss::SIZE);

        let (decapped, seq) = pw.decapsulate(payload, true).unwrap();
        assert_eq!(seq, Some(0));
        assert_eq!(decapped, frame);
    }

    #[test]
    fn test_ethernet_pw_without_sequencing() {
        let pw = EthernetPw::new(EthernetPwConfig::port_mode_jumbo());
        let frame = test_frame(0x0800, 0);

        let payload = pw.encapsulate(None, frame.clone()).unwrap();
        assert_eq!(payload.len(), ETH_MIN_FRAME);

        let (decapped, seq) = pw.decapsulate(payload, false).unwrap();
        assert_eq!(seq, None);
        assert_eq!(decapped, frame);
    }

    #[test]
    fn test_frame_too_small_rejected() {
        let pw = EthernetPw::new(EthernetPwConfig::default());
        let short = Bytes::from_static(&[0xFF; 10]); // < ETH_HEADER_SIZE
        assert!(pw.encapsulate(None, short).is_err());
    }

    #[test]
    fn test_arp_sized_frame_accepted() {
        // ARP requests are 42 bytes on virtual interfaces (no padding to
        // the physical 60-byte minimum). They must pass validation.
        let pw = EthernetPw::new(EthernetPwConfig::default());
        let mut arp = vec![0u8; 42];
        arp[0..6].copy_from_slice(&[0xFF; 6]); // broadcast
        arp[12..14].copy_from_slice(&[0x08, 0x06]); // ARP EtherType
        let frame = Bytes::from(arp);
        assert!(pw.encapsulate(None, frame).is_ok());
    }

    #[test]
    fn test_vlan_strip() {
        let config = EthernetPwConfig {
            vlan_handling: VlanHandling::StripSingle,
            ..Default::default()
        };
        let pw = EthernetPw::new(config);

        // Frame with a single VLAN tag, padded to a valid size.
        let mut frame = BytesMut::new();
        frame.put_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        frame.put_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.put_u16(0x8100); // VLAN TPID
        frame.put_u16(0x1000); // VLAN TCI (VID=0, priority=0)
        frame.put_u16(0x0800); // EtherType
        frame.put_slice(&[0x45, 0x00, 0x00, 0x14]);
        while frame.len() < ETH_MIN_FRAME {
            frame.put_u8(0);
        }

        let stripped = pw.process_egress_vlan(frame.freeze()).unwrap();
        assert_eq!(stripped.len(), ETH_MIN_FRAME - VLAN_TAG_SIZE);
        assert_eq!(&stripped[12..14], &[0x08, 0x00]); // EtherType at correct offset
    }

    #[test]
    fn test_mac_learning() {
        let pw = EthernetPw::new(EthernetPwConfig::default());
        let frame = test_frame(0x0800, 0);
        pw.encapsulate(None, frame).unwrap();
        assert_eq!(pw.mac_table().len(), 1);
        assert_eq!(
            pw.mac_table()[0].mac,
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        );
    }
}