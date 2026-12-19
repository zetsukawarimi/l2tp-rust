//! L2TPv3 Ethernet Pseudowire (RFC 4448)
//! PW Type 0x0005 - Ethernet VLAN / Port mode

#![warn(missing_docs, rust_2018_idioms)]

use bytes::{Buf, BufMut, Bytes, BytesMut};
use l2tpv3_codec::{DataHeader, DataMessage, CodecResult, CodecError};
use l2tpv3_codec::data::DataSessionConfig;
use l2tpv3_codec::avp::AvpType;

/// Ethernet PW Type (RFC 4448)
pub const PW_TYPE_ETHERNET: u16 = 0x0005;

/// Ethernet PW Type for VLAN (RFC 4448)
pub const PW_TYPE_ETHERNET_VLAN: u16 = 0x0004;

/// Maximum Ethernet frame size (including FCS)
pub const ETH_MAX_FRAME: usize = 1518;

/// Jumbo Ethernet frame size
pub const ETH_JUMBO_FRAME: usize = 9000;

/// Minimum Ethernet frame size (without FCS)
pub const ETH_MIN_FRAME: usize = 60;

/// Ethernet header size
pub const ETH_HEADER_SIZE: usize = 14;

/// VLAN tag size
pub const VLAN_TAG_SIZE: usize = 4;

/// FCS size
pub const FCS_SIZE: usize = 4;

/// Pseudowire Control Word (RFC 4385)
/// 
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |0 0 0 0|C|R|R|R|R|R|R|R|R|           Sequence Number             |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// 
/// C = Control Word flag (always 1 for Ethernet PW with sequencing)
/// R = Reserved
/// Sequence Number = 16-bit sequence

/// Control Word flags
bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ControlWordFlags: u16 {
        /// Sequence number present (bit 15 of first 16 bits)
        const SEQUENCE = 0x8000;
        /// End of frame (for fragmentation - not used in Ethernet PW)
        const E = 0x4000;
        /// Start of frame (for fragmentation - not used)
        const S = 0x2000;
        /// Length field present (for variable length payloads)
        const L = 0x1000;
    }
}

/// Pseudowire Control Word (4 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlWord {
    pub flags: ControlWordFlags,
    pub sequence: u16,
}

impl ControlWord {
    pub const SIZE: usize = 4;

    /// Create new control word with sequence
    pub fn new(sequence: u16) -> Self {
        Self {
            flags: ControlWordFlags::SEQUENCE,
            sequence,
        }
    }

    /// Create without sequence (flags = 0)
    pub fn none() -> Self {
        Self {
            flags: ControlWordFlags::empty(),
            sequence: 0,
        }
    }

    /// Encode to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u16(self.flags.bits());
        buf.put_u16(self.sequence);
    }

    /// Decode from buffer
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::BufferTooSmall { need: Self::SIZE, have: buf.remaining() });
        }
        let flags = buf.get_u16();
        let sequence = buf.get_u16();
        Ok(Self {
            flags: ControlWordFlags::from_bits_truncate(flags),
            sequence,
        })
    }

    /// Increment sequence (with wrap at 0xFFFF)
    pub fn next(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
    }
}

/// Pseudowire Mode (RFC 4448 Section 5)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PwMode {
    /// Port mode - raw Ethernet frames, no VLAN tag processing
    Port,
    /// VLAN mode - preserve VLAN tags
    Vlan,
    /// VLAN mode with tag rewrite
    VlanRewrite { outer_vlan: u16, inner_vlan: Option<u16> },
}

/// VLAN Handling for Ethernet PW
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanHandling {
    /// Pass through all frames unchanged
    PassThrough,
    /// Strip single VLAN tag
    StripSingle,
    /// Strip double VLAN tags (QinQ)
    StripDouble,
    /// Add/rewrite VLAN tag
    Rewrite { vlan_id: u16, priority: u8, cfi: bool },
}

/// Ethernet PW Configuration
#[derive(Debug, Clone)]
pub struct EthernetPwConfig {
    /// PW Mode
    pub mode: PwMode,
    /// VLAN handling
    pub vlan_handling: VlanHandling,
    /// MTU for PW (max payload size)
    pub mtu: usize,
    /// Whether to include FCS in payload
    pub include_fcs: bool,
    /// Whether sequencing is required (control word)
    pub sequencing: bool,
    /// Control word flags
    pub control_word_flags: ControlWordFlags,
    /// Local MAC address (for learning/validation)
    pub local_mac: Option<[u8; 6]>,
    /// Remote MAC address (optional, for validation)
    pub remote_mac: Option<[u8; 6]>,
    /// Enable MAC address learning
    pub mac_learning: bool,
    /// Maximum MAC addresses to learn
    pub max_mac_entries: usize,
}

impl Default for EthernetPwConfig {
    fn default() -> Self {
        Self {
            mode: PwMode::Port,
            vlan_handling: VlanHandling::PassThrough,
            mtu: ETH_JUMBO_FRAME, // Support > 4000 MTU
            include_fcs: false,
            sequencing: true,
            control_word_flags: ControlWordFlags::SEQUENCE,
            local_mac: None,
            remote_mac: None,
            mac_learning: true,
            max_mac_entries: 1024,
        }
    }
}

impl EthernetPwConfig {
    /// Create config for Port mode with jumbo frames
    pub fn port_mode_jumbo() -> Self {
        Self {
            mtu: ETH_JUMBO_FRAME,
            ..Default::default()
        }
    }

    /// Create config for VLAN mode
    pub fn vlan_mode(mtu: usize) -> Self {
        Self {
            mode: PwMode::Vlan,
            mtu,
            ..Default::default()
        }
    }

    /// Validate Ethernet frame
    pub fn validate_frame(&self, frame: &[u8]) -> CodecResult<()> {
        if frame.len() < ETH_MIN_FRAME {
            return Err(CodecError::InvalidAvp(format!(
                "Frame too small: {} < {}", frame.len(), ETH_MIN_FRAME
            )));
        }
        if frame.len() > self.mtu {
            return Err(CodecError::InvalidAvp(format!(
                "Frame too large: {} > {}", frame.len(), self.mtu
            )));
        }
        Ok(())
    }
}

/// Ethernet Pseudowire Processor
pub struct EthernetPw {
    config: EthernetPwConfig,
    session: DataSessionConfig,
    control_word_seq: u16,
    // MAC learning table (simplified - in production use hash map with aging)
    mac_table: Vec<MacEntry>,
}

#[derive(Debug, Clone)]
struct MacEntry {
    mac: [u8; 6],
    session_id: u32,
    last_seen: std::time::Instant,
    is_local: bool,
}

impl EthernetPw {
    /// Create new Ethernet PW processor
    pub fn new(config: EthernetPwConfig, session: DataSessionConfig) -> Self {
        Self {
            config,
            session,
            control_word_seq: 1,
            mac_table: Vec::new(),
        }
    }

    /// Get current control word sequence
    pub fn next_control_word(&mut self) -> ControlWord {
        let cw = ControlWord::new(self.control_word_seq);
        self.control_word_seq = self.control_word_seq.wrapping_add(1);
        cw
    }

    /// Encapsulate Ethernet frame into L2TPv3 data message
    /// 
    /// Input: Raw Ethernet frame (Dst MAC(6) + Src MAC(6) + Type/Length(2) + Payload + optional FCS(4))
    /// Output: L2TPv3 DataMessage ready for transmission
    pub fn encapsulate(&mut self, tunnel_id: u32, frame: Bytes) -> CodecResult<DataMessage> {
        // Validate frame
        self.config.validate_frame(&frame)?;

        // Learn source MAC if enabled
        if self.config.mac_learning {
            self.learn_mac(&frame[6..12], self.session.local_session_id, true);
        }

        // Process VLAN tags per config
        let processed_frame = self.process_egress_vlan(frame)?;

        // Build payload: [Control Word (4)] + [Ethernet Frame]
        let mut payload = BytesMut::with_capacity(
            if self.config.sequencing { ControlWord::SIZE } else { 0 }
            + processed_frame.len()
        );

        if self.config.sequencing {
            let cw = self.next_control_word();
            cw.encode(&mut payload);
        }

        payload.put_slice(&processed_frame);

        // Create data message using session config
        let mut session = self.session;
        session.next_ns = self.control_word_seq; // Keep in sync
        
        Ok(session.create_message(tunnel_id, payload.freeze()))
    }

    /// Decapsulate L2TPv3 data message to Ethernet frame
    /// 
    /// Input: DataMessage from L2TPv3 data plane
    /// Output: Raw Ethernet frame ready for local interface
    pub fn decapsulate(&mut self, msg: DataMessage) -> CodecResult<Bytes> {
        let mut payload = msg.payload;

        // Parse control word if sequencing enabled
        if self.config.sequencing {
            if payload.len() < ControlWord::SIZE {
                return Err(CodecError::BufferTooSmall {
                    need: ControlWord::SIZE,
                    have: payload.len(),
                });
            }
            let cw = ControlWord::decode(&mut payload)?;
            
            // Validate sequence (basic check - real impl needs window)
            if cw.flags.contains(ControlWordFlags::SEQUENCE) {
                // Could verify sequence here
            }
        }

        let frame = payload;

        // Validate frame
        self.config.validate_frame(&frame)?;

        // Learn source MAC
        if self.config.mac_learning && frame.len() >= 12 {
            self.learn_mac(&frame[6..12], msg.header.session_id, false);
        }

        // Validate destination MAC if configured
        if let Some(local_mac) = self.config.local_mac {
            if frame.len() >= 6 && &frame[0..6] != local_mac {
                // Not for us - could be broadcast/multicast or misrouted
                // For now, accept broadcast/multicast
                let dst = &frame[0..6];
                let is_broadcast = dst.iter().all(|&b| b == 0xFF);
                let is_multicast = (dst[0] & 0x01) != 0;
                if !is_broadcast && !is_multicast {
                    // Drop frame not addressed to us
                    return Err(CodecError::InvalidAvp("MAC address mismatch".into()));
                }
            }
        }

        // Process VLAN tags per config
        let processed_frame = self.process_ingress_vlan(frame)?;

        Ok(processed_frame)
    }

    /// Process VLAN tags on egress (outgoing to PW)
    fn process_egress_vlan(&self, mut frame: Bytes) -> CodecResult<Bytes> {
        match self.config.vlan_handling {
            VlanHandling::PassThrough => Ok(frame),
            VlanHandling::StripSingle => self.strip_vlan(frame, 1),
            VlanHandling::StripDouble => self.strip_vlan(frame, 2),
            VlanHandling::Rewrite { vlan_id, priority, cfi } => self.rewrite_vlan(frame, vlan_id, priority, cfi),
        }
    }

    /// Process VLAN tags on ingress (incoming from PW)
    fn process_ingress_vlan(&self, mut frame: Bytes) -> CodecResult<Bytes> {
        // Ingress processing is typically the reverse or pass-through
        match self.config.mode {
            PwMode::Port => Ok(frame), // Port mode: no VLAN processing
            PwMode::Vlan => Ok(frame), // VLAN mode: preserve tags
            PwMode::VlanRewrite { outer_vlan, inner_vlan } => {
                // Could add/verify tags here
                Ok(frame)
            }
        }
    }

    /// Strip N VLAN tags from frame
    fn strip_vlan(&self, frame: Bytes, count: usize) -> CodecResult<Bytes> {
        if frame.len() < ETH_HEADER_SIZE + count * VLAN_TAG_SIZE {
            return Err(CodecError::InvalidAvp("Frame too small for VLAN strip".into()));
        }

        let ethertype_offset = 12;
        let mut ethertype = u16::from_be_bytes([frame[ethertype_offset], frame[ethertype_offset + 1]]);

        let mut tags_stripped = 0;
        let mut offset = ethertype_offset;

        for _ in 0..count {
            if ethertype == 0x8100 || ethertype == 0x88A8 { // C-VLAN or S-VLAN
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

        // Rebuild frame without VLAN tags
        let mut new_frame = BytesMut::with_capacity(frame.len() - tags_stripped * VLAN_TAG_SIZE);
        new_frame.put_slice(&frame[0..ethertype_offset]); // Dst + Src MAC
        new_frame.put_slice(&frame[offset..]); // Payload after VLAN tags
        
        Ok(new_frame.freeze())
    }

    /// Rewrite VLAN tag
    fn rewrite_vlan(&self, frame: Bytes, vlan_id: u16, priority: u8, cfi: bool) -> CodecResult<Bytes> {
        // Simplified: strip existing single tag and add new one
        let stripped = self.strip_vlan(frame, 1)?;
        
        if stripped.len() < ETH_HEADER_SIZE {
            return Err(CodecError::InvalidAvp("Frame too small after strip".into()));
        }

        // Insert new VLAN tag after source MAC
        let mut new_frame = BytesMut::with_capacity(stripped.len() + VLAN_TAG_SIZE);
        new_frame.put_slice(&stripped[0..12]); // Dst + Src MAC
        
        // Build VLAN tag: PCP(3) | CFI(1) | VLAN_ID(12)
        let tci = ((priority as u16 & 0x7) << 13) | ((cfi as u16 & 0x1) << 12) | (vlan_id & 0xFFF);
        new_frame.put_u16(0x8100); // TPID for C-VLAN
        new_frame.put_u16(tci);    // TCI
        
        new_frame.put_slice(&stripped[12..]); // Original ethertype + payload
        
        Ok(new_frame.freeze())
    }

    /// Learn MAC address
    fn learn_mac(&mut self, mac: &[u8], session_id: u32, is_local: bool) {
        if mac.len() != 6 { return; }
        
        let mac_array: [u8; 6] = mac.try_into().unwrap();
        
        // Check if already known
        if let Some(entry) = self.mac_table.iter_mut().find(|e| e.mac == mac_array) {
            entry.last_seen = std::time::Instant::now();
            entry.session_id = session_id;
            return;
        }

        // Add new entry
        if self.mac_table.len() >= self.config.max_mac_entries {
            // Remove oldest (simple FIFO - real impl uses LRU with aging)
            self.mac_table.remove(0);
        }

        self.mac_table.push(MacEntry {
            mac: mac_array,
            session_id,
            last_seen: std::time::Instant::now(),
            is_local,
        });
    }

    /// Get MAC table (for debugging)
    pub fn mac_table(&self) -> &[MacEntry] {
        &self.mac_table
    }

    /// Get session config
    pub fn session(&self) -> &DataSessionConfig {
        &self.session
    }

    /// Get mutable session config
    pub fn session_mut(&mut self) -> &mut DataSessionConfig {
        &mut self.session
    }
}

/// AVP helpers for Ethernet PW negotiation
pub mod avp_helpers {
    use super::*;
    use l2tpv3_codec::avp::{Avp, AvpValue, AvpType};

    /// Create Pseudowire Type AVP
    pub fn pw_type_avp(pw_type: u16) -> Avp {
        Avp::mandatory(AvpType::PseudowireType, AvpValue::U16(pw_type))
    }

    /// Create Pseudowire Control Word AVP
    pub fn pw_control_word_avp(sequencing: bool) -> Avp {
        let flags = if sequencing { 0x00000001 } else { 0x00000000 };
        Avp::mandatory(AvpType::PseudowireControlWord, AvpValue::U32(flags))
    }

    /// Create Pseudowire Capability List AVP (simplified)
    pub fn pw_capability_list_avp() -> Avp {
        // Bitmask of supported PW types
        // For now just indicate Ethernet support
        Avp::mandatory(AvpType::PseudowireCapabilityList, AvpValue::U32(1 << 5)) // Bit 5 = Ethernet
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn test_control_word() {
        let mut cw = ControlWord::new(100);
        assert_eq!(cw.sequence, 100);
        assert!(cw.flags.contains(ControlWordFlags::SEQUENCE));
        
        cw.next();
        assert_eq!(cw.sequence, 101);
    }

    #[test]
    fn test_ethernet_pw_port_mode() {
        let config = EthernetPwConfig::port_mode_jumbo();
        let session = DataSessionConfig::new(0x1111, 0x2222).with_sequencing();
        let mut pw = EthernetPw::new(config, session);

        // Create test Ethernet frame (Dst MAC + Src MAC + EtherType + Payload)
        let mut frame = BytesMut::new();
        frame.put_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Broadcast
        frame.put_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Src MAC
        frame.put_u16(0x0800); // IPv4
        frame.put_slice(&[0x45, 0x00, 0x00, 0x14]); // Minimal IPv4 header
        
        let msg = pw.encapsulate(0x3333, frame.freeze()).unwrap();
        
        assert!(msg.header.has_sequence());
        assert_eq!(msg.header.session_id, 0x2222);
        
        // Decapsulate
        let decap = pw.decapsulate(msg).unwrap();
        assert_eq!(decap.len(), 14 + 4); // Ethernet + minimal IP
    }

    #[test]
    fn test_vlan_strip() {
        let config = EthernetPwConfig {
            vlan_handling: VlanHandling::StripSingle,
            ..Default::default()
        };
        let session = DataSessionConfig::new(0x1111, 0x2222);
        let pw = EthernetPw::new(config, session);

        // Frame with single VLAN tag
        let mut frame = BytesMut::new();
        frame.put_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        frame.put_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.put_u16(0x8100); // VLAN TPID
        frame.put_u16(0x1000); // VLAN TCI (VID=0, priority=0)
        frame.put_u16(0x0800); // EtherType
        frame.put_slice(&[0x45, 0x00, 0x00, 0x14]);

        let stripped = pw.process_egress_vlan(frame.freeze()).unwrap();
        assert_eq!(stripped.len(), 14 + 4); // No VLAN tag
        assert_eq!(&stripped[12..14], &[0x08, 0x00]); // EtherType at correct offset
    }
}