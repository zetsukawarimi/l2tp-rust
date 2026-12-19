//! AVP (Attribute Value Pair) encoding for L2TPv3 Control Messages
//! RFC 3931 Section 5.3 / RFC 2661 Section 5.3

use bytes::{Buf, BufMut, Bytes, BytesMut};
use crate::{CodecError, CodecResult, read_u16, read_u32, write_u16, write_u32};

/// AVP Flags (RFC 3931 Section 5.3)
bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AvpFlags: u16 {
        /// Mandatory (M bit) - must be understood by receiver
        const MANDATORY = 0x8000;
        /// Hidden (H bit) - value hidden (not used in L2TPv3)
        const HIDDEN = 0x4000;
        /// Length field present (L bit) - always set in L2TPv3
        const LENGTH = 0x2000;
        /// Vendor-specific (V bit)
        const VENDOR = 0x1000;
        /// Attribute type mask (bits 11-0)
        const TYPE_MASK = 0x0FFF;
    }
}

/// Standard L2TPv3 AVP Types (RFC 3931 Section 5.4, RFC 2661 Section 5.4)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AvpType {
    // SCCRQ/SCCRP/SCCCN
    MessageType = 0,
    ProtocolVersion = 1,
    HostName = 2,
    FramingCapabilities = 3,
    BearerCapabilities = 4,
    TieBreaker = 5,
    FirmwareRevision = 6,
    Challenge = 7,
    ChallengeResponse = 8,
    AssignedTunnelId = 9,
    ReceiveWindowSize = 10,
    ChallengeHash = 11,
    // ICRQ/ICRP/ICCN
    AssignedSessionId = 14,
    CallSerialNumber = 15,
    MinimumBps = 16,
    MaximumBps = 17,
    BearerType = 18,
    FramingType = 19,
    CallingNumber = 21,
    CalledNumber = 22,
    SubAddress = 23,
    TxConnectSpeed = 24,
    PhysicalChannelId = 25,
    // CDN
    ResultCode = 26,
    ErrorCode = 27,
    CauseCode = 28,
    // SLI / WEN
    RxConnectSpeed = 29,
    SequencingRequired = 30,
    // Pseudowire (RFC 4448 / RFC 3931)
    PseudowireType = 31,
    PseudowireControlWord = 32,
    PseudowireCapabilityList = 33,
    // Vendor specific (high bit set in actual encoding via VENDOR flag)
    VendorSpecific = 0xFFFF,
}

impl AvpType {
    /// Create from raw type value (vendor bit handled separately)
    pub fn from_raw(raw: u16) -> Self {
        match raw & AvpFlags::TYPE_MASK.bits() {
            0 => Self::MessageType,
            1 => Self::ProtocolVersion,
            2 => Self::HostName,
            3 => Self::FramingCapabilities,
            4 => Self::BearerCapabilities,
            5 => Self::TieBreaker,
            6 => Self::FirmwareRevision,
            7 => Self::Challenge,
            8 => Self::ChallengeResponse,
            9 => Self::AssignedTunnelId,
            10 => Self::ReceiveWindowSize,
            11 => Self::ChallengeHash,
            14 => Self::AssignedSessionId,
            15 => Self::CallSerialNumber,
            16 => Self::MinimumBps,
            17 => Self::MaximumBps,
            18 => Self::BearerType,
            19 => Self::FramingType,
            21 => Self::CallingNumber,
            22 => Self::CalledNumber,
            23 => Self::SubAddress,
            24 => Self::TxConnectSpeed,
            25 => Self::PhysicalChannelId,
            26 => Self::ResultCode,
            27 => Self::ErrorCode,
            28 => Self::CauseCode,
            29 => Self::RxConnectSpeed,
            30 => Self::SequencingRequired,
            31 => Self::PseudowireType,
            32 => Self::PseudowireControlWord,
            33 => Self::PseudowireCapabilityList,
            _ => Self::VendorSpecific,
        }
    }

    /// Get the wire type value (without vendor bit)
    pub fn wire_type(&self) -> u16 {
        *self as u16 & AvpFlags::TYPE_MASK.bits()
    }
}

/// AVP Value - represents the value payload of an AVP
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvpValue {
    /// 8-bit unsigned integer
    U8(u8),
    /// 16-bit unsigned integer
    U16(u16),
    /// 32-bit unsigned integer
    U32(u32),
    /// 64-bit unsigned integer
    U64(u64),
    /// UTF-8 String
    String(String),
    /// Raw bytes (for opaque/vendor-specific)
    Bytes(Bytes),
    /// IP Address (IPv4)
    Ipv4(std::net::Ipv4Addr),
    /// IP Address (IPv6)
    Ipv6(std::net::Ipv6Addr),
}

impl AvpValue {
    /// Get the wire length of this value
    pub fn wire_len(&self) -> usize {
        match self {
            AvpValue::U8(_) => 1,
            AvpValue::U16(_) => 2,
            AvpValue::U32(_) => 4,
            AvpValue::U64(_) => 8,
            AvpValue::String(s) => s.len(),
            AvpValue::Bytes(b) => b.len(),
            AvpValue::Ipv4(_) => 4,
            AvpValue::Ipv6(_) => 16,
        }
    }

    /// Encode to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        match self {
            AvpValue::U8(v) => buf.put_u8(*v),
            AvpValue::U16(v) => write_u16(buf, *v),
            AvpValue::U32(v) => write_u32(buf, *v),
            AvpValue::U64(v) => buf.put_u64(*v),
            AvpValue::String(s) => buf.put_slice(s.as_bytes()),
            AvpValue::Bytes(b) => buf.put_slice(b),
            AvpValue::Ipv4(addr) => buf.put_slice(&addr.octets()),
            AvpValue::Ipv6(addr) => buf.put_slice(&addr.octets()),
        }
    }

    /// Decode from buffer given length
    pub fn decode(avp_type: AvpType, buf: &mut Bytes, len: usize) -> CodecResult<Self> {
        if buf.remaining() < len {
            return Err(CodecError::BufferTooSmall { need: len, have: buf.remaining() });
        }

        let mut value_buf = buf.split_to(len);
        Ok(match avp_type {
            AvpType::ProtocolVersion | AvpType::FramingCapabilities |
            AvpType::BearerCapabilities | AvpType::FirmwareRevision |
            AvpType::ReceiveWindowSize | AvpType::AssignedTunnelId |
            AvpType::AssignedSessionId | AvpType::CallSerialNumber |
            AvpType::BearerType | AvpType::FramingType |
            AvpType::TxConnectSpeed | AvpType::PhysicalChannelId |
            AvpType::RxConnectSpeed | AvpType::PseudowireType |
            AvpType::PseudowireControlWord => {
                // Most numeric AVPs are 32-bit
                if len == 4 { AvpValue::U32(read_u32(&mut value_buf)?) }
                else if len == 2 { AvpValue::U16(read_u16(&mut value_buf)?) }
                else if len == 1 { AvpValue::U8(value_buf.get_u8()) }
                else if len == 8 { AvpValue::U64(value_buf.get_u64()) }
                else { AvpValue::Bytes(value_buf.copy_to_bytes(len)) }
            }
            AvpType::HostName | AvpType::CallingNumber | AvpType::CalledNumber |
            AvpType::SubAddress | AvpType::Challenge | AvpType::ChallengeResponse |
            AvpType::ChallengeHash | AvpType::TieBreaker => {
                AvpValue::String(String::from_utf8(value_buf.to_vec())?)
            }
            _ => AvpValue::Bytes(value_buf.copy_to_bytes(len)),
        })
    }
}

/// A complete AVP (Attribute Value Pair)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avp {
    /// AVP flags (M, H, L, V bits)
    pub flags: AvpFlags,
    /// AVP type
    pub avp_type: AvpType,
    /// Vendor ID (if V bit set)
    pub vendor_id: Option<u32>,
    /// AVP value
    pub value: AvpValue,
}

impl Avp {
    /// Create a new mandatory AVP
    pub fn mandatory(avp_type: AvpType, value: AvpValue) -> Self {
        Self {
            flags: AvpFlags::MANDATORY | AvpFlags::LENGTH,
            avp_type,
            vendor_id: None,
            value,
        }
    }

    /// Create a new optional AVP
    pub fn optional(avp_type: AvpType, value: AvpValue) -> Self {
        Self {
            flags: AvpFlags::LENGTH,
            avp_type,
            vendor_id: None,
            value,
        }
    }

    /// Create a vendor-specific AVP
    pub fn vendor(vendor_id: u32, avp_type: u16, value: AvpValue) -> Self {
        Self {
            flags: AvpFlags::MANDATORY | AvpFlags::LENGTH | AvpFlags::VENDOR,
            avp_type: AvpType::from_raw(avp_type),
            vendor_id: Some(vendor_id),
            value,
        }
    }

    /// Total wire length including AVP header
    pub fn wire_len(&self) -> usize {
        // Header: flags(2) + type(2) + [vendor_id(4)] + length(2) + value
        let header = 6 + self.vendor_id.map(|_| 4).unwrap_or(0);
        header + self.value.wire_len()
    }

    /// Encode AVP to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut flags = self.flags.bits() | self.avp_type.wire_type();
        if self.vendor_id.is_some() {
            flags |= AvpFlags::VENDOR.bits();
        }
        write_u16(buf, flags);

        // Vendor ID if present
        if let Some(vid) = self.vendor_id {
            write_u32(buf, vid);
        }

        // Length field (always present in L2TPv3)
        let value_len = self.value.wire_len();
        let total_len = value_len + 2 + self.vendor_id.map(|_| 4).unwrap_or(0);
        write_u16(buf, total_len as u16);

        // Value
        self.value.encode(buf);
    }

    /// Decode AVP from buffer
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        if buf.remaining() < 6 {
            return Err(CodecError::BufferTooSmall { need: 6, have: buf.remaining() });
        }

        let flags_bits = read_u16(buf)?;
        let flags = AvpFlags::from_bits_truncate(flags_bits);
        let avp_type = AvpType::from_raw(flags_bits & AvpFlags::TYPE_MASK.bits());

        let vendor_id = if flags.contains(AvpFlags::VENDOR) {
            if buf.remaining() < 4 {
                return Err(CodecError::BufferTooSmall { need: 4, have: buf.remaining() });
            }
            Some(read_u32(buf)?)
        } else {
            None
        };

        let total_len = read_u16(buf)? as usize;
        let header_len = 6 + vendor_id.map(|_| 4).unwrap_or(0);
        
        if total_len < header_len {
            return Err(CodecError::AvpLengthMismatch { 
                expected: header_len, 
                actual: total_len 
            });
        }

        let value_len = total_len - header_len;
        let value = AvpValue::decode(avp_type, buf, value_len)?;

        Ok(Self { flags, avp_type, vendor_id, value })
    }
}

/// AVP List - ordered collection of AVPs for a control message
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvpList {
    avps: Vec<Avp>,
}

impl AvpList {
    /// Create empty AVP list
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an AVP
    pub fn push(&mut self, avp: Avp) {
        self.avps.push(avp);
    }

    /// Add mandatory AVP
    pub fn push_mandatory(&mut self, avp_type: AvpType, value: AvpValue) {
        self.push(Avp::mandatory(avp_type, value));
    }

    /// Add optional AVP
    pub fn push_optional(&mut self, avp_type: AvpType, value: AvpValue) {
        self.push(Avp::optional(avp_type, value));
    }

    /// Get first AVP of given type
    pub fn get(&self, avp_type: AvpType) -> Option<&Avp> {
        self.avps.iter().find(|a| a.avp_type == avp_type)
    }

    /// Get mutable first AVP of given type
    pub fn get_mut(&mut self, avp_type: AvpType) -> Option<&mut Avp> {
        self.avps.iter_mut().find(|a| a.avp_type == avp_type)
    }

    /// Get all AVPs of given type
    pub fn get_all(&self, avp_type: AvpType) -> Vec<&Avp> {
        self.avps.iter().filter(|a| a.avp_type == avp_type).collect()
    }

    /// Remove first AVP of given type
    pub fn remove(&mut self, avp_type: AvpType) -> Option<Avp> {
        if let Some(pos) = self.avps.iter().position(|a| a.avp_type == avp_type) {
            Some(self.avps.remove(pos))
        } else {
            None
        }
    }

    /// Total wire length
    pub fn wire_len(&self) -> usize {
        self.avps.iter().map(|a| a.wire_len()).sum()
    }

    /// Encode all AVPs
    pub fn encode(&self, buf: &mut BytesMut) {
        for avp in &self.avps {
            avp.encode(buf);
        }
    }

    /// Decode AVPs from buffer until empty or error
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        let mut list = Self::new();
        while buf.has_remaining() {
            list.avps.push(Avp::decode(buf)?);
        }
        Ok(list)
    }

    /// Iterate over AVPs
    pub fn iter(&self) -> std::slice::Iter<'_, Avp> {
        self.avps.iter()
    }

    /// Number of AVPs
    pub fn len(&self) -> usize {
        self.avps.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.avps.is_empty()
    }
}

impl IntoIterator for AvpList {
    type Item = Avp;
    type IntoIter = std::vec::IntoIter<Avp>;
    fn into_iter(self) -> Self::IntoIter {
        self.avps.into_iter()
    }
}

impl<'a> IntoIterator for &'a AvpList {
    type Item = &'a Avp;
    type IntoIter = std::slice::Iter<'a, Avp>;
    fn into_iter(self) -> Self::IntoIter {
        self.avps.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_avp_encode_decode_u32() {
        let avp = Avp::mandatory(AvpType::ProtocolVersion, AvpValue::U32(0x00030000));
        let mut buf = BytesMut::new();
        avp.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = Avp::decode(&mut bytes).unwrap();
        assert_eq!(decoded.avp_type, AvpType::ProtocolVersion);
        assert!(decoded.flags.contains(AvpFlags::MANDATORY));
        assert!(decoded.flags.contains(AvpFlags::LENGTH));
    }

    #[test]
    fn test_avp_list() {
        let mut list = AvpList::new();
        list.push_mandatory(AvpType::MessageType, AvpValue::U16(1)); // SCCRQ
        list.push_mandatory(AvpType::ProtocolVersion, AvpValue::U32(0x00030000));
        list.push_optional(AvpType::HostName, AvpValue::String("test-host".into()));
        
        let mut buf = BytesMut::new();
        list.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = AvpList::decode(&mut bytes).unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded.get(AvpType::MessageType).unwrap().value, AvpValue::U16(1));
    }

    #[test]
    fn test_vendor_avp() {
        let avp = Avp::vendor(0x00000DE9, 42, AvpValue::U32(12345));
        assert!(avp.flags.contains(AvpFlags::VENDOR));
        assert_eq!(avp.vendor_id, Some(0x00000DE9));
    }
}