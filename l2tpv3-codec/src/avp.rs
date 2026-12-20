//! AVP (Attribute Value Pair) encoding for L2TPv3 control messages.
//! RFC 3931 §5.1 (format), §5.4 (AVP summary), §10.4 (header bits).
//!
//! Wire format (RFC 3931 §5.1):
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |M|H| rsvd  |      Length       |           Vendor ID           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |         Attribute Type        |        Attribute Value ...
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! The first 16 bits hold the M and H flags, 4 reserved bits, and a 10-bit
//! length field. The length counts the whole AVP: minimum 6 (header only,
//! no value), maximum 1023. Vendor ID is 16 bits; 0 means IETF-defined.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{
    error::{CodecError, CodecResult},
    read_u16, read_u32, write_u16,
};

bitflags::bitflags! {
    /// AVP header bits (RFC 3931 §5.1, §10.4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AvpFlags: u16 {
        /// Mandatory bit: if set and the AVP is unrecognized, the
        /// connection/session MUST be torn down (RFC 3931 §5.2).
        const MANDATORY = 0x8000;
        /// Hidden bit: attribute value is hidden (RFC 3931 §5.3).
        const HIDDEN = 0x4000;
    }
}

/// Mask for the 10-bit length field in the first AVP word.
pub const AVP_LENGTH_MASK: u16 = 0x03FF;
/// Minimum AVP length (6 = flags/length + vendor ID + attribute type).
pub const AVP_MIN_LENGTH: usize = 6;
/// AVP header size: flags/length(2) + vendor ID(2) + attribute type(2).
pub const AVP_HEADER_SIZE: usize = 6;

/// Standard L2TPv3 AVP types (RFC 3931 §5.4, IANA L2TPv3 AVP Types registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AvpType {
    /// Message Type (mandatory first AVP of every control message).
    MessageType = 0,
    /// Result Code (StopCCN, CDN).
    ResultCode = 1,
    /// Control Connection Tie Breaker / Session Tie Breaker.
    TieBreaker = 5,
    /// Host Name (SCCRQ, SCCRP).
    HostName = 7,
    /// Vendor Name (SCCRQ, SCCRP).
    VendorName = 8,
    /// Receive Window Size (SCCRQ, SCCRP).
    ReceiveWindowSize = 10,
    /// Serial Number (ICRQ, OCRQ).
    SerialNumber = 15,
    /// Physical Channel ID (ICRQ, ICRP, OCRP).
    PhysicalChannelId = 25,
    /// Circuit Errors (WEN).
    CircuitErrors = 34,
    /// Random Vector (all messages; used for AVP hiding).
    RandomVector = 36,
    /// Message Digest (control message authentication).
    MessageDigest = 59,
    /// Router ID (SCCRQ, SCCRP).
    RouterId = 60,
    /// Assigned Control Connection ID (SCCRQ, SCCRP, StopCCN).
    AssignedControlConnectionId = 61,
    /// Pseudowire Capabilities List (SCCRQ, SCCRP).
    PseudowireCapabilitiesList = 62,
    /// Local Session ID (ICRQ, ICRP, ICCN, CDN, WEN, SLI, ...).
    LocalSessionId = 63,
    /// Remote Session ID (ICRQ, ICRP, ICCN, CDN, WEN, SLI, ...).
    RemoteSessionId = 64,
    /// Assigned Cookie (ICRQ, ICRP, OCRQ, OCRP).
    AssignedCookie = 65,
    /// Remote End ID (ICRQ, OCRQ).
    RemoteEndId = 66,
    /// Pseudowire Type (ICRQ, OCRQ).
    PseudowireType = 68,
    /// L2-Specific Sublayer (ICRQ, ICRP, ICCN, ...).
    L2SpecificSublayer = 69,
    /// Data Sequencing (ICRQ, ICRP, ICCN, ...).
    DataSequencing = 70,
    /// Circuit Status (ICRQ, ICRP, ICCN, SLI, ...).
    CircuitStatus = 71,
    /// Preferred Language (SCCRQ, SCCRP).
    PreferredLanguage = 72,
    /// Control Message Authentication Nonce (SCCRQ, SCCRP).
    ControlMessageAuthenticationNonce = 73,
    /// Tx Connect Speed (ICRQ, ICRP, ICCN, ...).
    TxConnectSpeed = 74,
    /// Rx Connect Speed (ICRQ, ICRP, ICCN, ...).
    RxConnectSpeed = 75,
}

impl AvpType {
    /// Look up a known AVP type from its raw wire value.
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::MessageType),
            1 => Some(Self::ResultCode),
            5 => Some(Self::TieBreaker),
            7 => Some(Self::HostName),
            8 => Some(Self::VendorName),
            10 => Some(Self::ReceiveWindowSize),
            15 => Some(Self::SerialNumber),
            25 => Some(Self::PhysicalChannelId),
            34 => Some(Self::CircuitErrors),
            36 => Some(Self::RandomVector),
            59 => Some(Self::MessageDigest),
            60 => Some(Self::RouterId),
            61 => Some(Self::AssignedControlConnectionId),
            62 => Some(Self::PseudowireCapabilitiesList),
            63 => Some(Self::LocalSessionId),
            64 => Some(Self::RemoteSessionId),
            65 => Some(Self::AssignedCookie),
            66 => Some(Self::RemoteEndId),
            68 => Some(Self::PseudowireType),
            69 => Some(Self::L2SpecificSublayer),
            70 => Some(Self::DataSequencing),
            71 => Some(Self::CircuitStatus),
            72 => Some(Self::PreferredLanguage),
            73 => Some(Self::ControlMessageAuthenticationNonce),
            74 => Some(Self::TxConnectSpeed),
            75 => Some(Self::RxConnectSpeed),
            _ => None,
        }
    }

    /// Raw wire value of this AVP type.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// AVP value — the payload of an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvpValue {
    /// 8-bit unsigned integer.
    U8(u8),
    /// 16-bit unsigned integer.
    U16(u16),
    /// 32-bit unsigned integer.
    U32(u32),
    /// 64-bit unsigned integer.
    U64(u64),
    /// UTF-8 string.
    String(String),
    /// Raw bytes (opaque / binary values such as capability lists).
    Bytes(Bytes),
    /// IPv4 address.
    Ipv4(Ipv4Addr),
    /// IPv6 address.
    Ipv6(Ipv6Addr),
    /// Result Code value (RFC 3931 §5.4.2):
    /// `[result code (2)][error code (2, optional)][error message (optional)]`.
    ResultCode {
        /// Result code.
        code: u16,
        /// Optional error code.
        error_code: Option<u16>,
        /// Optional human-readable error message.
        message: Option<String>,
    },
}

impl AvpValue {
    /// Wire length of this value in bytes.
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
            AvpValue::ResultCode {
                error_code,
                message,
                ..
            } => {
                2 + error_code.map(|_| 2).unwrap_or(0)
                    + message.as_ref().map(|m| m.len()).unwrap_or(0)
            }
        }
    }

    /// Encode to a buffer.
    pub fn encode(&self, buf: &mut BytesMut) {
        match self {
            AvpValue::U8(v) => buf.put_u8(*v),
            AvpValue::U16(v) => write_u16(buf, *v),
            AvpValue::U32(v) => buf.put_u32(*v),
            AvpValue::U64(v) => buf.put_u64(*v),
            AvpValue::String(s) => buf.put_slice(s.as_bytes()),
            AvpValue::Bytes(b) => buf.put_slice(b),
            AvpValue::Ipv4(a) => buf.put_slice(&a.octets()),
            AvpValue::Ipv6(a) => buf.put_slice(&a.octets()),
            AvpValue::ResultCode {
                code,
                error_code,
                message,
            } => {
                write_u16(buf, *code);
                if let Some(ec) = error_code {
                    write_u16(buf, *ec);
                }
                if let Some(m) = message {
                    buf.put_slice(m.as_bytes());
                }
            }
        }
    }

    /// Decode a value of `len` bytes for the given raw attribute type.
    ///
    /// String-typed and binary-typed AVPs are decoded according to their
    /// type; numeric AVPs are decoded based on the value length.
    pub fn decode(attr_type: u16, buf: &mut Bytes, len: usize) -> CodecResult<Self> {
        if buf.remaining() < len {
            return Err(CodecError::BufferTooSmall {
                need: len,
                have: buf.remaining(),
            });
        }
        let mut value_buf = buf.split_to(len);
        Ok(match AvpType::from_u16(attr_type) {
            Some(AvpType::HostName)
            | Some(AvpType::VendorName)
            | Some(AvpType::RouterId)
            | Some(AvpType::PreferredLanguage)
            | Some(AvpType::RemoteEndId) => AvpValue::String(String::from_utf8(
                value_buf.to_vec(),
            )?),
            Some(AvpType::RandomVector)
            | Some(AvpType::MessageDigest)
            | Some(AvpType::ControlMessageAuthenticationNonce) => {
                AvpValue::Bytes(value_buf.copy_to_bytes(len))
            }
            Some(AvpType::ResultCode) => {
                // [result(2)][error code(2)?][error message?]
                let code = read_u16(&mut value_buf)?;
                let error_code = if value_buf.remaining() >= 2 {
                    Some(read_u16(&mut value_buf)?)
                } else {
                    None
                };
                let message = if value_buf.has_remaining() {
                    Some(String::from_utf8(value_buf.to_vec())?)
                } else {
                    None
                };
                AvpValue::ResultCode {
                    code,
                    error_code,
                    message,
                }
            }
            _ => match len {
                1 => AvpValue::U8(value_buf.get_u8()),
                2 => AvpValue::U16(read_u16(&mut value_buf)?),
                4 => AvpValue::U32(read_u32(&mut value_buf)?),
                8 => AvpValue::U64(value_buf.get_u64()),
                _ => AvpValue::Bytes(value_buf.copy_to_bytes(len)),
            },
        })
    }
}

/// A complete AVP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avp {
    /// AVP flags (M, H bits).
    pub flags: AvpFlags,
    /// Vendor ID (0 = IETF-defined AVP).
    pub vendor_id: u16,
    /// Raw attribute type on the wire (may be an unregistered type).
    pub attr_type: u16,
    /// Attribute value.
    pub value: AvpValue,
}

impl Avp {
    /// Create a new AVP with the given raw attribute type.
    pub fn new(attr_type: u16, value: AvpValue, mandatory: bool) -> Self {
        let mut flags = AvpFlags::empty();
        if mandatory {
            flags |= AvpFlags::MANDATORY;
        }
        Self {
            flags,
            vendor_id: 0,
            attr_type,
            value,
        }
    }

    /// Create a new mandatory IETF AVP.
    pub fn mandatory(avp_type: AvpType, value: AvpValue) -> Self {
        Self::new(avp_type.as_u16(), value, true)
    }

    /// Create a new optional IETF AVP.
    pub fn optional(avp_type: AvpType, value: AvpValue) -> Self {
        Self::new(avp_type.as_u16(), value, false)
    }

    /// Create a vendor-specific AVP (vendor ID != 0 marks it as such).
    pub fn vendor(vendor_id: u16, attr_type: u16, value: AvpValue, mandatory: bool) -> Self {
        let mut avp = Self::new(attr_type, value, mandatory);
        avp.vendor_id = vendor_id;
        avp
    }

    /// Known AVP type for this AVP, if registered (IETF AVPs only).
    pub fn avp_type(&self) -> Option<AvpType> {
        if self.vendor_id != 0 {
            None
        } else {
            AvpType::from_u16(self.attr_type)
        }
    }

    /// Whether this is an unrecognized IETF AVP with the M bit set
    /// (RFC 3931 §5.2: the recipient MUST tear down the connection/session).
    pub fn is_unrecognized_mandatory(&self) -> bool {
        self.vendor_id == 0
            && self.flags.contains(AvpFlags::MANDATORY)
            && AvpType::from_u16(self.attr_type).is_none()
    }

    /// Total wire length including the AVP header.
    pub fn wire_len(&self) -> usize {
        AVP_HEADER_SIZE + self.value.wire_len()
    }

    /// Encode the AVP to a buffer.
    ///
    /// # Panics
    /// Panics if the encoded AVP would exceed the 10-bit length field
    /// (1023 octets).
    pub fn encode(&self, buf: &mut BytesMut) {
        let total_len = self.wire_len();
        assert!(
            total_len <= AVP_LENGTH_MASK as usize,
            "AVP too large: {} octets (max {})",
            total_len,
            AVP_LENGTH_MASK
        );
        let word = self.flags.bits() | ((total_len as u16) & AVP_LENGTH_MASK);
        write_u16(buf, word);
        write_u16(buf, self.vendor_id);
        write_u16(buf, self.attr_type);
        self.value.encode(buf);
    }

    /// Decode an AVP from a buffer.
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        if buf.remaining() < AVP_HEADER_SIZE {
            return Err(CodecError::BufferTooSmall {
                need: AVP_HEADER_SIZE,
                have: buf.remaining(),
            });
        }
        let word = read_u16(buf)?;
        let flags = AvpFlags::from_bits_truncate(
            word & (AvpFlags::MANDATORY.bits() | AvpFlags::HIDDEN.bits()),
        );
        let total_len = (word & AVP_LENGTH_MASK) as usize;
        if total_len < AVP_MIN_LENGTH {
            return Err(CodecError::AvpLengthMismatch {
                expected: AVP_MIN_LENGTH,
                actual: total_len,
            });
        }
        let vendor_id = read_u16(buf)?;
        let attr_type = read_u16(buf)?;
        let value_len = total_len - AVP_HEADER_SIZE;
        let value = AvpValue::decode(attr_type, buf, value_len)?;
        Ok(Self {
            flags,
            vendor_id,
            attr_type,
            value,
        })
    }
}

/// Ordered collection of AVPs making up a control message body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvpList {
    avps: Vec<Avp>,
}

impl AvpList {
    /// Create an empty AVP list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an AVP.
    pub fn push(&mut self, avp: Avp) {
        self.avps.push(avp);
    }

    /// Add a mandatory AVP.
    pub fn push_mandatory(&mut self, avp_type: AvpType, value: AvpValue) {
        self.push(Avp::mandatory(avp_type, value));
    }

    /// Add an optional AVP.
    pub fn push_optional(&mut self, avp_type: AvpType, value: AvpValue) {
        self.push(Avp::optional(avp_type, value));
    }

    /// Get the first IETF AVP of the given type.
    pub fn get(&self, avp_type: AvpType) -> Option<&Avp> {
        self.avps
            .iter()
            .find(|a| a.vendor_id == 0 && a.attr_type == avp_type.as_u16())
    }

    /// Get the first mutable IETF AVP of the given type.
    pub fn get_mut(&mut self, avp_type: AvpType) -> Option<&mut Avp> {
        self.avps
            .iter_mut()
            .find(|a| a.vendor_id == 0 && a.attr_type == avp_type.as_u16())
    }

    /// Get all IETF AVPs of the given type.
    pub fn get_all(&self, avp_type: AvpType) -> Vec<&Avp> {
        self.avps
            .iter()
            .filter(|a| a.vendor_id == 0 && a.attr_type == avp_type.as_u16())
            .collect()
    }

    /// Remove the first IETF AVP of the given type.
    pub fn remove(&mut self, avp_type: AvpType) -> Option<Avp> {
        if let Some(pos) = self
            .avps
            .iter()
            .position(|a| a.vendor_id == 0 && a.attr_type == avp_type.as_u16())
        {
            Some(self.avps.remove(pos))
        } else {
            None
        }
    }

    /// Whether any AVP is an unrecognized mandatory IETF AVP (RFC 3931 §5.2).
    pub fn has_unrecognized_mandatory(&self) -> bool {
        self.avps.iter().any(Avp::is_unrecognized_mandatory)
    }

    /// Total wire length.
    pub fn wire_len(&self) -> usize {
        self.avps.iter().map(Avp::wire_len).sum()
    }

    /// Encode all AVPs.
    pub fn encode(&self, buf: &mut BytesMut) {
        for avp in &self.avps {
            avp.encode(buf);
        }
    }

    /// Decode AVPs until the buffer is exhausted.
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        let mut list = Self::new();
        while buf.has_remaining() {
            list.avps.push(Avp::decode(buf)?);
        }
        Ok(list)
    }

    /// Iterate over AVPs.
    pub fn iter(&self) -> std::slice::Iter<'_, Avp> {
        self.avps.iter()
    }

    /// Number of AVPs.
    pub fn len(&self) -> usize {
        self.avps.len()
    }

    /// Whether the list is empty.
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
        let avp = Avp::mandatory(
            AvpType::AssignedControlConnectionId,
            AvpValue::U32(0x1234),
        );
        let mut buf = BytesMut::new();
        avp.encode(&mut buf);
        assert_eq!(buf.len(), 10); // 6 header + 4 value
        let mut bytes = buf.freeze();
        let decoded = Avp::decode(&mut bytes).unwrap();
        assert_eq!(decoded.attr_type, AvpType::AssignedControlConnectionId.as_u16());
        assert!(decoded.flags.contains(AvpFlags::MANDATORY));
        assert_eq!(decoded.value, AvpValue::U32(0x1234));
    }

    #[test]
    fn test_avp_list_roundtrip() {
        let mut list = AvpList::new();
        list.push_mandatory(AvpType::MessageType, AvpValue::U16(1));
        list.push_mandatory(AvpType::HostName, AvpValue::String("test-host".into()));
        list.push_optional(AvpType::TieBreaker, AvpValue::U64(0xDEADBEEFCAFEBABE));
        list.push_mandatory(
            AvpType::ResultCode,
            AvpValue::ResultCode {
                code: 1,
                error_code: Some(8),
                message: Some("oops".into()),
            },
        );

        let mut buf = BytesMut::new();
        list.encode(&mut buf);
        let mut bytes = buf.freeze();
        let decoded = AvpList::decode(&mut bytes).unwrap();

        assert_eq!(decoded.len(), 4);
        assert_eq!(
            decoded.get(AvpType::MessageType).unwrap().value,
            AvpValue::U16(1)
        );
        assert_eq!(
            decoded.get(AvpType::HostName).unwrap().value,
            AvpValue::String("test-host".into())
        );
        assert_eq!(
            decoded.get(AvpType::TieBreaker).unwrap().value,
            AvpValue::U64(0xDEADBEEFCAFEBABE)
        );
        assert_eq!(
            decoded.get(AvpType::ResultCode).unwrap().value,
            AvpValue::ResultCode {
                code: 1,
                error_code: Some(8),
                message: Some("oops".into()),
            }
        );
        assert!(!decoded.has_unrecognized_mandatory());
    }

    #[test]
    fn test_unrecognized_mandatory() {
        let avp = Avp::new(999, AvpValue::U32(1), true);
        assert!(avp.is_unrecognized_mandatory());
        let mut list = AvpList::new();
        list.push(avp);
        assert!(list.has_unrecognized_mandatory());

        let optional = Avp::new(999, AvpValue::U32(1), false);
        assert!(!optional.is_unrecognized_mandatory());
    }

    #[test]
    fn test_avp_length_field_encoding() {
        // Length = 6 + value length, encoded in the low 10 bits.
        let avp = Avp::mandatory(AvpType::HostName, AvpValue::String("abc".into()));
        let mut buf = BytesMut::new();
        avp.encode(&mut buf);
        let word = u16::from_be_bytes([buf[0], buf[1]]);
        assert_eq!(word & AVP_LENGTH_MASK, 9); // 6 + 3
        assert_eq!(word & AvpFlags::MANDATORY.bits(), AvpFlags::MANDATORY.bits());
    }

    #[test]
    fn test_avp_too_small_length() {
        // Craft an AVP with length < 6 -> must be rejected.
        let mut buf = BytesMut::new();
        buf.put_u16(3); // length = 3
        buf.put_u16(0); // vendor id
        buf.put_u16(0); // attr type
        let mut bytes = buf.freeze();
        let err = Avp::decode(&mut bytes).unwrap_err();
        assert!(matches!(err, CodecError::AvpLengthMismatch { .. }));
    }
}