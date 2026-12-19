//! L2TPv3 Control Plane Messages (RFC 3931 Section 5)
//! SCCRQ, SCCRP, SCCCN, StopCCN, Hello, ICRQ, ICRP, ICCN, CDN, WEN, SLI

use bytes::{Buf, BufMut, Bytes, BytesMut};
use crate::{
    avp::{Avp, AvpFlags, AvpList, AvpType, AvpValue},
    error::{CodecError, CodecResult},
    read_u16, read_u32, write_u16, write_u32,
    control_flags, CONTROL_HEADER_FIXED_SIZE, L2TP_VERSION, HeaderFlags,
};

/// L2TPv3 Control Header (RFC 3931 Section 4.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlHeader {
    /// Header flags (type, length, sequence, offset, priority, version)
    pub flags: u16,
    /// Total message length (including header)
    pub length: u16,
    /// Tunnel ID (local tunnel identifier)
    pub tunnel_id: u32,
    /// Session ID (0 for control connection)
    pub session_id: u32,
    /// Next send sequence number (Ns)
    pub ns: u16,
    /// Next receive sequence number (Nr)
    pub nr: u16,
}

impl ControlHeader {
    /// Create a new control header
    pub fn new(tunnel_id: u32, session_id: u32, ns: u16, nr: u16, length: u16) -> Self {
        Self {
            flags: control_flags(true, true, false, false),
            length,
            tunnel_id,
            session_id,
            ns,
            nr,
        }
    }

    /// Create header for control connection (session_id = 0)
    pub fn control_connection(tunnel_id: u32, ns: u16, nr: u16, length: u16) -> Self {
        Self::new(tunnel_id, 0, ns, nr, length)
    }

    /// Encode header to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        write_u16(buf, self.flags);
        write_u16(buf, self.length);
        write_u32(buf, self.tunnel_id);
        write_u32(buf, self.session_id);
        write_u16(buf, self.ns);
        write_u16(buf, self.nr);
    }

    /// Decode header from buffer
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        if buf.remaining() < CONTROL_HEADER_FIXED_SIZE {
            return Err(CodecError::BufferTooSmall { 
                need: CONTROL_HEADER_FIXED_SIZE, 
                have: buf.remaining() 
            });
        }

        let flags = read_u16(buf)?;
        let length = read_u16(buf)?;
        let tunnel_id = read_u32(buf)?;
        let session_id = read_u32(buf)?;
        let ns = read_u16(buf)?;
        let nr = read_u16(buf)?;

        // Validate version
        let version = flags & HeaderFlags::VERSION_MASK.bits();
        if version != L2TP_VERSION as u16 {
            return Err(CodecError::UnsupportedVersion(version as u8));
        }

        // Validate type bit (must be control)
        if flags & HeaderFlags::TYPE_CONTROL.bits() == 0 {
            return Err(CodecError::InvalidFlags(flags));
        }

        Ok(Self { flags, length, tunnel_id, session_id, ns, nr })
    }

    /// Get wire length
    pub const fn wire_len() -> usize {
        CONTROL_HEADER_FIXED_SIZE
    }

    /// Check if sequence numbers are present
    pub fn has_sequence(&self) -> bool {
        self.flags & HeaderFlags::SEQUENCE.bits() != 0
    }

    /// Check if length field is present
    pub fn has_length(&self) -> bool {
        self.flags & HeaderFlags::LENGTH.bits() != 0
    }
}

/// L2TPv3 Control Message Types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum MessageType {
    SCCRQ = 1,
    SCCRP = 2,
    SCCCN = 3,
    StopCCN = 4,
    Hello = 6,
    ICRQ = 7,
    ICRP = 8,
    ICCN = 9,
    CDN = 10,
    WEN = 11,
    SLI = 12,
}

impl MessageType {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::SCCRQ),
            2 => Some(Self::SCCRP),
            3 => Some(Self::SCCCN),
            4 => Some(Self::StopCCN),
            6 => Some(Self::Hello),
            7 => Some(Self::ICRQ),
            8 => Some(Self::ICRP),
            9 => Some(Self::ICCN),
            10 => Some(Self::CDN),
            11 => Some(Self::WEN),
            12 => Some(Self::SLI),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::SCCRQ => "SCCRQ",
            Self::SCCRP => "SCCRP",
            Self::SCCCN => "SCCCN",
            Self::StopCCN => "StopCCN",
            Self::Hello => "Hello",
            Self::ICRQ => "ICRQ",
            Self::ICRP => "ICRP",
            Self::ICCN => "ICCN",
            Self::CDN => "CDN",
            Self::WEN => "WEN",
            Self::SLI => "SLI",
        }
    }

    /// Whether this message expects a reply
    pub fn expects_reply(&self) -> bool {
        matches!(self, Self::SCCRQ | Self::ICRQ)
    }
}

/// Complete L2TPv3 Control Message
#[derive(Debug, Clone)]
pub struct ControlMessage {
    pub header: ControlHeader,
    pub message_type: MessageType,
    pub avps: AvpList,
}

impl ControlMessage {
    /// Create a new control message
    pub fn new(message_type: MessageType, tunnel_id: u32, ns: u16, nr: u16) -> Self {
        let mut avps = AvpList::new();
        avps.push_mandatory(AvpType::MessageType, AvpValue::U16(message_type as u16));
        
        Self {
            header: ControlHeader::control_connection(tunnel_id, ns, nr, 0), // length filled in encode
            message_type,
            avps,
        }
    }

    /// Create SCCRQ (Start Control Connection Request)
    pub fn sccrq(tunnel_id: u32, ns: u16, nr: u16, hostname: &str, tie_breaker: u64) -> Self {
        let mut msg = Self::new(MessageType::SCCRQ, tunnel_id, ns, nr);
        msg.avps.push_mandatory(AvpType::ProtocolVersion, AvpValue::U32(0x00030000));
        msg.avps.push_mandatory(AvpType::HostName, AvpValue::String(hostname.to_string()));
        msg.avps.push_mandatory(AvpType::FramingCapabilities, AvpValue::U32(0x00000001)); // Async framing
        msg.avps.push_mandatory(AvpType::TieBreaker, AvpValue::U64(tie_breaker));
        msg.avps.push_mandatory(AvpType::ReceiveWindowSize, AvpValue::U16(16)); // Default window
        msg
    }

    /// Create SCCRP (Start Control Connection Reply)
    pub fn sccrp(tunnel_id: u32, ns: u16, nr: u16, hostname: &str, assigned_tunnel_id: u32) -> Self {
        let mut msg = Self::new(MessageType::SCCRP, tunnel_id, ns, nr);
        msg.avps.push_mandatory(AvpType::ProtocolVersion, AvpValue::U32(0x00030000));
        msg.avps.push_mandatory(AvpType::HostName, AvpValue::String(hostname.to_string()));
        msg.avps.push_mandatory(AvpType::FramingCapabilities, AvpValue::U32(0x00000001));
        msg.avps.push_mandatory(AvpType::AssignedTunnelId, AvpValue::U32(assigned_tunnel_id));
        msg.avps.push_mandatory(AvpType::ReceiveWindowSize, AvpValue::U16(16));
        msg
    }

    /// Create SCCCN (Start Control Connection Connected)
    pub fn scccn(tunnel_id: u32, ns: u16, nr: u16) -> Self {
        let mut msg = Self::new(MessageType::SCCCN, tunnel_id, ns, nr);
        // No additional mandatory AVPs for SCCCN
        msg
    }

    /// Create StopCCN
    pub fn stopccn(tunnel_id: u32, ns: u16, nr: u16, result_code: u16, error_code: Option<u16>, cause: Option<String>) -> Self {
        let mut msg = Self::new(MessageType::StopCCN, tunnel_id, ns, nr);
        msg.avps.push_mandatory(AvpType::ResultCode, AvpValue::U16(result_code));
        if let Some(ec) = error_code {
            msg.avps.push_mandatory(AvpType::ErrorCode, AvpValue::U16(ec));
        }
        if let Some(c) = cause {
            msg.avps.push_optional(AvpType::CauseCode, AvpValue::String(c));
        }
        msg
    }

    /// Create Hello (keepalive)
    pub fn hello(tunnel_id: u32, ns: u16, nr: u16) -> Self {
        Self::new(MessageType::Hello, tunnel_id, ns, nr)
    }

    /// Create ICRQ (Incoming Call Request)
    pub fn icrq(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, call_serial: u32, pw_type: u16) -> Self {
        let mut msg = Self::new(MessageType::ICRQ, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::AssignedSessionId, AvpValue::U32(session_id));
        msg.avps.push_mandatory(AvpType::CallSerialNumber, AvpValue::U32(call_serial));
        msg.avps.push_mandatory(AvpType::PseudowireType, AvpValue::U16(pw_type));
        msg.avps.push_mandatory(AvpType::PseudowireControlWord, AvpValue::U32(0x00000001)); // Sequence required
        msg
    }

    /// Create ICRP (Incoming Call Reply)
    pub fn icrp(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, assigned_session_id: u32, pw_type: u16) -> Self {
        let mut msg = Self::new(MessageType::ICRP, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::AssignedSessionId, AvpValue::U32(assigned_session_id));
        msg.avps.push_mandatory(AvpType::PseudowireType, AvpValue::U16(pw_type));
        msg.avps.push_mandatory(AvpType::PseudowireControlWord, AvpValue::U32(0x00000001));
        msg
    }

    /// Create ICCN (Incoming Call Connected)
    pub fn iccn(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, tx_connect_speed: u32) -> Self {
        let mut msg = Self::new(MessageType::ICCN, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::TxConnectSpeed, AvpValue::U32(tx_connect_speed));
        msg
    }

    /// Create CDN (Call Disconnect Notify)
    pub fn cdn(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, result_code: u16, cause: Option<String>) -> Self {
        let mut msg = Self::new(MessageType::CDN, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::ResultCode, AvpValue::U16(result_code));
        if let Some(c) = cause {
            msg.avps.push_optional(AvpType::CauseCode, AvpValue::String(c));
        }
        msg
    }

    /// Create WEN (WAN Error Notify)
    pub fn wen(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, error_code: u16) -> Self {
        let mut msg = Self::new(MessageType::WEN, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::ErrorCode, AvpValue::U16(error_code));
        msg
    }

    /// Create SLI (Set Link Info)
    pub fn sli(tunnel_id: u32, ns: u16, nr: u16, session_id: u32, rx_speed: u32, tx_speed: u32) -> Self {
        let mut msg = Self::new(MessageType::SLI, tunnel_id, ns, nr);
        msg.header.session_id = session_id;
        msg.avps.push_mandatory(AvpType::RxConnectSpeed, AvpValue::U32(rx_speed));
        msg.avps.push_mandatory(AvpType::TxConnectSpeed, AvpValue::U32(tx_speed));
        msg
    }

    /// Total wire length
    pub fn wire_len(&self) -> usize {
        ControlHeader::wire_len() + self.avps.wire_len()
    }

    /// Encode full message to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        let msg_len = self.wire_len() as u16;
        let mut header = self.header;
        header.length = msg_len;
        header.encode(buf);
        self.avps.encode(buf);
    }

    /// Decode control message from buffer
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        let header = ControlHeader::decode(buf)?;
        
        // Parse AVPs
        let avp_data_len = header.length as usize - ControlHeader::wire_len();
        if buf.remaining() < avp_data_len {
            return Err(CodecError::BufferTooSmall { need: avp_data_len, have: buf.remaining() });
        }

        let mut avp_buf = buf.split_to(avp_data_len);
        let avps = AvpList::decode(&mut avp_buf)?;

        // Extract message type from first AVP
        let msg_type_avp = avps.get(AvpType::MessageType)
            .ok_or(CodecError::MissingRequiredAvp(AvpType::MessageType as u16))?;
        
        let msg_type_val = match &msg_type_avp.value {
            AvpValue::U16(v) => *v,
            _ => return Err(CodecError::InvalidAvp("MessageType must be U16".into())),
        };

        let message_type = MessageType::from_u16(msg_type_val)
            .ok_or(CodecError::UnknownMessageType(msg_type_val))?;

        Ok(Self { header, message_type, avps })
    }

    /// Get AVP value as specific type
    pub fn get_avp_u16(&self, avp_type: AvpType) -> Option<u16> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U16(v) => Some(*v),
            _ => None,
        })
    }

    pub fn get_avp_u32(&self, avp_type: AvpType) -> Option<u32> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U32(v) => Some(*v),
            _ => None,
        })
    }

    pub fn get_avp_u64(&self, avp_type: AvpType) -> Option<u64> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U64(v) => Some(*v),
            _ => None,
        })
    }

    pub fn get_avp_string(&self, avp_type: AvpType) -> Option<&str> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::String(s) => Some(s.as_str()),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_sccrq_encode_decode() {
        let msg = ControlMessage::sccrq(0x12345678, 1, 0, "test-host", 0xDEADBEEFCAFEBABE);
        
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        
        assert_eq!(decoded.message_type, MessageType::SCCRQ);
        assert_eq!(decoded.header.tunnel_id, 0x12345678);
        assert_eq!(decoded.header.ns, 1);
        assert_eq!(decoded.header.nr, 0);
        assert_eq!(decoded.get_avp_string(AvpType::HostName), Some("test-host"));
        assert_eq!(decoded.get_avp_u64(AvpType::TieBreaker), Some(0xDEADBEEFCAFEBABE));
    }

    #[test]
    fn test_hello_encode_decode() {
        let msg = ControlMessage::hello(0x11111111, 5, 3);
        
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        
        assert_eq!(decoded.message_type, MessageType::Hello);
        assert_eq!(decoded.header.ns, 5);
        assert_eq!(decoded.header.nr, 3);
    }

    #[test]
    fn test_icrq_encode_decode() {
        let msg = ControlMessage::icrq(0x22222222, 2, 1, 0x33333333, 100, 0x0005); // Ethernet PW
        
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        
        assert_eq!(decoded.message_type, MessageType::ICRQ);
        assert_eq!(decoded.header.session_id, 0x33333333);
        assert_eq!(decoded.get_avp_u32(AvpType::AssignedSessionId), Some(0x33333333));
        assert_eq!(decoded.get_avp_u16(AvpType::PseudowireType), Some(0x0005));
    }
}