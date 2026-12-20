//! L2TPv3 control messages (RFC 3931 §3.2.1 header, §5 AVPs, §6 messages).

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{
    avp::{Avp, AvpList, AvpType, AvpValue},
    check_version,
    error::{CodecError, CodecResult},
    read_u16, read_u32, write_u16, write_u32,
    control_flags, HeaderFlags, CONTROL_HEADER_FIXED_SIZE,
};

/// L2TPv3 control message header (RFC 3931 §3.2.1) — 12 bytes:
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |T|L|x|x|S|x|x|x|x|x|x|x| Ver  |             Length            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                     Control Connection ID                     |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |               Ns              |               Nr              |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlHeader {
    /// Header flags (T, L, S bits + 4-bit version).
    pub flags: u16,
    /// Total message length in octets (including this header).
    pub length: u16,
    /// Control Connection ID — the *recipient's* identifier for this
    /// control connection (RFC 3931 §3.2.1). 0 in the initial SCCRQ.
    pub tunnel_id: u32,
    /// Next sequence number to send (starts at 0).
    pub ns: u16,
    /// Next sequence number expected to receive.
    pub nr: u16,
}

impl ControlHeader {
    /// Create a new control header (L and S bits set per RFC 3931 §3.2.1).
    pub fn new(tunnel_id: u32, ns: u16, nr: u16, length: u16) -> Self {
        Self {
            flags: control_flags(true, true),
            length,
            tunnel_id,
            ns,
            nr,
        }
    }

    /// Encode the header (12 bytes).
    pub fn encode(&self, buf: &mut BytesMut) {
        write_u16(buf, self.flags);
        write_u16(buf, self.length);
        write_u32(buf, self.tunnel_id);
        write_u16(buf, self.ns);
        write_u16(buf, self.nr);
    }

    /// Decode the header from a buffer.
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        if buf.remaining() < CONTROL_HEADER_FIXED_SIZE {
            return Err(CodecError::BufferTooSmall {
                need: CONTROL_HEADER_FIXED_SIZE,
                have: buf.remaining(),
            });
        }

        let flags = read_u16(buf)?;
        let length = read_u16(buf)?;
        let tunnel_id = read_u32(buf)?;
        let ns = read_u16(buf)?;
        let nr = read_u16(buf)?;

        check_version(flags)?;

        // T bit MUST be set; L and S MUST be set for L2TPv3 control messages
        // (RFC 3931 §3.2.1).
        if flags & HeaderFlags::TYPE_CONTROL.bits() == 0
            || flags & HeaderFlags::LENGTH.bits() == 0
            || flags & HeaderFlags::SEQUENCE.bits() == 0
        {
            return Err(CodecError::InvalidFlags(flags));
        }

        Ok(Self {
            flags,
            length,
            tunnel_id,
            ns,
            nr,
        })
    }

    /// Wire length of the control header.
    pub const fn wire_len() -> usize {
        CONTROL_HEADER_FIXED_SIZE
    }
}

/// L2TPv3 control message types (RFC 3931 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum MessageType {
    /// Start-Control-Connection-Request.
    SCCRQ = 1,
    /// Start-Control-Connection-Reply.
    SCCRP = 2,
    /// Start-Control-Connection-Connected.
    SCCCN = 3,
    /// Stop-Control-Connection-Notification.
    StopCCN = 4,
    /// Hello (keepalive).
    Hello = 6,
    /// Outgoing-Call-Request.
    OCRQ = 7,
    /// Outgoing-Call-Reply.
    OCRP = 8,
    /// Outgoing-Call-Connected.
    OCCN = 9,
    /// Incoming-Call-Request.
    ICRQ = 10,
    /// Incoming-Call-Reply.
    ICRP = 11,
    /// Incoming-Call-Connected.
    ICCN = 12,
    /// Call-Disconnect-Notify.
    CDN = 14,
    /// WAN-Error-Notify.
    WEN = 15,
    /// Set-Link-Info.
    SLI = 16,
    /// Explicit Acknowledgement.
    ACK = 20,
}

impl MessageType {
    /// Convert from a raw u16.
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::SCCRQ),
            2 => Some(Self::SCCRP),
            3 => Some(Self::SCCCN),
            4 => Some(Self::StopCCN),
            6 => Some(Self::Hello),
            7 => Some(Self::OCRQ),
            8 => Some(Self::OCRP),
            9 => Some(Self::OCCN),
            10 => Some(Self::ICRQ),
            11 => Some(Self::ICRP),
            12 => Some(Self::ICCN),
            14 => Some(Self::CDN),
            15 => Some(Self::WEN),
            16 => Some(Self::SLI),
            20 => Some(Self::ACK),
            _ => None,
        }
    }

    /// Human-readable name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SCCRQ => "SCCRQ",
            Self::SCCRP => "SCCRP",
            Self::SCCCN => "SCCCN",
            Self::StopCCN => "StopCCN",
            Self::Hello => "Hello",
            Self::OCRQ => "OCRQ",
            Self::OCRP => "OCRP",
            Self::OCCN => "OCCN",
            Self::ICRQ => "ICRQ",
            Self::ICRP => "ICRP",
            Self::ICCN => "ICCN",
            Self::CDN => "CDN",
            Self::WEN => "WEN",
            Self::SLI => "SLI",
            Self::ACK => "ACK",
        }
    }

    /// Whether this message type expects a reply.
    pub const fn expects_reply(&self) -> bool {
        matches!(self, Self::SCCRQ | Self::ICRQ | Self::OCRQ)
    }
}

/// Build an Assigned Cookie value (4 or 8 bytes, RFC 3931 §5.4.4).
/// For a 4-byte cookie the low 32 bits of `cookie` are used.
pub fn cookie_value(cookie: u64, len: usize) -> AvpValue {
    match len {
        4 => AvpValue::U32(cookie as u32),
        _ => AvpValue::U64(cookie),
    }
}

/// Build a Pseudowire Capabilities List value: concatenated u16 PW types
/// (RFC 3931 §5.4.3).
pub fn pw_capabilities(pw_types: &[u16]) -> AvpValue {
    let mut bytes = BytesMut::with_capacity(pw_types.len() * 2);
    for t in pw_types {
        bytes.put_u16(*t);
    }
    AvpValue::Bytes(bytes.freeze())
}

/// A complete L2TPv3 control message: header + Message Type AVP + body AVPs.
///
/// Note: `header.ns`, `header.nr`, and `header.tunnel_id` are filled in by
/// the sender (see `l2tpv3_linux::ControlConnection`); constructors leave
/// them at 0 and `encode` fills in `header.length`.
#[derive(Debug, Clone)]
pub struct ControlMessage {
    /// Message header.
    pub header: ControlHeader,
    /// Message type (mirrors the first AVP).
    pub message_type: MessageType,
    /// Attribute value pairs following the Message Type AVP.
    pub avps: AvpList,
}

impl ControlMessage {
    /// Create a new control message with the Message Type AVP first
    /// (RFC 3931 §5.4.1: MUST be the first AVP, M bit set).
    fn new(message_type: MessageType) -> Self {
        let mut avps = AvpList::new();
        avps.push_mandatory(AvpType::MessageType, AvpValue::U16(message_type as u16));
        Self {
            header: ControlHeader::new(0, 0, 0, 0),
            message_type,
            avps,
        }
    }

    /// SCCRQ (RFC 3931 §6.1).
    pub fn sccrq(
        local_ccid: u32,
        hostname: &str,
        router_id: &str,
        tie_breaker: u64,
        receive_window: u16,
        pw_types: &[u16],
    ) -> Self {
        let mut msg = Self::new(MessageType::SCCRQ);
        msg.avps.push_mandatory(AvpType::HostName, AvpValue::String(hostname.to_string()));
        msg.avps
            .push_mandatory(AvpType::RouterId, AvpValue::String(router_id.to_string()));
        msg.avps.push_mandatory(
            AvpType::AssignedControlConnectionId,
            AvpValue::U32(local_ccid),
        );
        msg.avps.push_mandatory(
            AvpType::PseudowireCapabilitiesList,
            pw_capabilities(pw_types),
        );
        msg.avps
            .push_optional(AvpType::TieBreaker, AvpValue::U64(tie_breaker));
        msg.avps.push_optional(
            AvpType::ReceiveWindowSize,
            AvpValue::U16(receive_window),
        );
        msg
    }

    /// SCCRP (RFC 3931 §6.2).
    pub fn sccrp(
        local_ccid: u32,
        hostname: &str,
        router_id: &str,
        receive_window: u16,
        pw_types: &[u16],
    ) -> Self {
        let mut msg = Self::new(MessageType::SCCRP);
        msg.avps.push_mandatory(AvpType::HostName, AvpValue::String(hostname.to_string()));
        msg.avps
            .push_mandatory(AvpType::RouterId, AvpValue::String(router_id.to_string()));
        msg.avps.push_mandatory(
            AvpType::AssignedControlConnectionId,
            AvpValue::U32(local_ccid),
        );
        msg.avps.push_mandatory(
            AvpType::PseudowireCapabilitiesList,
            pw_capabilities(pw_types),
        );
        msg.avps.push_optional(
            AvpType::ReceiveWindowSize,
            AvpValue::U16(receive_window),
        );
        msg
    }

    /// SCCCN (RFC 3931 §6.3): Message Type only.
    pub fn scccn() -> Self {
        Self::new(MessageType::SCCCN)
    }

    /// StopCCN (RFC 3931 §6.4).
    pub fn stopccn(
        result_code: u16,
        error_code: Option<u16>,
        message: Option<&str>,
        assigned_ccid: Option<u32>,
    ) -> Self {
        let mut msg = Self::new(MessageType::StopCCN);
        msg.avps.push_mandatory(
            AvpType::ResultCode,
            AvpValue::ResultCode {
                code: result_code,
                error_code,
                message: message.map(str::to_string),
            },
        );
        if let Some(ccid) = assigned_ccid {
            msg.avps.push_optional(
                AvpType::AssignedControlConnectionId,
                AvpValue::U32(ccid),
            );
        }
        msg
    }

    /// Hello (RFC 3931 §6.5): keepalive, Message Type only.
    pub fn hello() -> Self {
        Self::new(MessageType::Hello)
    }

    /// Explicit ACK (RFC 3931 §6.15).
    pub fn ack() -> Self {
        Self::new(MessageType::ACK)
    }

    /// ICRQ (RFC 3931 §6.6).
    #[allow(clippy::too_many_arguments)]
    pub fn icrq(
        local_session_id: u32,
        remote_session_id: u32,
        serial_number: u32,
        pw_type: u16,
        remote_end_id: &str,
        circuit_status: u16,
        cookie: Option<(u64, usize)>,
        l2ss_type: Option<u16>,
        seq_level: Option<u16>,
    ) -> Self {
        let mut msg = Self::new(MessageType::ICRQ);
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::SerialNumber,
            AvpValue::U32(serial_number),
        );
        msg.avps
            .push_mandatory(AvpType::PseudowireType, AvpValue::U16(pw_type));
        msg.avps.push_mandatory(
            AvpType::RemoteEndId,
            AvpValue::String(remote_end_id.to_string()),
        );
        msg.avps.push_mandatory(
            AvpType::CircuitStatus,
            AvpValue::U16(circuit_status),
        );
        if let Some((cookie, len)) = cookie {
            msg.avps.push_optional(
                AvpType::AssignedCookie,
                cookie_value(cookie, len),
            );
        }
        if let Some(t) = l2ss_type {
            msg.avps.push_optional(AvpType::L2SpecificSublayer, AvpValue::U16(t));
        }
        if let Some(level) = seq_level {
            msg.avps
                .push_optional(AvpType::DataSequencing, AvpValue::U16(level));
        }
        msg
    }

    /// ICRP (RFC 3931 §6.7).
    pub fn icrp(
        local_session_id: u32,
        remote_session_id: u32,
        circuit_status: u16,
        cookie: Option<(u64, usize)>,
        l2ss_type: Option<u16>,
        seq_level: Option<u16>,
    ) -> Self {
        let mut msg = Self::new(MessageType::ICRP);
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::CircuitStatus,
            AvpValue::U16(circuit_status),
        );
        if let Some((cookie, len)) = cookie {
            msg.avps.push_optional(
                AvpType::AssignedCookie,
                cookie_value(cookie, len),
            );
        }
        if let Some(t) = l2ss_type {
            msg.avps.push_optional(AvpType::L2SpecificSublayer, AvpValue::U16(t));
        }
        if let Some(level) = seq_level {
            msg.avps
                .push_optional(AvpType::DataSequencing, AvpValue::U16(level));
        }
        msg
    }

    /// ICCN (RFC 3931 §6.8).
    pub fn iccn(
        local_session_id: u32,
        remote_session_id: u32,
        seq_level: Option<u16>,
    ) -> Self {
        let mut msg = Self::new(MessageType::ICCN);
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        if let Some(level) = seq_level {
            msg.avps
                .push_optional(AvpType::DataSequencing, AvpValue::U16(level));
        }
        msg
    }

    /// CDN (RFC 3931 §6.12).
    pub fn cdn(
        local_session_id: u32,
        remote_session_id: u32,
        result_code: u16,
        error_code: Option<u16>,
        message: Option<&str>,
    ) -> Self {
        let mut msg = Self::new(MessageType::CDN);
        msg.avps.push_mandatory(
            AvpType::ResultCode,
            AvpValue::ResultCode {
                code: result_code,
                error_code,
                message: message.map(str::to_string),
            },
        );
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        msg
    }

    /// WEN (RFC 3931 §6.13).
    pub fn wen(
        local_session_id: u32,
        remote_session_id: u32,
        circuit_errors: u32,
    ) -> Self {
        let mut msg = Self::new(MessageType::WEN);
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::CircuitErrors,
            AvpValue::U32(circuit_errors),
        );
        msg
    }

    /// SLI (RFC 3931 §6.14).
    pub fn sli(
        local_session_id: u32,
        remote_session_id: u32,
        circuit_status: Option<u16>,
    ) -> Self {
        let mut msg = Self::new(MessageType::SLI);
        msg.avps.push_mandatory(
            AvpType::LocalSessionId,
            AvpValue::U32(local_session_id),
        );
        msg.avps.push_mandatory(
            AvpType::RemoteSessionId,
            AvpValue::U32(remote_session_id),
        );
        if let Some(status) = circuit_status {
            msg.avps.push_optional(
                AvpType::CircuitStatus,
                AvpValue::U16(status),
            );
        }
        msg
    }

    /// Total wire length.
    pub fn wire_len(&self) -> usize {
        CONTROL_HEADER_FIXED_SIZE + self.avps.wire_len()
    }

    /// Encode the full message (fills in `header.length`).
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut header = self.header;
        header.length = self.wire_len() as u16;
        header.encode(buf);
        self.avps.encode(buf);
    }

    /// Decode a control message.
    ///
    /// A zero-length body (ZLB) is treated as an explicit ACK (RFC 3931
    /// §6.5/§6.15: ZLB messages are permitted when control message
    /// authentication is not enabled).
    pub fn decode(buf: &mut Bytes) -> CodecResult<Self> {
        let header = ControlHeader::decode(buf)?;

        let body_len = header.length as usize;
        if body_len < CONTROL_HEADER_FIXED_SIZE {
            return Err(CodecError::InvalidAvp(format!(
                "control message length {} is smaller than the header",
                body_len
            )));
        }
        let avp_data_len = body_len - CONTROL_HEADER_FIXED_SIZE;
        if buf.remaining() < avp_data_len {
            return Err(CodecError::BufferTooSmall {
                need: avp_data_len,
                have: buf.remaining(),
            });
        }
        let mut avp_buf = buf.split_to(avp_data_len);

        // Zero-Length Body: ack-only message.
        if avp_data_len == 0 {
            return Ok(Self {
                header,
                message_type: MessageType::ACK,
                avps: AvpList::new(),
            });
        }

        let avps = AvpList::decode(&mut avp_buf)?;

        // The Message Type AVP MUST be the first AVP (RFC 3931 §5.4.1).
        let first = avps
            .iter()
            .next()
            .ok_or(CodecError::MissingRequiredAvp(AvpType::MessageType.as_u16()))?;
        if first.vendor_id != 0 || first.attr_type != AvpType::MessageType.as_u16() {
            return Err(CodecError::InvalidAvp(
                "Message Type AVP must be the first AVP".into(),
            ));
        }
        let msg_type_val = match &first.value {
            AvpValue::U16(v) => *v,
            _ => {
                return Err(CodecError::InvalidAvp(
                    "MessageType AVP value must be U16".into(),
                ))
            }
        };
        let message_type = MessageType::from_u16(msg_type_val)
            .ok_or(CodecError::UnknownMessageType(msg_type_val))?;

        Ok(Self {
            header,
            message_type,
            avps,
        })
    }

    /// Get an AVP by type.
    pub fn get_avp(&self, avp_type: AvpType) -> Option<&Avp> {
        self.avps.get(avp_type)
    }

    /// Get a u16 AVP value.
    pub fn get_avp_u16(&self, avp_type: AvpType) -> Option<u16> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U16(v) => Some(*v),
            _ => None,
        })
    }

    /// Get a u32 AVP value.
    pub fn get_avp_u32(&self, avp_type: AvpType) -> Option<u32> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U32(v) => Some(*v),
            _ => None,
        })
    }

    /// Get a u64 AVP value.
    pub fn get_avp_u64(&self, avp_type: AvpType) -> Option<u64> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::U64(v) => Some(*v),
            _ => None,
        })
    }

    /// Get a string AVP value.
    pub fn get_avp_string(&self, avp_type: AvpType) -> Option<&str> {
        self.avps.get(avp_type).and_then(|a| match &a.value {
            AvpValue::String(s) => Some(s.as_str()),
            _ => None,
        })
    }

    /// Result Code components (code, error code, message), if present.
    pub fn result_code(&self) -> Option<(u16, Option<u16>, Option<String>)> {
        self.avps.get(AvpType::ResultCode).and_then(|a| match &a.value {
            AvpValue::ResultCode {
                code,
                error_code,
                message,
            } => Some((*code, *error_code, message.clone())),
            _ => None,
        })
    }

    /// Assigned Cookie as (value, length), if present.
    pub fn assigned_cookie(&self) -> Option<(u64, usize)> {
        self.avps.get(AvpType::AssignedCookie).and_then(|a| match &a.value {
            AvpValue::U32(v) => Some((*v as u64, 4)),
            AvpValue::U64(v) => Some((*v, 8)),
            _ => None,
        })
    }

    /// Whether the message contains an unrecognized mandatory IETF AVP
    /// (RFC 3931 §5.2: the recipient MUST tear down the connection/session).
    pub fn has_unrecognized_mandatory(&self) -> bool {
        self.avps.has_unrecognized_mandatory()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_control_header_roundtrip() {
        let header = ControlHeader::new(0x1234, 5, 7, 42);
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        assert_eq!(buf.len(), 12);

        let mut bytes = buf.freeze();
        let decoded = ControlHeader::decode(&mut bytes).unwrap();
        assert_eq!(decoded.tunnel_id, 0x1234);
        assert_eq!(decoded.ns, 5);
        assert_eq!(decoded.nr, 7);
        assert_eq!(decoded.length, 42);
        assert_eq!(
            decoded.flags & HeaderFlags::VERSION_MASK.bits(),
            crate::L2TP_VERSION as u16
        );
    }

    #[test]
    fn test_control_header_rejects_data_flags() {
        // T bit clear -> not a control message.
        let mut buf = BytesMut::new();
        buf.put_u16(0x0003); // data flags
        buf.put_u16(12);
        buf.put_u32(0);
        buf.put_u16(0);
        buf.put_u16(0);
        let mut bytes = buf.freeze();
        assert!(matches!(
            ControlHeader::decode(&mut bytes),
            Err(CodecError::InvalidFlags(_))
        ));
    }

    #[test]
    fn test_sccrq_roundtrip() {
        let msg = ControlMessage::sccrq(
            0x1111,
            "test-host",
            "router-1",
            0xDEADBEEFCAFEBABE,
            16,
            &[0x0005],
        );
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();

        assert_eq!(decoded.message_type, MessageType::SCCRQ);
        assert_eq!(decoded.get_avp_string(AvpType::HostName), Some("test-host"));
        assert_eq!(
            decoded.get_avp_string(AvpType::RouterId),
            Some("router-1")
        );
        assert_eq!(
            decoded.get_avp_u64(AvpType::TieBreaker),
            Some(0xDEADBEEFCAFEBABE)
        );
        assert_eq!(
            decoded.get_avp_u32(AvpType::AssignedControlConnectionId),
            Some(0x1111)
        );
        assert_eq!(decoded.get_avp_u16(AvpType::ReceiveWindowSize), Some(16));
    }

    #[test]
    fn test_hello_roundtrip() {
        let msg = ControlMessage::hello();
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        assert_eq!(decoded.message_type, MessageType::Hello);
    }

    #[test]
    fn test_icrq_roundtrip() {
        let msg = ControlMessage::icrq(
            0x3333, 0, 100, 0x0005, "end-1", 0x0003, Some((0xAABB, 8)), Some(1), Some(2),
        );
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();

        assert_eq!(decoded.message_type, MessageType::ICRQ);
        assert_eq!(decoded.get_avp_u32(AvpType::LocalSessionId), Some(0x3333));
        assert_eq!(decoded.get_avp_u32(AvpType::SerialNumber), Some(100));
        assert_eq!(decoded.get_avp_u16(AvpType::PseudowireType), Some(0x0005));
        assert_eq!(decoded.assigned_cookie(), Some((0xAABB, 8)));
        assert_eq!(
            decoded.get_avp_u16(AvpType::L2SpecificSublayer),
            Some(1)
        );
        assert_eq!(decoded.get_avp_u16(AvpType::DataSequencing), Some(2));
    }

    #[test]
    fn test_result_code_roundtrip() {
        let msg = ControlMessage::stopccn(1, Some(8), Some("shutting down"), Some(0x9999));
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        assert_eq!(
            decoded.result_code(),
            Some((1, Some(8), Some("shutting down".into())))
        );
        assert_eq!(
            decoded.get_avp_u32(AvpType::AssignedControlConnectionId),
            Some(0x9999)
        );
    }

    #[test]
    fn test_zlb_treated_as_ack() {
        // Header-only message (length = 12) -> ZLB -> ACK.
        let mut buf = BytesMut::new();
        let header = ControlHeader::new(0, 3, 4, 12);
        header.encode(&mut buf);
        let mut bytes = buf.freeze();

        let msg = ControlMessage::decode(&mut bytes).unwrap();
        assert_eq!(msg.message_type, MessageType::ACK);
        assert!(msg.avps.is_empty());
    }

    #[test]
    fn test_message_type_values() {
        // RFC 3931 §3.1 values.
        assert_eq!(MessageType::SCCRQ as u16, 1);
        assert_eq!(MessageType::SCCRP as u16, 2);
        assert_eq!(MessageType::SCCCN as u16, 3);
        assert_eq!(MessageType::StopCCN as u16, 4);
        assert_eq!(MessageType::Hello as u16, 6);
        assert_eq!(MessageType::ICRQ as u16, 10);
        assert_eq!(MessageType::ICRP as u16, 11);
        assert_eq!(MessageType::ICCN as u16, 12);
        assert_eq!(MessageType::CDN as u16, 14);
        assert_eq!(MessageType::WEN as u16, 15);
        assert_eq!(MessageType::SLI as u16, 16);
        assert_eq!(MessageType::ACK as u16, 20);
    }
}