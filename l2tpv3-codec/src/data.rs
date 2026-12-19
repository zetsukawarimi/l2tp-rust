//! L2TPv3 data messages over UDP (RFC 3931 §3.2.2, §4.1.2.1) and the
//! Default L2-Specific Sublayer (§4.6).

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{
    check_version,
    error::{CodecError, CodecResult},
    read_u16, read_u32, write_u16, write_u32,
    data_flags, HeaderFlags, DATA_HEADER_SIZE,
};

/// L2TPv3 data header over UDP (RFC 3931 §4.1.2.1):
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |T|x|x|x|x|x|x|x|x|x|x|x| Ver  |          Reserved             |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                           Session ID                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |               Cookie (optional, 0, 4, or 8 octets)            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// Note: unlike L2TPv2, the L2TPv3 data header carries no Tunnel ID, no
/// length field, and no sequence numbers — the Session ID alone identifies
/// the session, and sequencing (when enabled) is carried by the Default
/// L2-Specific Sublayer inside the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataHeader {
    /// Header flags (T=0, version=3; other bits reserved).
    pub flags: u16,
    /// Session ID — the *recipient's* local session identifier.
    pub session_id: u32,
    /// Cookie (0, 4, or 8 bytes; presence determined by session config).
    pub cookie: Option<Bytes>,
}

impl DataHeader {
    /// Create a new data header without a cookie.
    pub fn new(session_id: u32) -> Self {
        Self {
            flags: data_flags(),
            session_id,
            cookie: None,
        }
    }

    /// Create a data header with a cookie (4 or 8 bytes).
    pub fn with_cookie(session_id: u32, cookie: Bytes) -> Self {
        let mut h = Self::new(session_id);
        h.set_cookie(cookie);
        h
    }

    /// Set the cookie (must be 4 or 8 bytes; empty clears it).
    ///
    /// # Panics
    /// Panics if the cookie length is not 0, 4, or 8.
    pub fn set_cookie(&mut self, cookie: Bytes) {
        match cookie.len() {
            0 => self.cookie = None,
            4 | 8 => self.cookie = Some(cookie),
            _ => panic!("cookie must be 0, 4, or 8 bytes"),
        }
    }

    /// Wire length of the header (8 + cookie length).
    pub fn wire_len(&self) -> usize {
        DATA_HEADER_SIZE + self.cookie.as_ref().map(|c| c.len()).unwrap_or(0)
    }

    /// Cookie length (0 when absent).
    pub fn cookie_len(&self) -> usize {
        self.cookie.as_ref().map(|c| c.len()).unwrap_or(0)
    }

    /// Encode the header.
    pub fn encode(&self, buf: &mut BytesMut) {
        write_u16(buf, self.flags);
        write_u16(buf, 0); // Reserved field (MUST be 0 on send)
        write_u32(buf, self.session_id);
        if let Some(cookie) = &self.cookie {
            buf.put_slice(cookie);
        }
    }

    /// Decode the header. `cookie_len` (0, 4, or 8) must come from the
    /// session configuration negotiated during session setup.
    pub fn decode(buf: &mut Bytes, cookie_len: usize) -> CodecResult<Self> {
        if !matches!(cookie_len, 0 | 4 | 8) {
            return Err(CodecError::InvalidCookieLen(cookie_len));
        }
        if buf.remaining() < DATA_HEADER_SIZE + cookie_len {
            return Err(CodecError::BufferTooSmall {
                need: DATA_HEADER_SIZE + cookie_len,
                have: buf.remaining(),
            });
        }

        let flags = read_u16(buf)?;
        check_version(flags)?;
        if flags & HeaderFlags::TYPE_CONTROL.bits() != 0 {
            return Err(CodecError::InvalidFlags(flags));
        }

        let _reserved = read_u16(buf)?; // Reserved; ignored on receipt
        let session_id = read_u32(buf)?;

        let cookie = if cookie_len > 0 {
            Some(buf.split_to(cookie_len))
        } else {
            None
        };

        Ok(Self {
            flags,
            session_id,
            cookie,
        })
    }
}

/// Default L2-Specific Sublayer (RFC 3931 §4.6): 4 bytes.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |x|S|x|x|x|x|x|x|              Sequence Number                  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// The 32-bit word holds the S bit (bit 1 of the word, i.e. 0x4000_0000 —
/// byte 0 value 0x40) marking the 24-bit sequence number as valid. Sequence
/// numbers begin at zero (a valid value) and wrap at 2^24.
pub mod l2ss {
    use bytes::{Buf, BufMut, Bytes, BytesMut};

    use crate::error::{CodecError, CodecResult};
    use crate::L2SS_SIZE;

    /// Size of the Default L2-Specific Sublayer in bytes.
    pub const SIZE: usize = L2SS_SIZE;
    /// S bit: the sequence number is valid (bit 1 of the 32-bit word).
    pub const S_BIT: u32 = 0x4000_0000;
    /// Sequence number mask (24 bits).
    pub const SEQ_MASK: u32 = 0x00FF_FFFF;

    /// Encode the sublayer with a valid sequence number.
    pub fn encode(buf: &mut BytesMut, sequence: u32) {
        buf.put_u32(S_BIT | (sequence & SEQ_MASK));
    }

    /// Decode the sublayer; returns (sequence_valid, sequence).
    pub fn decode(buf: &mut Bytes) -> CodecResult<(bool, u32)> {
        if buf.remaining() < SIZE {
            return Err(CodecError::BufferTooSmall {
                need: SIZE,
                have: buf.remaining(),
            });
        }
        let word = buf.get_u32();
        Ok((word & S_BIT != 0, word & SEQ_MASK))
    }

    /// Whether `seq` is new relative to `expected` in the 24-bit circular
    /// sequence space (RFC 3931 Appendix C: a sequence number is accepted
    /// if it lies within `[expected, expected + 2^23 - 1]`).
    pub fn seq_is_new(seq: u32, expected: u32) -> bool {
        let seq = seq & SEQ_MASK;
        let expected = expected & SEQ_MASK;
        if seq == expected {
            return true;
        }
        let diff = (seq.wrapping_sub(expected)) & SEQ_MASK;
        diff != 0 && diff < (1 << 23)
    }
}

/// A complete L2TPv3 data message: header + payload.
///
/// The payload contains the optional Default L2-Specific Sublayer (4 bytes
/// when sequencing is enabled for the session), followed by the tunneled
/// L2 frame.
#[derive(Debug, Clone)]
pub struct DataMessage {
    /// Data header.
    pub header: DataHeader,
    /// Payload: `[L2-specific sublayer]? + tunneled frame`.
    pub payload: Bytes,
}

impl DataMessage {
    /// Create a new data message.
    pub fn new(header: DataHeader, payload: Bytes) -> Self {
        Self { header, payload }
    }

    /// Total wire length.
    pub fn wire_len(&self) -> usize {
        self.header.wire_len() + self.payload.len()
    }

    /// Encode the message.
    pub fn encode(&self, buf: &mut BytesMut) {
        self.header.encode(buf);
        buf.put_slice(&self.payload);
    }

    /// Decode a data message. `cookie_len` must come from the session
    /// configuration; the remainder of the datagram is the payload.
    pub fn decode(buf: &mut Bytes, cookie_len: usize) -> CodecResult<Self> {
        let header = DataHeader::decode(buf, cookie_len)?;
        let payload = buf.copy_to_bytes(buf.remaining());
        Ok(Self { header, payload })
    }
}

/// Per-session data-plane configuration (negotiated via control-plane AVPs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSessionConfig {
    /// Local session ID (our identifier for this session).
    pub local_session_id: u32,
    /// Remote session ID (the peer's identifier — used in outgoing data
    /// headers, since session IDs have local significance).
    pub remote_session_id: u32,
    /// Cookie to insert into outgoing data headers (None = no cookie).
    pub tx_cookie: Option<u64>,
    /// Cookie length to use (0, 4, or 8).
    pub tx_cookie_len: usize,
    /// Whether outgoing data must carry the Default L2-Specific Sublayer
    /// with sequence numbers (requested by the peer via the Data Sequencing
    /// AVP, RFC 3931 §5.4.4).
    pub tx_sequencing: bool,
}

impl DataSessionConfig {
    /// Create a new session config (no cookie, no sequencing).
    pub fn new(local_session_id: u32, remote_session_id: u32) -> Self {
        Self {
            local_session_id,
            remote_session_id,
            tx_cookie: None,
            tx_cookie_len: 0,
            tx_sequencing: false,
        }
    }

    /// Set the transmit cookie (length must be 4 or 8).
    ///
    /// # Panics
    /// Panics if `len` is not 4 or 8.
    pub fn with_tx_cookie(mut self, cookie: u64, len: usize) -> Self {
        assert!(len == 4 || len == 8, "cookie length must be 4 or 8");
        self.tx_cookie = Some(cookie);
        self.tx_cookie_len = len;
        self
    }

    /// Enable transmit sequencing.
    pub fn with_sequencing(mut self) -> Self {
        self.tx_sequencing = true;
        self
    }

    /// Cookie bytes for the transmit header.
    pub fn cookie_bytes(&self) -> Option<Bytes> {
        let cookie = self.tx_cookie?;
        let mut bytes = BytesMut::with_capacity(self.tx_cookie_len);
        match self.tx_cookie_len {
            4 => bytes.put_u32(cookie as u32),
            8 => bytes.put_u64(cookie),
            _ => return None,
        }
        Some(bytes.freeze())
    }

    /// Build the outgoing data header for this session.
    pub fn create_header(&self) -> DataHeader {
        let mut header = DataHeader::new(self.remote_session_id);
        if let Some(cookie) = self.cookie_bytes() {
            header.set_cookie(cookie);
        }
        header
    }

    /// Build a complete data message with the given payload.
    pub fn create_message(&self, payload: Bytes) -> DataMessage {
        DataMessage::new(self.create_header(), payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_data_header_roundtrip_no_cookie() {
        let header = DataHeader::new(0x2222);
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        assert_eq!(buf.len(), 8);

        let mut bytes = buf.freeze();
        let decoded = DataHeader::decode(&mut bytes, 0).unwrap();
        assert_eq!(decoded.session_id, 0x2222);
        assert_eq!(decoded.flags & HeaderFlags::VERSION_MASK.bits(), 3);
        assert_eq!(decoded.flags & HeaderFlags::TYPE_CONTROL.bits(), 0);
        assert!(decoded.cookie.is_none());
    }

    #[test]
    fn test_data_header_roundtrip_cookie_8() {
        let cookie = Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let header = DataHeader::with_cookie(0x2222, cookie.clone());

        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        assert_eq!(buf.len(), 16);

        let mut bytes = buf.freeze();
        let decoded = DataHeader::decode(&mut bytes, 8).unwrap();
        assert_eq!(decoded.cookie, Some(cookie));
        assert_eq!(decoded.cookie_len(), 8);
    }

    #[test]
    fn test_data_header_rejects_control_flags() {
        let mut buf = BytesMut::new();
        buf.put_u16(0x8003); // T bit set -> control message
        buf.put_u16(0);
        buf.put_u32(0x1111);
        let mut bytes = buf.freeze();
        assert!(matches!(
            DataHeader::decode(&mut bytes, 0),
            Err(CodecError::InvalidFlags(_))
        ));
    }

    #[test]
    fn test_data_message_roundtrip() {
        let payload = Bytes::from_static(b"hello l2tpv3");
        let msg = DataMessage::new(DataHeader::new(0x1111), payload.clone());

        let mut buf = BytesMut::new();
        msg.encode(&mut buf);

        let mut bytes = buf.freeze();
        let decoded = DataMessage::decode(&mut bytes, 0).unwrap();
        assert_eq!(decoded.header.session_id, 0x1111);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn test_l2ss_roundtrip() {
        let mut buf = BytesMut::new();
        l2ss::encode(&mut buf, 0x00AB_CDEF);
        assert_eq!(buf.len(), 4);

        let mut bytes = buf.freeze();
        let (valid, seq) = l2ss::decode(&mut bytes).unwrap();
        assert!(valid);
        assert_eq!(seq, 0x00AB_CDEF);
    }

    #[test]
    fn test_l2ss_seq_zero_is_valid() {
        // Sequence numbers begin at zero, which is valid (RFC 3931 §4.6).
        let mut buf = BytesMut::new();
        l2ss::encode(&mut buf, 0);
        let mut bytes = buf.freeze();
        let (valid, seq) = l2ss::decode(&mut bytes).unwrap();
        assert!(valid);
        assert_eq!(seq, 0);
    }

    #[test]
    fn test_l2ss_seq_is_new() {
        assert!(l2ss::seq_is_new(0, 0));
        assert!(l2ss::seq_is_new(1, 0));
        assert!(l2ss::seq_is_new(0x7F_FFFF, 0)); // within half window
        assert!(!l2ss::seq_is_new(0x80_0000, 0)); // too far ahead
        assert!(!l2ss::seq_is_new(0, 1)); // old
        // Wrap-around: 0 is new relative to 0xFFFFFF.
        assert!(l2ss::seq_is_new(0, 0x00FF_FFFF));
    }

    #[test]
    fn test_session_config() {
        let config = DataSessionConfig::new(0x1111, 0x2222)
            .with_tx_cookie(0xDEADBEEFCAFEBABE, 8)
            .with_sequencing();

        assert_eq!(config.cookie_bytes().unwrap().len(), 8);
        assert!(config.tx_sequencing);

        let msg = config.create_message(Bytes::from_static(b"test"));
        assert_eq!(msg.header.session_id, 0x2222);
        assert_eq!(msg.header.cookie_len(), 8);
    }
}