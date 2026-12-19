//! L2TPv3 Data Plane Header (RFC 3931 Section 4.2)
//! Handles data message header with optional cookie, sequence, offset

use bytes::{Buf, BufMut, Bytes, BytesMut};
use crate::{
    error::{CodecError, CodecResult},
    read_u16, read_u32, read_u64, write_u16, write_u32, write_u64,
    data_flags, DATA_HEADER_MIN_SIZE, HeaderFlags, L2TP_VERSION,
};

/// L2TPv3 Data Header
/// 
/// Format (RFC 3931 Section 4.2):
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |T|L|x|x|S|x|O|P|x|x|x|x|x|x|x|x|  Ver=3  |     Length (opt)      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Tunnel ID                                  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Session ID                                 |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Cookie (optional, 0/4/8 bytes)             |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |           Ns (opt)              |           Nr (opt)            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                     Offset Size (opt)                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Offset (opt)                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Payload...
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataHeader {
    /// Header flags
    pub flags: u16,
    /// Total length (if L bit set)
    pub length: Option<u16>,
    /// Tunnel ID
    pub tunnel_id: u32,
    /// Session ID
    pub session_id: u32,
    /// Cookie (0, 4, or 8 bytes)
    pub cookie: Option<Bytes>,
    /// Send sequence number (Ns)
    pub ns: Option<u16>,
    /// Receive sequence number (Nr)
    pub nr: Option<u16>,
    /// Offset size (if O bit set)
    pub offset_size: Option<u16>,
    /// Offset value (if O bit set)
    pub offset: Option<u32>,
}

impl DataHeader {
    /// Minimum header size (flags + tunnel_id + session_id)
    pub const MIN_SIZE: usize = 4 + 4 + 2; // Actually: flags(2) + len(2) + tunnel(4) + session(4) = 12 when L=1
    
    /// Create new data header
    pub fn new(tunnel_id: u32, session_id: u32) -> Self {
        Self {
            flags: data_flags(false, false, false, false),
            length: None,
            tunnel_id,
            session_id,
            cookie: None,
            ns: None,
            nr: None,
            offset_size: None,
            offset: None,
        }
    }

    /// Create with cookie (4 or 8 bytes)
    pub fn with_cookie(tunnel_id: u32, session_id: u32, cookie: Bytes) -> Self {
        let mut h = Self::new(tunnel_id, session_id);
        h.set_cookie(cookie);
        h
    }

    /// Create with sequence numbers
    pub fn with_sequence(tunnel_id: u32, session_id: u32, ns: u16, nr: u16) -> Self {
        let mut h = Self::new(tunnel_id, session_id);
        h.set_sequence(ns, nr);
        h
    }

    /// Create full header with cookie and sequence
    pub fn full(tunnel_id: u32, session_id: u32, cookie: Bytes, ns: u16, nr: u16) -> Self {
        let mut h = Self::new(tunnel_id, session_id);
        h.set_cookie(cookie);
        h.set_sequence(ns, nr);
        h
    }

    /// Set cookie (must be 0, 4, or 8 bytes)
    pub fn set_cookie(&mut self, cookie: Bytes) {
        match cookie.len() {
            0 => self.cookie = None,
            4 | 8 => {
                self.cookie = Some(cookie);
                // Cookie presence indicated by non-zero length in practice
                // RFC 3931 doesn't have explicit cookie bit - it's negotiated
            }
            _ => panic!("Cookie must be 0, 4, or 8 bytes"),
        }
    }

    /// Set sequence numbers
    pub fn set_sequence(&mut self, ns: u16, nr: u16) {
        self.ns = Some(ns);
        self.nr = Some(nr);
        self.flags |= HeaderFlags::SEQUENCE.bits();
    }

    /// Set offset (for L2TPv3 offset field)
    pub fn set_offset(&mut self, offset_size: u16, offset: u32) {
        self.offset_size = Some(offset_size);
        self.offset = Some(offset);
        self.flags |= HeaderFlags::OFFSET.bits();
    }

    /// Calculate header size
    pub fn header_size(&self) -> usize {
        let mut size = 2; // flags
        if self.length.is_some() { size += 2; }
        size += 4 + 4; // tunnel_id + session_id
        if let Some(c) = &self.cookie { size += c.len(); }
        if self.ns.is_some() { size += 4; } // ns + nr
        if self.offset_size.is_some() { size += 2 + 4; } // offset_size + offset
        size
    }

    /// Encode header to buffer
    pub fn encode(&self, buf: &mut BytesMut) {
        let mut flags = self.flags;
        
        // Ensure version is set
        flags = (flags & !HeaderFlags::VERSION_MASK.bits()) | (L2TP_VERSION as u16);
        // Data message: type bit = 0
        flags &= !HeaderFlags::TYPE_CONTROL.bits();

        write_u16(buf, flags);

        if let Some(len) = self.length {
            write_u16(buf, len);
        }

        write_u32(buf, self.tunnel_id);
        write_u32(buf, self.session_id);

        if let Some(cookie) = &self.cookie {
            buf.put_slice(cookie);
        }

        if let (Some(ns), Some(nr)) = (self.ns, self.nr) {
            write_u16(buf, ns);
            write_u16(buf, nr);
        }

        if let (Some(offset_size), Some(offset)) = (self.offset_size, self.offset) {
            write_u16(buf, offset_size);
            write_u32(buf, offset);
        }
    }

    /// Decode header from buffer
    /// Note: cookie length must be known from session setup (negotiated in control plane)
    pub fn decode(buf: &mut Bytes, cookie_len: usize) -> CodecResult<Self> {
        if buf.remaining() < 10 { // flags + length + tunnel_id + session_id (min with L=1)
            return Err(CodecError::BufferTooSmall { need: 10, have: buf.remaining() });
        }

        let flags = read_u16(buf)?;
        
        // Validate version
        let version = flags & HeaderFlags::VERSION_MASK.bits();
        if version != L2TP_VERSION as u16 {
            return Err(CodecError::UnsupportedVersion(version as u8));
        }

        // Validate type bit (must be data = 0)
        if flags & HeaderFlags::TYPE_CONTROL.bits() != 0 {
            return Err(CodecError::InvalidFlags(flags));
        }

        let length = if flags & HeaderFlags::LENGTH.bits() != 0 {
            Some(read_u16(buf)?)
        } else {
            None
        };

        let tunnel_id = read_u32(buf)?;
        let session_id = read_u32(buf)?;

        let cookie = if cookie_len > 0 {
            if buf.remaining() < cookie_len {
                return Err(CodecError::BufferTooSmall { need: cookie_len, have: buf.remaining() });
            }
            Some(buf.split_to(cookie_len))
        } else {
            None
        };

        let (ns, nr) = if flags & HeaderFlags::SEQUENCE.bits() != 0 {
            if buf.remaining() < 4 {
                return Err(CodecError::BufferTooSmall { need: 4, have: buf.remaining() });
            }
            (Some(read_u16(buf)?), Some(read_u16(buf)?))
        } else {
            (None, None)
        };

        let (offset_size, offset) = if flags & HeaderFlags::OFFSET.bits() != 0 {
            if buf.remaining() < 6 {
                return Err(CodecError::BufferTooSmall { need: 6, have: buf.remaining() });
            }
            (Some(read_u16(buf)?), Some(read_u32(buf)?))
        } else {
            (None, None)
        };

        Ok(Self {
            flags,
            length,
            tunnel_id,
            session_id,
            cookie,
            ns,
            nr,
            offset_size,
            offset,
        })
    }

    /// Check if sequence numbers present
    pub fn has_sequence(&self) -> bool {
        self.ns.is_some()
    }

    /// Check if cookie present
    pub fn has_cookie(&self) -> bool {
        self.cookie.is_some()
    }

    /// Get cookie length
    pub fn cookie_len(&self) -> usize {
        self.cookie.as_ref().map(|c| c.len()).unwrap_or(0)
    }
}

/// Complete L2TPv3 Data Message
#[derive(Debug, Clone)]
pub struct DataMessage {
    pub header: DataHeader,
    pub payload: Bytes,
}

impl DataMessage {
    /// Create new data message
    pub fn new(header: DataHeader, payload: Bytes) -> Self {
        Self { header, payload }
    }

    /// Create simple data message (no cookie, no sequence)
    pub fn simple(tunnel_id: u32, session_id: u32, payload: Bytes) -> Self {
        let header = DataHeader::new(tunnel_id, session_id);
        Self { header, payload }
    }

    /// Create with cookie and sequence
    pub fn sequenced(tunnel_id: u32, session_id: u32, cookie: Bytes, ns: u16, nr: u16, payload: Bytes) -> Self {
        let header = DataHeader::full(tunnel_id, session_id, cookie, ns, nr);
        Self { header, payload }
    }

    /// Total wire length
    pub fn wire_len(&self) -> usize {
        self.header.header_size() + self.payload.len()
    }

    /// Encode full message
    pub fn encode(&self, buf: &mut BytesMut) {
        let total_len = self.wire_len();
        // Update length in header if L bit set
        let mut header = self.header.clone();
        if header.flags & HeaderFlags::LENGTH.bits() != 0 {
            header.length = Some(total_len as u16);
        }
        header.encode(buf);
        buf.put_slice(&self.payload);
    }

    /// Decode data message
    /// cookie_len and has_sequence must be known from session context
    pub fn decode(buf: &mut Bytes, cookie_len: usize, has_sequence: bool) -> CodecResult<Self> {
        let header = DataHeader::decode(buf, cookie_len)?;
        
        // Verify sequence flag matches expectation
        if header.has_sequence() != has_sequence {
            return Err(CodecError::InvalidAvp(format!(
                "Sequence flag mismatch: expected {}, got {}",
                has_sequence, header.has_sequence()
            )));
        }

        let payload = buf.copy_to_bytes(buf.remaining());
        Ok(Self { header, payload })
    }
}

/// Session context for data plane (negotiated via control plane)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSessionConfig {
    /// Local session ID
    pub local_session_id: u32,
    /// Remote session ID
    pub remote_session_id: u32,
    /// Cookie length (0, 4, or 8)
    pub cookie_len: usize,
    /// Cookie value (if 4 or 8 bytes)
    pub cookie: Option<u64>,
    /// Whether sequence numbers are enabled
    pub sequencing: bool,
    /// Whether offset field is used
    pub offset: bool,
    /// Next send sequence number
    pub next_ns: u16,
    /// Expected receive sequence number
    pub next_nr: u16,
}

impl DataSessionConfig {
    /// Create new session config
    pub fn new(local_session_id: u32, remote_session_id: u32) -> Self {
        Self {
            local_session_id,
            remote_session_id,
            cookie_len: 0,
            cookie: None,
            sequencing: false,
            offset: false,
            next_ns: 1,
            next_nr: 1,
        }
    }

    /// Set cookie (4 or 8 bytes)
    pub fn with_cookie(mut self, cookie: u64, len: usize) -> Self {
        assert!(len == 4 || len == 8);
        self.cookie_len = len;
        self.cookie = Some(cookie);
        self
    }

    /// Enable sequencing
    pub fn with_sequencing(mut self) -> Self {
        self.sequencing = true;
        self
    }

    /// Enable offset
    pub fn with_offset(mut self) -> Self {
        self.offset = true;
        self
    }

    /// Get cookie as bytes
    pub fn cookie_bytes(&self) -> Option<Bytes> {
        self.cookie.map(|c| {
            let mut bytes = BytesMut::with_capacity(self.cookie_len);
            if self.cookie_len == 4 {
                bytes.put_u32(c as u32);
            } else {
                bytes.put_u64(c);
            }
            bytes.freeze()
        })
    }

    /// Create data header for outgoing packet
    pub fn create_header(&self) -> DataHeader {
        let mut header = DataHeader::new(0, self.remote_session_id); // tunnel_id set by transport
        if let Some(cookie) = self.cookie_bytes() {
            header.set_cookie(cookie);
        }
        if self.sequencing {
            header.set_sequence(self.next_ns, self.next_nr);
        }
        header
    }

    /// Create full data message
    pub fn create_message(&self, tunnel_id: u32, payload: Bytes) -> DataMessage {
        let mut header = self.create_header();
        header.tunnel_id = tunnel_id;
        DataMessage::new(header, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_data_header_simple() {
        let header = DataHeader::new(0x11111111, 0x22222222);
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = DataHeader::decode(&mut bytes, 0).unwrap();
        
        assert_eq!(decoded.tunnel_id, 0x11111111);
        assert_eq!(decoded.session_id, 0x22222222);
        assert!(!decoded.has_sequence());
        assert!(!decoded.has_cookie());
    }

    #[test]
    fn test_data_header_with_cookie_8() {
        let cookie = Bytes::from_static(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let header = DataHeader::with_cookie(0x11111111, 0x22222222, cookie.clone());
        
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = DataHeader::decode(&mut bytes, 8).unwrap();
        
        assert_eq!(decoded.cookie, Some(cookie));
        assert_eq!(decoded.cookie_len(), 8);
    }

    #[test]
    fn test_data_header_with_sequence() {
        let header = DataHeader::with_sequence(0x11111111, 0x22222222, 100, 50);
        
        let mut buf = BytesMut::new();
        header.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = DataHeader::decode(&mut bytes, 0).unwrap();
        
        assert_eq!(decoded.ns, Some(100));
        assert_eq!(decoded.nr, Some(50));
        assert!(decoded.has_sequence());
    }

    #[test]
    fn test_data_message_full() {
        let cookie = Bytes::from_static(&[0xAA, 0xBB, 0xCC, 0xDD]);
        let payload = Bytes::from_static(b"Hello L2TPv3 Data Plane!");
        
        let msg = DataMessage::sequenced(0x11111111, 0x22222222, cookie, 1, 1, payload.clone());
        
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        
        let mut bytes = buf.freeze();
        let decoded = DataMessage::decode(&mut bytes, 4, true).unwrap();
        
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.header.ns, Some(1));
        assert_eq!(decoded.header.nr, Some(1));
    }

    #[test]
    fn test_session_config() {
        let config = DataSessionConfig::new(0x1111, 0x2222)
            .with_cookie(0xDEADBEEFCAFEBABE, 8)
            .with_sequencing();
        
        assert_eq!(config.cookie_len, 8);
        assert!(config.sequencing);
        
        let cookie_bytes = config.cookie_bytes().unwrap();
        assert_eq!(cookie_bytes.len(), 8);
        
        let msg = config.create_message(0x3333, Bytes::from_static(b"test"));
        assert_eq!(msg.header.tunnel_id, 0x3333);
        assert_eq!(msg.header.session_id, 0x2222);
        assert_eq!(msg.header.cookie_len(), 8);
        assert!(msg.header.has_sequence());
    }
}