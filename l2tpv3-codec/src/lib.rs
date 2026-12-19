//! L2TPv3 (RFC 3931) Header Codec
//! 
//! Handles serialization and parsing of:
//! - Control message header (SCCRQ, SCCRP, SCCCN, StopCCN, Hello, ICRQ, ICRP, ICCN, CDN, WEN, SLI)
//! - Data message header (with optional cookie, sequence)
//! - AVP (Attribute Value Pair) encoding for control messages

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms)]

pub mod avp;
pub mod control;
pub mod data;
pub mod error;

pub use error::{CodecError, CodecResult};
pub use control::{ControlMessage, MessageType, ControlHeader};
pub use data::{DataHeader, DataMessage, DataSessionConfig};
pub use avp::{Avp, AvpFlags, AvpType, AvpList, AvpValue};

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// L2TP Protocol Version (always 3 for L2TPv3)
pub const L2TP_VERSION: u8 = 3;

/// L2TPv3 Control Message Type (RFC 3931 Section 5.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum ControlMessageType {
    /// Start-Control-Connection-Request
    SCCRQ = 1,
    /// Start-Control-Connection-Reply
    SCCRP = 2,
    /// Start-Control-Connection-Connected
    SCCCN = 3,
    /// Stop-Control-Connection-Notification
    StopCCN = 4,
    /// Hello
    Hello = 6,
    /// Incoming-Call-Request
    ICRQ = 7,
    /// Incoming-Call-Reply
    ICRP = 8,
    /// Incoming-Call-Connected
    ICCN = 9,
    /// Call-Disconnect-Notify
    CDN = 10,
    /// WAN-Error-Notify
    WEN = 11,
    /// Set-Link-Info
    SLI = 12,
}

impl ControlMessageType {
    /// Convert from raw u16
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
}

/// L2TPv3 fixed header size (without optional fields)
/// Control: 12 bytes (flags(2) + length(2) + tunnel_id(4) + session_id(4) + ns(2) + nr(2))
/// Data: 4 bytes minimum (flags(2) + length(2) + tunnel_id(4) + session_id(4)) but length can be 0
pub const CONTROL_HEADER_FIXED_SIZE: usize = 12;
pub const DATA_HEADER_MIN_SIZE: usize = 4;

/// Common header flags (RFC 3931 Section 4.1)
bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct HeaderFlags: u16 {
        /// Type: 0 = Data, 1 = Control
        const TYPE_CONTROL = 0x8000;
        /// Length field present
        const LENGTH = 0x4000;
        /// Sequence numbers present (N bit)
        const SEQUENCE = 0x0800;
        /// Offset field present (O bit)
        const OFFSET = 0x0200;
        /// Priority (P bit)
        const PRIORITY = 0x0100;
        /// Version mask (bits 11-0) - always 3 for L2TPv3
        const VERSION_MASK = 0x0FFF;
    }
}

/// Calculate L2TPv3 header flags for control messages
pub fn control_flags(length_present: bool, sequence: bool, offset: bool, priority: bool) -> u16 {
    let mut flags = HeaderFlags::TYPE_CONTROL.bits() | (L2TP_VERSION as u16);
    if length_present { flags |= HeaderFlags::LENGTH.bits(); }
    if sequence { flags |= HeaderFlags::SEQUENCE.bits(); }
    if offset { flags |= HeaderFlags::OFFSET.bits(); }
    if priority { flags |= HeaderFlags::PRIORITY.bits(); }
    flags
}

/// Calculate L2TPv3 header flags for data messages
pub fn data_flags(length_present: bool, sequence: bool, offset: bool, priority: bool) -> u16 {
    let mut flags = (L2TP_VERSION as u16); // Type bit = 0 for data
    if length_present { flags |= HeaderFlags::LENGTH.bits(); }
    if sequence { flags |= HeaderFlags::SEQUENCE.bits(); }
    if offset { flags |= HeaderFlags::OFFSET.bits(); }
    if priority { flags |= HeaderFlags::PRIORITY.bits(); }
    flags
}

/// Trait for messages that can calculate their wire length
pub trait MessageLength {
    /// Total wire length including header and all payload
    fn wire_len(&self) -> usize;
}

/// Helper: write u16 big-endian
#[inline]
pub fn write_u16(buf: &mut BytesMut, val: u16) {
    buf.put_u16(val);
}

/// Helper: write u32 big-endian
#[inline]
pub fn write_u32(buf: &mut BytesMut, val: u32) {
    buf.put_u32(val);
}

/// Helper: write u64 big-endian
#[inline]
pub fn write_u64(buf: &mut BytesMut, val: u64) {
    buf.put_u64(val);
}

/// Helper: read u16 big-endian
#[inline]
pub fn read_u16(buf: &mut Bytes) -> CodecResult<u16> {
    if buf.remaining() < 2 {
        return Err(CodecError::BufferTooSmall { need: 2, have: buf.remaining() });
    }
    Ok(buf.get_u16())
}

/// Helper: read u32 big-endian
#[inline]
pub fn read_u32(buf: &mut Bytes) -> CodecResult<u32> {
    if buf.remaining() < 4 {
        return Err(CodecError::BufferTooSmall { need: 4, have: buf.remaining() });
    }
    Ok(buf.get_u32())
}

/// Helper: read u64 big-endian
#[inline]
pub fn read_u64(buf: &mut Bytes) -> CodecResult<u64> {
    if buf.remaining() < 8 {
        return Err(CodecError::BufferTooSmall { need: 8, have: buf.remaining() });
    }
    Ok(buf.get_u64())
}