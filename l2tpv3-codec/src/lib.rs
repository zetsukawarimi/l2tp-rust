//! L2TPv3 (RFC 3931) header codec.
//!
//! Handles serialization/parsing of:
//! - Control message header and messages (SCCRQ, SCCRP, SCCCN, StopCCN, Hello,
//!   ACK, ICRQ, ICRP, ICCN, OCRQ, OCRP, OCCN, CDN, WEN, SLI) — RFC 3931 §3.2.1, §5, §6
//! - Data message header over UDP (with optional cookie) — RFC 3931 §4.1.2.1
//! - AVP encoding for control messages — RFC 3931 §5.1
//! - Default L2-Specific Sublayer (sequencing) — RFC 3931 §4.6

#![warn(missing_docs, rust_2018_idioms)]

pub mod avp;
pub mod control;
pub mod data;
pub mod error;

pub use avp::{Avp, AvpFlags, AvpList, AvpType, AvpValue};
pub use control::{ControlHeader, ControlMessage, MessageType};
pub use data::{DataHeader, DataMessage, DataSessionConfig};
pub use error::{CodecError, CodecResult};

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// L2TP protocol version (always 3 for L2TPv3, RFC 3931 §3.2.1).
pub const L2TP_VERSION: u8 = 3;

/// Fixed size of the L2TPv3 control message header (RFC 3931 §3.2.1):
/// flags(2) + length(2) + control connection ID(4) + Ns(2) + Nr(2) = 12 bytes.
pub const CONTROL_HEADER_FIXED_SIZE: usize = 12;

/// Size of the L2TPv3 data header over UDP without cookie (RFC 3931 §4.1.2.1):
/// flags(2) + reserved(2) + session ID(4) = 8 bytes.
pub const DATA_HEADER_SIZE: usize = 8;

/// Size of the Default L2-Specific Sublayer (RFC 3931 §4.6): 4 bytes.
pub const L2SS_SIZE: usize = 4;

bitflags::bitflags! {
    /// Bits in the first 16 bits of an L2TPv3 header (RFC 3931 §3.2.1, §10.5).
    ///
    /// Note: the version field occupies only the low 4 bits (`VERSION_MASK`).
    /// The O and P bits are L2TPv2 legacy and are reserved (zero) in L2TPv3.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct HeaderFlags: u16 {
        /// T bit: 1 = control message, 0 = data message.
        const TYPE_CONTROL = 0x8000;
        /// L bit: length field present (control messages only).
        const LENGTH = 0x4000;
        /// S bit: sequence numbers present (control messages only).
        const SEQUENCE = 0x0800;
        /// Offset field present (L2TPv2 legacy; reserved in L2TPv3).
        const OFFSET = 0x0200;
        /// Priority bit (L2TPv2 legacy; reserved in L2TPv3).
        const PRIORITY = 0x0100;
        /// Version field mask (low 4 bits); must equal 3.
        const VERSION_MASK = 0x000F;
    }
}

/// Validate the version field of an L2TPv3 header flags word.
pub fn check_version(flags: u16) -> CodecResult<()> {
    let version = flags & HeaderFlags::VERSION_MASK.bits();
    if version != L2TP_VERSION as u16 {
        return Err(CodecError::UnsupportedVersion(version as u8));
    }
    Ok(())
}

/// Build the flags word for a control message (RFC 3931 §3.2.1).
/// The L and S bits MUST be set for L2TPv3 control messages.
pub fn control_flags(length_present: bool, sequence: bool) -> u16 {
    let mut flags = HeaderFlags::TYPE_CONTROL.bits() | (L2TP_VERSION as u16);
    if length_present {
        flags |= HeaderFlags::LENGTH.bits();
    }
    if sequence {
        flags |= HeaderFlags::SEQUENCE.bits();
    }
    flags
}

/// Build the flags word for a data message over UDP (RFC 3931 §4.1.2.1):
/// T=0, all other flag bits reserved (0), version = 3.
pub fn data_flags() -> u16 {
    L2TP_VERSION as u16
}

/// Write a u16 in network byte order.
#[inline]
pub fn write_u16(buf: &mut BytesMut, val: u16) {
    buf.put_u16(val);
}

/// Write a u32 in network byte order.
#[inline]
pub fn write_u32(buf: &mut BytesMut, val: u32) {
    buf.put_u32(val);
}

/// Read a u16 in network byte order, bounds-checked.
#[inline]
pub fn read_u16(buf: &mut Bytes) -> CodecResult<u16> {
    if buf.remaining() < 2 {
        return Err(CodecError::BufferTooSmall {
            need: 2,
            have: buf.remaining(),
        });
    }
    Ok(buf.get_u16())
}

/// Read a u32 in network byte order, bounds-checked.
#[inline]
pub fn read_u32(buf: &mut Bytes) -> CodecResult<u32> {
    if buf.remaining() < 4 {
        return Err(CodecError::BufferTooSmall {
            need: 4,
            have: buf.remaining(),
        });
    }
    Ok(buf.get_u32())
}