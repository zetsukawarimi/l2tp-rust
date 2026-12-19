//! Error types for L2TPv3 codec

use thiserror::Error;
use bytes::Bytes;

/// Result type for codec operations
pub type CodecResult<T> = Result<T, CodecError>;

/// Errors that can occur during L2TPv3 encoding/decoding
#[derive(Debug, Error)]
pub enum CodecError {
    /// Buffer too small for operation
    #[error("buffer too small: need {need} bytes, have {have}")]
    BufferTooSmall { need: usize, have: usize },

    /// Invalid header flags
    #[error("invalid header flags: {0:#06x}")]
    InvalidFlags(u16),

    /// Unsupported protocol version
    #[error("unsupported L2TP version: {0} (expected 3)")]
    UnsupportedVersion(u8),

    /// Invalid message type
    #[error("unknown control message type: {0}")]
    UnknownMessageType(u16),

    /// Invalid AVP (Attribute Value Pair)
    #[error("invalid AVP: {0}")]
    InvalidAvp(String),

    /// AVP length mismatch
    #[error("AVP length mismatch: expected {expected}, got {actual}")]
    AvpLengthMismatch { expected: usize, actual: usize },

    /// Missing required AVP
    #[error("missing required AVP type {0}")]
    MissingRequiredAvp(u16),

    /// Duplicate AVP where not allowed
    #[error("duplicate AVP type {0}")]
    DuplicateAvp(u16),

    /// Invalid cookie length (must be 0, 4, or 8 bytes)
    #[error("invalid cookie length: {0} (must be 0, 4, or 8)")]
    InvalidCookieLen(usize),

    /// Sequence number wrap/overflow
    #[error("sequence number overflow")]
    SequenceOverflow,

    /// Invalid pseudowire type
    #[error("invalid pseudowire type: {0}")]
    InvalidPwType(u16),

    /// Checksum/CRC validation failed
    #[error("checksum validation failed")]
    ChecksumFailed,

    /// I/O error
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// UTF-8 conversion error (str)
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::str::Utf8Error),

    /// UTF-8 conversion error (String)
    #[error("UTF-8 error: {0}")]
    FromUtf8(#[from] std::string::FromUtf8Error),

    /// Serialization error (postcard/bincode)
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Generic parsing error
    #[error("parse error: {0}")]
    Parse(String),
}

impl CodecError {
    /// Check if error is recoverable (e.g., need more data)
    pub fn is_recoverable(&self) -> bool {
        matches!(self, CodecError::BufferTooSmall { .. })
    }
}

/// Extension trait for easier error handling
pub trait CodecResultExt<T> {
    /// Convert to std::io::Error for socket operations
    fn into_io_error(self) -> std::io::Result<T>;
}

impl<T> CodecResultExt<T> for CodecResult<T> {
    fn into_io_error(self) -> std::io::Result<T> {
        self.map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}