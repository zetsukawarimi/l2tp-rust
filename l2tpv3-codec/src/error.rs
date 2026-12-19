//! Error types for the L2TPv3 codec.

use thiserror::Error;

/// Result type for codec operations.
pub type CodecResult<T> = Result<T, CodecError>;

/// Errors that can occur during L2TPv3 encoding/decoding.
#[derive(Debug, Error)]
pub enum CodecError {
    /// Buffer too small for the operation.
    #[error("buffer too small: need {need} bytes, have {have}")]
    BufferTooSmall {
        /// Bytes required.
        need: usize,
        /// Bytes available.
        have: usize,
    },

    /// Invalid header flags.
    #[error("invalid header flags: {0:#06x}")]
    InvalidFlags(u16),

    /// Unsupported protocol version.
    #[error("unsupported L2TP version: {0} (expected 3)")]
    UnsupportedVersion(u8),

    /// Unknown control message type.
    #[error("unknown control message type: {0}")]
    UnknownMessageType(u16),

    /// Invalid AVP.
    #[error("invalid AVP: {0}")]
    InvalidAvp(String),

    /// AVP length mismatch.
    #[error("AVP length mismatch: expected at least {expected}, got {actual}")]
    AvpLengthMismatch {
        /// Minimum valid length.
        expected: usize,
        /// Encoded length.
        actual: usize,
    },

    /// Missing required AVP.
    #[error("missing required AVP type {0}")]
    MissingRequiredAvp(u16),

    /// Invalid cookie length (must be 0, 4, or 8 bytes).
    #[error("invalid cookie length: {0} (must be 0, 4, or 8)")]
    InvalidCookieLen(usize),

    /// Invalid pseudowire type.
    #[error("invalid pseudowire type: {0}")]
    InvalidPwType(u16),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// UTF-8 conversion error.
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::str::Utf8Error),

    /// UTF-8 conversion error (String).
    #[error("UTF-8 error: {0}")]
    FromUtf8(#[from] std::string::FromUtf8Error),

    /// Generic parse error.
    #[error("parse error: {0}")]
    Parse(String),
}

impl CodecError {
    /// Check if the error is recoverable (e.g., need more data).
    pub fn is_recoverable(&self) -> bool {
        matches!(self, CodecError::BufferTooSmall { .. })
    }
}