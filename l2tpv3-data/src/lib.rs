//! L2TPv3 data plane — codec re-exports and session statistics.
//!
//! High-level data-plane abstractions built on `l2tpv3-codec`. The runtime
//! session management lives in `l2tpv3-linux`.

pub use l2tpv3_codec::{
    data::{DataHeader, DataMessage, DataSessionConfig},
    error::{CodecError, CodecResult},
};

/// Data session statistics.
#[derive(Debug, Clone, Default)]
pub struct DataSessionStats {
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Received packets dropped.
    pub rx_dropped: u64,
    /// Transmitted packets dropped.
    pub tx_dropped: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_session_config() {
        let config = DataSessionConfig::new(0x1111, 0x2222)
            .with_sequencing()
            .with_tx_cookie(0xDEADBEEFCAFEBABE, 8);

        assert_eq!(config.local_session_id, 0x1111);
        assert_eq!(config.remote_session_id, 0x2222);
        assert!(config.tx_sequencing);
        assert_eq!(config.tx_cookie_len, 8);
    }
}