//! L2TPv3 Data Plane - Re-exports and session management
//! 
//! High-level data plane abstractions built on l2tpv3-codec

pub use l2tpv3_codec::{
    data::{DataHeader, DataMessage, DataSessionConfig},
    error::{CodecError, CodecResult},
};

/// Data session states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSessionState {
    Created,
    WaitConnect,
    Established,
    Closing,
    Closed,
}

/// Data session statistics
#[derive(Debug, Clone, Default)]
pub struct DataSessionStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// Data plane events
#[derive(Debug, Clone)]
pub enum DataEvent {
    SessionEstablished { session_id: u32, tunnel_id: u32 },
    SessionClosed { session_id: u32, tunnel_id: u32, reason: String },
    PacketReceived { session_id: u32, len: usize },
    PacketSent { session_id: u32, len: usize },
    SequenceError { session_id: u32, expected: u16, received: u16 },
    CookieMismatch { session_id: u32 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tpv3_codec::DataSessionConfig;

    #[test]
    fn test_data_session_config() {
        let config = DataSessionConfig::new(0x1111, 0x2222)
            .with_sequencing()
            .with_cookie(0xDEADBEEFCAFEBABE, 8);
        
        assert_eq!(config.local_session_id, 0x1111);
        assert_eq!(config.remote_session_id, 0x2222);
        assert!(config.sequencing);
        assert_eq!(config.cookie_len, 8);
    }
}