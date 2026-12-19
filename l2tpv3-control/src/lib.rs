//! L2TPv3 Control Plane - Re-exports and high-level state machine
//! 
//! This crate provides higher-level control plane abstractions built on l2tpv3-codec

pub use l2tpv3_codec::{
    control::{ControlHeader, ControlMessage, MessageType},
    avp::{Avp, AvpFlags, AvpList, AvpType, AvpValue},
    error::{CodecError, CodecResult},
};

/// Control connection state machine states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    Idle,
    WaitCtlReply,      // Sent SCCRQ
    WaitCtlConnect,    // Sent SCCRP
    Established,
    Stopping,
    Closed,
}

/// Control connection events
#[derive(Debug, Clone)]
pub enum ControlEvent {
    Connected { tunnel_id: u32 },
    Disconnected { tunnel_id: u32, reason: String },
    IncomingCall { session_id: u32, call_serial: u32 },
    CallConnected { session_id: u32 },
    CallDisconnected { session_id: u32, reason: String },
    HelloReceived,
    WanError { session_id: u32, error_code: u16 },
    LinkInfo { session_id: u32, rx_speed: u32, tx_speed: u32 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use l2tpv3_codec::ControlMessage;

    #[test]
    fn test_control_message_types() {
        assert_eq!(MessageType::SCCRQ as u16, 1);
        assert_eq!(MessageType::SCCRP as u16, 2);
        assert_eq!(MessageType::SCCCN as u16, 3);
    }
}