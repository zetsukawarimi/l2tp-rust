//! L2TPv3 control plane — codec re-exports and abstract states.
//!
//! The runtime control-connection state machine (reliable delivery,
//! retransmission, keepalives, session signaling) lives in `l2tpv3-linux`;
//! this crate re-exports the codec-level control types and defines the
//! abstract control-connection states used across the workspace.

pub use l2tpv3_codec::{
    avp::{Avp, AvpFlags, AvpList, AvpType, AvpValue},
    control::{ControlHeader, ControlMessage, MessageType},
    error::{CodecError, CodecResult},
};

/// Control connection states (RFC 3931 §7.2, abstracted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    /// Not connected.
    Idle,
    /// SCCRQ sent, waiting for SCCRP.
    WaitCtlReply,
    /// SCCRP sent, waiting for SCCCN.
    WaitCtlConnect,
    /// Control connection established.
    Established,
    /// StopCCN sent.
    Stopping,
    /// Closed.
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[test]
    fn test_message_type_values() {
        assert_eq!(MessageType::SCCRQ as u16, 1);
        assert_eq!(MessageType::SCCRP as u16, 2);
        assert_eq!(MessageType::SCCCN as u16, 3);
        assert_eq!(MessageType::ICRQ as u16, 10);
        assert_eq!(MessageType::ACK as u16, 20);
    }

    #[test]
    fn test_control_message_roundtrip() {
        let msg = ControlMessage::sccrp(0x2222, "host", "router", 16, &[0x0005]);
        let mut buf = BytesMut::new();
        msg.encode(&mut buf);
        let mut bytes = buf.freeze();
        let decoded = ControlMessage::decode(&mut bytes).unwrap();
        assert_eq!(decoded.message_type, MessageType::SCCRP);
        assert_eq!(
            decoded.get_avp_u32(AvpType::AssignedControlConnectionId),
            Some(0x2222)
        );
    }
}