# L2TPv3 Rust Implementation - Build Status

## Project Overview
L2TPv3 (Layer 2 Tunneling Protocol version 3) implementation in Rust for Linux userspace with:
- No IPsec support
- No compression
- MTU > 4000 bytes (jumbo frames)
- Pure Rust implementation
- TUN/TAP interface for Ethernet PW

## Workspace Structure
```
l2tp/
├── Cargo.toml              # Workspace configuration
├── l2tpv3-codec/           # Protocol encoding/decoding (L2TPv3 RFC 3931)
├── l2tpv3-pw-ethernet/     # Ethernet PW support (RFC 4448)
├── l2tpv3-linux/           # Linux userspace implementation
│   ├── src/lib.rs          # Main library exports
│   ├── src/socket.rs       # UDP socket management
│   ├── src/tun.rs          # TUN/TAP interface
│   ├── src/control.rs      # Control connection
│   ├── src/session.rs      # Data session management
│   ├── src/engine.rs       # Main event loop
│   └── Cargo.toml
└── l2tpv3-example/         # Client/Server examples
    ├── src/client.rs
    ├── src/server.rs
    └── Cargo.toml
```

## Build Status: ✅ SUCCESS

```bash
cd /home/zetsu/saas/l2tp && cargo check --all
# Result: Finished `dev` profile, target/sas/l2tp/target
```

## Architecture Decisions

### 1. UDP Socket (`socket.rs`)
- Uses `Arc<tokio::net::UdpSocket>` for shared access
- Provides `recv_from` and `send_to` async methods
- Supports IPv4/IPv6 dual-stack

### 2. TUN/TAP Interface (`tun.rs`)
- Manual TUN/TAP creation using `libc::ioctl`
- Direct ioctl calls:
  - `TUNSETIFF` (0x400454ca) - Create TAP device
  - `TUNSETPERSIST` (0x400454cb) - Make persistable
  - `TUNSETOWNER` (0x400454cc) - Set owner
  - `TUNSETGROUP` (0x400454cd) - Set group
- Uses `ip` command for interface up and MTU configuration

### 3. Control Connection (`control.rs`)
- Implements L2TPv3 control connection state machine
- States: Idle → WaitCtlReply → WaitCtlConnect → Established → Stopping → Closed
- Handles SCCRQ, SCCRP, SCCCN, StopCCN messages
- Supports hello interval and timeout

### 4. Data Session (`session.rs`)
- Ethernet PW (RFC 4448) with PW type 0x0005
- Session uses atomic-based `next_ns`/`next_nr` for sequence numbers
- Supports cookie and sequencing configuration

### 5. Engine (`engine.rs`)
Main event loop using `tokio::select!`:
```
┌─────────────────────────────────────────┐
│              L2TPv3 Engine              │
├─────────────────────────────────────────┤
│  UDP Receive Loop ──► Event Channel    │
│  TAP Receive Loop ──► Event Channel    │
│  Event Handler ──► Message Routing      │
└─────────────────────────────────────────┘
```

Events:
- `EngineEvent::UdpPacket` - Incoming UDP packet
- `EngineEvent::EthernetRx` - Frame from TAP
- `EngineEvent::ControlConnected` - New control connection
- `EngineEvent::ControlDisconnected` - Control connection closed
- `EngineEvent::SessionEstablished` - Data session ready
- `EngineEvent::SessionClosed` - Data session closed
- `EngineEvent::Error` - Error occurred

## Key Fixes Applied

### Error 1: `cannot find type Configuration in module tun`
**Fix**: Removed `tun` crate dependency, implemented TAP creation with raw `ioctl`

### Error 2: `Arc does not implement Copy`
**Fix**: Socket spawn_task pattern - socket spawns receive loop internally

### Error 3: `()` is not a future
**Fix**: `run_tap_loop` made non-async, spawns its own tasks internally

### Error 4: `UdpPacket` variant not found
**Fix**: Added to `EngineEvent` enum and handled in `handle_engine_event`

### Error 5: `from_raw_fd` not found
**Fix**: Added `use std::os::fd::FromRawFd` import

### Error 6: `recv_from` method not found on Arc<UdpSocket>
**Fix**: Added `recv_from` to `UdpSocket` struct, spawns internal receive loop

## Dependencies (Current - Only what's actually used)

```toml
# l2tpv3-linux/Cargo.toml
[dependencies]
bytes = { workspace = true }
byteorder = { workspace = true }
thiserror = { workspace = true }
tokio = { workspace = true }
socket2 = { workspace = true }
tracing = { workspace = true }
hostname = "0.3"
rand = { workspace = true }
libc = { workspace = true }
l2tpv3-codec = { path = "../l2tpv3-codec" }
l2tpv3-pw-ethernet = { path = "../l2tpv3-pw-ethernet" }
```

## Usage Examples

### Server
```rust
let engine = EngineBuilder::new()
    .bind_addr("0.0.0.0:1701".parse().unwrap())
    .hostname("lns-server".into())
    .tap_name(Some("l2tp0".into()))
    .tap_mtu(9000)
    .session_mtu(9000)
    .build()
    .await?;

let handle = engine.handle();
let mut events = engine.event_receiver();

tokio::spawn(async move {
    if let Err(e) = engine.run().await {
        error!("Engine error: {}", e);
    }
});
```

### Client
```rust
// Connect to server
handle.control_tx.send(ControlCommand::Connect {
    peer_addr: "192.168.1.100:1701".parse().unwrap(),
    tunnel_id: None,
}).unwrap();

// Auto-create session happens on ControlConnected event
```

## Testing Notes

1. **TAP Interface Creation**: Requires root privileges or CAP_NET_ADMIN capability
2. **Jumbo Frames**: MTU 9000 bytes configured by default
3. **Ethernet PW**: TAP mode enabled for RFC 4448 Ethernet pseudowires
4. **Control Plane**: Automatic session creation on connection establishment

## Next Steps

1. Implement actual data forwarding from TAP to sessions and vice versa
2. Add MAC learning/forwarding table for proper frame routing
3. Implement proper IPv4/IPv6 address assignment on TAP interface
4. Add unit and integration tests
5. Consider adding keepalive/ping mechanisms
6. Implement proper error recovery and reconnection logic