# L2TPv3 Rust Implementation — Build Status

## Project Overview

L2TPv3 (Layer 2 Tunneling Protocol version 3, RFC 3931) implementation in Rust
for Linux userspace:

- Ethernet pseudowire (IANA PW type 0x0005) terminated on a TAP interface
- Jumbo frames (MTU up to 9000+)
- Reliable control channel: retransmission with exponential backoff,
  piggybacked/explicit acknowledgment (RFC 3931 §4.2, Appendix B)
- Hello keepalives + peer timeout detection
- Cookie + sequencing negotiation (ICRQ/ICRP/ICCN AVPs)
- Default L2-Specific Sublayer sequencing (RFC 3931 §4.6, 24-bit, starts at 0)
- No IPsec, no compression (by design)
- Pure Rust; tokio-based event loop

## Workspace Structure

```
l2tp/
├── Cargo.toml              # Workspace configuration
├── l2tpv3-codec/           # RFC 3931 wire codec
│   ├── src/lib.rs          #   Header flags, constants, BE helpers
│   ├── src/control.rs      #   Control header (12B) + messages (SCCRQ...ACK)
│   ├── src/data.rs         #   Data header over UDP (8B+cookie) + Default L2SS
│   ├── src/avp.rs          #   AVP encoding (RFC 3931 §5.1) + type registry
│   └── src/error.rs        #   Codec errors
├── l2tpv3-control/         # Control-plane re-exports + abstract states
├── l2tpv3-data/            # Data-plane re-exports + statistics types
├── l2tpv3-pw-ethernet/     # Ethernet PW payload processing (VLAN, MAC learning)
├── l2tpv3-linux/           # Linux userspace transport
│   ├── src/socket.rs       #   UDP sockets (non-blocking, dual-stack)
│   ├── src/tun.rs          #   TUN/TAP via ioctl (owns its fd)
│   ├── src/control.rs      #   Control connection state machine + retx/keepalive
│   ├── src/session.rs      #   Data sessions (cookie/seq validation, stats)
│   ├── src/engine.rs       #   Main event loop (UDP + TAP + control + sessions)
│   └── tests/e2e_loopback.rs # End-to-end test (no root needed)
└── l2tpv3-example/         # Client (LAC) / Server (LNS) binaries
```

## Build Status: ✅ ALL GREEN

```bash
cargo check --workspace --all-targets   # 0 errors, 0 warnings
cargo test --workspace                  # 46 passed, 0 failed
```

The e2e test (`l2tpv3-linux/tests/e2e_loopback.rs`) exercises the full stack
over loopback UDP without root: control connection establishment
(SCCRQ/SCCRP/SCCCN), session setup (ICRQ/ICRP/ICCN with cookie + sequencing
negotiation), Ethernet frame flow in both directions, session teardown (CDN),
and graceful shutdown.

## Architecture

### Wire formats (RFC 3931)

- **Control header (12 bytes)**: flags(T|L|S|Ver=3, low 4 bits) + length +
  Control Connection ID + Ns + Nr. Ns/Nr start at 0. Messages carry the
  *recipient's* CCID; each side's own CCID is exchanged via the Assigned
  Control Connection ID AVP (type 61).
- **Data header over UDP (8 bytes + cookie)**: flags(T=0, Ver=3) + reserved +
  Session ID + optional cookie (0/4/8 bytes). No Tunnel ID / length /
  sequence numbers in the header (unlike L2TPv2) — sequencing lives in the
  payload.
- **Default L2-Specific Sublayer (4 bytes)**: S bit (0x4000_0000) + 24-bit
  sequence number starting at 0 (§4.6, Appendix C).
- **AVPs (§5.1)**: M|H|rsvd|Length(10 bits) + Vendor ID(16) + Attribute
  Type(16) + value; Length = 6 + value length (min 6, max 1023).
- **Message types (§3.1)**: SCCRQ=1, SCCRP=2, SCCCN=3, StopCCN=4, Hello=6,
  OCRQ=7, OCRP=8, OCCN=9, ICRQ=10, ICRP=11, ICCN=12, CDN=14, WEN=15, SLI=16,
  ACK=20.

### Control plane (`l2tpv3-linux/src/control.rs`)

State machine: Idle → WaitCtlReply → (SCCRP) → WaitCtlConnect → (SCCCN) →
Established → Stopping → Closed.

Reliable delivery: every sent message is tracked; the peer's Nr acknowledges
outgoing messages; unacknowledged messages are retransmitted with exponential
backoff (capped, ≥31s total cycle per §4.2) until `max_retx`; duplicates are
acked explicitly (Appendix B.2); in-order messages that produce no reply are
acknowledged with an ACK (§6.15). Hello keepalives + `control_timeout` peer
liveness detection run in a per-connection maintenance task.

### Session establishment (ICRQ flow)

The side initiating the control connection (and `auto_session = true`) sends
ICRQ (Local Session ID, Serial Number, PW Type 0x0005, Assigned Cookie,
L2-Specific Sublayer=1, Data Sequencing=2). The responder creates the incoming
session and replies ICRP (its Local Session ID + its cookie). The initiator
learns the remote session ID + cookie, establishes, and sends ICCN; the
responder establishes on ICCN. Data headers use the *recipient's* session ID
and the sender's cookie; receivers validate cookie + sequence.

### Engine (`l2tpv3-linux/src/engine.rs`)

Single event channel consumed by the main `tokio::select!` loop: UDP packets,
TAP frames (blocking reader thread → channel), control/session events. Events
are mirrored to a broadcast bus (`subscribe_events()`) for observability.
Control vs data demultiplexing uses the T bit (RFC 3931 §3.2.1).

## Key fixes applied (vs. initial WIP)

1. **VERSION_MASK** was 0x0FFF, overlapping the S/O/P flag bits — every
   control message with the S bit failed version validation. Now 0x000F
   (4-bit Ver field per RFC 3931 §3.2.1/§10.5).
2. **AVP format** rewritten to RFC 3931 §5.1 (10-bit length field, 16-bit
   vendor ID, separate 16-bit attribute type); encode/decode were mutually
   inconsistent before. TieBreaker now decodes as U64 (was String).
3. **Control header** is now 12 bytes per RFC (the WIP wrote 16 bytes with a
   non-standard Session ID field while claiming 12).
4. **Data header** now matches RFC 3931 §4.1.2.1 (no Tunnel ID/length/ns/nr;
   sequencing moved to the Default L2-Specific Sublayer, 24-bit per §4.6).
5. **Message type values** corrected to §3.1 (ICRQ=10/ICRP=11/ICCN=12/CDN=14/
   WEN=15/SLI=16/ACK=20; 7/8/9 are OCRQ/OCRP/OCCN).
6. **Sockets** are now set non-blocking before tokio registration (tokio
   panics on blocking fds — the engine could not start at all).
7. **Event channel receiver** was dropped in `EngineBuilder` (no incoming
   packet was ever processed); the main loop now consumes it.
8. **TAP reader thread** now actually forwards frames into the event channel
   (previously the receiver side was dropped immediately).
9. **TunInterface owns its `File`** — the WIP closed the fd as soon as
   `create_device` returned (use-after-close; non-persistent TAP destroyed
   instantly).
10. **DataSession sends to the peer address** (was sending to the local bind
    address) and owns a single sequence-number state (the WIP created a new
    EthernetPw per frame, resetting the control-word sequence to 1 every
    time).
11. **seq_lt circular comparison** fixed (was inverted; would have prevented
    acknowledgment of sent messages → spurious retransmission teardowns).
12. TAP creation is now optional (`tap_name: None` / `--no-tap`), so the
    engine runs unprivileged.
13. **Single-host ARP/martian-source drop**: when server and client TAPs share
    one network namespace on the same subnet, the kernel silently dropped the
    peer's ARP (source IP = local on the *other* TAP), so ping failed with 100%
    loss even though the tunnel was up. Each TAP now sets `accept_local=1` on
    creation (best-effort). See troubleshooting below.
14. **Short TAP frames zero-padded to `ETH_ZLEN`** on write so injected frames
    match what physical NICs deliver (defensive; the kernel tolerates shorter
    frames).

## Usage

Build as a regular user, then run the binaries with `sudo` (only the TAP
setup needs `CAP_NET_ADMIN`; cargo itself does not). Do **not** use
`sudo cargo run` — rustup toolchains are installed per user, so root has no
default toolchain and cargo fails to start.

### Server (LNS)

```bash
cargo build --release -p l2tpv3-example
sudo ./target/release/l2tpv3-server --bind 0.0.0.0:1701 --tap l2tp0
```

On start the server automatically:

- creates the TAP interface `l2tp0` (MTU 9000),
- brings it up and assigns the IPv4 address `10.0.0.1/24`
  (override with `--tap-ipv4 192.168.5.1/24`),
- and on stop (Ctrl-C or SIGTERM) the interface — together with its
  address — is destroyed automatically (non-persistent TAP; no manual
  `ip link del` needed).

### Client (LAC)

```bash
cargo build --release -p l2tpv3-example
sudo ./target/release/l2tpv3-client --server 192.168.1.100:1701 --tap l2tp1
```

The client defaults to `10.0.0.2/24` on `l2tp1` (also configurable via
`--tap-ipv4`). Use a different `--tap` name per endpoint when running both
on the same host.

With the default addresses, the tunnel is immediately testable from the
client host once both sides are running:

```bash
ping 10.0.0.1        # server's TAP address, through the tunnel
```

Both binaries accept `--no-tap` to run without privileged TAP setup (frames
are then surfaced as `EngineEvent::EthernetRx` only — useful for testing).

Unprivileged end-to-end verification:

```bash
cargo test -p l2tpv3-linux --test e2e_loopback
```

### Troubleshooting: "interface already exists"

If a run fails with `interface 'l2tp0' already exists`, a previous instance
left the interface behind (or another instance is still running). The engine
now refuses to start in that case instead of failing cryptically. Fix:

```bash
sudo ip link del l2tp0     # destroy the leftover interface
```

The engine guarantees cleanup on normal stop: the TAP is non-persistent, the
persist flag is explicitly cleared on shutdown, and closing the fd destroys
the interface together with its address. If an interface is ever observed
surviving a clean stop, report it — it should not happen.

### Troubleshooting: ping fails with 100% loss on a single host

When the server and client run on the **same host in the same network
namespace** (both TAPs, e.g. `l2tp0` = 10.0.0.1/24 and `l2tp1` = 10.0.0.2/24),
the control connection and session come up, but `ping` can fail with 100% loss
in both directions.

**Cause.** The kernel treats a frame whose source IP is a *local* address
configured on a **different** interface as a "martian" and silently drops it.
On a single host both TAPs live in one namespace, so each side's IP (10.0.0.1 /
10.0.0.2) is local on the *other* TAP. The ARP requests used to resolve the
peer are therefore dropped, name resolution never completes, and ICMP never
starts — even though tcpdump shows the frames arriving and the tunnel counters
match.

**Fix (applied automatically).** Each TAP the engine creates now sets
`accept_local=1`, which relaxes that check for the interface only. Nothing to
do in the normal case.

If the log shows `could not set accept_local=1 ...`, apply it manually before
starting the binaries:

```bash
sudo sysctl -w net.ipv4.conf.default.accept_local=1
```

**Alternative.** Run the two ends in separate network namespaces. The issue
cannot arise there (each namespace sees only one address on the subnet), and it
mirrors a real two-machine deployment:

```bash
# server in one netns, client in another, joined by a veth for the UDP tunnel
sudo ip netns add srvns && sudo ip netns add clins
# ... assign veth addresses, then:
sudo ip netns exec srvns ./target/release/l2tpv3-server --bind 192.168.100.1:1701 --tap srv-tap
sudo ip netns exec clins ./target/release/l2tpv3-client --server 192.168.100.1:1701 --tap cli-tap
```

## Known limitations / next steps

1. **MAC learning/forwarding**: a single TAP forwards to the first
   established session; multi-session TAPs need a forwarding table.
2. **IPsec**: out of scope by design; the data channel is unauthenticated.
   Control message authentication (§4.3) is also not implemented.
3. **OCRQ/OCRP/OCCN** (outgoing-call flow) are parsed but rejected; only the
   ICRQ flow is implemented.
4. **Retransmission of StopCCN** after close is best-effort (250ms wait);
   a full §4.2 retransmission cycle on teardown is not implemented.
5. Cookie/sequencing conventions are symmetric between our own endpoints;
   verify against a third-party stack (e.g. Linux kernel l2tp) before
   interop claims.
6. Only IPv4 is assigned to the TAP interface automatically (IPv6 can be
   added manually with `ip -6 addr add ...`).