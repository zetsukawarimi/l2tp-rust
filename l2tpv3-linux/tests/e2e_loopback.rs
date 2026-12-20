//! End-to-end loopback test: control connection establishment, session
//! setup (ICRQ/ICRP/ICCN with cookie + sequencing negotiation), and
//! Ethernet frame flow in both directions over UDP — no TAP required.

use std::time::Duration;

use bytes::Bytes;
use l2tpv3_linux::{ControlCommand, EngineBuilder, EngineEvent, SessionCommand};

/// Build a valid Ethernet frame (>= 60 octets).
fn test_frame(fill: u8) -> Bytes {
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(&[0xFF; 6]); // broadcast MAC
    frame[6..12].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4 EtherType
    frame[14] = fill;
    Bytes::from(frame)
}

/// Wait for the first event matching `pred`, or panic on timeout.
async fn wait_for_event(
    rx: &mut tokio::sync::broadcast::Receiver<EngineEvent>,
    timeout: Duration,
    what: &str,
    pred: impl Fn(&EngineEvent) -> bool,
) -> EngineEvent {
    let result = tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    if pred(&evt) {
                        return evt;
                    }
                }
                Err(e) => panic!("event bus error while waiting for {}: {}", what, e),
            }
        }
    })
    .await;

    result.unwrap_or_else(|_| panic!("timed out waiting for {}", what))
}

#[tokio::test]
async fn e2e_control_session_and_data() {
    let total = Duration::from_secs(20);

    // --- Server (LNS side): no TAP, never initiates sessions.
    let server = EngineBuilder::new()
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .hostname("e2e-server".into())
        .build()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let server_handle = server.handle();
    let mut server_events = server.subscribe_events();
    let server_task = tokio::spawn(server.run());

    // --- Client (LAC side): no TAP, auto session on connect.
    let client = EngineBuilder::new()
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .hostname("e2e-client".into())
        .build()
        .await
        .unwrap();
    let client_handle = client.handle();
    let mut client_events = client.subscribe_events();
    let client_task = tokio::spawn(client.run());

    // 1. Client initiates the control connection.
    client_handle
        .control_tx
        .send(ControlCommand::Connect {
            peer_addr: server_addr,
            tunnel_id: None,
        })
        .unwrap();

    wait_for_event(
        &mut server_events,
        total,
        "server ControlConnected",
        |e| matches!(e, EngineEvent::ControlConnected { .. }),
    )
    .await;

    // 2. Session establishment: the client auto-sends ICRQ (auto_session).
    let client_est = wait_for_event(
        &mut client_events,
        total,
        "client SessionEstablished",
        |e| matches!(e, EngineEvent::SessionEstablished { .. }),
    )
    .await;
    let server_est = wait_for_event(
        &mut server_events,
        total,
        "server SessionEstablished",
        |e| matches!(e, EngineEvent::SessionEstablished { .. }),
    )
    .await;

    let client_sid = match client_est {
        EngineEvent::SessionEstablished { session_id, .. } => session_id,
        _ => unreachable!(),
    };
    let server_sid = match server_est {
        EngineEvent::SessionEstablished { session_id, .. } => session_id,
        _ => unreachable!(),
    };

    // 3. Data flow client -> server.
    let frame = test_frame(0x42);
    client_handle
        .session_tx
        .send(SessionCommand::SendFrame {
            session_id: client_sid,
            frame: frame.clone(),
        })
        .unwrap();

    let rx = wait_for_event(
        &mut server_events,
        total,
        "server EthernetRx",
        |e| matches!(e, EngineEvent::EthernetRx { .. }),
    )
    .await;
    match rx {
        EngineEvent::EthernetRx { frame: received, .. } => {
            assert_eq!(received, frame, "client->server frame mismatch");
        }
        _ => unreachable!(),
    }

    // 4. Data flow server -> client (exercises the reverse cookie/seq path).
    let frame2 = test_frame(0x24);
    server_handle
        .session_tx
        .send(SessionCommand::SendFrame {
            session_id: server_sid,
            frame: frame2.clone(),
        })
        .unwrap();

    let rx = wait_for_event(
        &mut client_events,
        total,
        "client EthernetRx",
        |e| matches!(e, EngineEvent::EthernetRx { .. }),
    )
    .await;
    match rx {
        EngineEvent::EthernetRx { frame: received, .. } => {
            assert_eq!(received, frame2, "server->client frame mismatch");
        }
        _ => unreachable!(),
    }

    // 5. Graceful shutdown of both engines.
    let _ = client_handle.shutdown_tx.send(());
    let _ = server_handle.shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(10), async {
        let _ = client_task.await;
        let _ = server_task.await;
    })
    .await
    .expect("engines did not shut down in time");
}

#[tokio::test]
async fn e2e_session_teardown_via_cdn() {
    let total = Duration::from_secs(20);

    let server = EngineBuilder::new()
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .hostname("e2e-teardown-server".into())
        .build()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let server_handle = server.handle();
    let mut server_events = server.subscribe_events();
    let server_task = tokio::spawn(server.run());

    let client = EngineBuilder::new()
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .hostname("e2e-teardown-client".into())
        .build()
        .await
        .unwrap();
    let client_handle = client.handle();
    let mut client_events = client.subscribe_events();
    let client_task = tokio::spawn(client.run());

    client_handle
        .control_tx
        .send(ControlCommand::Connect {
            peer_addr: server_addr,
            tunnel_id: None,
        })
        .unwrap();

    let client_est = wait_for_event(
        &mut client_events,
        total,
        "client SessionEstablished",
        |e| matches!(e, EngineEvent::SessionEstablished { .. }),
    )
    .await;
    let client_sid = match client_est {
        EngineEvent::SessionEstablished { session_id, .. } => session_id,
        _ => unreachable!(),
    };

    // Wait for the server to also establish its side.
    wait_for_event(
        &mut server_events,
        total,
        "server SessionEstablished",
        |e| matches!(e, EngineEvent::SessionEstablished { .. }),
    )
    .await;

    // Client closes the session -> server should see SessionClosed (CDN).
    client_handle
        .session_tx
        .send(SessionCommand::CloseSession {
            session_id: client_sid,
        })
        .unwrap();

    wait_for_event(
        &mut server_events,
        total,
        "server SessionClosed",
        |e| matches!(e, EngineEvent::SessionClosed { .. }),
    )
    .await;

    let _ = client_handle.shutdown_tx.send(());
    let _ = server_handle.shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(10), async {
        let _ = client_task.await;
        let _ = server_task.await;
    })
    .await
    .expect("engines did not shut down in time");
}