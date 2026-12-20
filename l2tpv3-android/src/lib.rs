//! L2TPv3 Android client core.
//!
//! This crate is compiled as a `cdylib` and loaded by the Android app. It
//! exposes a small JNI surface (`NativeBridge`) that the Kotlin `VpnService`
//! calls once it has established a TUN interface:
//!
//! * [`start_tunnel`] receives the protected TUN file descriptor and runs the
//!   L2TPv3 engine against it (the engine bridges IP<->Ethernet via the TUN
//!   adapter), then initiates the control connection.
//! * [`stop_tunnel`] shuts the engine down gracefully.
//! * [`is_running`] reports whether a tunnel is currently up.
//!
//! The heavy lifting lives in [`l2tpv3_linux`]; this crate is just the Android
//! glue (fd hand-off + a tokio runtime + lifecycle).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint};
use tracing::error;

use l2tpv3_linux::{ControlCommand, EngineBuilder, EngineHandle};

/// Shared tokio runtime that drives the engine for the life of the process.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// Handle to the currently running tunnel, if any.
static HANDLE: Mutex<Option<EngineHandle>> = Mutex::new(None);

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to create tokio runtime")
    })
}

/// Parse a colon-separated MAC address (`aa:bb:cc:dd:ee:ff`).
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// Start the tunnel over the given TUN fd. Returns 1 on success, 0 on failure.
///
/// # Safety
/// Called from JNI; `fd` must be a valid, open TUN file descriptor owned by the
/// caller (the `VpnService`), kept open for the tunnel's lifetime.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_l2tpv3_android_NativeBridge_startTunnel(
    mut env: JNIEnv,
    _class: JClass,
    fd: jint,
    server_host: JString,
    server_port: jint,
    local_ip: JString,
    local_mac: JString,
) -> jboolean {
    let host: String = match env.get_string(&server_host) {
        Ok(s) => s.into(),
        Err(e) => {
            error!("startTunnel: bad server_host: {}", e);
            return 0;
        }
    };
    let ip_str: String = match env.get_string(&local_ip) {
        Ok(s) => s.into(),
        Err(e) => {
            error!("startTunnel: bad local_ip: {}", e);
            return 0;
        }
    };
    let mac_str: String = match env.get_string(&local_mac) {
        Ok(s) => s.into(),
        Err(e) => {
            error!("startTunnel: bad local_mac: {}", e);
            return 0;
        }
    };

    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        error!("startTunnel: invalid local_ip '{}'", ip_str);
        return 0;
    };
    let Some(mac) = parse_mac(&mac_str) else {
        error!("startTunnel: invalid local_mac '{}'", mac_str);
        return 0;
    };
    let Ok(server_addr) = format!("{}:{}", host, server_port).parse::<SocketAddr>() else {
        error!("startTunnel: invalid server '{}:{}'", host, server_port);
        return 0;
    };

    let ip_bytes = [ip.octets()[0], ip.octets()[1], ip.octets()[2], ip.octets()[3]];

    let result = runtime().block_on(async {
        let builder = EngineBuilder::new()
            .bind_addr("0.0.0.0:0".parse().unwrap())
            .hostname("l2tpv3-android".into())
            .tun_fd(fd, ip_bytes, mac)
            .auto_session(true);
        let engine = builder.build().await?;
        let handle = engine.handle();

        tokio::spawn(async move {
            if let Err(e) = engine.run().await {
                error!("engine error: {}", e);
            }
        });

        if handle
            .control_tx
            .send(ControlCommand::Connect {
                peer_addr: server_addr,
                tunnel_id: None,
            })
            .is_err()
        {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "failed to send connect command",
            )) as Box<dyn std::error::Error + Send + Sync>);
        }
        Ok::<EngineHandle, Box<dyn std::error::Error + Send + Sync>>(handle)
    });

    match result {
        Ok(handle) => {
            *HANDLE.lock().unwrap() = Some(handle);
            1
        }
        Err(e) => {
            error!("startTunnel failed: {}", e);
            0
        }
    }
}

/// Stop the running tunnel, if any.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_l2tpv3_android_NativeBridge_stopTunnel(
    _env: JNIEnv,
    _class: JClass,
) {
    let handle = HANDLE.lock().unwrap().take();
    if let Some(handle) = handle {
        runtime().block_on(async {
            let _ = handle.shutdown_tx.send(());
        });
    }
}

/// Whether a tunnel is currently up. Returns 1 if up, 0 otherwise.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_l2tpv3_android_NativeBridge_isRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if HANDLE.lock().unwrap().is_some() {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_ok() {
        assert_eq!(
            parse_mac("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_mac("02:aa:bb:cc:dd:01"),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01])
        );
    }

    #[test]
    fn parse_mac_bad() {
        assert_eq!(parse_mac("aa:bb:cc"), None);
        assert_eq!(parse_mac("gg:hh:ii:jj:kk:ll"), None);
        assert_eq!(parse_mac(""), None);
    }
}