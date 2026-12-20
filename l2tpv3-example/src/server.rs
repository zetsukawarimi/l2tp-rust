//! L2TPv3 server example.
//!
//! Runs as an L2TPv3 LNS accepting incoming control connections and
//! terminating Ethernet pseudowires on a TAP interface.

use std::time::Duration;

use clap::Parser;
use tokio::signal;
use tracing::{error, info};
use tracing_subscriber::{fmt, EnvFilter};

use l2tpv3_linux::EngineBuilder;

#[derive(Parser, Debug)]
#[command(name = "l2tpv3-server", version, about = "L2TPv3 Ethernet PW server (LNS)")]
struct Args {
    /// Bind address for L2TP UDP.
    #[arg(short, long, default_value = "0.0.0.0:1701")]
    bind: std::net::SocketAddr,

    /// TAP interface name.
    #[arg(short, long, default_value = "l2tp0")]
    tap: String,

    /// Run without a TAP interface (frames surfaced as log events only).
    #[arg(long, default_value_t = false)]
    no_tap: bool,

    /// TAP MTU.
    #[arg(long, default_value = "9000")]
    tap_mtu: usize,

    /// IPv4 address (CIDR) assigned to the TAP interface.
    /// Removed automatically when the server stops.
    #[arg(long, default_value = "10.0.0.1/24")]
    tap_ipv4: String,

    /// Session MTU.
    #[arg(long, default_value = "9000")]
    session_mtu: usize,

    /// Hostname for the control connection.
    #[arg(long, default_value = "l2tpv3-server")]
    hostname: String,

    /// Hello interval (seconds).
    #[arg(long, default_value = "60")]
    hello_interval: u64,

    /// Control timeout (seconds).
    #[arg(long, default_value = "180")]
    control_timeout: u64,

    /// Enable data sequencing.
    #[arg(long, default_value = "true")]
    sequencing: bool,

    /// Cookie length (0, 4, 8).
    #[arg(long, default_value = "8")]
    cookie_len: usize,

    /// Log level.
    #[arg(short, long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    // Initialize logging.
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&args.log_level));
    fmt().with_env_filter(filter).init();

    info!("Starting L2TPv3 server");
    info!("Bind: {}", args.bind);
    if args.no_tap {
        info!("TAP: disabled");
    } else {
        info!(
            "TAP: {} (MTU: {}, IPv4: {}) — auto-removed on stop",
            args.tap, args.tap_mtu, args.tap_ipv4
        );
    }
    info!("Session MTU: {}", args.session_mtu);

    // Build the engine.
    let mut builder = EngineBuilder::new()
        .bind_addr(args.bind)
        .hostname(args.hostname.clone())
        .session_mtu(args.session_mtu)
        .hello_interval(Duration::from_secs(args.hello_interval))
        .control_timeout(Duration::from_secs(args.control_timeout))
        .default_sequencing(args.sequencing)
        .default_cookie_len(args.cookie_len)
        // The server responds to incoming ICRQ; it never initiates sessions.
        .auto_session(false);

    if !args.no_tap {
        builder = builder
            .tap_name(args.tap.clone())
            .tap_mtu(args.tap_mtu)
            .tap_ipv4(args.tap_ipv4.clone());
    } else {
        builder = builder.no_tap();
    }

    let engine = builder.build().await?;
    info!("Bound to {}", engine.local_addr()?);

    let handle = engine.handle();

    // Spawn the engine.
    let engine_task = tokio::spawn(async move {
        if let Err(e) = engine.run().await {
            error!("Engine error: {}", e);
        }
    });

    // Wait for shutdown signal.
    match signal::ctrl_c().await {
        Ok(()) => info!("Shutdown signal received"),
        Err(e) => error!("Failed to listen for shutdown: {}", e),
    }

    // Graceful shutdown; if the engine does not stop in time, the process
    // exit cleans up the detached task.
    let _ = handle.shutdown_tx.send(());
    if tokio::time::timeout(Duration::from_secs(5), engine_task)
        .await
        .is_err()
    {
        error!("Engine shutdown timed out");
    }

    info!("Server stopped");
    Ok(())
}