//! L2TPv3 Server Example
//! 
//! Runs as L2TPv3 LAC/LNS (server) accepting incoming connections
//! and terminating Ethernet pseudowires on a TAP interface.

use std::time::Duration;

use clap::Parser;
use tokio::signal;
use tracing::{info, warn, error};
use tracing_subscriber::{EnvFilter, fmt};

use l2tpv3_linux::{EngineBuilder, EngineConfig};

#[derive(Parser, Debug)]
#[command(name = "l2tpv3-server", version, about = "L2TPv3 Ethernet PW Server")]
struct Args {
    /// Bind address for L2TP UDP
    #[arg(short, long, default_value = "0.0.0.0:1701")]
    bind: std::net::SocketAddr,

    /// TAP interface name
    #[arg(short, long, default_value = "l2tp0")]
    tap: String,

    /// TAP MTU
    #[arg(long, default_value = "9000")]
    tap_mtu: usize,

    /// Session MTU
    #[arg(long, default_value = "9000")]
    session_mtu: usize,

    /// Hostname for control connection
    #[arg(long, default_value = "l2tpv3-server")]
    hostname: String,

    /// Hello interval (seconds)
    #[arg(long, default_value = "60")]
    hello_interval: u64,

    /// Control timeout (seconds)
    #[arg(long, default_value = "180")]
    control_timeout: u64,

    /// Enable sequencing
    #[arg(long, default_value = "true")]
    sequencing: bool,

    /// Cookie length (0, 4, 8)
    #[arg(long, default_value = "8")]
    cookie_len: usize,

    /// Log level
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Config file
    #[arg(short, long)]
    config: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize logging
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&args.log_level));
    fmt().with_env_filter(filter).init();

    info!("Starting L2TPv3 Server");
    info!("Bind: {}", args.bind);
    info!("TAP: {} (MTU: {})", args.tap, args.tap_mtu);
    info!("Session MTU: {}", args.session_mtu);

    // Build engine
    let mut engine = EngineBuilder::new()
        .bind_addr(args.bind)
        .hostname(args.hostname.clone())
        .tap_name(args.tap.clone())
        .tap_mtu(args.tap_mtu)
        .session_mtu(args.session_mtu)
        .hello_interval(Duration::from_secs(args.hello_interval))
        .control_timeout(Duration::from_secs(args.control_timeout))
        .default_sequencing(args.sequencing)
        .default_cookie_len(args.cookie_len)
        .build()
        .await?;

    let handle = engine.handle();
    
    // Spawn engine
    let engine_task = {
        let handle_clone = handle.clone();
        tokio::spawn(async move {
            let _ = handle_clone; // keep handle alive
            if let Err(e) = engine.run().await {
                error!("Engine error: {}", e);
            }
        })
    };

    // Wait for shutdown signal
    match signal::ctrl_c().await {
        Ok(()) => info!("Shutdown signal received"),
        Err(e) => error!("Failed to listen for shutdown: {}", e),
    }

    // Shutdown
    engine_task.abort();

    info!("Server stopped");
    Ok(())
}