//! L2TPv3 Client Example
//! 
//! Connects to L2TPv3 server and establishes Ethernet pseudowire

use std::time::Duration;

use clap::Parser;
use tokio::signal;
use tracing::{info, warn, error};
use tracing_subscriber::{EnvFilter, fmt};

use l2tpv3_linux::{EngineBuilder, ControlCommand, SessionCommand};
use l2tpv3_pw_ethernet::EthernetPwConfig;

#[derive(Parser, Debug)]
#[command(name = "l2tpv3-client", version, about = "L2TPv3 Ethernet PW Client")]
struct Args {
    /// Server address to connect to
    #[arg(short, long, default_value = "127.0.0.1:1701")]
    server: std::net::SocketAddr,

    /// Local bind address
    #[arg(short, long, default_value = "0.0.0.0:0")]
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
    #[arg(long, default_value = "l2tpv3-client")]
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

    /// Auto-create session after connect
    #[arg(long, default_value = "true")]
    auto_session: bool,

    /// Remote session ID (for manual session)
    #[arg(long)]
    remote_session_id: Option<u32>,

    /// Local session ID (for manual session)
    #[arg(long)]
    local_session_id: Option<u32>,

    /// Log level
    #[arg(short, long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Initialize logging
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&args.log_level));
    fmt().with_env_filter(filter).init();

    info!("Starting L2TPv3 Client");
    info!("Server: {}", args.server);
    info!("Bind: {}", args.bind);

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

    // Connect to server
    info!("Connecting to {}", args.server);
    handle.control_tx.send(ControlCommand::Connect {
        peer_addr: args.server,
        tunnel_id: None,
    }).unwrap();

    // Wait for shutdown
    match signal::ctrl_c().await {
        Ok(()) => info!("Shutdown signal received"),
        Err(e) => error!("Failed to listen for shutdown: {}", e),
    }

    engine_task.abort();

    info!("Client stopped");
    Ok(())
}