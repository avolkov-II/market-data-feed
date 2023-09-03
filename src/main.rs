//! market-data-feed — Kernel-bypass market data feed handler.
//!
//! This binary provides a CLI for running the feed. It loads a JSON
//! configuration file, initializes DPDK, and starts receiving market
//! data on the specified multicast groups.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

mod config;
mod dpdk;
mod error;
mod packet;
mod protocol;
mod session;

use config::FeedConfig;
use error::FeedResult;
use packet::Packet;
use protocol::ItchParser;
use session::{SessionId, SessionManager};

/// Command-line arguments.
#[derive(Parser, Debug)]
#[command(name = "market-data-feed", version, about = "Ultra-low-latency market data feed handler using DPDK kernel bypass")]
struct Cli {
    /// Path to the JSON configuration file.
    #[arg(short, long, default_value = "config.json")]
    config: PathBuf,

    /// Number of seconds to run before graceful shutdown (0 = run forever).
    #[arg(short = 't', long, default_value = "0")]
    duration_secs: u64,

    /// Enable verbose debug logging.
    #[arg(short, long)]
    verbose: bool,

    /// Print statistics every N seconds.
    #[arg(short, long, default_value = "10")]
    stats_interval: u64,

    /// Burst size for DPDK RX.
    #[arg(short = 'b', long, default_value_t = 64)]
    burst_size: u16,
}

/// Global shutdown flag.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

fn main() {
    // Parse CLI arguments
    let cli = Cli::parse();

    // Initialize logging
    let filter = if cli.verbose {
        EnvFilter::new("market_data_feed=debug")
    } else {
        EnvFilter::new("market_data_feed=info")
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(true)
        .init();

    info!("market-data-feed starting up");

    // Load configuration
    let config = match FeedConfig::from_file(&cli.config) {
        Ok(cfg) => {
            info!("Loaded configuration from {}", cli.config.display());
            cfg
        }
        Err(e) => {
            error!("Failed to load configuration: {e}");
            std::process::exit(1);
        }
    };

    // Initialize DPDK EAL
    info!("Initializing DPDK EAL");
    if let Err(e) = dpdk::eal_init(&config.eal) {
        error!("EAL init failed: {e}");
        std::process::exit(1);
    }

    // Create mempool
    info!("Creating packet mempool");
    let mempool = match dpdk::Mempool::new("feed_mbuf_pool", 16384, 256, -1) {
        Ok(mp) => mp,
        Err(e) => {
            error!("Mempool creation failed: {e}");
            std::process::exit(1);
        }
    };
    debug!("Mempool: {:?}", mempool);

    // Open and configure port
    info!("Opening port {}", config.port.pci_address);
    let mut port = match dpdk::EthPort::new(&config.port) {
        Ok(p) => p,
        Err(e) => {
            error!("Port open failed: {e}");
            std::process::exit(1);
        }
    };

    if let Err(e) = port.configure_and_start(&mempool, &config.port) {
        error!("Port configuration failed: {e}");
        std::process::exit(1);
    }

    match port.mac_address() {
        Ok(mac) => info!("Port MAC: {mac}"),
        Err(e) => warn!("Could not get MAC: {e}"),
    }

    match port.link_up() {
        Ok(up) => info!("Link: {}", if up { "UP" } else { "DOWN" }),
        Err(e) => warn!("Could not get link status: {e}"),
    }

    // Initialize session manager and ITCH parser
    let mut session_manager = SessionManager::new(config.session.clone());
    let mut parser = ItchParser::new();

    // Statistics
    let mut total_packets: u64 = 0;
    let mut total_messages: u64 = 0;
    let mut total_errors: u64 = 0;
    let mut last_stats = std::time::Instant::now();
    let stats_interval = Duration::from_secs(cli.stats_interval);

    // Setup signal handling
    setup_signal_handler();

    // Allocate mbuf pointer array for RX bursts
    let burst_size = cli.burst_size;
    let mut mbufs: Vec<*mut dpdk::ffi::rte_mbuf> = vec![std::ptr::null_mut(); burst_size as usize];

    info!(
        "Entering main RX loop (burst_size={}, stats_interval={}s)",
        burst_size, cli.stats_interval
    );

    // Main packet processing loop
    while !SHUTDOWN.load(Ordering::Relaxed) {
        // Burst-receive packets
        let nb_rx = unsafe { port.rx_burst(0, &mut mbufs, burst_size) };

        if nb_rx == 0 {
            std::thread::yield_now();
            continue;
        }

        for i in 0..nb_rx as usize {
            let mbuf = mbufs[i];
            if mbuf.is_null() {
                continue;
            }

            // Extract raw packet data
            match unsafe { dpdk::mbuf_to_slice(mbuf) } {
                Ok(data) => {
                    total_packets += 1;

                    // Parse the packet (Ethernet/IP/UDP)
                    let mut packet = Packet::new(data);
                    if let Err(e) = packet.parse() {
                        debug!("Failed to parse packet: {e}");
                        total_errors += 1;
                        unsafe { dpdk::free_mbuf(mbuf) };
                        continue;
                    }

                    // Determine session ID from destination IP:port
                    let session_id = SessionId::new(
                        &packet
                            .dst_ip()
                            .map_or("unknown".to_string(), |ip| ip.to_string()),
                        packet.dst_port().unwrap_or(0),
                    );

                    // Parse ITCH messages from the packet
                    match parser.parse_packet(&packet) {
                        Ok(messages) => {
                            total_messages += messages.len() as u64;

                            for msg in &messages {
                                // Log each message at debug level
                                debug!("{}", msg);

                                // Process through session manager
                                if let Err(e) =
                                    session_manager.process_message(session_id.clone(), msg)
                                {
                                    debug!("Session warning: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            debug!("Parse error: {e}");
                            total_errors += 1;
                        }
                    }
                }
                Err(e) => {
                    debug!("Failed to read mbuf: {e}");
                    total_errors += 1;
                }
            }

            // Free the mbuf back to the pool
            unsafe { dpdk::free_mbuf(mbuf) };
        }

        // Periodic statistics
        if last_stats.elapsed() >= stats_interval {
            let elapsed = last_stats.elapsed().as_secs_f64();
            let pps = total_packets as f64 / elapsed;
            let mps = total_messages as f64 / elapsed;

            info!(
                "Stats: packets={} ({:.0} pps) messages={} ({:.0} mps) errors={} sessions={}",
                total_packets,
                pps,
                total_messages,
                mps,
                total_errors,
                session_manager.active_count()
            );

            // Reap timed-out sessions
            let reaped = session_manager.reap_timed_out();
            if !reaped.is_empty() {
                debug!("Reaped {} stale sessions", reaped.len());
            }

            // Reset counters
            total_packets = 0;
            total_messages = 0;
            total_errors = 0;
            last_stats = std::time::Instant::now();
        }
    }

    info!("Shutting down...");
}

/// Set up signal handlers for graceful shutdown.
fn setup_signal_handler() {
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        let result = unsafe {
            signal_hook::low_level::register(sig, || {
                SHUTDOWN.store(true, Ordering::SeqCst);
            })
        };
        if let Err(e) = result {
            warn!("Failed to register signal handler for {sig}: {e}");
        }
    }
}
