//! High-level market data feed handler.
//!
//! `MarketDataFeed` ties together DPDK port management, packet capture,
//! protocol parsing, and session management into a single low-latency
//! pipeline. This is the main entry point for application code.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tracing::{debug, error, info};

use crate::config::FeedConfig;
use crate::dpdk::{self, EthPort, Mempool, PortId};
use crate::error::{FeedError, FeedResult};
use crate::packet::Packet;
use crate::protocol::{FeedMessage, ItchParser};
use crate::session::{SessionId, SessionManager};

/// Default mempool size (number of mbufs).
const MEMPOOL_SIZE: usize = 65536;
/// Default per-core mempool cache size.
const MEMPOOL_CACHE_SIZE: usize = 256;

/// Statistics collected by the feed handler.
#[derive(Debug, Clone, Default)]
pub struct FeedStats {
    /// Total packets received.
    pub packets_received: u64,
    /// Total bytes received.
    pub bytes_received: u64,
    /// Total messages parsed.
    pub messages_parsed: u64,
    /// Total parse errors.
    pub parse_errors: u64,
    /// Total session gaps detected.
    pub gaps_detected: u64,
    /// Packets per second (smoothed).
    pub packets_per_sec: f64,
    /// Messages per second (smoothed).
    pub messages_per_sec: f64,
    /// Current number of active sessions.
    pub active_sessions: usize,
}

/// Callback type for received market data messages.
pub type MessageCallback = Box<dyn Fn(FeedMessage) + Send + 'static>;

/// The main market data feed handler.
///
/// This struct owns the DPDK port, mempool, parser, and session manager.
/// It runs a receive loop on a dedicated thread.
pub struct MarketDataFeed {
    /// DPDK Ethernet port.
    port: Option<EthPort>,
    /// Packet memory pool.
    mempool: Option<Mempool>,
    /// Protocol parser.
    parser: ItchParser,
    /// Session manager.
    session_manager: SessionManager,
    /// Configuration.
    config: FeedConfig,
    /// Running flag.
    running: Arc<AtomicBool>,
    /// Receive thread handle.
    rx_thread: Option<JoinHandle<()>>,
    /// Statistics.
    stats: FeedStats,
    /// Callback for parsed messages.
    callback: Option<MessageCallback>,
}

impl MarketDataFeed {
    /// Create a new market data feed from configuration.
    ///
    /// This does NOT initialize DPDK or start receiving — call `start()`.
    pub fn new(config: FeedConfig) -> Self {
        let session_config = config.session.clone();
        MarketDataFeed {
            port: None,
            mempool: None,
            parser: ItchParser::new(),
            session_manager: SessionManager::new(session_config),
            config,
            running: Arc::new(AtomicBool::new(false)),
            rx_thread: None,
            stats: FeedStats::default(),
            callback: None,
        }
    }

    /// Initialize DPDK EAL, create mempool, and configure the port.
    ///
    /// Must be called before `start()`.
    pub fn init(&mut self) -> FeedResult<()> {
        info!(
            "Initializing market data feed (protocol={})",
            self.config.protocol.protocol
        );

        // 1. Initialize DPDK EAL
        dpdk::eal_init(&self.config.eal)?;
        info!("DPDK EAL initialized");

        // 2. Create memory pool for packet mbufs
        let mempool = Mempool::new(
            "market_data_pool",
            MEMPOOL_SIZE as u32,
            MEMPOOL_CACHE_SIZE as u32,
            -1,
        )?;
        info!(
            "Mempool '{}' created with {} buffers (cache: {})",
            mempool.name(),
            mempool.capacity(),
            MEMPOOL_CACHE_SIZE
        );
        self.mempool = Some(mempool);

        // 3. Probe and configure the Ethernet port
        let port = EthPort::new(&self.config.port)?;
        port.configure_and_start(self.mempool.as_ref().unwrap())?;
        info!(
            "Port {} configured and started (MAC: {}, link: {})",
            self.config.port.pci_address,
            port.mac_address().unwrap_or_else(|_| "unknown".into()),
            port.link_status().unwrap_or_else(|_| "unknown".into())
        );
        self.port = Some(port);

        Ok(())
    }

    /// Register a callback for parsed messages.
    ///
    /// The callback is called from the receive thread.
    pub fn on_message(&mut self, callback: MessageCallback) {
        self.callback = Some(callback);
    }

    /// Start the receive loop on a dedicated thread.
    ///
    /// Panics if `init()` has not been called.
    pub fn start(&mut self) -> FeedResult<()> {
        if self.port.is_none() || self.mempool.is_none() {
            return Err(FeedError::Internal(
                "Feed not initialized. Call init() before start().".into(),
            ));
        }

        self.running.store(true, Ordering::SeqCst);
        let running = self.running.clone();
        let port = self.port.as_ref().unwrap().port_id();
        let callback = self.callback.take();

        let mut session_manager = SessionManager::new(self.config.session.clone());
        let config = self.config.clone();

        self.rx_thread = Some(
            thread::Builder::new()
                .name("feed-rx".into())
                .spawn(move || {
                    if let Err(e) = Self::rx_loop(
                        port,
                        running,
                        callback,
                        &mut session_manager,
                        &config,
                    ) {
                        error!("RX loop terminated with error: {e}");
                    }
                })
                .map_err(|e| FeedError::Internal(format!("Failed to spawn RX thread: {e}")))?,
        );

        info!("Feed receive loop started on thread 'feed-rx'");
        Ok(())
    }

    /// The actual receive loop (runs on a dedicated thread).
    fn rx_loop(
        port_id: PortId,
        running: Arc<AtomicBool>,
        mut callback: Option<MessageCallback>,
        session_manager: &mut SessionManager,
        _config: &FeedConfig,
    ) -> FeedResult<()> {
        let port_id_raw = port_id.0;
        let queue_id = 0u16;
        let burst_size = 64;

        let mut mbufs: Vec<*mut dpdk::ffi::rte_mbuf> =
            vec![std::ptr::null_mut(); burst_size];

        let mut parser = ItchParser::new();
        let mut stats = FeedStats::default();
        let mut last_stats_time = std::time::Instant::now();

        info!("RX loop entering poll mode on port {port_id_raw}");

        while running.load(Ordering::SeqCst) {
            let nb_rx = unsafe {
                dpdk::ffi::rte_eth_rx_burst(
                    port_id_raw,
                    queue_id,
                    mbufs.as_mut_ptr(),
                    burst_size as u16,
                )
            };

            if nb_rx == 0 {
                std::hint::spin_loop();
                continue;
            }

            stats.packets_received += nb_rx as u64;

            for i in 0..nb_rx as usize {
                let mbuf = mbufs[i];
                if mbuf.is_null() {
                    continue;
                }

                // Extract UDP payload
                let payload = unsafe {
                    match dpdk::mbuf_udp_payload(mbuf) {
                        Ok(p) => p,
                        Err(e) => {
                            stats.parse_errors += 1;
                            debug!("Packet parse error: {e}");
                            dpdk::ffi::rte_pktmbuf_free(mbuf);
                            continue;
                        }
                    }
                };

                stats.bytes_received += payload.len() as u64;

                // Parse packet metadata (Ethernet/IP/UDP headers)
                let mut packet = Packet::new(payload);
                if let Err(e) = packet.parse() {
                    stats.parse_errors += 1;
                    debug!("Packet metadata parse error: {e}");
                    unsafe { dpdk::ffi::rte_pktmbuf_free(mbuf) };
                    continue;
                }

                // Parse ITCH messages from the packet payload
                match parser.parse_packet(&packet) {
                    Ok(messages) => {
                        stats.messages_parsed += messages.len() as u64;

                        for msg in &messages {
                            // Update session tracking
                            let session_id = SessionId::new(
                                &packet.dst_ip().unwrap_or("unknown"),
                                packet.dst_port(),
                            );

                            if let Err(e) =
                                session_manager.process_message(session_id, msg)
                            {
                                debug!("Session error: {e}");
                                stats.gaps_detected += 1;
                            }

                            // Dispatch to callback
                            if let Some(ref mut cb) = callback {
                                cb(msg.clone());
                            }
                        }
                    }
                    Err(e) => {
                        stats.parse_errors += 1;
                        debug!("ITCH parse error: {e}");
                    }
                }

                // Free the mbuf
                unsafe {
                    dpdk::ffi::rte_pktmbuf_free(mbuf);
                }
            }

            // Periodic stats logging (every 10 seconds)
            let elapsed = last_stats_time.elapsed();
            if elapsed >= Duration::from_secs(10) {
                let pps = stats.packets_received as f64 / elapsed.as_secs_f64();
                let mps = stats.messages_parsed as f64 / elapsed.as_secs_f64();
                info!(
                    "RX stats: pkts={} msgs={} errs={} gaps={} {:.0} pps {:.0} mps sessions={}",
                    stats.packets_received,
                    stats.messages_parsed,
                    stats.parse_errors,
                    stats.gaps_detected,
                    pps,
                    mps,
                    session_manager.active_count(),
                );
                stats = FeedStats::default();
                last_stats_time = std::time::Instant::now();
            }

            // Reap timed-out sessions
            let reaped = session_manager.reap_timed_out();
            if !reaped.is_empty() {
                debug!("Reaped {} timed-out sessions", reaped.len());
            }
        }

        Ok(())
    }

    /// Get a reference to the feed statistics.
    pub fn stats(&self) -> &FeedStats {
        &self.stats
    }

    /// Get a reference to the session manager.
    pub fn session_manager(&self) -> &SessionManager {
        &self.session_manager
    }

    /// Get a mutable reference to the session manager.
    pub fn session_manager_mut(&mut self) -> &mut SessionManager {
        &mut self.session_manager
    }
}

impl Drop for MarketDataFeed {
    fn drop(&mut self) {
        if self.running.load(Ordering::SeqCst) {
            self.running.store(false, Ordering::SeqCst);
        }
        if let Some(handle) = self.rx_thread.take() {
            let _ = handle.join();
        }
    }
}
