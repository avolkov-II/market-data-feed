//! # market-data-feed
//!
//! A kernel-bypass market data feed handler using DPDK 21.11,
//! providing ultra-low-latency UDP multicast parsing for financial
//! trading systems.
//!
//! ## Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────┐
//! │                         Application                         │
//! ├──────────────────────────────────────────────────────────────┤
//! │                    MarketDataFeed (API)                      │
//! ├──────────────────────────────────────────────────────────────┤
//! │  PacketParser  │  OrderBook  │  SessionManager  │  Config   │
//! ├──────────────────────────────────────────────────────────────┤
//! │           DPDK RX Core (kernel bypass, poll-mode)            │
//! ├──────────────────────────────────────────────────────────────┤
//! │                    Physical NIC (82599/XL710)                 │
//! └──────────────────────────────────────────────────────────────┘
//! ```

pub mod config;
pub mod dpdk;
pub mod error;
pub mod feed;
pub mod packet;
pub mod protocol;
pub mod session;

// Re-export the main entry points
pub use config::FeedConfig;
pub use error::FeedError;
pub use feed::MarketDataFeed;
pub use session::SessionManager;

/// Version constant matching Cargo.toml
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default mempool size (number of mbufs)
pub const MEMPOOL_SIZE: usize = 65535;

/// Default mempool cache size per core
pub const MEMPOOL_CACHE_SIZE: usize = 512;
