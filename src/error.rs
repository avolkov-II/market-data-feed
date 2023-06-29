//! Error types for the market data feed system.

use std::fmt;

/// Unified error type covering all feed-related failures.
#[derive(Debug)]
pub enum FeedError {
    /// DPDK initialization or runtime error (EAL, mempool, ethdev).
    Dpdk(String),
    /// Failed to initialize the DPDK Environment Abstraction Layer.
    EalInit(String),
    /// No suitable network ports found or port failed to start.
    PortError {
        /// PCI address of the device.
        pci_addr: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Mempool allocation failure (out of hugepage memory).
    MempoolError(String),
    /// Error during packet parsing (malformed data).
    ParseError {
        /// Byte offset where parsing failed.
        offset: usize,
        /// Description of what went wrong.
        detail: String,
    },
    /// Session-level error (sequence gap, stale session, etc.)
    Session(String),
    /// Session sequence gap detected.
    SessionGap {
        /// Session ID.
        session_id: String,
        /// Expected sequence number.
        expected: u64,
        /// Actual sequence number received.
        actual: u64,
    },
    /// Configuration validation error.
    Config(String),
    /// I/O error (unlikely in kernel-bypass, but for logging/files).
    Io(std::io::Error),
    /// Generic internal error with a message.
    Internal(String),
}

/// Convenience result alias using `FeedError`.
pub type FeedResult<T> = Result<T, FeedError>;

impl FeedError {
    /// Create a parse error at the given offset.
    pub fn parse_error(offset: usize, detail: impl Into<String>) -> Self {
        FeedError::ParseError {
            offset,
            detail: detail.into(),
        }
    }

    /// Create a DPDK error from an errno-style return value.
    pub fn from_dpdk_errno(ret: i32, context: &str) -> Self {
        let err = std::io::Error::from_raw_os_error(-ret);
        FeedError::Dpdk(format!("{}: {}", context, err))
    }
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeedError::Dpdk(msg) => write!(f, "DPDK error: {msg}"),
            FeedError::EalInit(msg) => write!(f, "EAL init failed: {msg}"),
            FeedError::PortError { pci_addr, reason } => {
                write!(f, "Port {pci_addr} error: {reason}")
            }
            FeedError::MempoolError(msg) => write!(f, "Mempool error: {msg}"),
            FeedError::ParseError { offset, detail } => {
                write!(f, "Parse error at offset {offset}: {detail}")
            }
            FeedError::Session(msg) => write!(f, "Session error: {msg}"),
            FeedError::SessionGap {
                session_id,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "Session {session_id} gap: expected seq {expected}, got {actual}"
                )
            }
            FeedError::Config(msg) => write!(f, "Config error: {msg}"),
            FeedError::Io(e) => write!(f, "IO error: {e}"),
            FeedError::Internal(msg) => write!(f, "Internal error: {msg}"),
        }
    }
}

impl std::error::Error for FeedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FeedError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for FeedError {
    fn from(e: std::io::Error) -> Self {
        FeedError::Io(e)
    }
}

impl From<String> for FeedError {
    fn from(msg: String) -> Self {
        FeedError::Internal(msg)
    }
}
