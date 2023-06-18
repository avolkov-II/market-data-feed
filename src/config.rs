//! Configuration for the market data feed.
//!
//! All parameters are validated at construction time. The config can be
//! loaded from a JSON file or built programmatically.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;

use crate::error::{FeedError, FeedResult};

/// Top-level configuration for a market data feed instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    /// DPDK EAL configuration.
    pub eal: EalConfig,
    /// Network port configuration.
    pub port: PortConfig,
    /// Multicast group subscriptions.
    pub subscriptions: Vec<MulticastSubscription>,
    /// Session layer parameters.
    #[serde(default)]
    pub session: SessionConfig,
    /// Protocol-specific settings.
    #[serde(default)]
    pub protocol: ProtocolConfig,
}

/// DPDK Environment Abstraction Layer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EalConfig {
    /// Number of memory channels on the platform.
    #[serde(default = "default_channels")]
    pub memory_channels: u32,
    /// Number of hugepages to allocate (MB).
    #[serde(default = "default_hugepages")]
    pub hugepage_memory_mb: u32,
    /// Core mask for DPDK lcores (hex string, e.g. "0xf").
    #[serde(default = "default_core_mask")]
    pub core_mask: String,
    /// PCI addresses of devices to whitelist.
    #[serde(default)]
    pub pci_whitelist: Vec<String>,
    /// Additional EAL arguments passed verbatim.
    #[serde(default)]
    pub extra_args: Vec<String>,
}

fn default_channels() -> u32 {
    4
}
fn default_hugepages() -> u32 {
    1024
}
fn default_core_mask() -> String {
    "0x1".into()
}

/// Physical port configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    /// PCI address of the NIC (e.g. "0000:03:00.0").
    pub pci_address: String,
    /// Number of RX queues.
    #[serde(default = "default_rx_queues")]
    pub rx_queues: u16,
    /// RX queue size in descriptors (must be power of 2).
    #[serde(default = "default_rx_desc")]
    pub rx_descriptors: u16,
    /// Enable RSS (Receive Side Scaling) for load balancing.
    #[serde(default = "default_rss")]
    pub rss_enabled: bool,
    /// MAC address override (optional, empty = use hardware default).
    #[serde(default)]
    pub mac_address: Option<String>,
    /// MTU size (standard: 1500, jumbo: up to 9600).
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Enable hardware flow steering for multicast filtering.
    #[serde(default = "default_flow_steering")]
    pub flow_steering: bool,
}

fn default_rx_queues() -> u16 {
    1
}
fn default_rx_desc() -> u16 {
    4096
}
fn default_rss() -> bool {
    true
}
fn default_mtu() -> u16 {
    9000
}
fn default_flow_steering() -> bool {
    true
}

/// A multicast group subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MulticastSubscription {
    /// Multicast group address.
    pub group_addr: Ipv4Addr,
    /// UDP port.
    pub port: u16,
    /// Source-specific multicast (SSM) source address, if any.
    #[serde(default)]
    pub source_addr: Option<Ipv4Addr>,
    /// VLAN ID (0 = untagged).
    #[serde(default)]
    pub vlan_id: u16,
}

/// Session layer parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// Maximum gap in sequence numbers before session reset.
    #[serde(default = "default_max_gap")]
    pub max_sequence_gap: u32,
    /// Timeout in seconds before an idle session is reclaimed.
    #[serde(default = "default_timeout")]
    pub session_timeout_secs: u64,
    /// Expected protocol session ID prefix (for validation).
    #[serde(default)]
    pub expected_session_id: Option<String>,
}

fn default_max_gap() -> u32 {
    100
}
fn default_timeout() -> u64 {
    300
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            max_sequence_gap: default_max_gap(),
            session_timeout_secs: default_timeout(),
            expected_session_id: None,
        }
    }
}

/// Protocol-specific settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolConfig {
    /// Protocol variant to use (e.g. "ITCH", "OUCH", "FIX_FAST").
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Enable gap fill requests on sequence breaks.
    #[serde(default = "default_gap_fill")]
    pub gap_fill_enabled: bool,
    /// Packet timestamp resolution (nanoseconds).
    #[serde(default = "default_timestamp_resolution")]
    pub timestamp_resolution_ns: u64,
}

fn default_protocol() -> String {
    "ITCH".into()
}
fn default_gap_fill() -> bool {
    true
}
fn default_timestamp_resolution() -> u64 {
    1
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        ProtocolConfig {
            protocol: default_protocol(),
            gap_fill_enabled: default_gap_fill(),
            timestamp_resolution_ns: default_timestamp_resolution(),
        }
    }
}

impl FeedConfig {
    /// Load configuration from a JSON file.
    pub fn from_file(path: impl AsRef<Path>) -> FeedResult<Self> {
        let contents = std::fs::read_to_string(path.as_ref())
            .map_err(|e| FeedError::Config(format!("Cannot read config file: {e}")))?;
        Self::from_json(&contents)
    }

    /// Parse configuration from a JSON string.
    pub fn from_json(json: &str) -> FeedResult<Self> {
        let config: FeedConfig = serde_json::from_str(json)
            .map_err(|e| FeedError::Config(format!("JSON parse error: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration, returning an error for invalid parameters.
    pub fn validate(&self) -> FeedResult<()> {
        // Validate PCI address format
        if !self.port.pci_address.contains(':') {
            return Err(FeedError::Config(format!(
                "Invalid PCI address format: '{}'. Expected format: DDDD:BB:DD.F",
                self.port.pci_address
            )));
        }

        // Validate RX descriptor count is a power of 2
        let desc = self.port.rx_descriptors;
        if desc == 0 || (desc & (desc - 1)) != 0 {
            return Err(FeedError::Config(format!(
                "RX descriptors must be a power of 2, got {desc}"
            )));
        }

        // Validate core mask format
        if !self.eal.core_mask.starts_with("0x") {
            return Err(FeedError::Config(
                "Core mask must be a hex string starting with 0x".into(),
            ));
        }
        if u64::from_str(&self.eal.core_mask[2..]).is_err() {
            return Err(FeedError::Config(format!(
                "Invalid core mask: '{}'",
                self.eal.core_mask
            )));
        }

        // Validate MTU
        if self.port.mtu < 64 || self.port.mtu > 9600 {
            return Err(FeedError::Config(format!(
                "MTU must be between 64 and 9600, got {}",
                self.port.mtu
            )));
        }

        // Validate subscriptions
        if self.subscriptions.is_empty() {
            return Err(FeedError::Config(
                "At least one multicast subscription is required".into(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_config() {
        let json = r#"{
            "eal": {
                "memory_channels": 4,
                "hugepage_memory_mb": 1024,
                "core_mask": "0x1",
                "pci_whitelist": ["0000:03:00.0"]
            },
            "port": {
                "pci_address": "0000:03:00.0",
                "rx_queues": 2,
                "rx_descriptors": 4096,
                "rss_enabled": true,
                "mtu": 9000,
                "flow_steering": true
            },
            "subscriptions": [
                {"group_addr": "224.0.113.1", "port": 10100}
            ]
        }"#;

        let config = FeedConfig::from_json(json).unwrap();
        assert_eq!(config.port.pci_address, "0000:03:00.0");
        assert_eq!(config.port.rx_queues, 2);
        assert_eq!(config.subscriptions.len(), 1);
        assert_eq!(
            config.subscriptions[0].group_addr,
            Ipv4Addr::new(224, 0, 113, 1)
        );
    }

    #[test]
    fn test_default_config() {
        let config = FeedConfig::default();
        assert_eq!(config.port.rx_queues, 1);
        assert_eq!(config.protocol.protocol, "ITCH");
        assert_eq!(config.session.session_timeout_secs, 300);
    }

    #[test]
    fn test_validate_missing_pci() {
        let mut config = FeedConfig::default();
        config.port.pci_address = "".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_validate_invalid_descriptors() {
        let mut config = FeedConfig::default();
        config.port.pci_address = "0000:03:00.0".into();
        config.port.rx_descriptors = 3; // not power of 2
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_validate_no_subscriptions() {
        let config = FeedConfig {
            subscriptions: vec![],
            ..FeedConfig::default()
        };
        config.port.pci_address = "0000:03:00.0".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_validate_core_mask() {
        let mut config = FeedConfig::default();
        config.port.pci_address = "0000:03:00.0".into();
        config.subscriptions.push(MulticastSubscription {
            group_addr: Ipv4Addr::new(224, 0, 113, 1),
            port: 10100,
            source_addr: None,
            vlan_id: 0,
        });
        config.eal.core_mask = "invalid".into();
        assert!(config.validate().is_err());

        config.eal.core_mask = "0x1".into();
        assert!(config.validate().is_ok());
    }
}
