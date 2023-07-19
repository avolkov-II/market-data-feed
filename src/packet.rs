//! Raw packet buffer abstractions.
//!
//! Provides zero-copy access to captured packet data, with utilities
//! for parsing Ethernet, IP, and UDP headers without allocation.

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::error::{FeedError, FeedResult};

/// A raw captured packet, wrapping owned bytes from a DPDK mbuf.
///
/// This is a zero-copy view into owned data. The packet is timestamped
/// at capture time for latency measurement.
#[derive(Clone)]
pub struct Packet {
    /// Raw packet bytes (Ethernet header onwards).
    data: Vec<u8>,
    /// Timestamp when the packet was received (monotonic).
    timestamp: std::time::Instant,
    /// Parsed metadata, lazily populated.
    meta: PacketMeta,
}

/// Cached metadata extracted from the packet headers.
#[derive(Debug, Clone, Default)]
struct PacketMeta {
    /// Source MAC address as 6-byte array.
    src_mac: Option<[u8; 6]>,
    /// Destination MAC address.
    dst_mac: Option<[u8; 6]>,
    /// Source IPv4 address.
    src_ip: Option<Ipv4Addr>,
    /// Destination IPv4 address.
    dst_ip: Option<Ipv4Addr>,
    /// Source UDP port.
    src_port: Option<u16>,
    /// Destination UDP port.
    dst_port: Option<u16>,
    /// VLAN ID (0 = none).
    vlan_id: u16,
    /// Payload offset from start of `data`.
    payload_offset: usize,
    /// Payload length.
    payload_len: usize,
}

impl Packet {
    /// Minimum Ethernet frame size (without VLAN tag).
    const ETH_HDR_LEN: usize = 14;
    const VLAN_HDR_LEN: usize = 4;
    const IPV4_HDR_MIN_LEN: usize = 20;
    const UDP_HDR_LEN: usize = 8;

    /// Create a new packet by copying raw bytes from a DPDK mbuf payload.
    ///
    /// The `data` slice should start at the Ethernet header (L2 frame).
    /// The packet is timestamped at creation time.
    pub fn new(data: &[u8]) -> Self {
        Packet {
            data: data.to_vec(),
            timestamp: std::time::Instant::now(),
            meta: PacketMeta::default(),
        }
    }

    /// Parse Ethernet, IP, and UDP headers to extract metadata.
    ///
    /// This is called lazily — calling it multiple times is idempotent.
    pub fn parse(&mut self) -> FeedResult<()> {
        if self.meta.src_ip.is_some() {
            return Ok(()); // Already parsed
        }
        self.parse_inner()
    }

    fn parse_inner(&mut self) -> FeedResult<()> {
        let data = &self.data;
        let len = data.len();
        let mut offset: usize = 0;

        // --- Ethernet header ---
        if len < Self::ETH_HDR_LEN {
            return Err(FeedError::parse_error(
                offset,
                "Frame too short for Ethernet header",
            ));
        }

        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&data[0..6]);
        src_mac.copy_from_slice(&data[6..12]);
        self.meta.dst_mac = Some(dst_mac);
        self.meta.src_mac = Some(src_mac);

        let ether_type = u16::from_be_bytes([data[12], data[13]]);
        offset = Self::ETH_HDR_LEN;

        // Check for 802.1Q VLAN tag
        if ether_type == 0x8100 {
            if len < offset + Self::VLAN_HDR_LEN {
                return Err(FeedError::parse_error(
                    offset,
                    "Frame too short for VLAN header",
                ));
            }
            self.meta.vlan_id =
                u16::from_be_bytes([data[offset] & 0x0f, data[offset + 1]]);
            offset += Self::VLAN_HDR_LEN;
            // Read the actual EtherType after VLAN
            if len < offset + 2 {
                return Err(FeedError::parse_error(
                    offset,
                    "Frame too short for EtherType after VLAN",
                ));
            }
            offset += 2;
        }

        // --- IPv4 header ---
        if len < offset + Self::IPV4_HDR_MIN_LEN {
            return Err(FeedError::parse_error(
                offset,
                "Frame too short for IPv4 header",
            ));
        }

        let version_ihl = data[offset];
        let version = version_ihl >> 4;
        if version != 4 {
            return Err(FeedError::parse_error(
                offset,
                format!("Not IPv4 (version={version})"),
            ));
        }

        let ihl = (version_ihl & 0x0f) as usize * 4;
        if len < offset + ihl {
            return Err(FeedError::parse_error(
                offset,
                format!("IPv4 header length {ihl} exceeds frame"),
            ));
        }

        let protocol = data[offset + 9];
        let src_ip = Ipv4Addr::new(
            data[offset + 12],
            data[offset + 13],
            data[offset + 14],
            data[offset + 15],
        );
        let dst_ip = Ipv4Addr::new(
            data[offset + 16],
            data[offset + 17],
            data[offset + 18],
            data[offset + 19],
        );
        self.meta.src_ip = Some(src_ip);
        self.meta.dst_ip = Some(dst_ip);

        offset += ihl;

        // --- UDP header ---
        if protocol != 17 {
            return Err(FeedError::parse_error(
                offset,
                format!("Not UDP (protocol={protocol})"),
            ));
        }

        if len < offset + Self::UDP_HDR_LEN {
            return Err(FeedError::parse_error(
                offset,
                "Frame too short for UDP header",
            ));
        }

        let src_port = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let dst_port = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let udp_len =
            u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;

        self.meta.src_port = Some(src_port);
        self.meta.dst_port = Some(dst_port);

        offset += Self::UDP_HDR_LEN;
        let payload_len = udp_len.saturating_sub(Self::UDP_HDR_LEN);
        let available = len.saturating_sub(offset);

        self.meta.payload_offset = offset;
        self.meta.payload_len = payload_len.min(available);

        Ok(())
    }

    /// Get the payload bytes (UDP data) as a slice.
    pub fn payload(&self) -> &[u8] {
        let end = self.meta.payload_offset + self.meta.payload_len;
        if end > self.data.len() {
            &self.data[self.meta.payload_offset..]
        } else {
            &self.data[self.meta.payload_offset..end]
        }
    }

    /// Convert the packet to an owned byte vector (entire frame).
    pub fn to_vec(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Get the packet timestamp.
    pub fn timestamp(&self) -> std::time::Instant {
        self.timestamp
    }

    /// Elapsed time since the packet was captured.
    pub fn elapsed(&self) -> Duration {
        self.timestamp.elapsed()
    }

    /// Source IP address (requires `parse()` first).
    pub fn src_ip(&self) -> Option<Ipv4Addr> {
        self.meta.src_ip
    }

    /// Destination IP address.
    pub fn dst_ip(&self) -> Option<Ipv4Addr> {
        self.meta.dst_ip
    }

    /// Source UDP port.
    pub fn src_port(&self) -> Option<u16> {
        self.meta.src_port
    }

    /// Destination UDP port.
    pub fn dst_port(&self) -> Option<u16> {
        self.meta.dst_port
    }

    /// Source MAC address as colon-separated hex string.
    pub fn src_mac_str(&self) -> Option<String> {
        self.meta.src_mac.map(|m| Packet::mac_to_string(&m))
    }

    /// Destination MAC address as colon-separated hex string.
    pub fn dst_mac_str(&self) -> Option<String> {
        self.meta.dst_mac.map(|m| Packet::mac_to_string(&m))
    }

    /// Format a MAC address byte array as a hex string.
    pub fn mac_to_string(mac: &[u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }

    /// VLAN ID (0 = untagged).
    pub fn vlan_id(&self) -> u16 {
        self.meta.vlan_id
    }

    /// Whether this packet is a multicast destination.
    pub fn is_multicast(&self) -> bool {
        self.meta
            .dst_ip
            .map(|ip| ip.is_multicast())
            .unwrap_or(false)
    }

    /// Total frame length in bytes.
    pub fn frame_len(&self) -> usize {
        self.data.len()
    }
}

impl fmt::Debug for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("src_ip", &self.meta.src_ip)
            .field("dst_ip", &self.meta.dst_ip)
            .field("src_port", &self.meta.src_port)
            .field("dst_port", &self.meta.dst_port)
            .field("payload_len", &self.meta.payload_len)
            .field("vlan_id", &self.meta.vlan_id)
            .field("is_multicast", &self.is_multicast())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_frame(
        src_ip: &[u8; 4],
        dst_ip: &[u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();

        // Ethernet header (14 bytes)
        frame.extend_from_slice(&[0x00; 6]); // dst MAC
        frame.extend_from_slice(&[0x00; 6]); // src MAC
        frame.extend_from_slice(&[0x08, 0x00]); // EtherType IPv4

        // IPv4 header (20 bytes)
        let total_len = 20u16 + 8u16 + payload.len() as u16;
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(src_ip);
        frame.extend_from_slice(dst_ip);

        // UDP header (8 bytes)
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        let udp_len = 8u16 + payload.len() as u16;
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);

        // Payload
        frame.extend_from_slice(payload);

        frame
    }

    #[test]
    fn test_parse_standard_frame() {
        let payload = b"TESTMESSAGE";
        let frame = build_test_frame(
            &[10, 0, 0, 1],
            &[224, 0, 113, 1],
            10101,
            10100,
            payload,
        );

        let mut packet = Packet::new(&frame);
        assert!(packet.parse().is_ok());
        assert_eq!(
            packet.src_ip(),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            packet.dst_ip(),
            Some(Ipv4Addr::new(224, 0, 113, 1))
        );
        assert_eq!(packet.src_port(), Some(10101));
        assert_eq!(packet.dst_port(), Some(10100));
        assert_eq!(packet.payload(), payload);
        assert!(packet.is_multicast());
    }

    #[test]
    fn test_parse_vlan_frame() {
        let payload = b"VLAN_TEST";
        let mut frame = Vec::new();

        // Ethernet header with VLAN tag
        frame.extend_from_slice(&[0x00; 6]); // dst MAC
        frame.extend_from_slice(&[0x00; 6]); // src MAC
        frame.extend_from_slice(&[0x81, 0x00]); // VLAN EtherType
        frame.extend_from_slice(&[0x00, 0x01]); // VLAN TCI
        frame.extend_from_slice(&[0x08, 0x00]); // IPv4 EtherType

        // IPv4 header
        let total_len = 20u16 + 8u16 + payload.len() as u16;
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]);
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[10, 0, 0, 1]);
        frame.extend_from_slice(&[224, 0, 113, 1]);

        // UDP header
        frame.extend_from_slice(&[0x27, 0x6f]);
        frame.extend_from_slice(&[0x27, 0x74]);
        let udp_len = 8u16 + payload.len() as u16;
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);

        // Payload
        frame.extend_from_slice(payload);

        let mut packet = Packet::new(&frame);
        assert!(packet.parse().is_ok());
        assert_eq!(packet.dst_port(), Some(10100));
        assert_eq!(packet.payload(), payload);
        assert_eq!(packet.vlan_id(), 1);
    }

    #[test]
    fn test_parse_frame_too_short() {
        let mut packet = Packet::new(&[0u8; 20]);
        assert!(packet.parse().is_err());
    }

    #[test]
    fn test_parse_non_ip_frame() {
        let mut frame = vec![0u8; 14];
        frame[12] = 0x08;
        frame[13] = 0x06; // ARP
        let mut packet = Packet::new(&frame);
        assert!(packet.parse().is_err());
    }

    #[test]
    fn test_is_multicast() {
        let payload = b"TEST";
        let frame = build_test_frame(
            &[10, 0, 0, 1],
            &[224, 0, 113, 1],
            10101,
            10100,
            payload,
        );
        let mut packet = Packet::new(&frame);
        assert!(packet.parse().is_ok());
        assert!(packet.is_multicast());

        let frame2 = build_test_frame(
            &[10, 0, 0, 1],
            &[192, 168, 1, 1],
            10101,
            10100,
            payload,
        );
        let mut packet2 = Packet::new(&frame2);
        assert!(packet2.parse().is_ok());
        assert!(!packet2.is_multicast());
    }

    #[test]
    fn test_mac_to_string() {
        let mac = [0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc];
        assert_eq!(
            Packet::mac_to_string(&mac),
            "00:11:22:aa:bb:cc"
        );
    }
}
