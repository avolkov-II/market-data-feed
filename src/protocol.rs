//! Protocol parsing for exchange-specific market data formats.
//!
//! Implements a simplified NASDAQ ITCH 5.0 protocol parser,
//! which is representative of the kind of low-latency parsing
//! needed in production market data feeds. The same pattern
//! applies to OUCH, FIX/FAST, or proprietary protocols.

use std::fmt;

use crate::error::{FeedError, FeedResult};
use crate::packet::Packet;

/// Market data message types (NASDAQ ITCH 5.0 subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// System Event Message (S)
    SystemEvent,
    /// Stock Trading Action (H)
    StockTradingAction,
    /// Reg SHO Restriction (Y)
    RegSHORestriction,
    /// Market Participant Position (L)
    MPPosition,
    /// MWCB Decline Level (V)
    MWCBDecline,
    /// MWCB Status (W)
    MWCBStatus,
    /// IPO Quoting Period (K)
    IPOQuoting,
    /// Add Order - No MPID (A)
    AddOrder,
    /// Add Order - With MPID (F)
    AddOrderMpid,
    /// Order Executed (E)
    OrderExecuted,
    /// Order Executed with Price (C)
    OrderExecutedPrice,
    /// Order Cancel (X)
    OrderCancel,
    /// Order Delete (D)
    OrderDelete,
    /// Order Replace (U)
    OrderReplace,
    /// Trade (Non-Cross) (P)
    Trade,
    /// Cross Trade (Q)
    CrossTrade,
    /// Broken Trade (B)
    BrokenTrade,
    /// Net Order Imbalance Indicator (I)
    NOII,
    /// Retail Price Improvement Indicator (N)
    RPII,
    /// Unknown / unsupported
    Unknown(u8),
}

impl MessageType {
    /// Parse a message type from the ITCH 5.0 single-byte code.
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            b'S' => MessageType::SystemEvent,
            b'H' => MessageType::StockTradingAction,
            b'Y' => MessageType::RegSHORestriction,
            b'L' => MessageType::MPPosition,
            b'V' => MessageType::MWCBDecline,
            b'W' => MessageType::MWCBStatus,
            b'K' => MessageType::IPOQuoting,
            b'A' => MessageType::AddOrder,
            b'F' => MessageType::AddOrderMpid,
            b'E' => MessageType::OrderExecuted,
            b'C' => MessageType::OrderExecutedPrice,
            b'X' => MessageType::OrderCancel,
            b'D' => MessageType::OrderDelete,
            b'U' => MessageType::OrderReplace,
            b'P' => MessageType::Trade,
            b'Q' => MessageType::CrossTrade,
            b'B' => MessageType::BrokenTrade,
            b'I' => MessageType::NOII,
            b'N' => MessageType::RPII,
            other => MessageType::Unknown(other),
        }
    }

    /// Get the single-byte code for this message type.
    pub fn to_byte(self) -> u8 {
        match self {
            MessageType::SystemEvent => b'S',
            MessageType::StockTradingAction => b'H',
            MessageType::RegSHORestriction => b'Y',
            MessageType::MPPosition => b'L',
            MessageType::MWCBDecline => b'V',
            MessageType::MWCBStatus => b'W',
            MessageType::IPOQuoting => b'K',
            MessageType::AddOrder => b'A',
            MessageType::AddOrderMpid => b'F',
            MessageType::OrderExecuted => b'E',
            MessageType::OrderExecutedPrice => b'C',
            MessageType::OrderCancel => b'X',
            MessageType::OrderDelete => b'D',
            MessageType::OrderReplace => b'U',
            MessageType::Trade => b'P',
            MessageType::CrossTrade => b'Q',
            MessageType::BrokenTrade => b'B',
            MessageType::NOII => b'I',
            MessageType::RPII => b'N',
            MessageType::Unknown(code) => code,
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_byte() as char)
    }
}

/// A parsed market data message.
#[derive(Debug, Clone)]
pub struct FeedMessage {
    /// The message type.
    pub msg_type: MessageType,
    /// Stock/security symbol (left-padded with spaces).
    pub symbol: String,
    /// Raw message bytes (including the ITCH header).
    pub raw: Vec<u8>,
    /// Timestamp from the packet (nanoseconds since midnight).
    pub timestamp_ns: u64,
    /// Sequence number within the session.
    pub sequence: u64,
}

impl fmt::Display for FeedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ITCH[{}] seq={} ts={} sym={}",
            self.msg_type, self.sequence, self.timestamp_ns, self.symbol
        )
    }
}

/// Protocol parser for ITCH 5.0 messages.
pub struct ItchParser {
    /// Current session sequence number.
    last_sequence: u64,
    /// Number of messages parsed.
    messages_parsed: u64,
    /// Number of parse errors.
    parse_errors: u64,
}

impl ItchParser {
    /// Create a new ITCH parser.
    pub fn new() -> Self {
        ItchParser {
            last_sequence: 0,
            messages_parsed: 0,
            parse_errors: 0,
        }
    }

    /// Parse a single ITCH 5.0 message from a byte slice.
    ///
    /// ITCH 5.0 common header format:
    ///   [0]    : message type (1 byte, ASCII)
    ///   [1..3] : stock locate (2 bytes, big-endian uint16)
    ///   [3..5] : tracking number (2 bytes, big-endian uint16)
    ///   [5..9] : timestamp (4 bytes, big-endian uint32, nanoseconds since midnight)
    ///   [9..]  : message-specific fields
    ///
    /// Returns the parsed message and the byte length consumed.
    pub fn parse_message(&mut self, data: &[u8]) -> FeedResult<(FeedMessage, usize)> {
        if data.is_empty() {
            return Err(FeedError::parse_error(0, "Empty data".into()));
        }

        // Need at least 9 bytes for the common header
        if data.len() < 9 {
            return Err(FeedError::parse_error(
                0,
                format!("ITCH message too short: {} bytes (need 9)", data.len()),
            ));
        }

        let msg_type_byte = data[0];
        let msg_type = MessageType::from_byte(msg_type_byte);

        // Stock locate
        let _stock_locate = u16::from_be_bytes([data[1], data[2]]);

        // Tracking number
        let _tracking = u16::from_be_bytes([data[3], data[4]]);

        // Timestamp (nanoseconds since midnight)
        let timestamp_ns =
            u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as u64;

        // Determine message length based on type
        let msg_len = self.message_length(msg_type)?;

        if data.len() < msg_len {
            return Err(FeedError::parse_error(
                0,
                format!(
                    "ITCH message type {:?} expects {msg_len} bytes, got {}",
                    msg_type,
                    data.len()
                ),
            ));
        }

        // Extract symbol (typically bytes 9..17 for most messages)
        let symbol = if msg_len > 9 {
            let sym_end = 17.min(data.len()).min(msg_len);
            String::from_utf8_lossy(&data[9..sym_end])
                .trim_end()
                .to_string()
        } else {
            String::new()
        };

        self.last_sequence += 1;
        self.messages_parsed += 1;

        let message = FeedMessage {
            msg_type,
            symbol,
            raw: data[..msg_len].to_vec(),
            timestamp_ns,
            sequence: self.last_sequence,
        };

        Ok((message, msg_len))
    }

    /// Parse all ITCH messages from a packet's UDP payload.
    ///
    /// ITCH 5.0 messages are concatenated in the UDP payload.
    /// Returns a vector of parsed messages.
    pub fn parse_packet(&mut self, packet: &Packet) -> FeedResult<Vec<FeedMessage>> {
        let payload = packet.payload();
        if payload.is_empty() {
            return Err(FeedError::parse_error(0, "Empty packet payload".into()));
        }

        let mut messages = Vec::new();
        let mut offset = 0;

        while offset < payload.len() {
            match self.parse_message(&payload[offset..]) {
                Ok((msg, consumed)) => {
                    messages.push(msg);
                    offset += consumed;
                }
                Err(e) => {
                    self.parse_errors += 1;
                    // Try to recover: skip to next byte and re-sync
                    offset += 1;
                    if offset >= payload.len() {
                        return Err(e);
                    }
                }
            }
        }

        Ok(messages)
    }

    /// Get the expected message length for a given ITCH 5.0 message type.
    fn message_length(&self, msg_type: MessageType) -> FeedResult<usize> {
        match msg_type {
            MessageType::SystemEvent => Ok(11),        // S: 1+2+2+4+2
            MessageType::StockTradingAction => Ok(12), // H: 1+2+2+4+3
            MessageType::RegSHORestriction => Ok(20),  // Y: 1+2+2+4+11
            MessageType::MPPosition => Ok(26),         // L: 1+2+2+4+17
            MessageType::MWCBDecline => Ok(14),        // V: 1+2+2+4+5
            MessageType::MWCBStatus => Ok(11),         // W: 1+2+2+4+2
            MessageType::IPOQuoting => Ok(28),         // K: 1+2+2+4+19
            MessageType::AddOrder => Ok(36),           // A: 1+2+2+4+27
            MessageType::AddOrderMpid => Ok(40),       // F: 1+2+2+4+31
            MessageType::OrderExecuted => Ok(28),      // E: 1+2+2+4+19
            MessageType::OrderExecutedPrice => Ok(32), // C: 1+2+2+4+23
            MessageType::OrderCancel => Ok(18),        // X: 1+2+2+4+9
            MessageType::OrderDelete => Ok(10),        // D: 1+2+2+4+1
            MessageType::OrderReplace => Ok(34),       // U: 1+2+2+4+25
            MessageType::Trade => Ok(40),              // P: 1+2+2+4+31
            MessageType::CrossTrade => Ok(32),         // Q: 1+2+2+4+23
            MessageType::BrokenTrade => Ok(30),        // B: 1+2+2+4+21
            MessageType::NOII => Ok(48),               // I: 1+2+2+4+39
            MessageType::RPII => Ok(20),               // N: 1+2+2+4+11
            MessageType::Unknown(code) => Err(FeedError::parse_error(
                0,
                format!("Unknown ITCH message type: 0x{code:02x} ('{}')", code as char),
            )),
        }
    }

    /// Get the number of messages parsed.
    pub fn messages_parsed(&self) -> u64 {
        self.messages_parsed
    }

    /// Get the number of parse errors.
    pub fn parse_errors(&self) -> u64 {
        self.parse_errors
    }

    /// Get the last sequence number seen.
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Reset the parser state.
    pub fn reset(&mut self) {
        self.last_sequence = 0;
        self.messages_parsed = 0;
        self.parse_errors = 0;
    }
}

impl Default for ItchParser {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a raw ITCH 5.0 message byte buffer.
    fn build_itch_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(9 + body.len());
        msg.push(msg_type);
        msg.extend_from_slice(&[0, 0]); // stock locate
        msg.extend_from_slice(&[0, 0]); // tracking number
        msg.extend_from_slice(&[0, 0, 0, 0]); // timestamp (0)
        msg.extend_from_slice(body);
        msg
    }

    /// Build a test packet (Ethernet/IP/UDP) wrapping ITCH payload.
    fn build_test_packet(itch_data: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();

        // Ethernet header
        frame.extend_from_slice(&[0x00; 6]);
        frame.extend_from_slice(&[0x00; 6]);
        frame.extend_from_slice(&[0x08, 0x00]);

        // IPv4 header
        let total_len = 20u16 + 8u16 + itch_data.len() as u16;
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
        frame.extend_from_slice(&[0x27, 0x6f]); // src port 10101
        frame.extend_from_slice(&[0x27, 0x74]); // dst port 10100
        let udp_len = 8u16 + itch_data.len() as u16;
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x00]);

        // ITCH payload
        frame.extend_from_slice(itch_data);

        frame
    }

    #[test]
    fn test_parse_system_event() {
        let body = vec![b'O', b'\0']; // event code + padding
        let msg_data = build_itch_msg(b'S', &body);

        let mut parser = ItchParser::new();
        let packet_data = build_test_packet(&msg_data);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let messages = parser.parse_packet(&packet).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].msg_type, MessageType::SystemEvent);
        assert_eq!(messages[0].sequence, 1);
    }

    #[test]
    fn test_parse_add_order() {
        // Add Order body (27 bytes after common header)
        let mut body = Vec::new();
        // order ref (8 bytes)
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        // buy/sell = 'B'
        body.push(b'B');
        // shares = 100 (4 bytes)
        body.extend_from_slice(&[0, 0, 0, 100]);
        // stock = "AAPL    " (8 bytes, padded)
        body.extend_from_slice(b"AAPL    ");
        // price = 15000 (150.00 * 10000)
        body.extend_from_slice(&[0, 0, 0x3A, 0x98]);
        // padding
        body.extend_from_slice(&[0; 2]);

        let msg_data = build_itch_msg(b'A', &body);

        let mut parser = ItchParser::new();
        let packet_data = build_test_packet(&msg_data);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let messages = parser.parse_packet(&packet).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].msg_type, MessageType::AddOrder);
        assert_eq!(messages[0].symbol, "AAPL");
    }

    #[test]
    fn test_parse_trade_message() {
        // Trade body (31 bytes after common header)
        let mut body = Vec::new();
        // order ref (8 bytes)
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
        // buy/sell = 'S'
        body.push(b'S');
        // shares = 1000 (4 bytes)
        body.extend_from_slice(&[0, 0, 0x03, 0xE8]);
        // stock = "MSFT    "
        body.extend_from_slice(b"MSFT    ");
        // price = 35000 (350.00 * 10000)
        body.extend_from_slice(&[0, 0, 0x88, 0xB8]);
        // match number (8 bytes)
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 42]);

        let msg_data = build_itch_msg(b'P', &body);

        let mut parser = ItchParser::new();
        let packet_data = build_test_packet(&msg_data);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let messages = parser.parse_packet(&packet).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].msg_type, MessageType::Trade);
        assert_eq!(messages[0].symbol, "MSFT");
    }

    #[test]
    fn test_parse_multiple_messages() {
        let mut parser = ItchParser::new();

        let sys_body = vec![b'O', b'\0'];
        let sys_msg = build_itch_msg(b'S', &sys_body);

        let mut add_body = Vec::new();
        add_body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        add_body.push(b'B');
        add_body.extend_from_slice(&[0, 0, 0, 100]);
        add_body.extend_from_slice(b"AAPL    ");
        add_body.extend_from_slice(&[0, 0, 0x3A, 0x98]);
        add_body.extend_from_slice(&[0; 2]);
        let add_msg = build_itch_msg(b'A', &add_body);

        let combined = [sys_msg, add_msg].concat();
        let packet_data = build_test_packet(&combined);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let messages = parser.parse_packet(&packet).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].msg_type, MessageType::SystemEvent);
        assert_eq!(messages[1].msg_type, MessageType::AddOrder);
        assert_eq!(messages[1].symbol, "AAPL");
        assert_eq!(messages[1].sequence, 2);
    }

    #[test]
    fn test_parse_truncated_message() {
        let mut parser = ItchParser::new();
        let msg_data = vec![b'A', 0, 0, 0, 0, 0, 0, 0, 0]; // only common header
        let packet_data = build_test_packet(&msg_data);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let result = parser.parse_packet(&packet);
        assert!(result.is_err());
    }

    #[test]
    fn test_unknown_message_type() {
        let mut parser = ItchParser::new();
        let body = vec![0u8; 10];
        let msg_data = build_itch_msg(b'Z', &body); // 'Z' is unknown
        let packet_data = build_test_packet(&msg_data);
        let mut packet = Packet::new(&packet_data);
        packet.parse().unwrap();

        let result = parser.parse_packet(&packet);
        assert!(result.is_err());
    }

    #[test]
    fn test_message_type_roundtrip() {
        for byte in [b'S', b'H', b'Y', b'A', b'F', b'E', b'C', b'X', b'D', b'U', b'P', b'Q'] {
            let mt = MessageType::from_byte(byte);
            assert_eq!(mt.to_byte(), byte);
        }
        let unknown = MessageType::from_byte(b'Z');
        assert_eq!(unknown, MessageType::Unknown(b'Z'));
    }
}
