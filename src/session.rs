//! Session management for sequenced market data feeds.
//!
//! Tracks per-session sequence numbers, detects gaps,
//! and manages session lifecycle (timeouts, retransmission requests).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::config::SessionConfig;
use crate::error::{FeedError, FeedResult};
use crate::protocol::FeedMessage;

/// Unique identifier for a market data session.
///
/// Typically derived from the multicast group + port combination.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct SessionId {
    /// Multicast group address as a string.
    pub group: String,
    /// UDP port.
    pub port: u16,
    /// Optional session qualifier (e.g., feed type).
    pub qualifier: String,
}

impl SessionId {
    /// Create a new session ID from group and port.
    pub fn new(group: &str, port: u16) -> Self {
        SessionId {
            group: group.to_string(),
            port,
            qualifier: String::new(),
        }
    }

    /// Create a session ID with a qualifier.
    pub fn with_qualifier(group: &str, port: u16, qualifier: &str) -> Self {
        SessionId {
            group: group.to_string(),
            port,
            qualifier: qualifier.to_string(),
        }
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.qualifier.is_empty() {
            write!(f, "{}:{}", self.group, self.port)
        } else {
            write!(f, "{}:{}/{}", self.group, self.port, self.qualifier)
        }
    }
}

/// State of a single market data session.
#[derive(Debug)]
pub struct Session {
    /// Session identifier.
    pub id: SessionId,
    /// The last received sequence number.
    pub last_seq: u64,
    /// The timestamp of the last received message.
    pub last_activity: Instant,
    /// Number of messages received in this session.
    pub messages_received: u64,
    /// Number of detected sequence gaps.
    pub gaps_detected: u64,
    /// Whether this session is active.
    pub active: bool,
    /// Configuration for this session.
    config: SessionConfig,
}

impl Session {
    /// Create a new session.
    pub fn new(id: SessionId, config: SessionConfig) -> Self {
        Session {
            id,
            last_seq: 0,
            last_activity: Instant::now(),
            messages_received: 0,
            gaps_detected: 0,
            active: true,
            config,
        }
    }

    /// Process an incoming message, checking sequence numbers.
    ///
    /// Returns `Ok(())` if the message is in sequence or within the
    /// allowed gap. Returns `Err` if the gap exceeds the threshold.
    pub fn process_message(&mut self, msg: &FeedMessage) -> FeedResult<()> {
        self.last_activity = Instant::now();
        self.messages_received += 1;

        if self.last_seq == 0 {
            // First message for this session
            self.last_seq = msg.sequence;
            return Ok(());
        }

        let expected = self.last_seq + 1;
        if msg.sequence == expected {
            self.last_seq = msg.sequence;
            Ok(())
        } else if msg.sequence > expected {
            let gap = msg.sequence - expected;
            self.gaps_detected += 1;

            if gap > self.config.max_sequence_gap as u64 {
                return Err(FeedError::SessionGap {
                    session_id: self.id.to_string(),
                    expected,
                    actual: msg.sequence,
                });
            }

            self.last_seq = msg.sequence;
            Ok(())
        } else {
            // Duplicate or out-of-order
            if msg.sequence < self.last_seq {
                Ok(())
            } else {
                Err(FeedError::SessionGap {
                    session_id: self.id.to_string(),
                    expected,
                    actual: msg.sequence,
                })
            }
        }
    }

    /// Check if this session has timed out.
    pub fn is_timed_out(&self, timeout: Duration) -> bool {
        !self.active || self.last_activity.elapsed() > timeout
    }

    /// Mark the session as inactive.
    pub fn deactivate(&mut self) {
        self.active = false;
    }

    /// Reset the session sequence state.
    pub fn reset(&mut self) {
        self.last_seq = 0;
        self.messages_received = 0;
        self.gaps_detected = 0;
        self.active = true;
        self.last_activity = Instant::now();
    }
}

/// Manages multiple sessions, handling lifecycle and gap detection.
pub struct SessionManager {
    /// Active sessions keyed by ID.
    sessions: HashMap<SessionId, Session>,
    /// Default configuration for new sessions.
    config: SessionConfig,
    /// Timeout duration derived from config.
    timeout: Duration,
}

impl SessionManager {
    /// Create a new session manager with the given configuration.
    pub fn new(config: SessionConfig) -> Self {
        let timeout = Duration::from_secs(config.session_timeout_secs);
        SessionManager {
            sessions: HashMap::new(),
            config,
            timeout,
        }
    }

    /// Get or create a session for the given ID.
    pub fn get_or_create(&mut self, id: SessionId) -> &mut Session {
        let config = self.config.clone();
        self.sessions
            .entry(id.clone())
            .or_insert_with(|| Session::new(id, config))
    }

    /// Process a message in the context of its session.
    ///
    /// Automatically creates the session if it doesn't exist.
    pub fn process_message(
        &mut self,
        session_id: SessionId,
        msg: &FeedMessage,
    ) -> FeedResult<()> {
        let session = self.get_or_create(session_id);
        session.process_message(msg)
    }

    /// Remove all timed-out sessions, returning their IDs.
    pub fn reap_timed_out(&mut self) -> Vec<SessionId> {
        let timeout = self.timeout;
        let mut reaped = Vec::new();

        self.sessions.retain(|id, session| {
            if session.is_timed_out(timeout) {
                reaped.push(id.clone());
                false
            } else {
                true
            }
        });

        reaped
    }

    /// Get a session by ID.
    pub fn get(&self, id: &SessionId) -> Option<&Session> {
        self.sessions.get(id)
    }

    /// Get a mutable session by ID.
    pub fn get_mut(&mut self, id: &SessionId) -> Option<&mut Session> {
        self.sessions.get_mut(id)
    }

    /// Number of active sessions.
    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Total messages received across all sessions.
    pub fn total_messages(&self) -> u64 {
        self.sessions.values().map(|s| s.messages_received).sum()
    }

    /// Total gaps detected across all sessions.
    pub fn total_gaps(&self) -> u64 {
        self.sessions.values().map(|s| s.gaps_detected).sum()
    }

    /// Reset all sessions.
    pub fn reset_all(&mut self) {
        for session in self.sessions.values_mut() {
            session.reset();
        }
    }

    /// Remove a specific session.
    pub fn remove(&mut self, id: &SessionId) -> Option<Session> {
        self.sessions.remove(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MessageType;

    fn make_test_msg(seq: u64, symbol: &str) -> FeedMessage {
        FeedMessage {
            msg_type: MessageType::AddOrder,
            symbol: symbol.to_string(),
            raw: vec![],
            timestamp_ns: seq * 1_000_000,
            sequence: seq,
        }
    }

    #[test]
    fn test_session_in_sequence() {
        let config = SessionConfig::default();
        let id = SessionId::new("224.0.113.1", 10100);
        let mut session = Session::new(id.clone(), config);

        assert!(session.process_message(&make_test_msg(1, "AAPL")).is_ok());
        assert_eq!(session.last_seq, 1);
        assert_eq!(session.messages_received, 1);

        assert!(session.process_message(&make_test_msg(2, "AAPL")).is_ok());
        assert_eq!(session.last_seq, 2);
        assert_eq!(session.messages_received, 2);
    }

    #[test]
    fn test_session_gap_detection() {
        let config = SessionConfig {
            max_sequence_gap: 5,
            ..SessionConfig::default()
        };
        let id = SessionId::new("224.0.113.1", 10100);
        let mut session = Session::new(id.clone(), config);

        assert!(session.process_message(&make_test_msg(1, "AAPL")).is_ok());
        // Gap of 2 (expected 2, got 4)
        let result = session.process_message(&make_test_msg(4, "AAPL"));
        assert!(result.is_ok());
        assert_eq!(session.gaps_detected, 1);
        assert_eq!(session.last_seq, 4);
    }

    #[test]
    fn test_session_large_gap() {
        let config = SessionConfig {
            max_sequence_gap: 5,
            ..SessionConfig::default()
        };
        let id = SessionId::new("224.0.113.1", 10100);
        let mut session = Session::new(id.clone(), config);

        assert!(session.process_message(&make_test_msg(1, "AAPL")).is_ok());
        // Gap of 10 > max_sequence_gap of 5
        let result = session.process_message(&make_test_msg(12, "AAPL"));
        assert!(result.is_err());
    }

    #[test]
    fn test_session_duplicate() {
        let config = SessionConfig::default();
        let id = SessionId::new("224.0.113.1", 10100);
        let mut session = Session::new(id.clone(), config);

        assert!(session.process_message(&make_test_msg(1, "AAPL")).is_ok());
        assert!(session.process_message(&make_test_msg(1, "AAPL")).is_ok()); // duplicate
        assert_eq!(session.last_seq, 1);
    }

    #[test]
    fn test_session_timeout() {
        let config = SessionConfig {
            session_timeout_secs: 0, // immediate timeout
            ..SessionConfig::default()
        };
        let id = SessionId::new("224.0.113.1", 10100);
        let session = Session::new(id.clone(), config);
        assert!(session.is_timed_out(Duration::from_secs(0)));
    }

    #[test]
    fn test_session_manager() {
        let config = SessionConfig::default();
        let mut manager = SessionManager::new(config);

        let id1 = SessionId::new("224.0.113.1", 10100);
        let id2 = SessionId::new("224.0.113.2", 10101);

        assert!(manager
            .process_message(id1.clone(), &make_test_msg(1, "AAPL"))
            .is_ok());
        assert!(manager
            .process_message(id2.clone(), &make_test_msg(1, "MSFT"))
            .is_ok());

        assert_eq!(manager.active_count(), 2);
        assert_eq!(manager.total_messages(), 2);
    }

    #[test]
    fn test_reap_timed_out() {
        let config = SessionConfig {
            session_timeout_secs: 0,
            ..SessionConfig::default()
        };
        let mut manager = SessionManager::new(config);
        let id = SessionId::new("224.0.113.1", 10100);

        manager
            .process_message(id.clone(), &make_test_msg(1, "AAPL"))
            .unwrap();
        assert_eq!(manager.active_count(), 1);

        let reaped = manager.reap_timed_out();
        assert_eq!(reaped.len(), 1);
        assert_eq!(manager.active_count(), 0);
    }
}
