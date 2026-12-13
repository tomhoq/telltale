//! What one source address has been doing across sessions.
//!
//! Everything else in this crate describes one session. Scanning is a pattern
//! *across* sessions: one address touching many ports or hosts, most of its
//! attempts going nowhere. So every session snapshot handed to the methods
//! also carries a summary of its initiator's address at that moment,
//! [`SourceActivity`]. The counting happens outside the methods, in a tracker
//! that sees every session open and end (`pf_dispatch::SourceTracker`), which
//! keeps [`crate::Method::extract`] pure: a method reads the summary like any
//! other part of the session it was given.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// One source address's sessions, as counted when a snapshot was taken.
///
/// Counts cover a recent stretch: the tracker's current window and the one
/// before it (one to two windows, ten to twenty minutes by default). Only
/// sessions the address opened count: not one caught mid-stream, an ICMP
/// reply or error, or a UDP answer from a service port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceActivity {
    /// When it opened the earliest session counted here.
    pub first_seen: SystemTime,
    /// When it opened the latest one.
    pub last_seen: SystemTime,
    /// Sessions it opened, the snapshot's own included.
    pub sessions: u32,
    /// Distinct destination ports among them.
    pub ports: u32,
    /// Distinct destination addresses among them.
    pub hosts: u32,
    /// `ports` or `hosts` reached the tracker's cap, so both are lower bounds.
    pub capped: bool,
    /// Of its sessions, those already over (closed or timed out). Lags the
    /// others by up to the session timeout: a session is only over once it
    /// has gone quiet.
    pub finished: u32,
    /// Of the finished ones, those whose TCP headers were seen: what
    /// `failed` is a share of.
    pub tcp_finished: u32,
    /// Of those, the ones where it never completed the handshake: a SYN, then
    /// a RST or nothing (see [`crate::Session::initiator_completed_handshake`]).
    pub failed: u32,
    /// Of the finished ones, those where it sent no payload.
    pub silent: u32,
}

impl SourceActivity {
    /// Time from its first counted session to its latest.
    pub fn span(&self) -> Duration {
        self.last_seen
            .duration_since(self.first_seen)
            .unwrap_or_default()
    }

    /// Share of its finished TCP sessions that never completed a handshake;
    /// `None` before any has finished.
    pub fn failed_share(&self) -> Option<f64> {
        (self.tcp_finished > 0).then(|| f64::from(self.failed) / f64::from(self.tcp_finished))
    }
}
