//! Where observations come from.
//!
//! One trait, several origins. Everything downstream consumes
//! [`pf_core::Observation`]s and never learns which [`Source`] produced them,
//! which is what makes adding a source an additive change.

pub mod decode;
#[cfg(windows)]
pub mod npcap;
pub mod sources;

pub use sources::{HoneypotLogSource, LiveSource, PcapFileSource, TcpdumpSource};

use std::time::SystemTime;

use pf_core::{Observation, Result};

/// What one read from a [`Source`] gave.
#[derive(Debug)]
pub enum Read {
    Observation(Observation),
    /// Nothing arrived for a while; the source's clock says it is now this.
    /// Lets the caller run its idle timeouts on a quiet interface, where no
    /// packet would otherwise bring the loop round.
    Idle(SystemTime),
    /// Exhausted: no observation will ever come again.
    End,
}

/// A stream of observations.
///
/// Pulled rather than pushed: the caller owns the loop, so it can interleave
/// reads with the assembler's idle-timeout sweep without a second thread.
pub trait Source {
    /// Short, stable identifier for logs and evidence provenance — `live:eth0`,
    /// `pcap:/tmp/scan.pcap`.
    fn describe(&self) -> String;

    /// Next observation, blocking until one is available.
    ///
    /// `Ok(None)` means the source is exhausted and will never produce another
    /// observation; a finite source returns it at end of input, and an endless
    /// one (a live interface) never does. Frames the pipeline has no use for —
    /// ARP, a truncated header — are skipped internally rather than surfaced as
    /// errors, so a returned `Err` means the source itself is broken.
    fn next_observation(&mut self) -> Result<Option<Observation>>;

    /// Next observation, or [`Read::Idle`] when a live source has waited a
    /// while with nothing to give. What the pipeline's loop calls, so that
    /// sessions time out on a quiet interface too. A source whose time comes
    /// from its packets (a capture file, a log) never idles, and keeps this
    /// default.
    fn next(&mut self) -> Result<Read> {
        Ok(match self.next_observation()? {
            Some(observation) => Read::Observation(observation),
            None => Read::End,
        })
    }
}
