//! The source address across sessions: a port scan or a host sweep.
//!
//! Breadth alone proves little. A browser reaches dozens of hosts on 443 in
//! a few minutes, and a P2P client or a NAT gateway full of users reaches
//! many ports. What sets a scanner apart is that most of its attempts go
//! nowhere: closed ports and absent hosts never complete a handshake (the
//! idea behind Jung et al.'s threshold random walk, IEEE S&P 2004). So a
//! claim needs failures as well as breadth, except at a breadth no ordinary
//! client reaches.
//!
//! Failures are only known once sessions end, which is up to the session
//! timeout after they start. Until then, live, only the breadth speaks.

use pf_core::{Confidence, MethodManifest, SourceActivity};

use super::Finding;

#[derive(Debug, Clone)]
pub(super) struct SweepParams {
    /// Distinct destination ports from one address before it is a port scan.
    ports: u32,
    /// Distinct destination hosts before it is a host sweep.
    hosts: u32,
    /// This many times either threshold is a breadth no ordinary client
    /// reaches.
    wide_factor: u32,
    /// Share of its ended TCP sessions that never completed a handshake
    /// before its attempts count as failing.
    failed_share: f64,
    /// Ended TCP sessions needed before that share means anything.
    min_finished: u32,
}

impl SweepParams {
    pub fn from_manifest(manifest: &MethodManifest) -> Self {
        Self {
            ports: manifest.param("sweep-ports", 10),
            hosts: manifest.param("sweep-hosts", 25),
            wide_factor: manifest.param("wide-factor", 10),
            failed_share: manifest.param("failed-share", 0.5),
            min_finished: manifest.param("min-finished", 5),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct Judged {
    /// The `sweep` flag: the counts.
    pub summary: String,
    /// The `activity` finding, when the counts are enough to claim one.
    pub finding: Option<Finding>,
}

/// How this session went, which names how the scan is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// A SYN, then the client's RST: half-open, a SYN scan.
    HalfOpen,
    /// The client completed the handshake.
    Connected,
    /// Neither (yet), or no TCP headers to tell.
    Unknown,
}

/// Judge one source's activity. `None` when it is not broad enough to
/// mention.
pub(super) fn judge(activity: &SourceActivity, params: &SweepParams, shape: Shape) -> Option<Judged> {
    let many_ports = activity.ports >= params.ports;
    let many_hosts = activity.hosts >= params.hosts;
    if !many_ports && !many_hosts {
        return None;
    }
    let very_many_ports = activity.ports >= params.ports.saturating_mul(params.wide_factor);
    let very_many_hosts = activity.hosts >= params.hosts.saturating_mul(params.wide_factor);
    // Enough of its sessions have ended to say whether they fail.
    let known = activity.tcp_finished >= params.min_finished;
    let failing = known && activity.failed_share().is_some_and(|share| share >= params.failed_share);

    let confidence = match (failing, very_many_ports || very_many_hosts) {
        (true, true) => Some(Confidence::Strong),
        (true, false) => Some(Confidence::Likely),
        // Before any outcome is known (live, its sessions not yet timed
        // out): no ordinary client reaches a hundred ports in a window. A
        // hundred hosts it can. Once its sessions are seen to succeed, the
        // breadth is a busy client's, not a scan.
        (false, true) if very_many_ports && !known => Some(Confidence::Likely),
        _ => None,
    };

    let kind = match (many_ports, many_hosts) {
        (true, true) => "port scan across hosts",
        (true, false) => "port scan",
        _ => "host sweep",
    };
    let how = match shape {
        Shape::HalfOpen => "syn ",
        Shape::Connected => "connect ",
        Shape::Unknown => "",
    };
    let finding = confidence.map(|c| Finding::new(format!("{how}{kind}"), c));

    Some(Judged {
        summary: summary(activity),
        finding,
    })
}

/// `312 ports, 1 host, 320 sessions in 41s; 290 of 300 ended without a
/// handshake`.
fn summary(a: &SourceActivity) -> String {
    let at_least = if a.capped { "+" } else { "" };
    let plural = |n: u32, one: &str, many: &str| format!("{n}{at_least} {}", if n == 1 { one } else { many });
    let mut out = format!(
        "{}, {}, {} sessions in {}s",
        plural(a.ports, "port", "ports"),
        plural(a.hosts, "host", "hosts"),
        a.sessions,
        a.span().as_secs()
    );
    if a.tcp_finished > 0 {
        out.push_str(&format!("; {} of {} ended without a handshake", a.failed, a.tcp_finished));
    }
    out
}
