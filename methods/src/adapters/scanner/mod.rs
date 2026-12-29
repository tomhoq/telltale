//! `scanner`: whether an endpoint is a scanner, which one, and what it is
//! doing, from what the fingerprint databases do not look at.
//!
//! `ja4t` names a scanner when its SYN's window and option list are a row in
//! ja4db (`1024_00_00_00` is masscan); `tcpcluster` and `f0p` do the same from
//! their own tables. A tool that changes its window, a SYN no row describes,
//! a scan made through the OS's own stack, or a request for `/.env` gets
//! nothing from them. This method reads four other things:
//!
//! 1. *Craft* ([`craft`]): header fields a tool sets and no OS stack does.
//!    ZMap's fixed IP ID and, since 4.1, its probe's window, missing DF and
//!    option set, masscan's IP ID formula, Mirai's sequence number, Nmap's
//!    OS-probe timestamp, a SYN with no options at all, an OS's option
//!    layout at a TTL that OS never sends, and the probes of Censys,
//!    Shodan, Driftnet and SinFP3 (ONYPHE). These name
//!    the tool from fields ja4t does not read, so where both speak, fusion
//!    has two independent claims. Where they disagree, the craft is the
//!    better witness: masscan's SYN with an MSS option is `Nmap` to ja4db.
//! 2. *Flags* ([`craft::flags`]): a first segment no TCP state allows (NULL,
//!    FIN, Xmas, SYN+FIN): a stealth scan's probe.
//! 3. *Probes* ([`probe`]): what the client's first bytes ask for. Recon and
//!    exploit paths, injection, Nmap's service probes, bot commands. Rules
//!    in `db/scanner.yaml`.
//! 4. *Sweep* ([`sweep`]): its address across sessions, from the session's
//!    [`SourceActivity`](pf_core::SourceActivity). Many ports or hosts, most
//!    attempts never completing a handshake.
//!
//! The output splits *what it is* from *what it does*. Only craft sets
//! `client`, which fusion merges with every other method's client claims.
//! Fusion drops every OS claim once the client is a scanner, which is right
//! for a crafted SYN but wrong for a web scanner on the kernel's own stack.
//! So behaviour never sets `client`: 2-4 are `activity`, which fusion's
//! verdict weighs on its own (`scan-activity`). A session's shape alone
//! (SYN then RST, no payload) is left out: fusion already scores that itself.

mod craft;
mod probe;
mod sweep;
#[cfg(test)]
mod tests;

use std::path::Path;

use pf_core::{Confidence, Context, Evidence, Method, MethodManifest, Observation, Outcome, Result, Stage, TcpHeader};

use self::probe::ScannerDb;
use self::sweep::{Shape, SweepParams};
use super::http_request::{initiator_stream, read_request, FirstRequest};
use crate::db;

/// One thing found about what the endpoint is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    what: String,
    confidence: Confidence,
}

impl Finding {
    fn new(what: impl Into<String>, confidence: Confidence) -> Self {
        Self {
            what: what.into(),
            confidence,
        }
    }
}

pub struct Scanner {
    manifest: MethodManifest,
    db: ScannerDb,
    /// Most bytes of the client's payload the probe rules read.
    max_bytes: usize,
    /// Most of the client's segments looked at. Bounds the cost of a pass on
    /// a long session: what gives a scanner away is at its start.
    max_segments: usize,
    sweep: SweepParams,
    /// OS option layouts and the initial TTL each OS sends them at
    /// (`layout-ttl`); empty, the check off, when the manifest lists none.
    layouts: Vec<craft::LayoutTtl>,
    /// Source ports Shodan scans from (`shodan-ports`); empty, the check off.
    shodan_ports: Vec<u16>,
}

pub fn build(manifest: MethodManifest, manifest_dir: &Path) -> Result<Box<dyn Method>> {
    let db = manifest
        .database
        .as_ref()
        .map(|spec| db::load::<ScannerDb>(&manifest.name, spec, manifest_dir))
        .transpose()?
        .unwrap_or_default();
    Ok(Box::new(Scanner {
        max_bytes: manifest.param("max-bytes", 4096),
        max_segments: manifest.param("max-segments", 96),
        sweep: SweepParams::from_manifest(&manifest),
        layouts: craft::LayoutTtl::from_manifest(&manifest)?,
        shodan_ports: craft::shodan_ports(&manifest)?,
        db,
        manifest,
    }))
}

impl Method for Scanner {
    fn manifest(&self) -> &MethodManifest {
        &self.manifest
    }

    fn extract(&self, ctx: &Context<'_>) -> Result<Outcome> {
        let subject = ctx.session.initiator;
        let sent: Vec<&Observation> = ctx
            .observations()
            .filter(|o| o.source == subject)
            .take(self.max_segments)
            .collect();
        if sent.is_empty() {
            return Ok(Outcome::NotApplicable);
        }

        let mut evidence = Vec::new();
        let mut findings = Vec::new();
        let say = |key: &str, value: String, confidence| Evidence::new(self.name(), subject, key, value, confidence);

        // 1. Craft, from the client's first SYN.
        let syn = sent.iter().copied().find(|o| {
            o.tcp
                .as_ref()
                .is_some_and(|t| t.header.has(TcpHeader::SYN) && !t.header.has(TcpHeader::ACK))
        });
        let session_shape = shape(&sent);
        let mut crafted = syn.map(|o| craft::syn(o, &self.layouts, &self.shodan_ports)).unwrap_or_default();
        // A stateless scanner's probe (ZMap 4.1+, Censys, Shodan...). None
        // completes a handshake, so a client that does is a real stack that
        // happens to match. A RST from the client before any ACK is its
        // kernel resetting a SYN-ACK it never asked for, as the host behind
        // every ZMap probe does: Strong. That confirms a stateless probe, not
        // whose it is, so the operators named by their habits stay as they
        // are. Named before the layout check below, so its plain `scanner`
        // does not take the place of the tool.
        if let Some(probe) = crafted.probe.take() {
            if session_shape != Shape::Connected {
                let confirmed = probe.tool == "zmap" && session_shape == Shape::HalfOpen;
                crafted.artefacts.push(probe.artefact);
                crafted.name(probe.tool, if confirmed { Confidence::Strong } else { probe.confidence });
            }
        }
        // An OS's layout at a TTL that OS never sends: a tool copied the
        // layout. A client that completes the handshake is a real stack
        // whatever its TTL (changed by hand, say), so it is only flagged.
        // Live, the claim stands until the client's ACK arrives.
        if crafted.layout_mismatch && session_shape != Shape::Connected {
            crafted.name("scanner", Confidence::Likely);
        }
        if !crafted.artefacts.is_empty() {
            evidence.push(say("crafted", crafted.artefacts.join(", "), Confidence::Weak));
        }
        if let Some((tool, confidence)) = crafted.tool {
            evidence.push(say("client", tool.to_string(), confidence));
        }
        findings.extend(crafted.findings);

        // 2. A first segment no TCP state allows. Not judged on a header the
        // source never filled in (all zero, or no SYN flag on what it says
        // is the SYN): its zero flags are not a NULL scan.
        if let Some((first, tcp)) = sent.iter().find_map(|o| o.tcp.as_ref().map(|t| (o, t))) {
            let filled = tcp.header != TcpHeader::default();
            let consistent = first.stage_hint != Some(Stage::Connect) || tcp.header.has(TcpHeader::SYN);
            if filled && consistent {
                findings.extend(craft::flags(tcp.header.flags));
            }
        }

        // 3. Probes: what its first bytes ask for. A request head still
        // arriving is judged once it is whole.
        let stream = initiator_stream(ctx, self.max_bytes);
        let request = read_request(stream.clone(), ctx.is_final, self.max_bytes);
        let head = match &request {
            FirstRequest::Head(head) => Some(head.as_slice()),
            _ => None,
        };
        if !stream.is_empty() && request != FirstRequest::Incomplete {
            // All it will send: the session is over, or it sent one whole
            // request head and nothing after it.
            let whole = ctx.is_final || head.is_some_and(|h| h.len() == stream.len());
            let matched = self.db.matches(&stream, head, ctx.session.responder().port, whole);
            if !matched.is_empty() {
                evidence.push(say("probe", probe::describe(&matched, &stream, head), Confidence::Weak));
                findings.extend(matched.iter().map(|rule| Finding::new(rule.activity_label(), rule.confidence)));
            }
        }

        // 4. Its address across sessions.
        if let Some(activity) = ctx.source_activity() {
            if let Some(judged) = sweep::judge(activity, &self.sweep, session_shape) {
                evidence.push(say("sweep", judged.summary, Confidence::Weak));
                findings.extend(judged.finding);
            }
        }

        if let Some((what, confidence)) = summarise(findings) {
            evidence.push(say("activity", what, confidence));
        }

        // Everything above is read from the start of the session, so once
        // the client has sent all this method reads, later packets change
        // nothing in it.
        let settled = matches!(request, FirstRequest::Head(_)) || sent.len() >= self.max_segments || stream.len() >= self.max_bytes;
        Ok(match (evidence.is_empty(), ctx.is_final || settled) {
            (true, true) => Outcome::Complete(Vec::new()),
            (true, false) => Outcome::NoMatch,
            (false, true) => Outcome::Complete(evidence),
            (false, false) => Outcome::Partial(evidence),
        })
    }
}

/// How the client's side of the session went, from its TCP flags.
fn shape(sent: &[&Observation]) -> Shape {
    let flags = sent
        .iter()
        .filter_map(|o| o.tcp.as_ref().map(|t| &t.header))
        .filter(|h| **h != TcpHeader::default());
    let mut reset = false;
    for header in flags {
        if header.has(TcpHeader::ACK) && !header.has(TcpHeader::RST) {
            return Shape::Connected;
        }
        reset |= header.has(TcpHeader::RST);
    }
    if reset {
        Shape::HalfOpen
    } else {
        Shape::Unknown
    }
}

/// The findings as one `activity` claim: strongest first, each named once,
/// joined with `; `, at the confidence of the strongest.
fn summarise(mut findings: Vec<Finding>) -> Option<(String, Confidence)> {
    // Stable: equally sure findings keep the order they were found in.
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.confidence));
    let top = findings.first()?.confidence;
    let mut named: Vec<&str> = Vec::new();
    for finding in &findings {
        if !named.contains(&finding.what.as_str()) {
            named.push(&finding.what);
        }
    }
    Some((named.join("; "), top))
}
