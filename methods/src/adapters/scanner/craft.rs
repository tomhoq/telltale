//! What a crafted packet gives away: header fields a scanning tool sets
//! itself, which no OS stack sets the same way.
//!
//! The tells, and where each comes from:
//!
//! - **ZMap**: IP ID 54321 in every probe (Durumeric, Wustrow, Halderman,
//!   "ZMap", USENIX Security 2013; used to tell ZMap apart in Durumeric et
//!   al., "An Internet-Wide View of Internet-Wide Scanning", 2014). Seen on
//!   89 of the 693 honeypot SYNs and 93,762 of MAWI 2026's 800,725, every one
//!   with initial TTL 255, window 65535, no options or MSS alone.
//! - **masscan**: IP ID = (destination address ^ destination port ^ sequence
//!   number), low 16 bits (masscan's `templ-pkt.c`). 259 honeypot SYNs, all
//!   with initial TTL 255, window 1024 or 1025 and no options or MSS alone.
//!   Those with an MSS option ja4db labels `Nmap` (`1024_2_1460_00`).
//!   Strong only with TTL 255: by chance one SYN in 65,536 matches, and one
//!   of CIC-IDS2017's 78,932 Nmap SYNs (TTL 37-59) did. Needs the real
//!   destination address: on an anonymised trace (MAWI) it fails.
//! - **Mirai**: sequence number = destination address (Antonakakis et al.,
//!   "Understanding the Mirai Botnet", USENIX Security 2017). 8 honeypot
//!   SYNs. By chance one SYN in 2^32 would match. Needs the real destination
//!   address too.
//! - **Nmap OS detection**: its probes' timestamp option sends TSval
//!   0xFFFFFFFF (Nmap's `osscan2.cc`). Not in the evaluation captures: CIC-IDS2017's
//!   port scans did not run `-O`.
//! - **A SYN with no options**: every OS stack sends at least an MSS. 30% of
//!   MAWI 2026's SYNs, none from a host that completed a handshake.
//! - **An OS's option layout at a TTL that OS never sends** (manifest
//!   `layout-ttl`): a tool copied the layout, not the stack. TTL only falls
//!   on the way, so a Windows layout (sent at 128) received at 64 or below
//!   left at 64. On the thesis's labeled hosts each listed layout came from
//!   one family at one initial TTL. MAWI 2026 has 292,452 IPv4 Windows-layout
//!   SYNs received at 64 or below, almost none completing a handshake.
//!   IPv4 only: an IPv6 host's hop limit is the router's choice. Named here
//!   only as an artefact: the method claims `scanner` only while the client
//!   has not completed the handshake (see `mod.rs`).
//!
//! Nmap's SYN scan (window 1024, MSS 1460 alone, TTL random in 37-59) is
//! left to ja4t, which has it.
//!
//! The address tells are only read on a SYN shaped like a raw-socket
//! tool's (no options, or MSS alone): on a full OS option set a 16-bit match
//! is a coincidence, one SYN in 65,536.

use std::net::IpAddr;

use pf_core::{Confidence, Error, MethodManifest, Observation, Result, TcpHeader, TcpOptionKind};
use serde::Deserialize;

use super::Finding;

/// IP ID ZMap puts in every probe.
const ZMAP_IP_ID: u16 = 54321;

/// TCP Fast Open option: the one legitimate reason for data on a SYN.
const TCP_FAST_OPEN: u8 = 34;

#[derive(Debug, Default)]
pub(super) struct Craft {
    /// What was found, in the order checked, for the `crafted` flag.
    pub artefacts: Vec<String>,
    /// The tool the packet names, or `scanner` when it is crafted and no
    /// tool is known; the strongest when several apply.
    pub tool: Option<(&'static str, Confidence)>,
    /// What the craft says it is doing (Nmap's OS detection).
    pub findings: Vec<Finding>,
    /// An OS's own option layout at a TTL that OS never sends. Left to the
    /// caller to claim, since whether the client completed the handshake
    /// decides it and the SYN alone cannot tell.
    pub layout_mismatch: bool,
}

impl Craft {
    pub(super) fn name(&mut self, tool: &'static str, confidence: Confidence) {
        if self.tool.map_or(true, |(_, held)| confidence > held) {
            self.tool = Some((tool, confidence));
        }
    }
}

/// One OS family's own SYN option layout and the initial TTL it sends it
/// at: one entry of the manifest's `layout-ttl` list.
#[derive(Debug, Clone)]
pub(super) struct LayoutTtl {
    family: String,
    /// Without a trailing EOL, which is padding.
    layout: Vec<TcpOptionKind>,
    ttl: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LayoutTtlSpec {
    family: String,
    layout: Vec<String>,
    ttl: u8,
}

impl LayoutTtl {
    /// The manifest's `layout-ttl` list; empty, the check off, when it has
    /// none. A malformed list is an error rather than a silently missing check.
    pub fn from_manifest(manifest: &MethodManifest) -> Result<Vec<Self>> {
        let Some(value) = manifest.params.get("layout-ttl") else {
            return Ok(Vec::new());
        };
        let bad = |reason: String| Error::Manifest {
            path: manifest.name.clone(),
            reason: format!("layout-ttl: {reason}"),
        };
        let specs: Vec<LayoutTtlSpec> = serde_yaml::from_value(value.clone()).map_err(|e| bad(e.to_string()))?;
        specs
            .into_iter()
            .map(|spec| {
                if !matches!(spec.ttl, 64 | 128 | 255) {
                    return Err(bad(format!("ttl {} is not an initial ttl (64, 128 or 255)", spec.ttl)));
                }
                let layout = spec
                    .layout
                    .iter()
                    .map(|name| option_kind(name).ok_or_else(|| bad(format!("unknown option `{name}`"))))
                    .collect::<Result<Vec<_>>>()?;
                Ok(Self {
                    family: spec.family,
                    layout: without_eol(&layout).to_vec(),
                    ttl: spec.ttl,
                })
            })
            .collect()
    }
}

/// Option names as the manifest writes them (ja4t's and the thesis's
/// abbreviations).
fn option_kind(name: &str) -> Option<TcpOptionKind> {
    Some(match name {
        "mss" => TcpOptionKind::Mss,
        "nop" => TcpOptionKind::Nop,
        "ws" => TcpOptionKind::WindowScale,
        "sok" => TcpOptionKind::SackPermitted,
        "sack" => TcpOptionKind::Sack,
        "ts" => TcpOptionKind::Timestamp,
        "eol" => TcpOptionKind::Eol,
        _ => return None,
    })
}

fn without_eol(order: &[TcpOptionKind]) -> &[TcpOptionKind] {
    match order {
        [rest @ .., TcpOptionKind::Eol] => rest,
        _ => order,
    }
}

/// The initial TTL a received one was most likely sent at: the next of 64,
/// 128 and 255 at or above it (TTL only falls on the way; 32 counts as 64).
fn initial_ttl(received: u8) -> u8 {
    match received {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

/// The craft of the client's first SYN; `layouts` is the `layout-ttl` list.
pub(super) fn syn(syn: &Observation, layouts: &[LayoutTtl]) -> Craft {
    let mut craft = Craft::default();
    let Some(tcp) = syn.tcp.as_ref() else {
        return craft;
    };
    let header = &tcp.header;
    let destination = match syn.destination.addr {
        IpAddr::V4(addr) => Some(u32::from(addr)),
        IpAddr::V6(_) => None,
    };
    let bare = tcp.option_order.is_empty();
    let raw_shaped = bare || tcp.option_order == [TcpOptionKind::Mss];
    // Received above 128: sent at 255. Raw-socket tools use it; so do
    // Solaris and some network gear, so it names no one on its own.
    let ttl_255 = tcp.ttl > 128;

    if ttl_255 {
        craft.artefacts.push("initial ttl 255".into());
    }
    if bare {
        craft.artefacts.push("no tcp options".into());
    }
    // IPv4 only: an IPv6 host takes its hop limit from the router's
    // advertisement (RFC 4861, Cur Hop Limit, commonly 64), whatever its OS.
    // A UNSW laptop's Windows SYNs arrive over IPv6 at 64.
    let order = without_eol(&tcp.option_order);
    let rule = layouts.iter().find(|rule| rule.layout == order);
    if let (Some(rule), IpAddr::V4(_)) = (rule, syn.source.addr) {
        let initial = initial_ttl(tcp.ttl);
        if initial != rule.ttl {
            craft.artefacts.push(format!("{} option layout at initial ttl {initial}", rule.family));
            craft.layout_mismatch = true;
        }
    }

    if raw_shaped && header.ip_id == Some(ZMAP_IP_ID) {
        craft.artefacts.push(format!("ip-id {ZMAP_IP_ID} (zmap)"));
        craft.name("zmap", if ttl_255 { Confidence::Strong } else { Confidence::Likely });
    }
    if let (true, Some(dst), Some(ip_id)) = (raw_shaped, destination, header.ip_id) {
        let expected = (dst ^ u32::from(syn.destination.port) ^ header.seq) & 0xFFFF;
        if ip_id != ZMAP_IP_ID && expected == u32::from(ip_id) {
            craft.artefacts.push("ip-id = dst ^ port ^ seq (masscan)".into());
            // masscan sends TTL 255 by default; Nmap's SYN, the same shape
            // (window 1024, MSS alone), a random 37-59. One of CIC-IDS2017's
            // 78,932 Nmap SYNs matched the formula by chance.
            craft.name("masscan", if ttl_255 { Confidence::Strong } else { Confidence::Likely });
        }
    }
    if destination == Some(header.seq) {
        craft.artefacts.push("seq = destination address (mirai)".into());
        craft.name("mirai scanner", Confidence::Strong);
    }
    if header.timestamps.is_some_and(|(own, _)| own == u32::MAX) {
        craft.artefacts.push("timestamp 0xffffffff (nmap os detection)".into());
        craft.name("nmap", Confidence::Strong);
        craft.findings.push(Finding::new("os detection (nmap)", Confidence::Strong));
    }
    if !syn.payload.is_empty() && !tcp.option_order.contains(&TcpOptionKind::Other(TCP_FAST_OPEN)) {
        craft.artefacts.push("payload on the syn".into());
        craft.name("scanner", Confidence::Likely);
    }
    if bare {
        craft.name("scanner", Confidence::Likely);
    }
    craft
}

/// A first segment no TCP state allows, which only a stealth scan sends:
/// past the handshake every segment carries ACK (RST alone excepted), and
/// SYN never comes with FIN or RST. The decoder starts a session at
/// whatever segment comes first, so a segment caught mid-stream starts one
/// too, but it carries ACK and is not judged.
pub(super) fn flags(flags: u8) -> Option<Finding> {
    const FIN: u8 = TcpHeader::FIN;
    const SYN: u8 = TcpHeader::SYN;
    const RST: u8 = TcpHeader::RST;
    const PSH: u8 = 0x08;
    const ACK: u8 = TcpHeader::ACK;
    const URG: u8 = TcpHeader::URG;

    let core = flags & (FIN | SYN | RST | PSH | ACK | URG);
    let what = match core {
        0 => "null scan".to_string(),
        FIN => "fin scan".to_string(),
        f if f == FIN | PSH | URG => "xmas scan".to_string(),
        f if f & SYN != 0 && f & (FIN | RST) != 0 => format!("invalid syn (flags 0x{flags:02x})"),
        f if f & (SYN | ACK | RST) == 0 => format!("stealth probe (flags 0x{flags:02x})"),
        _ => return None,
    };
    Some(Finding::new(what, Confidence::Strong))
}
