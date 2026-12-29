//! What a crafted packet gives away: header fields a scanning tool sets
//! itself, which no OS stack sets the same way.
//!
//! The tells, and where each comes from:
//!
//! - **ZMap before 4.1**: IP ID 54321 in every probe (Durumeric, Wustrow,
//!   Halderman, "ZMap", USENIX Security 2013; used to tell ZMap apart in
//!   Durumeric et al., "An Internet-Wide View of Internet-Wide Scanning",
//!   2014). Seen on 89 of the 693 honeypot SYNs and 93,762 of MAWI 2026's
//!   800,725, every one with initial TTL 255, window 65535, no options or
//!   MSS alone.
//! - **ZMap 4.1 and later**: the IP ID is random ("Prevent fingerprinting
//!   ZMap by randomizing the IP ID", 4.1.0 release notes) and the SYN carries
//!   the options of an OS, Windows' by default ("Windows offers a slightly
//!   higher hitrate"). Every probe (`packet.c`, `module_tcp_synscan.c`) has
//!   window 65535, MSS 1460, no Don't Fragment bit, acknowledgement number
//!   0, and TTL 64 unless `--probe-ttl` says otherwise. The option sets:
//!   `windows` (default) MSS, NOP, WS 8, NOP, NOP, SOK; `linux` MSS, SOK,
//!   TS, NOP, WS 7; `bsd` MSS, NOP, WS 6, NOP, NOP, TS, SOK, EOL, EOL; the
//!   timestamp is `time(NULL)`, the probe's Unix time in seconds, echoing 0.
//!   The Windows set is Windows Server 2025's own SYN (3,488 of its lab
//!   SYNs, window 65535 and scale 8 too), which sends DF and leaves at 128:
//!   so it names ZMap only sent at 64 or 255 without DF. MAWI 2026 has
//!   1,114,051 SYNs of that window, layout, MSS and scale, 95.6% of its
//!   Windows-layout SYNs left at 64, and 94% of those received at 64 or
//!   below carry no DF. The Linux and macOS-like sets name ZMap only by
//!   their clock: no OS stack sends the Unix time as its timestamp (Linux
//!   adds a random offset per connection), so a value within a day of the
//!   capture is one SYN in 25,000 by chance. IPv4 only, as ZMap's probes
//!   and the DF bit are. `--probe-args=smallest-probes` (MSS alone) is left
//!   out: window 65535 and MSS 1460 alone are no tell. Named only while the
//!   client has not completed the handshake (see `mod.rs`): ZMap never
//!   does, and its host's kernel resets the server's SYN-ACK.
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

use pf_core::{Confidence, Error, MethodManifest, Observation, Result, TcpFeatures, TcpHeader, TcpOptionKind};
use serde::Deserialize;

use super::Finding;

/// IP ID ZMap put in every probe before 4.1.
const ZMAP_IP_ID: u16 = 54321;

/// Window and MSS of every ZMap 4.1+ probe, whatever its option set.
const ZMAP_WINDOW: u16 = 65535;
const ZMAP_MSS: u16 = 1460;

/// How far a ZMap probe's timestamp (its Unix time in seconds) may be from
/// the capture's clock: a day, for a scanner whose clock is off.
const ZMAP_CLOCK_SLACK_SECS: u64 = 86_400;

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
    /// The SYN is ZMap 4.1+'s probe: what to add to `crafted`, and how sure
    /// the SYN alone makes it. Left to the caller like `layout_mismatch`.
    pub zmap_probe: Option<(String, Confidence)>,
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

    if let IpAddr::V4(_) = syn.source.addr {
        craft.zmap_probe = zmap_probe(syn, tcp, initial_ttl(tcp.ttl));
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

/// ZMap 4.1+'s probe (see the module notes): its window, MSS, missing DF
/// and acknowledgement number, and one of its option sets with its own
/// values. The Windows set at Windows' own initial TTL is left alone, since
/// Windows Server 2025 sends the same options and a middlebox may clear DF;
/// the Linux and BSD sets need their clock.
fn zmap_probe(syn: &Observation, tcp: &TcpFeatures, initial: u8) -> Option<(String, Confidence)> {
    use TcpOptionKind::{Eol, Mss, Nop, SackPermitted as Sok, Timestamp as Ts, WindowScale as Ws};

    if tcp.window != ZMAP_WINDOW || tcp.mss != Some(ZMAP_MSS) || tcp.df() || tcp.header.ack != 0 {
        return None;
    }
    let mut order = tcp.option_order.as_slice();
    while let [rest @ .., Eol] = order {
        order = rest;
    }
    let clock = || {
        let (own, echoed) = tcp.header.timestamps?;
        let now = syn.at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        (echoed == 0 && now.abs_diff(u64::from(own)) <= ZMAP_CLOCK_SLACK_SECS).then_some(())
    };
    let set = match (order, tcp.window_scale) {
        ([Mss, Nop, Ws, Nop, Nop, Sok], Some(8)) if initial != 128 => "windows",
        ([Mss, Sok, Ts, Nop, Ws], Some(7)) => clock().map(|()| "linux")?,
        ([Mss, Nop, Ws, Nop, Nop, Ts, Sok], Some(6)) => clock().map(|()| "bsd")?,
        _ => return None,
    };
    let artefact = match set {
        "windows" => "window 65535, no df (zmap 4.1+ windows-style probe)".to_string(),
        _ => format!("timestamp = unix time (zmap 4.1+ {set}-style probe)"),
    };
    // The Windows set rests on the TTL and DF, which a box on the way could
    // also explain; the clock on its own is one SYN in 25,000.
    let confidence = if set == "windows" { Confidence::Likely } else { Confidence::Strong };
    Some((artefact, confidence))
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
