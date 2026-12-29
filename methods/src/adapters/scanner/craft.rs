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
//!   does, and its host's kernel resets the server's SYN-ACK. The MSS may
//!   arrive below 1460: a network that clamps it (Azure, to 1440) only ever
//!   lowers it. MAWI 2026 has 2,101 such probes; the honeypot and the web
//!   server 303, from 268 sources of which 119 are stretchoid.com's.
//! - **A modified ZMap**: the `linux` set with TSval = (Unix seconds << 24) |
//!   microseconds, the send time. All 5,421 MAWI 2026 SYNs of ZMap's Linux
//!   shape decode to the capture's clock (median 79 ms behind, never more
//!   than 0.32 s off); 16 more on the web server, all from DigitalOcean.
//! - **masscan**: IP ID = (destination address ^ destination port ^ sequence
//!   number), low 16 bits (masscan's `templ-pkt.c`). 259 honeypot SYNs, all
//!   with initial TTL 255, window 1024 or 1025 and no options or MSS alone.
//!   Those with an MSS option ja4db labels `Nmap` (`1024_2_1460_00`).
//!   Strong only with TTL 255: by chance one SYN in 65,536 matches, and one
//!   of CIC-IDS2017's 78,932 Nmap SYNs (TTL 37-59) did. Needs the real
//!   destination address: on an anonymised trace (MAWI) it fails. Its
//!   options can be set (`--tcp-wscale`, `--tcp-tsecho`), so the formula is
//!   also read on MSS, NOP, WS, TS, NOP, NOP, which no OS sends: 2,686 SYNs
//!   to port 3389 on MAWI 2026, where it holds on 99.7% of the 1,104 whose
//!   destination's low bits other masscan SYNs give away.
//! - **Mirai**: sequence number = destination address (Antonakakis et al.,
//!   "Understanding the Mirai Botnet", USENIX Security 2017). 8 honeypot
//!   SYNs. By chance one SYN in 2^32 would match. Needs the real destination
//!   address too.
//! - **Nmap OS detection**: its probes' timestamp option sends TSval
//!   0xFFFFFFFF (Nmap's `osscan2.cc`). Not in the evaluation captures: CIC-IDS2017's
//!   port scans did not run `-O`.
//! - **SinFP3** (ONYPHE's OS fingerprinting tool): window 5840 and the option
//!   bytes of its `SinFP3.xs`, whose timestamp is the ASCII `DEAD`. Upstream
//!   its sequence number is random (48 SYNs on MAWI 2017); ONYPHE's own
//!   scanner sends source port * destination port - 1, on all 4,556 SYNs of
//!   MAWI 2026 and all 14 of the honeypot and web server, where 6 of the 7
//!   sources resolve to probe.onyphe.net and the other to no name.
//! - **Censys**: Linux's layout with window 42340, scale 10 and no DF, and a
//!   timestamp that is the Unix time some months back, the same in every
//!   probe of a host (13 values over MAWI 2026's 15,847). On the honeypot and
//!   web server, all 30 sources resolve to censys-scanner.com, and those
//!   hosts sent nothing else.
//! - **Driftnet** (internet-measurement.com): window 14600, MSS 1460 alone,
//!   no DF, TTL 255, source port 32768-60000. All 24 honeypot and web
//!   server sources are its; 4,658 SYNs from one /24 on MAWI 2026. Likely
//!   only: 397 unrelated sources of MAWI 2017 sent the same from any source
//!   port, about half of them in that range.
//! - **Shodan**: MSS alone, or Linux's layout with scale 7, at TTL 128 with
//!   no DF, a random window, and one of a short list of source ports
//!   (manifest `shodan-ports`). The list is the 99 ports that three or more
//!   sources of MAWI 2026 share on such SYNs (31,950, nearly all on them).
//!   Of the 12 such SYNs from hosts that resolve to shodan.io, September to
//!   December 2026, 9 use one of the 99, where chance gives one in 650; the
//!   other three's ports were added. Likely: two labeled IoT devices
//!   send MSS alone at 128 without DF too, and 4 of their 2,216 SYNs hit the
//!   list (none is named: see the handshake condition in `mod.rs`).
//! - **Tools without a name**, told by arithmetic no OS does. IP ID = source
//!   port - 1024, with window 61690 and Windows' options at TTL 64 (18,083
//!   SYNs on MAWI 2026; 18 on the honeypot and web server, all from Alibaba
//!   Cloud). Sequence number = destination address ^ port, its low half
//!   repeated as the IP ID, with MSS, SOK, NOP, WS 13 (691 on MAWI 2026,
//!   where only the repetition can be read, and one on the honeypot). Window
//!   1024 and MSS alone with DF and IP ID 0, the IP header Linux writes for
//!   a raw TCP socket (5,324 on MAWI 2026; Nmap and masscan set neither).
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

/// The timestamp of every SinFP3 probe with options: `DEAD` in ASCII.
const SINFP3_TIMESTAMP: u32 = u32::from_be_bytes(*b"DEAD");
const SINFP3_WINDOW: u16 = 5840;

const CENSYS_WINDOW: u16 = 42340;
const CENSYS_SCALE: u8 = 10;
/// How old the Unix time in a Censys probe's timestamp may be. The oldest
/// seen was six months.
const CENSYS_CLOCK_AGE_SECS: u64 = 2 * 365 * 86_400;

const DRIFTNET_WINDOW: u16 = 14600;
const DRIFTNET_PORTS: std::ops::RangeInclusive<u16> = 32768..=60000;

/// Window of the unnamed tool whose IP ID is its source port less 1024.
const PORT_ID_WINDOW: u16 = 61690;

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
    /// The SYN is a stateless scanner's probe. Left to the caller like
    /// `layout_mismatch`.
    pub probe: Option<Probe>,
}

/// A SYN shaped like one tool's probe, by a tool that never completes a
/// handshake: a client that does is a real stack that happens to match.
#[derive(Debug)]
pub(super) struct Probe {
    /// The tool, or `scanner` when it has no known name.
    pub tool: &'static str,
    /// What to add to `crafted`.
    pub artefact: String,
    /// How sure the SYN alone makes it.
    pub confidence: Confidence,
}

impl Probe {
    fn new(tool: &'static str, artefact: impl Into<String>, confidence: Confidence) -> Self {
        Self {
            tool,
            artefact: artefact.into(),
            confidence,
        }
    }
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

/// The manifest's `shodan-ports`; empty, the check off, when it has none.
pub(super) fn shodan_ports(manifest: &MethodManifest) -> Result<Vec<u16>> {
    let Some(value) = manifest.params.get("shodan-ports") else {
        return Ok(Vec::new());
    };
    serde_yaml::from_value(value.clone()).map_err(|e| Error::Manifest {
        path: manifest.name.clone(),
        reason: format!("shodan-ports: {e}"),
    })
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

/// As [`without_eol`], for a SYN padded with several EOLs.
fn without_padding(mut order: &[TcpOptionKind]) -> &[TcpOptionKind] {
    while let [rest @ .., TcpOptionKind::Eol] = order {
        order = rest;
    }
    order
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
pub(super) fn syn(syn: &Observation, layouts: &[LayoutTtl], shodan_ports: &[u16]) -> Craft {
    use TcpOptionKind::{Mss, Nop, SackPermitted as Sok, Timestamp as Ts, WindowScale as Ws};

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
    let raw_shaped = bare || tcp.option_order == [Mss];
    let unpadded = without_padding(&tcp.option_order);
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
        let initial = initial_ttl(tcp.ttl);
        craft.probe = zmap_probe(syn, tcp, initial).or_else(|| other_probe(syn, tcp, initial, shodan_ports));
    }

    if raw_shaped && header.ip_id == Some(ZMAP_IP_ID) {
        craft.artefacts.push(format!("ip-id {ZMAP_IP_ID} (zmap)"));
        craft.name("zmap", if ttl_255 { Confidence::Strong } else { Confidence::Likely });
    }
    let masscan_shaped = raw_shaped || tcp.option_order == [Mss, Nop, Ws, Ts, Nop, Nop];
    if let (true, Some(dst), Some(ip_id)) = (masscan_shaped, destination, header.ip_id) {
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
    if let (Some(dst), Some(ip_id)) = (destination, header.ip_id) {
        if header.seq == dst ^ u32::from(syn.destination.port) {
            craft.artefacts.push("seq = dst ^ port".into());
            craft.name("scanner", Confidence::Strong);
        } else if unpadded == [Mss, Sok, Nop, Ws] && header.seq & 0xFFFF == u32::from(ip_id) {
            // The same tool on an anonymised trace.
            craft.artefacts.push("ip-id = low half of seq".into());
            craft.name("scanner", Confidence::Likely);
        }
    }
    if tcp.window == SINFP3_WINDOW
        && unpadded == [Mss, Ts, Ws, Sok]
        && header.timestamps.is_some_and(|(own, _)| own == SINFP3_TIMESTAMP)
    {
        craft.artefacts.push("timestamp \"DEAD\" (sinfp3)".into());
        let product = u32::from(syn.source.port).wrapping_mul(u32::from(syn.destination.port));
        if header.seq == product.wrapping_sub(1) {
            craft.artefacts.push("seq = sport * dport - 1 (onyphe)".into());
        }
        craft.name("sinfp", Confidence::Strong);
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
fn zmap_probe(syn: &Observation, tcp: &TcpFeatures, initial: u8) -> Option<Probe> {
    use TcpOptionKind::{Mss, Nop, SackPermitted as Sok, Timestamp as Ts, WindowScale as Ws};

    // A network on the way may lower the MSS, never raise it.
    let mss = tcp.mss.is_some_and(|mss| mss <= ZMAP_MSS);
    if tcp.window != ZMAP_WINDOW || !mss || tcp.df() || tcp.header.ack != 0 {
        return None;
    }
    let order = without_padding(&tcp.option_order);
    let clock = || {
        let own = first_timestamp(tcp)?;
        (unix_secs(syn)?.abs_diff(u64::from(own)) <= ZMAP_CLOCK_SLACK_SECS).then_some(())
    };
    let linux = matches!(order, [Mss, Sok, Ts, Nop, Ws]) && tcp.window_scale == Some(7);
    if linux && first_timestamp(tcp).zip(unix_secs(syn)).is_some_and(|(own, now)| packs_send_time(own, now)) {
        return Some(Probe::new(
            "zmap",
            "timestamp = unix seconds << 24 | microseconds (modified zmap linux-style probe)",
            Confidence::Likely,
        ));
    }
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
    Some(Probe::new("zmap", artefact, confidence))
}

/// The other stateless scanners' probes (see the module notes).
fn other_probe(syn: &Observation, tcp: &TcpFeatures, initial: u8, shodan_ports: &[u16]) -> Option<Probe> {
    use TcpOptionKind::{Mss, Nop, SackPermitted as Sok, Timestamp as Ts, WindowScale as Ws};

    if tcp.header.ack != 0 {
        return None;
    }
    let port = syn.source.port;
    let full_mss = tcp.mss == Some(1460);
    match without_padding(&tcp.option_order) {
        [Mss, Sok, Ts, Nop, Ws]
            if !tcp.df() && tcp.window == CENSYS_WINDOW && tcp.window_scale == Some(CENSYS_SCALE) =>
        {
            let (own, now) = (u64::from(first_timestamp(tcp)?), unix_secs(syn)?);
            let past = own <= now + ZMAP_CLOCK_SLACK_SECS && now.saturating_sub(own) <= CENSYS_CLOCK_AGE_SECS;
            past.then(|| {
                let artefact = "window 42340, no df, timestamp = a past unix time (censys)";
                Probe::new("censys", artefact, Confidence::Strong)
            })
        }
        [Mss] if !tcp.df() && initial == 255 && full_mss && tcp.window == DRIFTNET_WINDOW => {
            let artefact = "window 14600, mss alone, no df (driftnet)";
            DRIFTNET_PORTS.contains(&port).then(|| Probe::new("driftnet", artefact, Confidence::Likely))
        }
        [Mss] | [Mss, Sok, Ts, Nop, Ws]
            if !tcp.df()
                && initial == 128
                && full_mss
                && matches!(tcp.window_scale, None | Some(7))
                && shodan_ports.contains(&port) =>
        {
            let artefact = format!("source port {port}, no df at initial ttl 128 (shodan)");
            Some(Probe::new("shodan", artefact, Confidence::Likely))
        }
        [Mss] if tcp.df() && initial == 64 && tcp.window == 1024 && tcp.header.ip_id == Some(0) => {
            let artefact = "window 1024, mss alone, ip-id 0 with df (raw tcp socket)";
            Some(Probe::new("scanner", artefact, Confidence::Likely))
        }
        [Mss, Nop, Ws, Nop, Nop, Sok]
            if tcp.window == PORT_ID_WINDOW && port > 1024 && tcp.header.ip_id == Some(port - 1024) =>
        {
            let artefact = "window 61690, ip-id = source port - 1024";
            Some(Probe::new("scanner", artefact, Confidence::Strong))
        }
        _ => None,
    }
}

/// The SYN's own timestamp when it echoes none, as a first packet does.
fn first_timestamp(tcp: &TcpFeatures) -> Option<u32> {
    let (own, echoed) = tcp.header.timestamps?;
    (echoed == 0).then_some(own)
}

fn unix_secs(packet: &Observation) -> Option<u64> {
    Some(packet.at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
}

/// The modified ZMap's timestamp: the low byte of the Unix second it was
/// sent at (two either way, for the trip and the clocks), then microseconds.
fn packs_send_time(own: u32, now: u64) -> bool {
    let second = (own >> 24) as u8;
    let apart = second.wrapping_sub(now as u8);
    own & 0x00FF_FFFF < 1_000_000 && apart.min(apart.wrapping_neg()) <= 2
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
