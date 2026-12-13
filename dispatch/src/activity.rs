//! Cross-session state: what each source address has been doing.
//!
//! The [`Assembler`](crate::Assembler) groups packets into sessions; this
//! groups sessions by the address that opened them. It is the aggregation
//! layer the spec puts above the per-session pipeline (Phase 5): it only
//! counts, and attaches what it has counted to each session snapshot as
//! [`SourceActivity`], so the methods that judge scanning stay pure.
//!
//! Single-threaded like the assembler, beside which it runs on the capture
//! thread: it sees every session open and end in order, and needs no lock.
//!
//! Counts cover a recent stretch, not an address's whole life. A scan is
//! many attempts close together, while a busy server touches a hundred
//! ports over a working day without scanning anything. So each source keeps
//! two windows of counts, the current one and the one before, and reports
//! their sum: between one and two windows of history.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use pf_core::{Session, SourceActivity, TcpHeader, Transport};

/// One window of one address's counts.
#[derive(Debug, Default)]
struct Bucket {
    first_seen: Option<SystemTime>,
    last_seen: Option<SystemTime>,
    sessions: u32,
    ports: HashSet<u16>,
    hosts: HashSet<IpAddr>,
    finished: u32,
    tcp_finished: u32,
    failed: u32,
    silent: u32,
}

/// Distinct values over the current and previous window. The union's size
/// is kept as values are added, so a snapshot never walks the sets.
#[derive(Debug, Default)]
struct Distinct {
    union: u32,
    capped: bool,
}

/// One address's counts. Destination sets stop growing at the tracker's
/// cap, so a source cannot grow memory without bound by scanning everything.
#[derive(Debug)]
struct Source {
    /// When the current window began. Windows follow on from the first
    /// one the source was seen in.
    window_start: SystemTime,
    current: Bucket,
    previous: Option<Bucket>,
    ports: Distinct,
    hosts: Distinct,
    /// When it last opened a session: forgotten a window after.
    last_opened: SystemTime,
}

impl Source {
    fn new(at: SystemTime) -> Self {
        Self {
            window_start: at,
            current: Bucket::default(),
            previous: None,
            ports: Distinct::default(),
            hosts: Distinct::default(),
            last_opened: at,
        }
    }

    /// Move the windows on to the one `at` falls in.
    fn roll(&mut self, at: SystemTime, window: Duration) {
        let elapsed = at.duration_since(self.window_start).unwrap_or_default();
        if elapsed < window {
            return;
        }
        let current = std::mem::take(&mut self.current);
        // One window on, the current one becomes the previous; two or more,
        // both are older than anything kept.
        self.previous = (elapsed < window * 2).then_some(current);
        let kept = |set: Option<usize>| set.unwrap_or(0) as u32;
        self.ports.union = kept(self.previous.as_ref().map(|p| p.ports.len()));
        self.hosts.union = kept(self.previous.as_ref().map(|p| p.hosts.len()));
        let whole_windows = (elapsed.as_nanos() / window.as_nanos().max(1)) as u32;
        self.window_start += window * whole_windows;
    }

    fn snapshot(&self) -> SourceActivity {
        let (cur, prev) = (&self.current, self.previous.as_ref());
        let sum = |field: fn(&Bucket) -> u32| field(cur).saturating_add(prev.map_or(0, field));
        let first_seen = prev.and_then(|p| p.first_seen).or(cur.first_seen);
        let last_seen = cur.last_seen.or_else(|| prev.and_then(|p| p.last_seen));
        SourceActivity {
            first_seen: first_seen.unwrap_or(self.window_start),
            last_seen: last_seen.unwrap_or(self.window_start),
            sessions: sum(|b| b.sessions),
            ports: self.ports.union,
            hosts: self.hosts.union,
            capped: self.ports.capped || self.hosts.capped,
            finished: sum(|b| b.finished),
            tcp_finished: sum(|b| b.tcp_finished),
            failed: sum(|b| b.failed),
            silent: sum(|b| b.silent),
        }
    }
}

/// Per-source session counts over the last one to two windows.
pub struct SourceTracker {
    /// Length of one window of counts; a source that opens nothing for this
    /// long is forgotten.
    window: Duration,
    /// Most distinct ports, and most distinct hosts, remembered per source.
    cap: usize,
    sources: HashMap<IpAddr, Source>,
    /// When idle sources were last forgotten. Forgetting walks every source,
    /// so it runs every eighth of a window of capture time, not per packet.
    swept_at: Option<SystemTime>,
}

impl SourceTracker {
    pub fn new(window: Duration, cap: usize) -> Self {
        Self {
            window,
            cap: cap.max(1),
            sources: HashMap::new(),
            swept_at: None,
        }
    }

    /// A session opened: count it against its initiator's address. A session
    /// caught mid-stream is not counted (see [`opens`]).
    pub fn opened(&mut self, session: &Session) {
        if !opens(session) {
            return;
        }
        let at = session.started_at;
        let source = self
            .sources
            .entry(session.initiator.addr)
            .or_insert_with(|| Source::new(at));
        source.roll(at, self.window);
        source.last_opened = source.last_opened.max(at);

        let bucket = &mut source.current;
        bucket.sessions = bucket.sessions.saturating_add(1);
        bucket.first_seen.get_or_insert(at);
        bucket.last_seen = Some(bucket.last_seen.map_or(at, |seen| seen.max(at)));

        let responder = session.responder();
        let previous = source.previous.as_ref();
        add_distinct(
            &mut bucket.ports,
            previous.map(|p| &p.ports),
            &mut source.ports,
            responder.port,
            self.cap,
        );
        add_distinct(
            &mut bucket.hosts,
            previous.map(|p| &p.hosts),
            &mut source.hosts,
            responder.addr,
            self.cap,
        );
    }

    /// A session ended. Counted only while its source is still tracked: one
    /// forgotten since the session opened starts afresh with its next one.
    pub fn finished(&mut self, session: &Session) {
        if !opens(session) {
            return;
        }
        let Some(source) = self.sources.get_mut(&session.initiator.addr) else {
            return;
        };
        // Counted in the window it ends in.
        source.roll(session.last_seen_at, self.window);
        let bucket = &mut source.current;
        bucket.finished = bucket.finished.saturating_add(1);
        if let Some(completed) = session.initiator_completed_handshake() {
            bucket.tcp_finished = bucket.tcp_finished.saturating_add(1);
            if !completed {
                bucket.failed = bucket.failed.saturating_add(1);
            }
        }
        if !session.initiator_spoke() {
            bucket.silent = bucket.silent.saturating_add(1);
        }
    }

    /// What the address has done so far, if it is tracked.
    pub fn get(&self, addr: &IpAddr) -> Option<SourceActivity> {
        self.sources.get(addr).map(Source::snapshot)
    }

    /// Attach the initiator's activity to a snapshot about to go to the
    /// methods.
    pub fn stamp(&self, session: &mut Session) {
        session.source_activity = self.get(&session.initiator.addr);
    }

    /// Forget every source that has opened nothing for a whole window.
    pub fn expire(&mut self, now: SystemTime) {
        let due = match self.swept_at {
            None => true,
            Some(at) => now.duration_since(at).is_ok_and(|since| since >= self.window / 8),
        };
        if !due {
            return;
        }
        self.swept_at = Some(now);
        let window = self.window;
        self.sources
            .retain(|_, s| now.duration_since(s.last_opened).map_or(true, |idle| idle < window));
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

/// Whether the session's first sender opened it, and so whether it counts
/// as one of that address's attempts. A first TCP segment carrying ACK, or
/// a lone RST, was caught mid-stream: the capture started late, or the
/// session went quiet past the timeout and the next packet started a new
/// one. Its sender is as likely the server as the client (a honeypot
/// answering after a pause would seem to sweep its own clients), so it is
/// not counted. A SYN, a stealth probe, a UDP request, and a segment whose
/// header the source never filled in all count.
///
/// ICMP counts only as a query (an echo request: a ping sweep). Echo
/// replies and errors (port unreachable) answer someone else's attempt: a
/// honeypot replying to scanners would seem to sweep them. Other protocols
/// (ESP, GRE) are not counted.
fn opens(session: &Session) -> bool {
    /// ICMP echo, timestamp and address mask requests; ICMPv6 echo request.
    const ICMP_QUERIES: [u8; 3] = [8, 13, 17];
    const ICMPV6_ECHO_REQUEST: u8 = 128;

    let Some(first) = session.observations().next() else {
        return false;
    };
    let icmp_type = first.payload.first().copied();
    match session.key.transport {
        Transport::Other(1) => return icmp_type.is_some_and(|t| ICMP_QUERIES.contains(&t)),
        Transport::Other(58) => return icmp_type == Some(ICMPV6_ECHO_REQUEST),
        Transport::Other(_) => return false,
        // From a service port to an ephemeral one: an answer (a NetBIOS
        // name-service reply to a broadcast query, a DNS reply whose query
        // went uncaptured), not an attempt.
        Transport::Udp | Transport::Quic => {
            return !(session.initiator.port < 1024 && session.responder().port >= 1024)
        }
        Transport::Tcp => {}
    }
    match first.tcp.as_ref().map(|t| &t.header) {
        Some(header) if *header != TcpHeader::default() => {
            let mid_stream = header.has(TcpHeader::ACK);
            let lone_reset = header.has(TcpHeader::RST) && !header.has(TcpHeader::SYN);
            !mid_stream && !lone_reset
        }
        _ => true,
    }
}

/// Adds `value` to the current window's set unless the set is full (then
/// `capped`: the count is a lower bound), and to the union's count when the
/// previous window did not have it either.
fn add_distinct<T: Hash + Eq>(
    current: &mut HashSet<T>,
    previous: Option<&HashSet<T>>,
    distinct: &mut Distinct,
    value: T,
    cap: usize,
) {
    if current.contains(&value) {
        return;
    }
    if current.len() >= cap {
        distinct.capped = true;
        return;
    }
    if !previous.is_some_and(|p| p.contains(&value)) {
        distinct.union = distinct.union.saturating_add(1);
    }
    current.insert(value);
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use pf_core::{Endpoint, Observation, TcpFeatures, TcpHeader, Transport};

    use super::*;

    const SCANNER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn segment(secs: u64, host: u8, port: u16, flags: u8, payload: &[u8]) -> Observation {
        Observation {
            at: at(secs),
            source: Endpoint { addr: SCANNER, port: 40000 },
            destination: Endpoint {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)),
                port,
            },
            transport: Transport::Tcp,
            payload: payload.to_vec(),
            stage_hint: None,
            tcp: Some(TcpFeatures {
                ttl: 250,
                ip_option_len: 0,
                quirks: Default::default(),
                window: 1024,
                mss: None,
                window_scale: None,
                sack_permitted: false,
                timestamp: false,
                option_order: Vec::new(),
                eol_padding: None,
                options_truncated: false,
                header: TcpHeader { flags, ..Default::default() },
            }),
        }
    }

    /// A SYN, then the kernel's RST: one SYN-scan probe.
    fn probe(secs: u64, host: u8, port: u16) -> Session {
        let mut session = Session::open(segment(secs, host, port, TcpHeader::SYN, b""));
        session.push(segment(secs, host, port, TcpHeader::RST, b""));
        session
    }

    /// A handshake and a request.
    fn visit(secs: u64, host: u8, port: u16) -> Session {
        let mut session = Session::open(segment(secs, host, port, TcpHeader::SYN, b""));
        session.push(segment(secs, host, port, TcpHeader::ACK, b""));
        session.push(segment(secs, host, port, TcpHeader::ACK, b"GET / HTTP/1.1\r\n\r\n"));
        session
    }

    #[test]
    fn a_port_scan_counts_ports_and_failures() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        let probes: Vec<Session> = (0..20).map(|port| probe(port as u64, 8, 1000 + port)).collect();
        for p in &probes {
            tracker.opened(p);
        }
        let open = tracker.get(&SCANNER).unwrap();
        assert_eq!((open.sessions, open.ports, open.hosts, open.finished), (20, 20, 1, 0));
        assert_eq!(open.failed_share(), None, "nothing has ended yet");
        assert_eq!(open.span(), Duration::from_secs(19));

        for p in &probes {
            tracker.finished(p);
        }
        let done = tracker.get(&SCANNER).unwrap();
        assert_eq!((done.finished, done.tcp_finished, done.failed, done.silent), (20, 20, 20, 20));
        assert_eq!(done.failed_share(), Some(1.0));
    }

    #[test]
    fn a_completed_visit_is_neither_failed_nor_silent() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        let session = visit(0, 8, 80);
        tracker.opened(&session);
        tracker.finished(&session);
        let activity = tracker.get(&SCANNER).unwrap();
        assert_eq!((activity.failed, activity.silent, activity.tcp_finished), (0, 0, 1));
    }

    #[test]
    fn the_same_destination_twice_is_one_port_and_one_host() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        tracker.opened(&visit(0, 8, 80));
        tracker.opened(&visit(1, 8, 80));
        let activity = tracker.get(&SCANNER).unwrap();
        assert_eq!((activity.sessions, activity.ports, activity.hosts), (2, 1, 1));
    }

    #[test]
    fn the_cap_bounds_memory_and_says_so() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 5);
        for port in 0..9 {
            tracker.opened(&probe(0, 8, port));
        }
        let activity = tracker.get(&SCANNER).unwrap();
        assert_eq!((activity.sessions, activity.ports), (9, 5));
        assert!(activity.capped);
    }

    #[test]
    fn an_idle_source_is_forgotten_and_starts_again() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        let early = probe(0, 8, 22);
        tracker.opened(&early);
        tracker.expire(at(599));
        assert_eq!(tracker.len(), 1, "idle for less than a window");
        tracker.expire(at(700));
        assert!(tracker.is_empty());

        // Its old session ending is not counted against nothing.
        tracker.finished(&early);
        assert!(tracker.get(&SCANNER).is_none());
        tracker.opened(&probe(800, 8, 23));
        assert_eq!(tracker.get(&SCANNER).unwrap().sessions, 1);
    }

    /// A server answering after the session went quiet starts a new
    /// session with its ACK: not an attempt of its own.
    #[test]
    fn a_session_caught_mid_stream_is_not_counted() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        for flags in [TcpHeader::ACK, TcpHeader::ACK | TcpHeader::FIN, TcpHeader::RST] {
            let session = Session::open(segment(0, 8, 80, flags, b"late reply"));
            tracker.opened(&session);
            tracker.finished(&session);
        }
        assert!(tracker.is_empty());

        // A stealth probe has no ACK, and counts.
        tracker.opened(&Session::open(segment(0, 8, 80, TcpHeader::FIN, b"")));
        assert_eq!(tracker.get(&SCANNER).unwrap().sessions, 1);
    }

    /// A ping sweep counts; the echo replies and port-unreachable errors a
    /// honeypot sends back to scanners do not.
    #[test]
    fn icmp_counts_only_as_a_query() {
        let icmp = |icmp_type: u8, host: u8| {
            let mut o = segment(0, host, 0, 0, &[icmp_type, 0, 0, 0]);
            o.transport = Transport::Other(1);
            o.tcp = None;
            Session::open(o)
        };
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        for (host, reply) in [(8, 0), (9, 3), (10, 11)] {
            tracker.opened(&icmp(reply, host));
        }
        assert!(tracker.is_empty());
        for host in 8..12 {
            tracker.opened(&icmp(8, host));
        }
        assert_eq!(tracker.get(&SCANNER).unwrap().hosts, 4);
    }

    /// Counts cover the current window and the one before: a host that
    /// touches a new port every minute all day is not sweeping.
    #[test]
    fn counts_cover_at_most_two_windows() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        for minute in 0..60u16 {
            tracker.opened(&visit(u64::from(minute) * 60, 8, 1000 + minute));
        }
        let activity = tracker.get(&SCANNER).unwrap();
        // Minute 59 is in the window from 3000 s; the one before began at 2400 s.
        assert_eq!((activity.sessions, activity.ports), (20, 20));
        assert_eq!(activity.span(), Duration::from_secs(59 * 60 - 2400));
    }

    /// A port seen in both windows is one port; a gap of two windows drops
    /// both.
    #[test]
    fn a_port_in_both_windows_counts_once() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        tracker.opened(&probe(0, 8, 22));
        tracker.opened(&probe(700, 8, 22));
        tracker.opened(&probe(710, 8, 23));
        let activity = tracker.get(&SCANNER).unwrap();
        assert_eq!((activity.sessions, activity.ports), (3, 2));

        tracker.opened(&probe(2000, 8, 80));
        let activity = tracker.get(&SCANNER).unwrap();
        assert_eq!((activity.sessions, activity.ports), (1, 1));
    }

    /// A datagram from a service port to an ephemeral one answers someone.
    #[test]
    fn a_udp_reply_is_not_an_attempt() {
        let udp = |from: u16, to: u16| {
            let mut o = segment(0, 8, to, 0, b"x");
            o.source.port = from;
            o.transport = Transport::Udp;
            o.tcp = None;
            Session::open(o)
        };
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        tracker.opened(&udp(137, 50123));
        assert!(tracker.is_empty());
        tracker.opened(&udp(50123, 53));
        tracker.opened(&udp(123, 123));
        assert_eq!(tracker.get(&SCANNER).unwrap().sessions, 2);
    }

    #[test]
    fn stamp_attaches_the_initiator_s_activity() {
        let mut tracker = SourceTracker::new(Duration::from_secs(600), 1024);
        let mut session = probe(0, 8, 22);
        tracker.opened(&session);
        tracker.stamp(&mut session);
        assert_eq!(session.source_activity.map(|a| a.sessions), Some(1));
    }
}
