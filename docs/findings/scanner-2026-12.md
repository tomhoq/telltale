# Scanner detection beyond the fingerprint databases (2026-12-01)

What the `scanner` method and the cross-session `SourceTracker` add to the scanner verdict,
on the honeypot, CIC-IDS2017 and MAWI. Before them, a scanner was named only when a
fingerprint database had a row for its SYN (ja4t's `1024_00_00_00` is masscan) or its
User-Agent said so.

## What it reads

| part | reads | names | output |
|---|---|---|---|
| craft | the client's SYN: IP ID, sequence number, timestamp, options, TTL | the tool | `client`, `crafted` |
| flags | a first segment no TCP state allows (NULL, FIN, Xmas, SYN+FIN) | a stealth scan | `activity` |
| probes | the client's first bytes against `db/scanner.yaml` (57 rules) | recon, secret hunting, exploits (CVE paths, Log4Shell), Nmap's service probes, bot commands | `activity`, `probe` |
| sweep | its address's other sessions (`SourceActivity`) | port scan, host sweep | `activity`, `sweep` |

Only craft sets `client`, which fusion merges with every other method's client claims.
Fusion discounts the OS once the client is a scanner, which is right for a crafted SYN
but wrong for a web scanner on the kernel's own stack. Behaviour goes in `activity`, which
fusion weighs as its own verdict signal, `scan-activity` (weight 0.7 × confidence): a Strong
activity is a scanner alone, a Likely one needs the session's shape too. A craft `client` counts as its own
signal too, `crafted-known-tool` (0.6), apart from the SYN fingerprints' (also 0.6): it
reads fields they do not, so the two agreeing (masscan's IP ID and ja4t's row) are a
verdict on the first packet, while either alone waits for the session to end.

The tracker counts, per source address, the sessions it opened over the current
10-minute window and the one before. It records distinct ports and hosts, and how many of
its ended TCP sessions never completed a handshake. A sweep is claimed on failures, not
breadth: a browser reaches dozens of hosts, but almost all of its handshakes complete.

## The tells, counted before writing the rules

`scanner_calibrate.py`, straight from each capture with dpkt, initial SYNs only:

| | honeypot | MAWI 2017 | MAWI 2026 | CIC Friday attacker |
|---|---|---|---|---|
| initial SYNs | 693 | 111,149 | 800,725 | 255,796 |
| IP ID 54321 (ZMap) | 89 | 8,513 | 93,762 | 0 |
| IP ID = dst ^ port ^ seq (masscan) | 259 | 385 | 1,911 | 2 |
| seq = destination address (Mirai) | 8 | 0 | 0 | 0 |
| TSval 0xFFFFFFFF (Nmap `-O`) | 0 | 0 | 0 | 0 |
| no TCP options | 257 | 78,066 | 241,711 | 0 |
| received TTL > 128 (sent at 255) | 362 | 51,980 | 230,068 | 0 |

- **ZMap:** every IP ID 54321 SYN on every capture is window 65535, no options or MSS
  alone, TTL 255.
- **masscan:** on the honeypot all 259 are window 1024 or 1025, TTL 255. About 45 carry an
  MSS option, a shape ja4db labels `Nmap`.
- **Address-based tells:** masscan's formula and Mirai's sequence number use the real
  destination address. MAWI anonymises addresses, so both mostly fail there; ZMap's
  constant survives.
- **Nmap's SYN scan** (CIC Friday, from 172.16.0.1): 78,932 SYNs, window 1024, MSS 1460
  alone, TTL spread evenly over 36-58 (Nmap's random 37-59, one hop off). ja4t has this
  shape, so the scanner method does not repeat it. Two of these SYNs match masscan's
  formula by chance (1 in 65,536). masscan's own are TTL 255, so the formula is Strong only
  with TTL 255.
- **Not in any capture:** Nmap's OS probes, and NULL/FIN/Xmas scans (CIC's port scan
  did not run `-O`; MAWI 2026 has 7 FIN-only segments from one address). Those rules rest
  on Nmap's source, not on data.

## Results

`os_stats` on every SYN-started TCP session, with every shipped manifest and again
without `scanner.yaml`; sessions matched between the two runs by client, server and
occurrence.

These runs date from when fusion still called a finished session with no signal
benign. Since 2026-12-02 it gives no verdict below the scanner threshold: what a
passive view collects is never enough to call an endpoint harmless. Read "benign" below
as "no signal": the scanner counts are unchanged.

| | honeypot | CIC Monday (benign) | CIC Friday extract | MAWI 2017 | MAWI 2026 |
|---|---|---|---|---|---|
| sessions | 679 | 131,685 | 253,708 | 103,311 | 750,480 |
| scanner without | 359 | 0 | 78,520 | 43,781 | 291,199 |
| scanner with | 453 | 0 | 159,016 | 81,659 | 685,373 |
| of them new from craft alone | 12 | 0 | 0 | 29,988 | 2,323 |
| benign before, not now | 84 | **0** | 132 | 0 | 0 |
| OS answer withheld | 3 | 0 | 0 | 4 | 21 |
| tool named by craft | 366 | 0 | 1 | 77,581 | 282,563 |

(CIC Friday: 80,386 previously unknown sessions are now scanners, and 110 of the 132
previously benign ones; the other 22 are now unknown.)

- **Honeypot.** The new verdicts are 82 Mirai telnet bots and 12 crafted SYNs.
  - The bots log in with Mirai's default passwords, then type `enable`, `linuxshell`,
    `system`, `shell`, `sh`. Before this, every one of them was benign: it completed
    its handshake and sent data.
  - Where ja4t says `Nmap` (47) or `Modified Nmap` (16), the IP ID says masscan.
  - One SAP NetWeaver exploit probe (CVE-2025-31324) is caught.
  - One masscan port scan (42 ports, all half-open) is caught by the sweep.
  - The 2 benign sessions now unknown are a research scanner's (184.105.247.196) Weak
    login-page probes.
- **CIC Monday** (benign): nothing changes. 11 addresses get a sweep flag (busy hosts, no
  failures) and no claim.
- **CIC Friday** (attacker and victim only): the port scan from 172.16.0.1 is
  `port scan` Strong on 158,847 sessions. The other 110 newly-scanner sessions are the
  same address's port-80 DoS requests. 172.16.0.1 is the firewall's NAT address for
  every attack, and the sweep is the address's, so they carry it too (see Limits).
- **MAWI.** Most SYN-started sessions on a 2026 backbone are scans. 30% of the SYNs
  carry no options and 12% are ZMap's.
  - Of the 3,345 addresses with a sweep, 3,252 failed at least 90% of their handshakes
    and 50 failed under 10% (flag only, no claim). 13 sit between 50% and 80%.
  - The 21 withheld OS answers are SYNs the craft names as masscan or ZMap, on which f0p
    or tcpcluster had named an OS.
  - Payload probes cannot fire: MAWI keeps 96 bytes per packet.

## Against JA4

How often each detects a scanner, per SYN-started session (`scanner_vs_ja4.py`). JA4
detects one when ja4, ja4h or ja4t names a client in fusion's verdict categories. On
these captures that is always ja4t: the TLS adapter is a stub and no ja4h label matched.
The scanner method detects one when it claims a `client` or an `activity`. All but 2 of
those claims (honeypot, Weak) are Likely or Strong.

| | sessions | JA4 | scanner method | both | JA4 only | scanner method only |
|---|---|---|---|---|---|---|
| honeypot | 679 | 357 (52.6%) | 451 (66.4%) | 353 | 4 | 98 |
| CIC Monday (benign) | 131,685 | 0 | 0 | 0 | 0 | 0 |
| CIC Friday extract | 253,708 | 78,520 (30.9%) | 158,871 (62.6%) | 78,351 | 169 | 80,520 |
| MAWI 2017 | 103,311 | 43,749 (42.3%) | 81,382 (78.8%) | 43,454 | 295 | 37,928 |
| MAWI 2026 | 750,480 | 291,151 (38.8%) | 685,561 (91.3%) | 290,692 | 459 | 394,869 |

Per source address:

| | JA4 | scanner method | scanner method only | JA4 only |
|---|---|---|---|---|
| honeypot | 181 | 187 | 8 | 2 |
| CIC Friday extract | 1 | 1 | 0 | 0 |
| MAWI 2017 | 3,613 | 20,420 | 16,971 | 164 |
| MAWI 2026 | 2,452 | 5,347 | 3,008 | 113 |

- **What only the scanner method finds:**
  - Honeypot: probes (85, the Mirai telnet bots and the SAP exploit) and SYNs no ja4db
    row describes (Mirai's, bare SYNs).
  - CIC Friday: Nmap's connect scan. Its 80,520 SYNs come from the attacker's own Linux
    stack (fusion still answers linux), to 999 ports. ja4t sees a Linux SYN.
  - MAWI: the sweep (370k sessions in 2026) and bare SYNs at windows ja4db has no row
    for (30k in 2017).
- **What only JA4 finds:** single SYNs with Nmap's shape. The scanner method leaves that
  shape to ja4t, and its sweep did not cover them: on CIC Friday, the 169 are the
  attacker's sessions judged while its counts were still below the sweep thresholds.
- **Naming the tool.**
  - Where the craft names one, it agrees with ja4t except on masscan's MSS-carrying SYN,
    which ja4t calls Nmap (63 on the honeypot, 292 on MAWI 2026).
  - On MAWI, ja4t names a tool more often than the craft can, because anonymised
    addresses break masscan's formula. Its 97,746 `masscan` labels in 2026 stay
    unconfirmed (on the honeypot all 193 are confirmed).
  - The ZMap label is weaker. Of the 107,928 SYNs ja4t calls `Zmap` on MAWI 2026, 64,399
    carry neither ZMap's fixed IP ID nor its default TTL 255 (they were sent at TTL 128
    or less). That is ZMap's window and option-less shape, most likely from another tool.

## Layout vs initial TTL (added 2026-12-03)

The sweep names what an address does, never the OS, so a crafted SYN that copies an OS's
option layout kept that OS in fusion. On MAWI 2026, 292,452 IPv4 SYNs carry Windows'
layout (`mss,nop,ws,nop,nop,sok`) at a received TTL of 64 or less, from 3,624 sources,
almost none completing a handshake. Windows sends at 128 and TTL only falls, so they left
at 64. f0p, the tcpcluster hint and fusion all called them Windows. At the same time the
sweep called 98% of the 274,208 with window 65535 and no DF a scan.

The craft rule `layout-ttl` (`scanner.yaml`) lists layouts that one family sends at one
initial TTL, from the thesis's labeled hosts (785,219 connections). A listed layout at
another initial TTL is flagged in `crafted`. While the client has not completed the
handshake, `client` is `scanner` (Likely), so fusion drops the OS. IPv4 only, because an
IPv6 host's hop limit comes from the router's advertisement: a UNSW laptop's Windows SYNs
arrive over IPv6 at 64.

Same binary, rule on and off (`D:\Documents\telltale-stats\layout-ttl-eval`):

| | sessions | flagged | claimed | fusion Windows, off -> on | scanner verdict, off -> on |
|---|---|---|---|---|---|
| MAWI 2026 | 750,480 | 294,454 | 294,242 | 41.2% -> 2.2% | 91.3% -> 93.4% |
| MAWI 2017 | 103,311 | 432 | 393 | 8.6% -> 8.3% | 79.0% -> 79.3% |
| honeypot | 679 | 64 | 64 | 10.5% -> 1.0% | 66.7% -> 76.1% |
| lab VMs (8), CIC Monday, CIC Friday, IoT-23, UNSW daily (20) | | 0 | 0 | | |

Sessions without the flag come out identical. MAWI 2026 also has 1,919 Linux-layout SYNs at
128: the timestamps-off layout, from 49 sources across 105 ports, no handshake completed.
p0f.fp lists Solaris 10 with Windows' layout at 64 (window 34 x MSS, scale 0). No such SYN
is in either MAWI slice, but one failing a handshake would be a false flag.

## Signatures from the unnamed scanners (added 2026-12-29)

On MAWI 2026, 137,391 of the 700,895 sessions with a scanner verdict had no tool named.
Fusion gave 50,711 of them no OS and the rest an OS that was mostly the tool's template
(Censys and Shodan copy Linux's option layout). Grouped by SYN header, a few signatures
cover most of them. Each was traced to a tool through its source code, or through the
reverse DNS of the honeypot and web-server addresses that send the same SYN. MAWI's own
addresses are anonymised, so none could be looked up.

| signature | tool | claim | MAWI 2026 sessions (sources) | evidence |
|---|---|---|---|---|
| TTL 128 without DF, MSS alone or Linux's layout, source port from a list of 102 | Shodan | Likely | 31,673 (51) | 99 ports are the ones 3 or more MAWI sources share; 9 of the 12 such SYNs from shodan.io hosts use one (chance: 1 in 650), and the other 3 SYNs' ports were added |
| window 61690, Windows' layout at TTL 64, IP ID = source port - 1024 | unknown, from Alibaba Cloud | `scanner`, Strong | 18,083 (2,616) | formula exact; 18 of 18 real addresses are Alibaba's; no public code found |
| window 42340, scale 10, no DF, timestamp a Unix time months old | Censys | Strong | 15,847 (207) | 30 of 30 real addresses resolve to censys-scanner.com |
| ZMap's Linux probe, timestamp = seconds << 24 \| microseconds | modified ZMap | Likely | 5,421 (173) | all decode to the capture's clock, within 0.32 s |
| window 1024, MSS alone, DF, IP ID 0 | unknown, raw TCP socket | `scanner`, Likely | 5,324 (251) | no handshake completed |
| window 14600, MSS 1460 alone, no DF, TTL 255, source port 32768-60000 | Driftnet (internet-measurement.com) | Likely | 4,658 (252) | 24 of 24 real addresses |
| window 5840, timestamp `DEAD` | SinFP3, run by ONYPHE | Strong | 4,556 (576) | option bytes are in `SinFP3.xs`; sequence number = sport * dport - 1 is ONYPHE's; 6 of 7 real addresses are theirs, 1 has no name |
| ZMap's Windows probe, MSS below 1460 | ZMap behind an MSS clamp | Likely | 2,101 (378) | every other field is ZMap's; 119 of 268 real addresses are stretchoid.com's |
| sequence number = dst ^ port, its low half as IP ID, scale 13 | unknown | `scanner`, Strong (Likely if anonymised) | 691 (5) | exact on the honeypot's one |
| MSS, NOP, WS, TS, NOP, NOP with masscan's IP ID formula | masscan with options | Likely | 25 of 2,661 (6) | needs the real address; readable for 1,104 of them through other SYNs, and holds on 99.7% |

A probe is named only while the client has not completed the handshake. Censys, Shodan
and Driftnet are crawlers in `verdict-categories`, whose OS fusion used to keep; it now
drops the OS when the craft itself names the client, not when only a User-Agent does.

Before and after, sessions paired by connection. Every change comes from a new signature:

| | sessions | scanner verdict | no tool named | OS answers withheld |
|---|---|---|---|---|
| honeypot | 679 | 519 -> 555 | 112 -> 103 | 33 |
| web server | 27,823 | 4,881 -> 4,951 | 1,735 -> 1,408 | 58 |
| CIC Friday extract | 253,708 | 159,016 -> 159,016 | 80,423 -> 80,423 | 0 |
| MAWI 2017 | 103,311 | 81,954 -> 82,170 | 38,169 -> 38,128 | 209 |
| MAWI 2026 | 750,480 | 700,895 -> 706,789 | 137,391 -> 79,010 | 62,822 |

No false positive on the labelled captures: over 56 of them (lab VMs, CIC Monday, UNSW
daily and IoT, IoT-23; 2,256,512 sessions) every claim of the scanner method is the same
before and after. Four SYNs of a SmartThings hub fit Shodan's signature by chance, but none
is named.

- **Mirai is there too.** 21,645 of the unnamed sessions on MAWI 2026 are option-less SYNs
  to ports 23 and 2323. Mirai writes the destination address into the sequence number, so
  every bot probing one host sends the same number: true on 715 of the 748 hosts that two
  or more sources probed. The existing rule names them wherever the addresses are real.
- **Still unnamed.** Besides those and the unknown tools above, what is left is mostly
  single operators: 10,067 SYNs to port 5351 (4 sources), 2,994 with window 1300 (2),
  2,028 to Minecraft's port (1, close to matscan but not its MSS or IP ID). Another
  6,486 from 37 sources, retransmitted about 3.6 times each to 210 hosts, look more like
  a flood than a scan.

## False positives found and fixed during this evaluation

1. **The honeypot swept its own clients.** A telnet session idle past the 30 s timeout
   restarts with the honeypot's next packet, so the honeypot looked like the
   initiator. Mid-stream starts (first segment with ACK, or a lone RST) are no longer
   counted.
2. **ICMP replies counted as attempts.** The honeypot's echo replies and port-unreachable
   errors made it "sweep" the scanners. Only ICMP queries (echo, timestamp, mask) count.
3. **UDP replies counted as attempts.** The CIC victim's NetBIOS name-service replies
   (port 137 to ephemeral ports, 171 flows) did the same. A datagram from a port below
   1024 to one at or above 1024 is not counted.
4. **A busy server looked like a port scanner.** The CIC victim reached 175 ports over
   7.7 hours with 0 of 193 handshakes failing. Counts now cover two windows only. The
   breadth-alone claim (100+ ports) now applies only while fewer than 5 sessions have
   ended.
5. **Ad macros looked like expression injection.** Cookie-sync links carry unexpanded
   macros such as `puid=${TM_USER_ID}` (157 benign CIC Monday requests). The rule now
   matches injection shapes (`${@`, `%{(#`, `T(java.lang.Runtime)`, `${7*7}`), not a bare
   `${`.
6. **A benign ad server matched the recon rule.** Its `/adserver/info.php?action=` path
   matched `/info.php`. That pattern now matches only at the web root.
7. **An unfilled header read as a NULL scan.** A TCP header a source never filled in has
   zero flags. It is no longer judged.

## Limits

- **The sweep is the address's.** Every session from a scanning address carries it, its
  other traffic included. Behind NAT (CIC's 172.16.0.1, a carrier-grade NAT) that mixes
  users.
- **Failure-based.** A P2P client whose peers have gone looks like a sweep. On MAWI 2026,
  13 of the 3,345 sweeping addresses are in the ambiguous 50-80% band.
- **Live, failures lag by the session timeout.** Until sessions end, only a breadth of
  100+ ports claims anything.
- **Address tells need real addresses.** Anonymised traces break the masscan and Mirai
  tells. On MAWI the first byte of Mirai's sequence number still equals the first byte of
  the destination (89% of the no-option, random-window SYNs in 2017, 96% in 2026; 0.4%
  for other traffic), so only the exact check fails.
- **Short captures starve the sweep.** The MAWI slices span 34 s (2017) and 22 s (2026)
  of traffic. In 2017 the no-option, random-window SYNs come from 12,263 sources, a median
  of one session each in the slice, so 87% are judged below 25 hosts. Over the whole
  15-minute trace, the sources behind 67% of them reach 25 destinations on one port.
- **Service signatures age.** Shodan's rests on a port list and Driftnet's on a common
  window. On MAWI 2017, 209 sessions from 188 sources match Driftnet's and are most
  likely another tool, so both are only Likely. They are scans either way.
- **Untested on data:** Nmap's OS probes and the stealth flag scans. Also `os_stats`
  analyses only SYN-started sessions, so a FIN or Xmas probe is never in these tables.
- **Spec, Phase 5** puts scanner detection in "a separate aggregation layer ..., not
  as one more per-session method". Here the layer (`SourceTracker`) only counts. The
  judgement is a method (`scanner`), so its thresholds live in YAML and its result
  reaches fusion like any other evidence.

## Reproducing

[`scripts/run-scanner-eval.sh`](scripts/run-scanner-eval.sh) extracts the CIC Friday
attacker and victim with `extract_hosts.py`. It then runs `os_stats` with and without
`scanner.yaml` on each capture, and writes `scanner_compare.py`'s report next to the TSVs
in `D:\Documents\telltale-stats\scanner-eval`. The calibration table is
`scanner_calibrate.py` on each capture (`--src 172.16.0.1` for CIC Friday). The JA4 comparison is `scanner-vs-ja4.txt` there.

The layout-vs-TTL runs: `run.sh` in `D:\Documents\telltale-stats\layout-ttl-eval` (every
capture with the shipped manifests and with `layout-ttl` removed), then `compare_layout.py`
(`compare.txt`) and `fusion_shares.py` (`fusion_shares.txt`) there.

The signature table is `syn_signatures.py` on each capture, which reads the pcap without
Telltale (IPv4 only, so ONYPHE's 10 IPv6 sessions are missing from it). The before and after runs
are `ba.py` (unlabelled captures) and `lab.sh` (labelled ones) in
`D:\Documents\telltale-stats\scanner-signatures`.
