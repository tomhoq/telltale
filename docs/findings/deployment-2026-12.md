# Telltale on unlabelled traffic: the honeypot hour and a web server (2026-12-13)

The numbers behind the deployment section of the thesis evaluation, regenerated with the
build at `f33d85e` (every shipped manifest, the scanner and hassh methods included). They
reproduce the progress slides of 3 and 8 December, which were computed with throwaway
scripts; the scripts are now in [scripts/](scripts/) (`run-deployment.sh`,
`deployment_stats.py`, `merge_pcaps.py`). Outputs are in
`D:\Documents\telltale-stats\deployment-2026-12-13`.

The web server's addresses and the office address are kept out of this file and the
scripts: `run-deployment.sh` reads them from `OFFICE_ADDR` and `SERVER_ADDRS`.

## Honeypot hour (hp-20260928-23)

`telltale-pf --format json --output per-session replay`: 1,225 sessions, 28,772 packets,
**530 client endpoints** (one profile per client address and port). The hour is in
tcpcluster's clustering reference, so its tuples are known to the method; it has no labels.

| fusion's verdict | endpoints | share |
|---|---|---|
| scanner, no OS (tool) | 282 | 53.2% |
| of them with crafted packets (`scanner.crafted`) | 278 | |
| scanner on a real OS (bots) | 83 | 15.7% |
| not a scanner, OS named | 159 | 30.0% |
| not a scanner, no OS | 6 | 1.1% |

Endpoints given an OS by each method (a tcpcluster cluster named after a scanning tool is
counted as a tool, not an OS: 46 scanner endpoints):

| method | not scanners (165) | scanners (365) |
|---|---|---|
| f0p | 154 (93.3%) | 252 (69.0%) |
| tcpcluster | 66 (40.0%) | 42 (11.5%) |
| ja4t | 48 (29.1%) | 0 |
| fusion | 159 (96.4%) | 83 (22.7%) |
| tcpcluster hint only | 39 (23.6%) | 105 (28.8%) |

OS family of the 159 named endpoints that are not scanners: Linux 142, macOS 10, Windows 7.

## Web server (office-pcaps/edge)

179 hourly captures of port 443, 23 November to 6 December 2026, first 128 bytes of each
packet, merged (one capture cut off mid-packet loses 116 bytes) and run through `os_stats`:
220,935 packets, 9,002 SYN-started sessions, of which 8,465 go to the web server. One client
address is known: an office whose machines run only macOS and Windows.

| | office address | every other client |
|---|---|---|
| sessions | 258 | 8,207 |
| client addresses | 1 | 1,651 |
| given an OS or a client | 258 (100%) | 7,733 (94.2%) |
| OS family (fusion) | Windows 131, macOS 127 | Linux 4,933, Windows 124, macOS 83 |
| OS confidence (fusion) | Strong 100, Likely 54, Weak 104 | Strong 1,831, Likely 1,071, Weak 2,238 |
| OS without a version | Windows 91 | Linux 1,971, macOS 9, Windows 6 |
| scanner verdict | 0 | 1,475 (18.0%) |
| crafted packets (`scanner.crafted`) | 0 | 2,958 (36.0%) |
| a tool named (scanner method other than generic, or ja4t) | 0 | 753 (9.2%) |
| activity (`scanner.activity`) | 7 | 875 (10.7%) |
| a version given (fusion) | 167 | 3,154 (38.4%) |
| OS inconsistent (fusion) | 0 | 13 |

- The office's 7 activity sessions are a run of Nmap's HTTP scripts sent as plain HTTP to
  port 443 (`protocol probe`, `banner grab`, `product recon`); none gets the scanner verdict.
- Office versions: macOS `15 | 26` 104, `15` 23; Windows `10 | 8.1` 40.
- Crafted packets of the other clients: no TCP options 1,675; Linux's option layout at an
  initial TTL of 128 432; Windows' layout at 64 367; masscan's IP ID 291; ZMap's IP ID 165;
  Nmap's OS-detection timestamp 11.
- Tools named: scanner method masscan 295, ZMap 166, Nmap 11; ja4t ZMap 340, masscan 204,
  Modified Nmap 103, Modified ZMap 59, Nmap 29.
- Activities: protocol probes with secret hunting 651, proxy checks, banner grabs, Nmap
  service and OS detection, product reconnaissance.
- Versions of the other clients: `debian 12 | wsl ubuntu 22.04` 1,661; `debian 12` 937;
  `ubuntu 12 | ubuntu 14 | ubuntu 16` 353; `10 | server 2019 | server 2022` 73.
- The 13 inconsistencies are User-Agents naming Windows on a Linux stack; the 128-byte
  snaplen truncates the User-Agents they rest on.
- The slides had 1,650 other addresses; this run counts 1,651.

Overlap of crafted packets, named tools and activity (added 2026-12-20, same script and
data; what a policy that refuses all three would act on):

| | office address | every other client |
|---|---|---|
| crafted or a tool named | 0 | 2,990 (36.4%) |
| crafted, a tool named or activity | 7 | 3,610 (44.0%) |
| of these, scanner verdict | 0 | 1,475 (all scanner verdicts) |
| addresses with at least one such session | 1 | 847 of 1,651 (51.3%) |
| all sessions of those addresses | 258 | 5,494 (66.9%) |
| addresses with no other session | 0 | 511 |

- Refusing per session removes 44% of the other clients' sessions and 7 of the office's
  (its own Nmap run). Blocking an address after its first such session would also block
  the office, through the same run.

## Runtime rerun

Same build, `--timings`, 12 workers, i7-8700K; each capture read once before timing, three
runs, medians. Tables in `D:\Documents\telltale-stats\timing-2026-12-13\tables.md`.

Wall time per packet, per-session mode: honeypot 2.4 us, Debian 12 2.4, macOS 15 1.5, CIC
Monday 5.2; inference-time mode: honeypot 55.4, Debian 12 28.7, macOS 15 98.7.

tcpcluster per session (per-session mode): honeypot 73 us, CIC Monday 23, macOS 15 9,
Debian 12 6. The adapter runs the encoder not only on an unseen tuple but also on a known
tuple that no labelled host names, to compute the closest-OS hint
(`methods/src/adapters/tcpcluster/mod.rs`, `answer`). Most honeypot tuples are scanners in
unnamed clusters, so they pay for an embedding and a nearest-member search.
