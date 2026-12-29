# Scripts behind the findings

The analysis scripts that produced the tables in
[fusion-evaluation-2026-11.md](../fusion-evaluation-2026-11.md) and its per-version
appendix, kept with the docs so the numbers can be regenerated. Their input is the
per-connection TSV that `cli/examples/os_stats.rs` writes: one row per piece of OS
evidence, plus a `#session` row per SYN-started TCP connection.

The batch scripts use absolute paths from the machine they ran on: captures under
`D:\Documents\new-method\data\test`, output under `D:\Documents\telltale-stats`. The TSVs
are 50 MB to 5 GB each, so they stay there, not in git; they can be regenerated from the
captures.

| script | what it does |
|---|---|
| `run-all-captures.sh` | runs `os_stats` on every labelled capture (lab, CIC Monday, UNSW daily and IoT, IoT-23) and on the honeypot, CIC Friday and the two MAWI samples; converts pcapng first |
| `run-first-batch.sh` | the first, smaller batch (CIC, IoT-23, honeypot, MAWI samples) |
| `ng2pcap.py` | pcapng to pcap, with dpkt (`os_stats` reads pcap only) |
| `compare.py` | every method against the labels, per dataset and pooled; the User-Agent lie detector on unlabelled captures |
| `per_version.py` | per true label: what each method answers and how often it's right (the appendix) |
| `evaluate.py` | the first per-dataset evaluation (coverage, family right, flags) |
| `majority.py` | fusion against a plain majority vote on MAWI: ties, scanner rule, undecided |
| `run-scanner-eval.sh` | [scanner-2026-12.md](../scanner-2026-12.md): `os_stats` on the honeypot, CIC Monday, the CIC Friday extract and both MAWI samples, with every manifest and again without `scanner.yaml`, then `scanner_compare.py` on each pair |
| `scanner_compare.py` | one capture with the scanner method against without: verdict moves, tools named, activities, OS answers withheld, sweeping sources |
| `scanner_vs_ja4.py` | per capture, sessions and source addresses the scanner method and the JA4 methods each detect as scanners, their overlap, and where they name different tools |
| `scanner_calibrate.py` | straight from a capture (dpkt, no Telltale): how many SYNs carry each tool's tell (ZMap's IP ID, masscan's IP ID formula, Mirai's sequence number, Nmap's OS-probe timestamp, no options, TTL 255), and invalid flag combinations |
| `syn_signatures.py` | straight from a capture (no Telltale, no dpkt): sessions and sources per scanner signature (Shodan, Censys, Driftnet, SinFP3, ZMap variants, the unnamed tools), and whether Mirai's and masscan's address arithmetic agrees across sources on an anonymised trace |
| `run-deployment.sh` | [deployment-2026-12.md](../deployment-2026-12.md): Telltale on the honeypot hour (JSON profiles) and on the merged web-server captures (`os_stats`); the server and office addresses come from environment variables |
| `deployment_stats.py` | the deployment tables: per honeypot endpoint (verdict, which method gives an OS) and per web-server session (known address against every other client) |
| `merge_pcaps.py` | concatenates the hourly web-server captures, dropping the tail of a capture cut off mid-packet |
| `extract_hosts.py` | the packets to or from given hosts, pcap or pcapng in, pcap out; the CIC Friday extract |

Usage:

```
python compare.py <labeled.jsonl> <dir with os_stats TSVs>
python per_version.py <labeled.jsonl> <dir with os_stats TSVs>
python majority.py name=file.tsv ...
```

`labeled.jsonl` is the thesis's `data/test/merged/labeled.jsonl`. `majority.py` needs
`evaluate.py` next to it, and `per_version.py` needs `compare.py`.

```
bash run-scanner-eval.sh            # writes D:\Documents\telltale-stats\scanner-eval
python scanner_compare.py with.tsv without.tsv [top]
python scanner_vs_ja4.py <fusion.yaml> name=with.tsv ...
python scanner_calibrate.py <capture> [--src IP] [--http]
python syn_signatures.py <capture.pcap> [<capture.pcap> ...]
python extract_hosts.py <in> <out.pcap> <host> [<host> ...]
```

The scripts behind the earlier [os-coverage-2026-11.md](../os-coverage-2026-11.md)
(`stats.py`, `venn.py`) were kept in a temporary folder and are lost. `evaluate.py` and
`majority.py` compute the same kind of figures: coverage per method, pairwise
agreement, overlap.
