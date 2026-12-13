# Method databases

One file per method, owned by that method. There is deliberately no shared
schema: p0f signatures, ja4 hash lists and User-Agent rules have nothing useful in
common, and forcing a common format would couple every method to every other.

Each method's manifest points here via `database.path` (relative to the manifest
directory) and `database.format`, and its adapter implements
`pf_methods::db::Database` for that format.

| File                   | Format      | Method    | Source |
| ---------------------- | ----------- | --------- | ------ |
| `p0f.fp`               | `p0f`       | `f0p`     | Vendored unmodified from the p0f project (LGPL-2.1) — see `p0f.fp.LICENSE` |
| `ja4_fingerprint.csv`  | `ja4db-csv` | `ja4`     | ja4db export |
| `ja4h_fingerprint.csv` | `ja4db-csv` | `ja4h`    | ja4db export |
| `ja4t_fingerprint.csv` | `ja4db-csv` | `ja4t`    | ja4db export |
| `hassh/hassh_fingerprints.csv` | `hassh-csv-dir` | `hassh` | Copied unmodified from salesforce/hassh, `python/hasshGen/` (BSD-3-Clause) — see `hassh/hassh_fingerprints.LICENSE` |
| `hassh/hassh-client.csv` | `hassh-csv-dir` | `hassh` | Copied unmodified from github.com/myceliumbroker/hassh-clients (no licence file upstream) |
| `user-agents.yaml`     | `rules`     | `claimed` | Hand-written: HTTP libraries, named scanners, research crawlers |
| `tcpcluster/`          | `telltale-anchors` | `tcpcluster` | `export_telltale.py --anchors` (thesis SPEC 9.4.8), copied unmodified: fingerprint set, encoder weights, cluster search table, anchors, test vectors. `meta.json` holds each file's sha256, checked on load |

The ja4db exports are loaded as-is. Only rows naming an application, library,
device or OS are kept (most rows are unlabelled sightings), and fingerprints
that are not `[A-Za-z0-9_-]` are dropped (the exports have a few corrupted ones).
Each method's `match-sections` param sets how many leading sections take part
in a lookup — see its manifest. The JA4+ methods are under the FoxIO License
1.1 (`ja4.LICENSE`).

`hassh` reads every `.csv` in `hassh/`, telling the two layouts apart by their
columns. `hassh_fingerprints.csv` is Salesforce's: 49 OpenSSH, Dropbear and
Paramiko builds, each run to record its hash (rows whose hash is not the md5 of
their `hasshAlgorithms` are dropped; none are). `hassh-client.csv` lists each
HASSH with the SSH identification strings seen alongside it from clients
logging in on port 22. Its labels are those strings' software names
(`SSH-2.0-libssh_0.9.6` is `libssh`): what clients claimed, not verified, so
`hassh` reports them as Likely at most and drops a hash seen with more than
`max-products` of them. A hash in both is labelled from Salesforce's file.

`fusion` has no file here on purpose — its combination logic lives in its
manifest's `params`.
