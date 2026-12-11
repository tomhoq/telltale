"""Compare two os_stats TSVs of the same capture: with the scanner method,
and without it. Sessions are matched by client, server and occurrence, not
by os_stats' session number (see `load`).

usage: python -I scanner_compare.py with.tsv without.tsv [top]
"""
import collections
import sys

top = int(sys.argv[3]) if len(sys.argv) > 3 else 12
KEEP = {
    ("fusion", "verdict"), ("fusion", "scanner-signals"), ("fusion", "os"), ("fusion", "client"),
    ("fusion", "products"), ("ja4t", "client"), ("scanner", "client"), ("scanner", "activity"),
    ("scanner", "crafted"), ("scanner", "probe"), ("scanner", "sweep"), ("tcpcluster", "os"),
}


def load(path):
    """Sessions keyed (client, server, n): the n-th session between them.
    os_stats numbers sessions in the order they end, and sessions that time
    out together come out of a HashMap in an order that differs per run;
    sessions on one 5-tuple end in the order they started, so n is stable."""
    by_number, sessions, occurrences = {}, {}, collections.Counter()
    for line in open(path, encoding="utf-8", errors="replace"):
        p = line.rstrip("\n").split("\t")
        if len(p) < 7:
            continue
        s = by_number.get(p[0])
        if s is None:
            pair = (p[1], p[2])
            occurrences[pair] += 1
            s = by_number[p[0]] = sessions[(p[1], p[2], occurrences[pair])] = {"client": p[1], "server": p[2]}
        if (p[3], p[4]) in KEEP:
            s[(p[3], p[4])] = (p[5], p[6])
    return sessions


w, wo = load(sys.argv[1]), load(sys.argv[2])
assert len(w) == len(wo), (len(w), len(wo))
n = len(w)
print(f"SYN-started TCP sessions: {n:,}")


def v(s, key):
    return s.get(key, (None, None))[0]


def table(title, counter, total=None):
    print(f"\n== {title}: {sum(counter.values()):,}" + (f" ({100 * sum(counter.values()) / total:.2f}%)" if total else ""))
    for k, c in counter.most_common(top):
        print(f"  {c:>10,}  {k}")


moves = collections.Counter((v(wo[i], ("fusion", "verdict")) or "-", v(w[i], ("fusion", "verdict")) or "-") for i in w)
print("\n== fusion verdict, without -> with")
for (a, b), c in sorted(moves.items(), key=lambda x: -x[1]):
    print(f"  {c:>10,}  {a:>8} -> {b}")

table("scanner.client", collections.Counter((v(s, ("scanner", "client")), s[("scanner", "client")][1]) for s in w.values() if ("scanner", "client") in s), n)
table("scanner.activity", collections.Counter((v(s, ("scanner", "activity")), s[("scanner", "activity")][1]) for s in w.values() if ("scanner", "activity") in s), n)
table("scanner.crafted", collections.Counter(v(s, ("scanner", "crafted")) for s in w.values() if ("scanner", "crafted") in s), n)
table("scanner.probe (rules)", collections.Counter(v(s, ("scanner", "probe")).split(":")[0] for s in w.values() if ("scanner", "probe") in s), n)
table("ja4t.client -> scanner.client", collections.Counter(
    (v(s, ("ja4t", "client")), v(s, ("scanner", "client"))) for s in w.values() if ("scanner", "client") in s))

newly = collections.Counter()
for i in w:
    if v(w[i], ("fusion", "verdict")) == "scanner" and v(wo[i], ("fusion", "verdict")) != "scanner":
        newly[v(w[i], ("fusion", "scanner-signals"))] += 1
table("newly scanner, by signals", newly)

lost = sum(1 for i in w if v(wo[i], ("fusion", "os")) and not v(w[i], ("fusion", "os")))
print(f"\n== fusion.os given without the scanner method, withheld with it: {lost:,}")
why = collections.Counter(v(w[i], ("scanner", "client")) for i in w if v(wo[i], ("fusion", "os")) and not v(w[i], ("fusion", "os")))
for k, c in why.most_common(top):
    print(f"  {c:>10,}  scanner.client={k}")

# Sources the sweep judged: one row per source address.
sweeps = {}
for s in w.values():
    if ("scanner", "sweep") in s:
        addr = s["client"].rsplit(":", 1)[0]
        sweeps[addr] = (v(s, ("scanner", "sweep")), v(s, ("scanner", "activity")))
print(f"\n== source addresses with a sweep: {len(sweeps):,}")
def sweep_claim(activity):
    parts = [p for p in (activity or "").split("; ") if p.endswith(("port scan", "host sweep", "across hosts"))]
    return parts[0] if parts else "(flag only)"


claimed = collections.Counter(sweep_claim(a) for _, a in sweeps.values())
for k, c in claimed.most_common(top):
    print(f"  {c:>10,}  {k}")
