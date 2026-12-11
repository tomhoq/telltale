"""How often the scanner method detects a scanner against the JA4 methods
(ja4, ja4h, ja4t), from one os_stats TSV per capture.

usage: python -I scanner_vs_ja4.py <fusion.yaml> name=with.tsv ...

JA4 detects a session when any of its methods names a client in fusion's
`verdict-categories` (scanner, crawler). The scanner method detects it when
it claims a `client` (its craft) or an `activity` (flags, probes, sweep).
"""
import collections
import re
import sys

import yaml

fusion = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))["params"]
keywords = [k for c in fusion["verdict-categories"] for k in fusion["categories"][c]]
JA4 = {"ja4", "ja4h", "ja4t"}


def names_a_scanner(label):
    label = label.lower()
    return any(re.search(r"\b" + re.escape(k) + r"\b", label) for k in keywords)


def kind_of(activity):
    """The scanner method's activity, by what found it."""
    if re.search(r"port scan|host sweep|across hosts", activity):
        return "sweep"
    if re.search(r"null scan|fin scan|xmas scan|invalid syn|stealth probe", activity):
        return "flags"
    if "os detection" in activity:
        return "craft (nmap -O)"
    return "probe"


def count(path):
    sessions = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        p = line.rstrip("\n").split("\t")
        if len(p) < 7:
            continue
        s = sessions.setdefault(p[0], {"client": p[1].rsplit(":", 1)[0]})
        method, key, value, confidence = p[3], p[4], p[5], p[6]
        if method in JA4 and key == "client" and names_a_scanner(value):
            s["ja4"] = value
        elif method == "scanner" and key == "client":
            s["craft"] = (value, confidence)
        elif method == "scanner" and key == "activity":
            s["activity"] = (value, confidence)
    return sessions


def pct(n, total):
    return f"{n:,} ({100 * n / total:.1f}%)" if total else "0"


for arg in sys.argv[2:]:
    name, path = arg.split("=", 1)
    sessions = count(path)
    n = len(sessions)
    ja4 = {i for i, s in sessions.items() if "ja4" in s}
    scan = {i for i, s in sessions.items() if "craft" in s or "activity" in s}
    firm = {i for i in scan if sessions[i].get("craft", ("", "Weak"))[1] != "Weak"
            or sessions[i].get("activity", ("", "Weak"))[1] != "Weak"}
    craft = {i for i in scan if "craft" in sessions[i]}
    behaviour = {i for i in scan if "activity" in sessions[i]}

    print(f"\n######## {name}: {n:,} SYN-started TCP sessions")
    print(f"  JA4 names a scanner      {pct(len(ja4), n)}")
    print(f"  scanner method detects   {pct(len(scan), n)}   Likely or Strong: {len(firm):,}")
    print(f"    by craft (client)      {len(craft):,}")
    print(f"    by behaviour (activity){len(behaviour):>8,}")
    print(f"  both                     {len(ja4 & scan):,}")
    print(f"  JA4 only                 {len(ja4 - scan):,}")
    print(f"  scanner method only      {len(scan - ja4):,}")
    print(f"  either                   {pct(len(ja4 | scan), n)}")

    only = collections.Counter()
    for i in scan - ja4:
        s = sessions[i]
        parts = []
        if "craft" in s:
            parts.append(f"craft: {s['craft'][0]}")
        if "activity" in s:
            parts.append(kind_of(s["activity"][0]))
        only[" + ".join(parts)] += 1
    print("  what the scanner method alone found:")
    for k, c in only.most_common(8):
        print(f"    {c:>9,}  {k}")

    missed = collections.Counter(sessions[i]["ja4"] for i in ja4 - scan)
    if missed:
        print("  what JA4 alone found:")
        for k, c in missed.most_common(5):
            print(f"    {c:>9,}  ja4t {k}")

    tools = collections.Counter()
    for i in ja4 & craft:
        a, b = sessions[i]["ja4"].lower(), sessions[i]["craft"][0]
        same = b == "scanner" or b.split()[0] in a
        tools["same tool" if same and b != "scanner" else "craft: scanner, no tool" if b == "scanner" else f"different: ja4t {sessions[i]['ja4']}, craft {b}"] += 1
    if tools:
        print("  where both name a tool:")
        for k, c in tools.most_common(5):
            print(f"    {c:>9,}  {k}")

    addr_ja4 = {sessions[i]["client"] for i in ja4}
    addr_scan = {sessions[i]["client"] for i in scan}
    print(f"  source addresses: JA4 {len(addr_ja4):,}, scanner method {len(addr_scan):,}, "
          f"both {len(addr_ja4 & addr_scan):,}, scanner method only {len(addr_scan - addr_ja4):,}, "
          f"JA4 only {len(addr_ja4 - addr_scan):,}")
