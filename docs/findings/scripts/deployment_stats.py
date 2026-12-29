"""Tables of deployment-2026-12.md: Telltale on unlabelled traffic.

honeypot  <profiles.json>
    Per client endpoint, from `telltale-pf --format json --output per-session replay`:
    fusion's verdict (scanner or not, with or without an OS), which methods give an OS,
    tcpcluster's hint, and the OS families of the endpoints that are not scanners.

webserver <os.tsv> --known ADDR --servers ADDR[,ADDR...]
    Per session, from `os_stats` on the merged web-server captures. Sessions to one of
    --servers only; the client address --known (the office) against every other client:
    labels given, OS families, scanner verdicts, confidence, versions, and what the
    scanner method and fusion report beyond the OS. The addresses are arguments, not
    constants, so that they stay out of the repository.
"""
import argparse, collections as C, csv, json


def pct(k, n):
    return f"{k:6} ({100 * k / n:5.1f}%)" if n else f"{k:6}"


def honeypot(path):
    d = json.load(open(path, encoding="utf-8"))
    n = len(d)
    rows = []
    for e in d:
        a = e["profile"]["attributes"]
        g = lambda k: a.get(k, {}).get("value")
        # tcpcluster names clusters of scanning tools "scanner": a tool, not an OS
        is_os = lambda k: bool(g(k)) and g(k).lower() != "scanner"
        rows.append({
            "scanner": g("fusion.verdict") == "scanner",
            "os": g("fusion.os"),
            "f0p": is_os("f0p.os"), "tcpcluster": is_os("tcpcluster.os"), "ja4t": is_os("ja4t.os"),
            "fusion": is_os("fusion.os"), "hint": bool(g("tcpcluster.hint")) and not g("tcpcluster.os"),
            "tc_tool": g("tcpcluster.os") == "scanner",
            "crafted": bool(g("scanner.crafted")), "client": g("fusion.client"),
        })
    sc = [r for r in rows if r["scanner"]]
    ns = [r for r in rows if not r["scanner"]]
    print(f"client endpoints {n}")
    print("== verdict")
    print(f"  scanner, no OS (tool)            {pct(sum(not r['os'] for r in sc), n)}")
    print(f"    of them with crafted packets   {sum(not r['os'] and r['crafted'] for r in sc):6}")
    print(f"  scanner on a real OS (bots)      {pct(sum(bool(r['os']) for r in sc), n)}")
    print(f"  not a scanner, OS named          {pct(sum(bool(r['os']) for r in ns), n)}")
    print(f"  not a scanner, no OS             {pct(sum(not r['os'] for r in ns), n)}")
    print(f"== endpoints given an OS, by method   not scanners ({len(ns)})   scanners ({len(sc)})")
    for m in ("f0p", "tcpcluster", "ja4t", "fusion"):
        print(f"  {m:12} {pct(sum(r[m] for r in ns), len(ns))}   {pct(sum(r[m] for r in sc), len(sc))}")
    print(f"  tcpcluster hint only {pct(sum(r['hint'] for r in ns), len(ns))}   {pct(sum(r['hint'] for r in sc), len(sc))}")
    print(f"  tcpcluster names a scanning tool {sum(r['tc_tool'] for r in ns)} / {sum(r['tc_tool'] for r in sc)}")
    print("== OS family of endpoints that are not scanners (fusion)")
    for k, v in C.Counter(r["os"] for r in ns if r["os"]).most_common():
        print(f"  {k:12} {v}")


def webserver(path, known, servers):
    host = lambda a: a.rsplit(":", 1)[0]
    S = {}
    for r in csv.reader(open(path, encoding="utf-8"), delimiter="\t", quoting=csv.QUOTE_NONE):
        sid, c, dst, m, k, v, conf = (r + [""] * 7)[:7]
        if host(dst) not in servers:
            continue
        s = S.setdefault(sid, {"c": host(c), "ev": C.defaultdict(dict)})
        if m != "#session":
            s["ev"][m][k] = (v, conf)
    groups = {"known address": [s for s in S.values() if s["c"] == known],
              "every other client": [s for s in S.values() if s["c"] != known]}
    for name, L in groups.items():
        n = len(L)
        f = [s["ev"].get("fusion", {}) for s in L]
        print(f"\n===== {name}: {n} sessions, {len({s['c'] for s in L})} addresses")
        labelled = sum(1 for e in f if e.get("os") or e.get("client"))
        print(f"  given an OS or a client       {pct(labelled, n)}")
        print(f"  OS family (fusion)            {dict(C.Counter(e['os'][0] for e in f if 'os' in e).most_common())}")
        print(f"  OS confidence (fusion)        {dict(C.Counter(e['os'][1] for e in f if 'os' in e))}")
        print(f"  OS without a version          {dict(C.Counter(e['os'][0] for e in f if 'os' in e and 'versions' not in e))}")
        scanner = sum(1 for e in f if e.get("verdict", ("",))[0] == "scanner")
        print(f"  scanner verdict               {pct(scanner, n)}")
        ev = [s["ev"] for s in L]
        crafted = sum(1 for e in ev if "crafted" in e.get("scanner", {}))
        # a named tool: the scanner method's client other than the generic "scanner", or ja4t's client
        tool = sum(1 for e in ev if e.get("scanner", {}).get("client", ("scanner",))[0] != "scanner"
                   or "client" in e.get("ja4t", {}))
        activity = sum(1 for e in ev if "activity" in e.get("scanner", {}))
        version = sum(1 for e in f if "versions" in e)
        inconsistent = sum(1 for e in f if "os-inconsistent" in e)
        print(f"  crafted packets (scanner)     {pct(crafted, n)}")
        print(f"  tool named (scanner or ja4t)  {pct(tool, n)}")
        print(f"  activity (scanner)            {pct(activity, n)}")
        print(f"  version given (fusion)        {pct(version, n)}")
        print(f"  OS inconsistent (fusion)      {inconsistent}")
        # The three outputs overlap; their union is what a policy acting on all three would refuse.
        is_crafted = lambda s: "crafted" in s["ev"].get("scanner", {})  # noqa: E731
        is_tool = lambda s: (s["ev"].get("scanner", {}).get("client", ("scanner",))[0] != "scanner"  # noqa: E731
                             or "client" in s["ev"].get("ja4t", {}))
        is_activity = lambda s: "activity" in s["ev"].get("scanner", {})  # noqa: E731
        is_scanner = lambda s: s["ev"].get("fusion", {}).get("verdict", ("",))[0] == "scanner"  # noqa: E731
        client_ev = [s for s in L if is_crafted(s) or is_tool(s)]
        any_ev = [s for s in L if is_crafted(s) or is_tool(s) or is_activity(s)]
        flagged = {s["c"] for s in any_ev}
        addrs = {s["c"] for s in L}
        print(f"  crafted or tool               {pct(len(client_ev), n)}")
        print(f"  crafted, tool or activity     {pct(len(any_ev), n)}")
        print(f"    of them scanner verdict     {sum(map(is_scanner, any_ev)):6}")
        print(f"  scanner verdict outside them  {sum(1 for s in L if is_scanner(s) and s not in any_ev):6}")
        print(f"  addresses with such a session {pct(len(flagged), len(addrs))}")
        print(f"    all sessions of them        {pct(sum(1 for s in L if s['c'] in flagged), n)}")
        print(f"    with no other session       {len({s['c'] for s in any_ev} - {s['c'] for s in L if s not in any_ev}):6}")
        for m, k in (("scanner", "crafted"), ("scanner", "client"), ("ja4t", "client"), ("scanner", "activity"),
                     ("fusion", "versions")):
            c = C.Counter(e.get(m, {}).get(k, (None,))[0] for e in ev)
            c.pop(None, None)
            print(f"  -- {m}.{k}: " + "; ".join(f"{x[:70]} {v}" for x, v in c.most_common(8)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("honeypot"); h.add_argument("profiles")
    w = sub.add_parser("webserver"); w.add_argument("tsv")
    w.add_argument("--known", required=True); w.add_argument("--servers", required=True)
    a = ap.parse_args()
    if a.cmd == "honeypot":
        honeypot(a.profiles)
    else:
        webserver(a.tsv, a.known, set(a.servers.split(",")))
