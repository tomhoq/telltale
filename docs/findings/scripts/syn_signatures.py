"""How many sessions carry each stateless scanner's SYN signature, straight from pcaps.

    python syn_signatures.py capture.pcap [more.pcap ...]

Reads IPv4 SYNs without Telltale: the counts behind the "Signatures from the unnamed
scanners" section of scanner-2026-12.md, and the check that no signature is a real
stack's (a client that went on to complete the handshake). Prints, per signature,
sessions / source addresses / sessions completed.

It ends with a test that works on an anonymised trace. If a tool writes the destination
address into a field, SYNs from different sources to one destination imply the same
address there, whatever the anonymisation turned it into. Only whether they agree is
printed, never the address they imply.
"""
import collections
import struct
import sys
from pathlib import Path

import yaml

MANIFEST = Path(__file__).resolve().parents[3] / "methods" / "manifests" / "scanner.yaml"
SHODAN = set(yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))["params"]["shodan-ports"])
OPTIONS = {1: "N", 2: "M", 3: "W", 4: "S", 5: "K", 8: "T"}
TCP = struct.Struct("!HHIIBBHHH").unpack
Syn = collections.namedtuple("Syn", "at src dst sport dport ttl id df seq ack win order mss ws ts echo")


def options(raw):
    """Option letters in order (padding left out), MSS, window scale, timestamps."""
    order, i, mss, ws, ts, echo = "", 0, None, None, None, None
    while i < len(raw) and raw[i] != 0:
        kind = raw[i]
        if kind == 1:
            order, i = order + "N", i + 1
            continue
        if i + 1 >= len(raw) or raw[i + 1] < 2:
            break
        value = raw[i + 2 : i + raw[i + 1]]
        order += OPTIONS.get(kind, "?")
        if kind == 2 and len(value) == 2:
            mss = int.from_bytes(value, "big")
        elif kind == 3 and len(value) == 1:
            ws = value[0]
        elif kind == 8 and len(value) == 8:
            ts, echo = struct.unpack("!II", value)
        i += raw[i + 1]
    return order, mss, ws, ts, echo


def sessions(paths):
    """The first SYN of each IPv4 connection, and the connections completed."""
    syns, completed = {}, set()
    for path in paths:
        with open(path, "rb", buffering=1 << 24) as f:
            head = f.read(24)
            end = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            fraction = 1e9 if head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
            link = struct.unpack(end + "I", head[20:24])[0] & 0xFFFF
            start = {1: 14, 113: 16, 276: 20}.get(link, 0)
            record = struct.Struct(end + "IIII").unpack
            while len(h := f.read(16)) == 16:
                sec, sub, length, _ = record(h)
                b, o = f.read(length), start
                if link == 1:
                    while b[o - 2 : o] == b"\x81\x00":
                        o += 4
                if len(b) < o + 20 or b[o] >> 4 != 4 or b[o + 9] != 6 or b[o + 6] & 0x1F or b[o + 7]:
                    continue
                p = o + (b[o] & 15) * 4
                if len(b) < p + 20:
                    continue
                flags, key = b[p + 13], (b[o + 12 : o + 20], b[p : p + 4])
                if flags & 0x12 == 0x02 and key not in syns:
                    sport, dport, seq, ack, off, _, win, _, _ = TCP(b[p : p + 20])
                    syns[key] = Syn(
                        sec + sub / fraction, b[o + 12 : o + 16], int.from_bytes(b[o + 16 : o + 20], "big"),
                        sport, dport, b[o + 8], int.from_bytes(b[o + 4 : o + 6], "big"), b[o + 6] >> 6 & 1,
                        seq, ack, win, *options(b[p + 20 : p + (off >> 4) * 4]),
                    )
                elif flags & 0x16 == 0x10 and key in syns:
                    completed.add(key)
    return syns, completed


def signatures(s):
    """The names of the signatures one SYN carries (craft.rs has the rules)."""
    initial = 64 if s.ttl <= 64 else 128 if s.ttl <= 128 else 255
    clock = s.ts is not None and s.echo == 0
    zmap = s.win == 65535 and s.mss is not None and s.mss <= 1460 and not s.df and s.ack == 0
    linux = s.order == "MSTNW"
    if zmap and s.order == "MNWNNS" and s.ws == 8 and initial != 128:
        yield "zmap, windows-style" + ("" if s.mss == 1460 else ", mss clamped")
    if zmap and linux and s.ws == 7 and clock:
        apart = ((s.ts >> 24) - int(s.at)) % 256
        if s.ts & 0xFFFFFF < 1_000_000 and min(apart, 256 - apart) <= 2:
            yield "zmap, modified (send time in the timestamp)"
    if s.win == 5840 and s.order == "MTWS" and s.ts == 0x44454144:
        yield "sinfp" + (", onyphe's" if s.seq == (s.sport * s.dport - 1) % 2**32 else "")
    if linux and not s.df and s.win == 42340 and s.ws == 10 and clock and -86400 <= s.at - s.ts <= 2 * 365 * 86400:
        yield "censys"
    if s.order == "M" and s.mss == 1460 and not s.df and initial == 255 and s.win == 14600 and 32768 <= s.sport <= 60000:
        yield "driftnet"
    if (s.order == "M" or linux and s.ws == 7) and s.mss == 1460 and not s.df and initial == 128 and s.sport in SHODAN:
        yield "shodan"
    if s.order == "M" and s.df and initial == 64 and s.win == 1024 and s.id == 0:
        yield "unnamed: raw tcp socket, window 1024"
    if s.order == "MNWNNS" and s.win == 61690 and s.id == s.sport - 1024:
        yield "unnamed: ip-id = sport - 1024"
    if s.seq == s.dst ^ s.dport or s.order == "MSNW" and s.id == s.seq & 0xFFFF:
        yield "unnamed: seq = dst ^ port"
    if s.order == "MNWTNN":
        yield "masscan's options" + (", formula holds" if (s.dst ^ s.dport ^ s.seq) & 0xFFFF == s.id else "")


def agreement(syns, value):
    """Destinations probed by 2+ sources: on how many every SYN implies one value."""
    implied = collections.defaultdict(dict)
    for s in syns:
        implied[s.dst][s.src] = value(s)
    several = [set(v.values()) for v in implied.values() if len(v) > 1]
    return f"{sum(len(v) == 1 for v in several):,} of {len(several):,}"


def main():
    syns, completed = sessions(sys.argv[1:])
    found = collections.defaultdict(lambda: [0, set(), 0])
    for key, s in syns.items():
        for name in signatures(s):
            row = found[name]
            row[0] += 1
            row[1].add(s.src)
            row[2] += key in completed
    print(f"{len(syns):,} IPv4 sessions, {len(completed):,} completed\n")
    print(f"{'signature':<46} {'sessions':>9} {'sources':>8} {'completed':>9}")
    for name, (n, sources, done) in sorted(found.items(), key=lambda kv: -kv[1][0]):
        print(f"{name:<46} {n:>9,} {len(sources):>8,} {done:>9,}")

    every = syns.values()
    print("\ndestinations on which every source implies the same address:")
    telnet = [s for s in every if not s.order and s.dport in (23, 2323) and s.ttl <= 64]
    print("  mirai-shaped SYNs, seq:                   ", agreement(telnet, lambda s: s.seq))
    raw = [s for s in every if s.win == 1024 and s.order in ("", "M") and s.ttl > 128]
    print("  masscan-shaped SYNs, ip-id ^ port ^ seq:  ", agreement(raw, lambda s: (s.id ^ s.dport ^ s.seq) & 0xFFFF))


if __name__ == "__main__":
    main()
