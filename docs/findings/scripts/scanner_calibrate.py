"""Calibrate scanner tells against a capture.

usage: python -I scanner_calibrate.py <pcap> [--src IP] [--http] [--start EPOCH --end EPOCH]

Counts, over initial SYNs (SYN without ACK) and stealth-flag packets:
  - IP ID 54321 (ZMap)
  - masscan's IP ID = (dst ^ dport ^ seq) & 0xffff
  - TSval 0xFFFFFFFF (Nmap OS detection)
  - received TTL > 128 (initial 255), no options, MSS only
  - flag combos without SYN/ACK/RST (NULL, FIN, Xmas, ...)
With --http, also the request lines of client payloads.
"""
import collections
import socket
import struct
import sys

import dpkt

args = sys.argv[1:]
path = args[0]
src_filter = args[args.index("--src") + 1] if "--src" in args else None
http = "--http" in args
start = float(args[args.index("--start") + 1]) if "--start" in args else None
end = float(args[args.index("--end") + 1]) if "--end" in args else None

C = collections.Counter
syns = 0
by = collections.defaultdict(C)
odd = C()
odd_src = C()
requests = C()
methods = C()
first_bytes = C()

KIND = {0: "0", 1: "1", 2: "2", 3: "3", 4: "4", 5: "5", 8: "8"}


def opts(tcp):
    kinds, mss, ts = [], None, None
    for kind, data in dpkt.tcp.parse_opts(tcp.opts):
        kinds.append(str(kind))
        if kind == 2 and len(data) == 2:
            mss = struct.unpack(">H", data)[0]
        if kind == 8 and len(data) == 8:
            ts = struct.unpack(">II", data)
    return "-".join(kinds) or "00", mss, ts


def ip_of(buf, linktype):
    if linktype == dpkt.pcap.DLT_EN10MB:
        eth = dpkt.ethernet.Ethernet(buf)
        return eth.data
    if linktype == dpkt.pcap.DLT_LINUX_SLL:
        return dpkt.sll.SLL(buf).data
    if linktype in (dpkt.pcap.DLT_RAW, 101, 12, 228):
        v = buf[0] >> 4
        return dpkt.ip.IP(buf) if v == 4 else dpkt.ip6.IP6(buf)
    return None


with open(path, "rb") as f:
    magic = f.read(4)
    f.seek(0)
    reader = dpkt.pcapng.Reader(f) if magic == bytes([0x0A, 0x0D, 0x0D, 0x0A]) else dpkt.pcap.Reader(f)
    lt = reader.datalink()
    n = 0
    for ts, buf in reader:
        if start is not None and ts < start:
            continue
        if end is not None and ts > end:
            break
        n += 1
        try:
            ip = ip_of(buf, lt)
        except Exception:
            continue
        if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        tcp = ip.data
        src = socket.inet_ntoa(ip.src)
        if src_filter and src != src_filter:
            continue
        fl = tcp.flags
        syn, ack, rst, fin = fl & 2, fl & 0x10, fl & 4, fl & 1
        if http and tcp.data and not syn:
            line = bytes(tcp.data[:200]).split(b"\r\n", 1)[0]
            word = line.split(b" ", 1)[0]
            if word in (b"GET", b"POST", b"HEAD", b"PUT", b"OPTIONS", b"CONNECT", b"DELETE", b"PATCH", b"PROPFIND", b"TRACE"):
                methods[word] += 1
                requests[line[:120]] += 1
            else:
                first_bytes[bytes(tcp.data[:12])] += 1
        if not syn and not ack and not rst:
            odd[fl] += 1
            odd_src[src] += 1
            continue
        if syn and (fin or rst):
            odd[fl] += 1
            odd_src[src] += 1
        if not syn or ack:
            continue
        syns += 1
        sig, mss, tsopt = opts(tcp)
        key = (tcp.win, sig, mss)
        ttl = ip.ttl
        dst = struct.unpack(">I", ip.dst)[0]
        by["window,options,mss"][key] += 1
        by["ttl"][ttl] += 1
        if ip.id == 54321:
            by["ipid54321"][(key, ttl)] += 1
        if (dst ^ tcp.dport ^ tcp.seq) & 0xFFFF == ip.id:
            by["masscan-ipid"][(key, ttl)] += 1
        if tcp.seq == dst:
            by["mirai-seq=dst"][(key, ttl)] += 1
        if tsopt and tsopt[0] == 0xFFFFFFFF:
            by["tsval-ffffffff"][(key, ttl)] += 1
        if ttl > 128:
            by["ttl>128"][(key, src if src_filter else "")] += 1
        if sig == "00":
            by["no-options"][(tcp.win, ttl)] += 1
        if sig == "2":
            by["mss-only"][(tcp.win, mss, ttl)] += 1
        if ip.id == 0:
            by["ipid0"][key] += 1
        if tcp.data:
            by["syn-payload"][(key, bytes(tcp.data[:16]))] += 1
        by["dport"][tcp.dport] += 1

print(f"packets {n}, initial SYNs {syns}")
for name in ["ipid54321", "mirai-seq=dst", "masscan-ipid", "tsval-ffffffff", "ttl>128", "no-options", "mss-only", "ipid0", "syn-payload", "window,options,mss", "ttl", "dport"]:
    c = by[name]
    print(f"\n== {name}: {sum(c.values())}")
    for k, v in c.most_common(12):
        print(f"  {v:>8}  {k}")
print(f"\n== odd flags (no SYN/ACK/RST, or SYN with FIN/RST): {sum(odd.values())}")
for k, v in odd.most_common(12):
    print(f"  {v:>8}  0x{k:02x}")
for k, v in odd_src.most_common(5):
    print(f"  {v:>8}  {k}")
if http:
    print(f"\n== HTTP methods {dict(methods)}")
    for k, v in requests.most_common(120):
        print(f"  {v:>6}  {k!r}")
    print("\n== other first bytes")
    for k, v in first_bytes.most_common(30):
        print(f"  {v:>6}  {k!r}")
