"""Copy the packets to or from given IPv4 hosts out of a pcap/pcapng into a
plain pcap (Ethernet), and report the time span of SYNs from the first host
to ports other than 80.

usage: python -I extract_hosts.py <in> <out.pcap> <host> [<host> ...]
"""
import socket
import sys

import dpkt

src, dst, hosts = sys.argv[1], sys.argv[2], {socket.inet_aton(h) for h in sys.argv[3:]}
attacker = socket.inet_aton(sys.argv[3])

with open(src, "rb") as f, open(dst, "wb") as g:
    magic = f.read(4)
    f.seek(0)
    reader = dpkt.pcapng.Reader(f) if magic == bytes([0x0A, 0x0D, 0x0D, 0x0A]) else dpkt.pcap.Reader(f)
    writer = dpkt.pcap.Writer(g, linktype=reader.datalink(), snaplen=65535)
    n = kept = 0
    first = last = None
    for ts, buf in reader:
        n += 1
        # IPv4 over Ethernet: addresses at fixed offsets, so no full parse
        # for the packets that are dropped.
        if len(buf) < 34 or buf[12:14] != b"\x08\x00":
            continue
        s, d = buf[26:30], buf[30:34]
        if s not in hosts and d not in hosts:
            continue
        writer.writepkt(buf, ts)
        kept += 1
        if s == attacker and buf[23] == 6:
            ihl = (buf[14] & 0x0F) * 4
            t = 14 + ihl
            if len(buf) >= t + 14:
                dport = int.from_bytes(buf[t + 2 : t + 4], "big")
                flags = buf[t + 13]
                if flags & 0x12 == 0x02 and dport != 80:
                    first = first or ts
                    last = ts
print(f"read {n}, kept {kept}; attacker SYNs (not port 80) from {first} to {last}")
