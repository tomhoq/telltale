"""Concatenate the hourly web-server captures into one pcap for os_stats.

merge_pcaps.py <directory of .pcap files> <out.pcap>

All inputs are little-endian pcap with the same link type. A capture cut off mid-packet
(the capture was stopped while writing) keeps its whole packets and drops the tail.
"""
import glob, os, struct, sys

src, out = sys.argv[1], sys.argv[2]
w = open(out, "wb"); hdr0 = None; total = 0
for f in sorted(glob.glob(os.path.join(src, "*.pcap"))):
    d = open(f, "rb").read()
    if hdr0 is None:
        hdr0 = d[:24]; w.write(hdr0)
    off = good = 24; k = 0
    while off + 16 <= len(d):
        incl = struct.unpack("<I", d[off + 8:off + 12])[0]
        if incl > 262144 or off + 16 + incl > len(d):
            break
        off += 16 + incl; good = off; k += 1
    if good != len(d):
        print("truncated", os.path.basename(f), len(d) - good, "bytes dropped")
    w.write(d[24:good]); total += k
print("packets", total)
