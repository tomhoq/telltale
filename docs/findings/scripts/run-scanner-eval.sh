# The scanner method's evaluation (docs/findings/scanner-2026-12.md): os_stats
# on each capture with every shipped manifest, and again without
# scanner.yaml, then scanner_compare.py on each pair.
set -u
O=/d/Documents/telltale-stats/scanner-eval
X=/d/Documents/telltale/target/release/examples/os_stats.exe
M=/d/Documents/telltale/methods/manifests
PY=/d/Documents/new-method/.venv/Scripts/python.exe
T=/d/Documents/new-method/data/test
HERE=$(dirname "$0")
mkdir -p "$O/noscan"
# The manifests without scanner.yaml, their database paths made absolute.
for f in "$M"/*.yaml; do
  [ "$(basename "$f")" = scanner.yaml ] && continue
  sed 's|path: \.\./db/|path: D:/Documents/telltale/methods/db/|' "$f" > "$O/noscan/$(basename "$f")"
done
# CIC-IDS2017 Friday is pcapng: keep the attacker (the firewall's NAT
# address) and the port scan's victim only.
[ -f "$O/cic-friday-attacker-victim.pcap" ] || "$PY" -I "$HERE/extract_hosts.py" \
  "$T/cic-ids2017/pcap/Friday-WorkingHours.pcap" "$O/cic-friday-attacker-victim.pcap" 172.16.0.1 192.168.10.50
run() {  # name capture
  "$X" "$M" "$2" > "$O/$1.with.tsv" 2> "$O/$1.with.err"
  "$X" "$O/noscan" "$2" > "$O/$1.without.tsv" 2> "$O/$1.without.err"
  "$PY" -I "$HERE/scanner_compare.py" "$O/$1.with.tsv" "$O/$1.without.tsv" > "$O/$1.compare.txt"
  echo "$(date +%T) $1: $(tail -1 "$O/$1.with.err")"
}
run honeypot "$T/honeypot/pcap/http-hp-20260928-23.pcap"
run cic-monday "$T/cic-ids2017/pcap/monday_labeled_tcp.pcap"
run cic-friday-attacker-victim "$O/cic-friday-attacker-victim.pcap"
run mawi2017_5M /d/Documents/telltale-stats/mawi2017_5M.pcap
run mawi2026_5M /d/Documents/telltale-stats/mawi2026_5M.pcap
"$PY" -I "$HERE/scanner_vs_ja4.py" /d/Documents/telltale/methods/manifests/fusion.yaml \
  honeypot="$O/honeypot.with.tsv" cic-monday="$O/cic-monday.with.tsv" \
  cic-friday="$O/cic-friday-attacker-victim.with.tsv" \
  mawi2017="$O/mawi2017_5M.with.tsv" mawi2026="$O/mawi2026_5M.with.tsv" > "$O/scanner-vs-ja4.txt"
