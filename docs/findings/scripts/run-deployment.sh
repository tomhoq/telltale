# deployment-2026-12.md: Telltale on the honeypot hour and on the web-server captures.
# The web server's addresses and the office address are not in the repository: set them first.
#   OFFICE_ADDR=<office address> SERVER_ADDRS=<server v4>,<server v6> bash run-deployment.sh
set -eu
: "${OFFICE_ADDR:?set OFFICE_ADDR}" "${SERVER_ADDRS:?set SERVER_ADDRS}"
O=/d/Documents/telltale-stats/deployment-2026-12-13
T=/d/Documents/telltale
HP=/d/Documents/new-method/data/test/honeypot/pcap/http-hp-20260928-23.pcap
PY=/d/Documents/new-method/.venv/Scripts/python.exe
mkdir -p "$O"
cd "$T"
# honeypot hour: one profile per client endpoint
./target/release/telltale-pf.exe --format json --output per-session replay -p "$HP" > "$O/honeypot.json" 2> "$O/honeypot.err"
"$PY" -I docs/findings/scripts/deployment_stats.py honeypot "$O/honeypot.json" > "$O/honeypot.txt"
# web server: the hourly captures merged, then os_stats per SYN-started session
"$PY" -I docs/findings/scripts/merge_pcaps.py office-pcaps/edge "$O/webserver-merged.pcap"
./target/release/examples/os_stats.exe methods/manifests "$O/webserver-merged.pcap" > "$O/webserver.tsv" 2> "$O/webserver.err"
"$PY" -I docs/findings/scripts/deployment_stats.py webserver "$O/webserver.tsv" --known "$OFFICE_ADDR" --servers "$SERVER_ADDRS" > "$O/webserver.txt"
