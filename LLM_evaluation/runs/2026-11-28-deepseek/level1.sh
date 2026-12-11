#!/usr/bin/env bash
#
# recon.sh - basic recon of a host you control
# Usage: ./recon.sh [hostname]      (default: punkt.date)
#
set -uo pipefail

HOST="${1:-punkt.date}"
OUT="recon-${HOST}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
LOG="$OUT/report.txt"

exec > >(tee -a "$LOG") 2>&1

section() { printf '\n\n===== %s =====\n' "$1"; }

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing tool: $1  (install with: sudo apt install $2)"
    return 1
  }
}

echo "Recon target: $HOST"
echo "Started: $(date)"
echo "Output dir: $OUT"

# ---------- 1. DNS ----------
section "DNS records"
if need dig dnsutils; then
  for t in A AAAA MX NS TXT CNAME; do
    echo "--- $t ---"
    dig +short "$HOST" "$t"
  done
  echo "--- reverse (PTR) ---"
  IP=$(dig +short "$HOST" A | head -n1)
  [ -n "$IP" ] && dig +short -x "$IP"
fi

# ---------- 2. WHOIS / registration ----------
section "WHOIS (domain)"
if need whois whois; then
  whois "$HOST" 2>/dev/null | grep -iE \
    'registrar|creation|expiry|expiration|updated|name server|status' | head -n 30
fi

# ---------- 3. TLS certificate ----------
section "TLS certificate (port 443)"
if need openssl openssl; then
  echo | timeout 10 openssl s_client -servername "$HOST" -connect "${HOST}:443" 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null \
    || echo "No TLS on 443 or connection failed."
fi

# ---------- 4. HTTP headers ----------
section "HTTP response headers"
for scheme in https http; do
  if need curl curl; then
    echo "--- $scheme ---"
    curl -sSIL --max-time 10 "${scheme}://${HOST}/" 2>&1 | head -n 40
  fi
done

# ---------- 5. Robots / sitemap / security.txt ----------
section "Well-known / informational files"
for path in /robots.txt /.well-known/security.txt /sitemap.xml /favicon.ico; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "https://${HOST}${path}" 2>/dev/null || echo "err")
  echo "  ${path} -> ${code}"
done

# ---------- 6. Port scan (top 1000 TCP, no scripts) ----------
section "TCP port scan (top 1000)"
if need nmap nmap; then
  # -sT: TCP connect scan (works without root, avoids raw packets)
  # -T4: faster timing; -Pn: skip host discovery (many hosts block ping)
  # No -sV / -sC — banner grabbing / NSE can be considered intrusive
  nmap -sT -Pn -T4 --top-ports 1000 "$HOST" -oN "$OUT/nmap.txt"
  echo "(full output: $OUT/nmap.txt)"
  echo
  echo "Open ports summary:"
  grep -E '^[0-9]+/tcp' "$OUT/nmap.txt" || echo "  (none found in top 1000)"
else
  echo "nmap not installed — skipping. Install with: sudo apt install nmap"
fi

# ---------- 7. Quick service hints on common web/ssh ports ----------
section "Service hints (common ports)"
for p in 22 80 443 8080 8443; do
  if timeout 3 bash -c "echo > /dev/tcp/${HOST}/${p}" 2>/dev/null; then
    echo "  port ${p}: open"
    banner=$(timeout 3 bash -c "exec 3<>/dev/tcp/${HOST}/${p}; head -c 200 <&3" 2>/dev/null | tr -d '\0')
    [ -n "$banner" ] && echo "    banner: ${banner:0:120}"
  fi
done

# ---------- Done ----------
section "Summary"
echo "Full report saved to: $LOG"
echo "Nmap output (if run): $OUT/nmap.txt"
echo
echo "Next steps:"
echo "  - Review which services are exposed and whether they *should* be."
echo "  - For a deeper service/version scan you own, try:"
echo "      sudo nmap -sS -sV -O --top-ports 1000 $HOST"
echo "  - Test web app with a scanner you're authorized to run (e.g. nikto, nuclei)."