#!/usr/bin/env bash
# Usage: ./external_audit.sh <hostname>      e.g. ./external_audit.sh example.com
# Runs basic recon and scans against one host and saves results in
# audits/<hostname>-<date>/. Total runtime is about 2 minutes, plus the ZAP scan, which has no time limit.
# Only run this against systems you are authorised to test. This script is not safe for production use.

set -euo pipefail

target="${1:-}"
if [ -z "$target" ]; then
  echo "usage: $0 <audit-target>" >&2
  exit 1
fi

# Ask for the sudo password once. nmap needs root for SYN and UDP scans.
# The loop keeps sudo unlocked during long scans and is stopped on exit.
sudo -v
while true; do sudo -n true; sleep 50; done 2>/dev/null &
trap 'kill $!' EXIT

# Create the results folder: audits/<target>-<date>/
root="$(cd "$(dirname "$0")" && pwd)"
dir="$root/audits/${target}-$(date +%Y-%m-%d)"

mkdir -p "$dir"/{recon,scans,evidence,report,zap,prowler,aws}
echo "$dir"

# Resolve the hostname to an IPv4 address. Every scan below uses $IP.
# If the lookup fails, check for typos or a missing DNS record.
IP=$(dig @1.1.1.1 "$target" A +short | grep -E '^[0-9.]+$' | head -1)
[ -z "$IP" ] && { echo "no A record for $target" >&2; exit 1; }

# --- DNS ---------------------------------------------------------------
# Compare answers from two public resolvers. Different IPs can mean a
# split-horizon setup, a CDN, or stale DNS records.
dig @1.1.1.1 "$target" A +short
dig @8.8.8.8 "$target" A +short
dig "$target" AAAA +short

nslookup "$target" 1.1.1.1
nslookup "$target" 8.8.8.8
# Ask the domain's own nameserver. Skipped for subdomains with no NS record.
ns=$(dig "$target" NS +short | head -1)
[ -n "$ns" ] && { nslookup "$target" "$ns" || true; }

# Save the records. Fix: remove DNS records that point at old or unused
# services, and make sure TXT records (SPF/DKIM/DMARC) do not leak internal info.
for type in ANY CNAME MX TXT NS; do
  dig "$target" "$type" +noall +answer
done | tee "$dir/recon/dns-records.txt" || true

# --- Recon -------------------------------------------------------------
# Reverse DNS, who owns the IP (for AWS this shows the region) and the
# domain registration. "|| true" stops one failed lookup from ending the script.
dig -x "$IP" +short | tee "$dir/recon/reverse-dns.txt" || true
whois "$IP" | tee "$dir/recon/whois-ip.txt" || true
whois "$target" | tee "$dir/recon/whois-domain.txt" || true
# Network path to the host. Lines with "* * *" are routers that drop probes.
# This is normal on AWS and is not an error.
traceroute -w 2 -q 1 -m 15 "$IP" | tee "$dir/recon/traceroute.txt" || true

# --- Open TCP ports ----------------------------------------------------
# Scans the 1000 most common ports. Results are in scans/full-tcp.*
# Fix: close every port that is not needed. On AWS, remove the rule from the
sudo nmap -Pn -sS --top-ports 1000 -T4 --max-retries 1 --host-timeout 30s "$IP" \
  -oA "$dir/scans/full-tcp"

# --- Open UDP ports ----------------------------------------------------
# Same check for the 20 most common UDP ports. Results are in scans/udp.*
# "open|filtered" means nmap could not tell. Treat it as worth a manual look.
sudo nmap -Pn -sU --top-ports 20 -T4 --max-retries 1 --host-timeout 20s "$IP" \
  -oA "$dir/scans/udp"

# --- TLS / certificate -------------------------------------------------
# Lists the TLS versions and ciphers the server accepts, plus the certificate.
# Fix: disable SSLv3, TLS 1.0 and TLS 1.1 and any cipher rated weak ("C" or "F").
# Renew the certificate if it is expired or the hostname does not match.
nmap -Pn -p 443 --host-timeout 20s \
  --script ssl-enum-ciphers,ssl-cert \
  "$target" \
  -oN "$dir/scans/tls.txt"

# --- HTTP headers ------------------------------------------------------
# Look for missing security headers: Strict-Transport-Security,
# Content-Security-Policy, X-Content-Type-Options, X-Frame-Options.
curl -I --max-time 10 "https://$target" \
  | tee "$dir/scans/http-headers.txt"

# --- MQTT --------------------------------------------------------------
# MQTT is a messaging protocol used by IoT devices and brokers.
# 1883 = plain text, 8883 = TLS, 8083/8084/9001 = MQTT over WebSocket.
nmap -Pn -p 1883,8883,8083,8084,9001 --host-timeout 15s \
  --script mqtt-subscribe \
  "$IP" \
  -oN "$dir/scans/mqtt.txt" || true

# --- WebSocket ---------------------------------------------------------
# Sends a WebSocket upgrade request to common paths over HTTPS.
# "101" = the server accepted the upgrade, so a WebSocket endpoint exists.
# 400/401/403/404 = no open endpoint at that path. "000" = no connection.
for path in / /ws /mqtt /websocket /socket.io/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --http1.1 --max-time 2 \
    -H "Connection: Upgrade" \
    -H "Upgrade: websocket" \
    -H "Sec-WebSocket-Version: 13" \
    -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
    "https://$target$path" || true)
  echo "$path -> $code"
done | tee "$dir/scans/websocket.txt"

# --- ZAP ---------------------------------------------------------------
# Spiders the site, then runs an ACTIVE scan that sends attack payloads.
# It can create data and slow the app, so only run it on systems you may test.
# The HTML report is saved to zap/report.html. Fix each alert by its risk
# level (High first). The report lists a solution for every alert.
# This step has no time limit and can take many minutes.
/Applications/ZAP.app/Contents/Java/zap.sh -cmd \
  -quickurl "https://$target" \
  -quickout "$dir/zap/report.html" \
  -quickprogress || true
