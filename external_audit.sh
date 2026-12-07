#!/usr/bin/env bash
# Low-impact external assessment. Bash 3.2 compatible (macOS).
# Usage: ./external_audit.sh HOST --authorized [--extended] [--zap]
# Only use on explicitly authorized hosts and IP addresses.

set -u
set -o pipefail
umask 077

export LC_ALL=C

usage() { echo "Usage: $0 HOST --authorized [--extended] [--zap]"; }

target="${1:-}"
[[ "$target" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$target" == *.* && "$target" != *..* && ${#target} -le 253 ]] || { usage; exit 1; }
shift

extended=0; zap=0; authorized=0
for arg in "$@"; do
    case "$arg" in
        --authorized) authorized=1;;
        --extended) extended=1;;
        --zap) zap=1;;
        *) usage; exit 1;;
    esac
done

[[ $authorized == 1 ]] || { echo 'Explicit --authorized required.' >&2; exit 1; }
for tool in dig curl nmap openssl gtimeout; do
    command -v "$tool" >/dev/null || { echo "Missing $tool (brew install nmap coreutils)" >&2; exit 1; }
done

root="$(cd "$(dirname "$0")" && pwd)"
dir="$root/audits/${target}-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$dir"/{recon,scans,evidence,report,zap}
report="$dir/report/summary.md"

printf '# External exposure assessment\n\n- Host: %s\n- UTC: %s\n- Extended: %s\n- ZAP requested: %s\n\n| Check | Status | Evidence |\n|---|---|---|\n' "$target" "$(date -u)" "$extended" "$zap" > "$report"
record() { printf '| %s | %s | `%s` |\n' "$1" "$2" "$3" >> "$report"; }

run() {  local name="$1" file="$2" limit="$3" rc=0; shift 3
    printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$name"
    gtimeout -k 5s "$limit" "$@" > "$dir/$file" 2>&1 || rc=$?
    if [[ $rc == 0 ]]; then record "$name" 'Completed; review evidence' "$file"; else record "$name" "Incomplete / exit $rc" "$file"; fi
    sleep 1
}
url="https://$target"

# DNS queries do not scan discovered addresses.
for resolver in 1.1.1.1 8.8.8.8; do
    for type in A AAAA CNAME; do
        run "DNS $resolver $type" "recon/dns-$resolver-$type.txt" 8s dig "@$resolver" "$target" "$type" +time=2 +tries=1 +noall +answer
    done
done

for type in MX TXT NS CAA SOA; do
    run "DNS $type" "recon/dns-$type.txt" 8s dig "$target" "$type" +time=2 +tries=1 +noall +answer
done

# Resolve a single IPv4; confirm it separately before sending direct IP probes.
IP=$(awk '$4=="A" {print $5}' "$dir/recon/dns-1.1.1.1-A.txt" | head -n 1)
if [[ ! "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "No IPv4 answer; DNS evidence saved to $dir" >&2; exit 1
fi

printf '\nResolved IPv4: %s\n' "$IP"
printf 'Confirm this IP is explicitly in scope (not just a shared CDN address). Type the IP to continue: '

read -r approved_ip || exit 1
[[ "$approved_ip" == "$IP" ]] || { echo 'IP not confirmed; stopping.'; exit 1; }
printf '\n- Confirmed IPv4: %s\n' "$IP" > "$dir/evidence/scope.md"

run 'Reverse DNS' recon/reverse-dns.txt 8s dig -x "$IP" +time=2 +tries=1 +short

if command -v whois >/dev/null; then
    run 'IP WHOIS' recon/whois-ip.txt 20s whois "$IP"
    run 'Domain WHOIS' recon/whois-domain.txt 20s whois "$target"
fi

# Public CT lookup. No discovered host is contacted.
run 'Certificate transparency' recon/ct.json 25s curl -q --silent --show-error --fail --max-time 20 --get --data-urlencode "q=$target" --data-urlencode 'output=json' https://crt.sh/

# TCP connect scan: no NSE, no OS detection, no UDP, no root.
ports='21,22,23,25,53,80,110,143,443,445,465,587,993,995,1433,1883,3306,3389,5432,6379,8000,8080,8083,8084,8443,8883,9001,9200,27017'
run 'Selected TCP ports' scans/tcp-console.txt 150s nmap -n -Pn -sT -T2 --max-rate 5 --max-parallelism 1 --max-retries 1 --host-timeout 120s -p "$ports" -oA "$dir/scans/tcp" "$IP"

# Pin web requests to the confirmed IP while preserving hostname/SNI.
https=(curl -q --silent --show-error --noproxy '*' --connect-timeout 5 --max-time 10 --max-filesize 1048576 --resolve "$target:443:$IP")
run 'HTTPS headers' scans/https-headers.txt 15s "${https[@]}" -D - -o /dev/null "$url/"
run 'HTTP redirect' scans/http-redirect.txt 15s curl -q --silent --show-error --noproxy '*' --connect-timeout 5 --max-time 10 --resolve "$target:80:$IP" -I "http://$target/"
run 'CORS sample' scans/cors.txt 15s "${https[@]}" -H 'Origin: https://untrusted.example' -D - -o /dev/null "$url/"
run 'Error handling sample' scans/not-found.txt 15s "${https[@]}" -i "$url/audit-not-found-$(date +%s)"

# One TLS handshake, certificate verification enabled. No MQTT subscription.
run 'HTTPS certificate handshake' scans/tls-handshake.txt 15s openssl s_client -connect "$IP:443" -servername "$target" -verify_hostname "$target" -verify_return_error </dev/null
if [[ $extended == 1 ]]; then
    run 'Top 1000 TCP ports' scans/tcp-extended-console.txt 720s nmap -n -Pn -sT -T2 --max-rate 5 --max-parallelism 1 --max-retries 1 --host-timeout 690s --top-ports 1000 -oA "$dir/scans/tcp-extended" "$IP"
    # Deliberately omit exhaustive TLS cipher enumeration: it generates many handshakes.
    for proto in tls1_2 tls1_3; do
        run "TLS $proto handshake" "scans/$proto.txt" 15s openssl s_client -connect "$IP:443" -servername "$target" -verify_hostname "$target" -verify_return_error "-$proto" </dev/null
    done
fi

if [[ $zap == 1 ]]; then
    # ZAP is optional: spidering has no strict request-count guarantee.
    # Use only on an isolated staging copy with approved network egress.
    echo 'ZAP baseline is not executed by this production audit.'
    record 'ZAP baseline' 'Skipped; run on staging separately' 'zap/'
fi

cat >> "$report" <<'REPORT'

## Manual review

- Inspect TCP results for unexpected reachable services and timeout warnings.
- Inspect HTTP headers, redirect destination, cookie attributes and TLS verification.
- CORS sample covers only the root URL, not every API endpoint.
- Review the error response for debug output; treat evidence as confidential.
- DNS and CT results may reveal other addresses; those were not scanned
- A completed command is not a security pass. A timeout is not proof of closure.
- IPv6, UDP, authenticated authorization, AWS configuration and MQTT ACLs are outside this run.
- No active exploitation, brute force, load testing, or automated spidering was performed.
REPORT

printf '\nAudit evidence: %s\nSummary: %s\n' "$dir" "$report"