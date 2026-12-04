# A repo made for simple pentesting

Purpose is to build out a small automation that I can use to run a basic "pentest".

It resolves the target IP with dig, runs recon and port scans, runs a ZAP web scan and a Prowler AWS check.

Only run these scripts against systems you are authorised to test. They are not safe for production use.

## Usage

```bash
./external_audit.sh <hostname>
./server_audit.sh <hostname>
```

Results are saved in `audits/<hostname>-<date>/`. The `audits/` folder is ignored by git.

## Tool usage

Requires installation of the brew packages:
- nmap
- awscli
- uv
- jq
- bind
- openssl@3
- prowler
- zap (cask: `brew install --cask zap`)

### External Audit

Recon and scans against a public host. The ZAP scan has no time limit.

- nmap: scans for open TCP and UDP ports.
- dig: queries DNS records.
- whois: retrieves registration information for IPs and domains.
- traceroute: shows the network path to the host.
- curl: fetches HTTP headers and tests for WebSocket endpoints.
- mqtt-subscribe: checks for open MQTT brokers.
- ZAP: performs an active web application security scan and writes an HTML report to `zap/`.

### Server Audit

Web scan of the host plus a configuration check of the AWS account. Neither step has a time limit.

- Prowler: audits an AWS account, not a host. It needs AWS credentials (`aws configure` or `AWS_PROFILE`), ideally a read-only role with the SecurityAudit policy. Reports are written to `prowler/`.
- ZAP: performs an active web application security scan and writes an HTML report to `zap/`.
