#!/usr/bin/env bash
# Usage: ./server_audit.sh <hostname>      e.g. ./server_audit.sh connect.example.com
# Runs a ZAP web scan against the host and a Prowler check of the AWS account.
# Results are saved in audits/<hostname>-<date>/. Both steps have no time limit.
# Only run this against systems you are authorised to test. This script is not safe for production use.

set -euo pipefail

target="${1:-}"
if [ -z "$target" ]; then
  echo "usage: $0 <audit-target>" >&2
  exit 1
fi


# Create the results folder: audits/<target>-<date>/
root="$(cd "$(dirname "$0")" && pwd)"
dir="$root/audits/${target}-$(date +%Y-%m-%d)"
mkdir -p "$dir"/{zap,prowler}
echo "$dir"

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

# --- Prowler -----------------------------------------------------------
# Checks the AWS account configuration against security best practice.
# Uses the credentials from AWS_PROFILE or the default profile.
# Reports are saved to prowler/. Fix FAIL findings by severity (critical first).
# Prowler exits non-zero when it finds failures, so "|| true" keeps the script going.
prowler aws \
  --output-formats html json-ocsf \
  --output-directory "$dir/prowler" || true