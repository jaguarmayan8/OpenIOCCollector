#!/usr/bin/env bash
# RUNS ON THE WAZUH MANAGER (root cron), not on Kali.
# Installs to /usr/local/bin/pull-ioc-lists.sh
# Cron (root): 30 5 * * * /usr/local/bin/pull-ioc-lists.sh >> /var/log/pull-ioc-lists.log 2>&1
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/jaguarmayan8/OpenIOCCollector/main"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

FILES="malicious-ips-high.txt malicious-domains.txt malicious-hashes.txt"

for f in $FILES checksums.sha256; do
  curl -fsSL --max-time 120 -o "$STAGE/$f" "$REPO_RAW/$f"
done

cd "$STAGE"
sha256sum --ignore-missing -c checksums.sha256

for f in $FILES; do
  grep -q "  $f\$" checksums.sha256 || { echo "no checksum for $f"; exit 1; }
done

for pair in "malicious-ips-high.txt:malicious-ips.txt" \
            "malicious-domains.txt:malicious-domains.txt" \
            "malicious-hashes.txt:malicious-hashes.txt"; do
  src=${pair%%:*}; dst=/root/${pair##*:}
  new=$(wc -l < "$src"); old=$( [ -f "$dst" ] && wc -l < "$dst" || echo 0 )
  [ "$old" -lt 100 ] || [ "$new" -ge $((old/2)) ] || { echo "$src shrank: $old -> $new"; exit 1; }
done

h() { sha256sum "$1" | cut -d' ' -f1; }
{
  echo "$(h malicious-ips-high.txt)  malicious-ips.txt"
  echo "$(h malicious-domains.txt)  malicious-domains.txt"
  echo "$(h malicious-hashes.txt)  malicious-hashes.txt"
} > /root/checksums.sha256

cp malicious-ips-high.txt /root/malicious-ips.txt
cp malicious-domains.txt  /root/malicious-domains.txt
cp malicious-hashes.txt   /root/malicious-hashes.txt
/usr/local/bin/update-malicious-ips.sh
date -u +%FT%TZ > /var/log/pull-ioc-lists.ok
