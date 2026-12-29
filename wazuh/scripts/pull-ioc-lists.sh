#!/usr/bin/env bash
# RUNS ON THE WAZUH MANAGER (root cron), not on Kali.
# Installs to /usr/local/bin/pull-ioc-lists.sh
# Cron (root): 30 14 * * * /usr/local/bin/pull-ioc-lists.sh >> /var/log/pull-ioc-lists.log 2>&1
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/jaguarmayan8/OpenIOCCollector/main"
OK_FILE=/var/log/pull-ioc-lists.ok
PENDING=/root/.ioc-needs-update
STAGE=$(mktemp -d)

on_exit() {
  rc=$?
  rm -rf "$STAGE"
  if [ "$rc" -ne 0 ]; then
    echo "$(date -u +%FT%TZ) - FAILED with exit code $rc"
    logger -t ioc-pull -p user.err "IOC_PULL_FAILURE: pull-ioc-lists.sh exited with code $rc"
  fi
}
trap on_exit EXIT

FILES="malicious-ips-high.txt malicious-domains.txt malicious-hashes.txt malicious-ips-medium.txt"

for f in $FILES checksums.sha256; do
  curl -fsSL --max-time 120 -o "$STAGE/$f" "$REPO_RAW/$f"
done

cd "$STAGE"
sha256sum --ignore-missing -c checksums.sha256

for f in $FILES; do
  grep -q "  $f\$" checksums.sha256 || { echo "no checksum for $f"; exit 1; }
done

changed=0
[ -f "$PENDING" ] && changed=1

for pair in "malicious-ips-high.txt:malicious-ips.txt" \
            "malicious-domains.txt:malicious-domains.txt" \
            "malicious-hashes.txt:malicious-hashes.txt" \
            "malicious-ips-medium.txt:malicious-ips-medium.txt"; do
  src=${pair%%:*}; dst=/root/${pair##*:}
  new=$(wc -l < "$src"); old=$( [ -f "$dst" ] && wc -l < "$dst" || echo 0 )
  [ "$old" -lt 100 ] || [ "$new" -ge $((old/2)) ] || { echo "$src shrank: $old -> $new"; exit 1; }
  if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then changed=1; fi
done

if [ "$changed" -eq 0 ]; then
  echo "$(date -u +%FT%TZ) - no list changes, skipping update and restart"
  date -u +%FT%TZ > "$OK_FILE"
  logger -t ioc-pull -p user.info "ioc lists unchanged, no restart"
  exit 0
fi

touch "$PENDING"

h() { sha256sum "$1" | cut -d' ' -f1; }
{
  echo "$(h malicious-ips-high.txt)  malicious-ips.txt"
  echo "$(h malicious-domains.txt)  malicious-domains.txt"
  echo "$(h malicious-hashes.txt)  malicious-hashes.txt"
  echo "$(h malicious-ips-medium.txt)  malicious-ips-medium.txt"
} > /root/checksums.sha256

cp malicious-ips-high.txt /root/malicious-ips.txt
cp malicious-domains.txt  /root/malicious-domains.txt
cp malicious-hashes.txt   /root/malicious-hashes.txt
cp malicious-ips-medium.txt /root/malicious-ips-medium.txt
/usr/local/bin/update-malicious-ips.sh

rm -f "$PENDING"
date -u +%FT%TZ > "$OK_FILE"
logger -t ioc-pull -p user.info "ioc lists updated and manager restarted"
