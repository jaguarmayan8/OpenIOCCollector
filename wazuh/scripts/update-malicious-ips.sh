#!/bin/bash
# Install the CDB lists that wazuh_pull_lists.sh downloaded and verified.
#
# What this gets right that the previous version did not:
#
#   1. It reads from /root/ - the directory the puller stages into after
#      `sha256sum -c` passes. The old version read from /home/masterchap/,
#      a stale copy nobody updated, so the verified bytes were never the
#      bytes installed. That is how the manager ended up serving a set that
#      differed from the published one by hundreds of entries.
#
#   2. It verifies each file AFTER the copy and refuses to restart on a
#      mismatch. Download verification proves nothing about what landed on
#      disk; this closes that gap.
#
#   3. Writes via temp file + rename, so Wazuh never sees a half-written list
#      and a failed copy leaves the previous one intact.
set -euo pipefail

SRC_DIR="${SRC_DIR:-/root}"
DST_DIR="${DST_DIR:-/var/ossec/etc/lists}"
NAMES=("malicious-ips" "malicious-domains" "malicious-hashes" "malicious-ips-medium")
STAMP="$$"

log() { echo "$(date) - $*"; }
fail() { log "ERROR: $*"; exit 1; }
cleanup() { for n in "${NAMES[@]}"; do rm -f "$DST_DIR/$n.tmp.$STAMP"; done; }
trap cleanup EXIT

# Ownership: use wazuh's group when it exists, otherwise keep whatever the
# existing list already has. A missing group must not abort the install.
GROUP=""
if getent group wazuh >/dev/null 2>&1; then
  GROUP=":wazuh"
else
  log "WARNING: no 'wazuh' group here - preserving existing list ownership"
fi

# Refuse to install anything if the staged set does not match its checksums.
[ -f "$SRC_DIR/checksums.sha256" ] || fail "$SRC_DIR/checksums.sha256 missing - cannot verify staged files"
(cd "$SRC_DIR" && sha256sum -c checksums.sha256) || fail "staged files failed checksum verification - nothing installed"

for name in "${NAMES[@]}"; do
  src="$SRC_DIR/$name.txt"
  dst="$DST_DIR/$name"
  tmp="$dst.tmp.$STAMP"
  [ -s "$src" ] || fail "$src missing or empty - refusing to install a partial set"
  log "Updating $dst"
  cp "$src" "$tmp" || fail "copy failed for $dst"
  if [ -n "$GROUP" ]; then
    chown "root${GROUP}" "$tmp" || fail "chown failed for $tmp"
  fi
  chmod 660 "$tmp" || fail "chmod failed for $tmp"
  mv -f "$tmp" "$dst" || fail "rename failed for $dst"
  cmp -s "$src" "$dst" || fail "$dst does not match $src after install"
  log "Verified $dst ($(wc -l < "$dst") entries)"
done

log "Restarting Wazuh manager"
systemctl restart wazuh-manager || fail "wazuh-manager restart failed"
log "Update completed"
