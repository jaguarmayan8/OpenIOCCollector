# IP tiers: per-source split, confidence, TTL

`ip_tiers.py` replaces the single 150k-entry IP list with three confidence
tiers. Only `malicious-ips-high.txt` goes to Wazuh.

## Why

IPsum's `top_malicious.txt` gives a level for each IP: the number of blocklists
that list it. `read_ipsum()` drops that number, so all 150,244 IPsum IPs
publish as a bare `ipsum`. The 2026-12-16 feed:

| IPsum level | IPs | Tier |
|---|---|---|
| 1 | 110,465 | low |
| 2 | 22,313 | low |
| 3 | 8,982 | medium |
| 4 | 4,844 | medium |
| 5 | 2,499 | medium |
| 6 | 871 | high |
| 7 or more | 270 | high |

Today, rule 100100 alerts on all of these at level 12.

A trial run on the real 2026-12-16 IPsum and Feodo files produced 1,146 high,
16,325 medium and 132,773 low IPs.

## Scoring

| Source | Confidence |
|---|---|
| ThreatFox | its own `confidence_level` (75 or higher already) |
| Feodo Tracker | 90 |
| URLhaus URL with a raw-IP host | 60 |
| IPsum level 1 / 2 / 3 / 4 / 5 / 6 / 7 / 8+ | 20 / 35 / 50 / 60 / 70 / 80 / 85 / 90 |

Score = the highest live source confidence. Add 10 when two or more sources
agree. The score is capped at 100.

| Tier | Score | TTL after last sighting | Use |
|---|---|---|---|
| high | 80 or more | 30 days | Wazuh rule 100100 |
| medium | 50 to 79 | 14 days | dashboard and lookup, or a quiet rule |
| low | under 50 | 7 days | lookup and future STIX/MISP export |

Each (IP, source) pair expires on its own timer. If a feed is down for a day,
its IPs age out instead of disappearing. All cut-offs are constants at the top
of the script, and `--high`, `--medium` and `--bonus` override them.

## build_lists.sh

Add this after the "Normalising lists" loop and before the sanity check:

```bash
echo "=== IP tiers (per-source split, confidence, TTL) ==="
python3 ip_tiers.py \
  --ipsum     "$LATEST_DIR/top_malicious.txt" \
  --feodo     "$LATEST_DIR/feodo_tracker.txt" \
  --urlhaus   "$LATEST_DIR/urlhaus.csv" \
  ${TF:+--threatfox "$TF"} \
  --allow infra_allow.txt \
  --state state/ip_state.tsv \
  --out-dir .
```

A missing or empty feed is skipped. It never stops the build.

Add the high tier to the guard and to the checksums:

```bash
check_list "malicious-ips-high" malicious-ips-high.txt
...
sha256sum malicious-ips.txt malicious-ips-high.txt malicious-domains.txt malicious-hashes.txt > checksums.sha256
```

## Commit the state

The Actions runner starts empty on every run, so `state/ip_state.tsv` has to be
committed. Without it, TTL can't carry anything over. In
`.github/workflows/collector.yml`, `run_and_push.sh` and `gitpush.sh`, add:

```bash
git add state/ip_state.tsv malicious-ips-high.txt malicious-ips-medium.txt malicious-ips-low.txt ip-sources/
```

The state file is about 5 MB. A sighting that repeats today is stored as `-`,
which means "the run date in the header". When the feed stays the same, the
daily diff is one header line, so the repo grows only by real churn.

## Wazuh manager

This change leaves your rules and `update-malicious-ips.sh` alone. In
`wazuh_pull_lists.sh`, add `malicious-ips-high.txt` to the download loop, then
install it under the old name:

```bash
for f in malicious-ips-high.txt malicious-domains.txt malicious-hashes.txt checksums.sha256; do
  curl -fsSL --max-time 120 -o "$STAGE/$f" "$REPO_RAW/$f"
done
cd "$STAGE"
sha256sum -c --ignore-missing checksums.sha256
cp malicious-ips-high.txt /root/malicious-ips.txt
cp malicious-domains.txt  /root/malicious-domains.txt
cp malicious-hashes.txt   /root/malicious-hashes.txt
/usr/local/bin/update-malicious-ips.sh
```

`--ignore-missing` is needed because the puller no longer downloads the full
`malicious-ips.txt`. Rule 100100 keeps reading `etc/lists/malicious-ips`, but
now that list holds about 1,100 IPs instead of 150k. To measure the medium tier
before you promote anything, load it as a second list and add a level-3 rule
for it.

## Format

```
1.2.3.4:threatfox:100|ipsum:80|score-100,tier-high,ttl-30,exp-2027-01-15
```

Wazuh matches on the key only. `lookup.js` and `parse_tagged()` both still read
`threatfox:100` as the strongest source, and the tests check this. Don't run
`ioc_extract.py merge` over the tier files. `merge` would treat the metadata
segment as another source.
