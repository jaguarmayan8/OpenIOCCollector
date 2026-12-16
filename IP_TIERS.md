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

## Pipeline wiring (already done)

The wiring patch has made these changes. They're listed here for reference:

- `build_lists.sh` runs `ip_tiers.py` after the "Normalising lists" step. If
  the script fails, the previous tier files are kept and the existing lists
  still publish.
- The staleness guard now checks `malicious-ips-high.txt` with the same rules
  as the other lists: at least 10 entries, and no drop below 50% of the
  previous count.
- `checksums.sha256` now includes `malicious-ips-high.txt`.
- `collector.yml`, `run_and_push.sh` and `gitpush.sh` now commit
  `state/ip_state.tsv`, `ip-sources/`, `ip_tiers_summary.json` and the three
  tier files.

The state file has to be committed because the Actions runner starts empty on
every run. Without it, no TTL carries over. A sighting that repeats today is
stored as `-`, meaning "the run date in the header". When the feeds don't
change, the daily diff is one header line.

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
1.2.3.4:threatfox:100|ipsum:80|score-100,tier-high,ttl-30
```

Wazuh matches on the key only. `lookup.js` and `parse_tagged()` both still read
`threatfox:100` as the strongest source, and the tests check this. Don't run
`ioc_extract.py merge` over the tier files. `merge` would treat the metadata
segment as another source.

No expiry date is written by default. It moves forward every time an IP is seen
again, which would rewrite the whole medium file (about 1 MB) every night. Use
`--with-expiry` to add `,exp-YYYY-MM-DD` to each line.
