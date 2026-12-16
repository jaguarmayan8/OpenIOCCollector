#!/usr/bin/env python3
"""Split the IP list by source, score every IP, age it with a TTL, and write
one CDB list per confidence tier. Only the high tier is meant for Wazuh.

Why this exists
---------------
`malicious-ips.txt` is ~150k IPs, and ~73% of them come from IPsum level 1:
an IP that appears on exactly ONE of the ~30 blocklists IPsum aggregates.
`read_ipsum()` in ioc_extract.py throws that level away, so rule 100100 treats
a single-list scanner IP the same as a ThreatFox C2 at confidence 100. This
script keeps the per-source signal, turns it into a score, and lets an IP age
out on its own clock instead of vanishing the day a feed hiccups.

Inputs (all optional - a missing/empty feed is skipped, never fatal)
    --ipsum      top_malicious.txt   IP<TAB>level   (level = number of lists)
    --threatfox  threatfox_recent.json               (confidence_level per IOC)
    --feodo      feodo_tracker.txt                   (one IP per line)
    --urlhaus    urlhaus.csv                         (URLs whose host is an IP)

Outputs (in --out-dir)
    ip-sources/<source>.txt      live IPs per source, `ip:source:conf`
    malicious-ips-high.txt       score >= --high        -> Wazuh rule 100100
    malicious-ips-medium.txt     --medium <= score < --high  (not for alerting)
    malicious-ips-low.txt        score < --medium            (lookup/export only)
    ip_tiers_summary.json        counts per source and tier, new/expired

Each tier line keeps the existing `key:source:conf|source:conf` provenance and
appends one metadata segment, for example:

    1.2.3.4:threatfox:100|ipsum:80|score-100,tier-high,ttl-30

(`--with-expiry` adds `,exp-YYYY-MM-DD`; off by default because it changes
every day an IP is re-seen, so the whole file would diff nightly.)

The metadata segment has no `:digits` tail, so lookup.js and
ioc_extract.parse_tagged() still read the strongest source correctly, and Wazuh
matches on the key only (`address_match_key`), so the value never changes what
the rules catch. Do NOT run `ioc_extract.py merge` over the tier files: merge
treats the metadata segment as one more source and would accumulate them.

Scoring
    source confidence   ThreatFox = its confidence_level; Feodo = 90;
                        URLhaus IP host = 60; IPsum level -> IPSUM_CONF below
    score               max(live source confidences)
                        + CORROBORATION_BONUS if >= 2 distinct live sources
                        capped at 100
TTL
    Every (ip, source) observation expires on its own:
        last_seen + TTL_DAYS[tier of that observation's confidence]
    An IP is live while at least one of its observations is live. A feed that
    is down for a day therefore does not drop its IPs; they age out instead.

State
    state/ip_state.tsv, one line per (ip, source), byte-sorted. An observation
    seen in the current run is written with last_seen "-" (meaning "the run
    date in the header"), so an IP that stays in a feed produces NO diff from
    one day to the next. Only new, changed and dropped observations move.

Standard library only, like the rest of the test suite.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

import ioc_extract as ix

# --------------------------------------------------------------------------
# Tunables. Change them here (or with the CLI flags) after a week of counts.
# --------------------------------------------------------------------------
# IPsum level = how many blocklists carry the IP. 2026-12-16 distribution:
# L1 110,465 | L2 22,313 | L3 8,982 | L4 4,844 | L5 2,499 | L6 871 | L7+ 270
IPSUM_CONF = {1: 20, 2: 35, 3: 50, 4: 60, 5: 70, 6: 80, 7: 85}
IPSUM_CONF_MAX = 90          # level 8 and above
FEODO_CONF = 90              # abuse.ch-verified botnet C2
URLHAUS_IP_CONF = 60         # raw-IP host serving a malware URL
CORROBORATION_BONUS = 10     # two or more independent sources agree

HIGH, MEDIUM = 80, 50        # tier cut-offs (score)
TTL_DAYS = {"high": 30, "medium": 14, "low": 7}

TIERS = ("high", "medium", "low")
STATE_HEADER = "# ip_state v1 run:"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def tier_of(score, high=HIGH, medium=MEDIUM):
    if score >= high:
        return "high"
    if score >= medium:
        return "medium"
    return "low"


def ipsum_conf(level):
    if level <= 0:
        return 0
    return IPSUM_CONF.get(level, IPSUM_CONF_MAX)


def is_public_ipv4(ip):
    """Drop anything Wazuh should never alert on: RFC1918, loopback,
    link-local, CGNAT, multicast, reserved, documentation ranges."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def load_excludes(path):
    """IPs and CIDRs never to publish (one per line, `#` comments).
    Missing file -> nothing excluded."""
    nets = []
    if not path or not Path(path).exists():
        return nets
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            print("[!] %s: ignoring unparsable exclude %r" % (path, line))
    return nets


def excluded(ip, nets):
    if not nets:
        return False
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


# --------------------------------------------------------------------------
# Feed readers -> {ip: confidence} for one source
# --------------------------------------------------------------------------
def read_ipsum_levels(path):
    """IPsum `IP<TAB>level`. A line with no level counts as level 1, which is
    what the old aggregate format implied."""
    out = {}
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        ip = parts[0]
        if not ix.IPV4_RE.match(ip):
            continue
        try:
            level = int(parts[1]) if len(parts) > 1 else 1
        except ValueError:
            level = 1
        conf = ipsum_conf(level)
        if conf > out.get(ip, -1):
            out[ip] = conf
    return out


def read_threatfox_ips(path, min_confidence, allow):
    rules = (
        ix.InfraRules.load(allow)
        if allow and Path(allow).exists()
        else ix.InfraRules(set(), set())
    )
    if ix.count_threatfox_iocs(path) == 0:
        return {}
    return dict(ix.read_threatfox(path, min_confidence=min_confidence, rules=rules)["ips"])


def read_feodo(path):
    out = {}
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split(",")[0].split()[0]
        if ix.IPV4_RE.match(token):
            out[token] = FEODO_CONF
    return out


def read_urlhaus_ips(path):
    """IP-literal hosts from the URLhaus CSV - read_urlhaus() skips these on
    purpose because they belong in the IP list, not the domain list."""
    out = {}
    rows = list(ix.iter_rows(path))
    if not rows:
        return out
    header = [c.strip().lower() for c in rows[0]]
    if "url" in header:
        idx, body = header.index("url"), rows[1:]
    else:
        idx, body = 2, rows
    for row in body:
        if len(row) <= idx:
            continue
        host = ix.extract_host(row[idx].strip())
        if host and ix.IPV4_RE.match(host):
            out[host] = URLHAUS_IP_CONF
    return out


def nonempty(path):
    """True for a readable, non-empty feed. A path that was GIVEN but is
    missing or empty is reported, so a wrong --ipsum path (or an empty $D in
    the shell) is not mistaken for "every feed was quiet"."""
    if not path:
        return False
    p = Path(path)
    if not p.exists():
        print("[!] feed not found, skipped: %s" % path, file=sys.stderr)
        return False
    if p.stat().st_size == 0:
        print("[!] feed is empty, skipped: %s" % path, file=sys.stderr)
        return False
    return True


# --------------------------------------------------------------------------
# State: (ip, source) -> {"conf", "first", "last"}
# --------------------------------------------------------------------------
def load_state(path):
    state = {}
    path = Path(path)
    if not path.exists():
        return state
    run_date = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith(STATE_HEADER):
            run_date = raw[len(STATE_HEADER):].strip()
            continue
        if not raw.strip() or raw.startswith("#"):
            continue
        ip, src, conf, first, last = raw.split("\t")
        if last == "-":
            if run_date is None:
                raise ValueError("%s: '-' last_seen with no run header" % path)
            last = run_date
        state[(ip, src)] = {"conf": int(conf), "first": first, "last": last}
    return state


def save_state(path, state, run_date):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for (ip, src), o in state.items():
        last = "-" if o["last"] == run_date else o["last"]
        rows.append("%s\t%s\t%d\t%s\t%s" % (ip, src, o["conf"], o["first"], last))
    rows.sort()
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("%s %s\n" % (STATE_HEADER, run_date))
        fh.write("# ip\tsource\tconf\tfirst_seen\tlast_seen ('-' = run date)\n")
        for r in rows:
            fh.write(r + "\n")
    tmp.replace(path)


def observe(state, source, hits, today):
    """Record today's sightings of one source. Confidence follows the latest
    observation: if ThreatFox lowers an IOC from 100 to 75, so do we."""
    t = today.isoformat()
    for ip, conf in hits.items():
        o = state.get((ip, source))
        if o is None:
            state[(ip, source)] = {"conf": int(conf), "first": t, "last": t}
        else:
            o["conf"], o["last"] = int(conf), t


def expiry(o, high, medium):
    return date.fromisoformat(o["last"]) + timedelta(days=TTL_DAYS[tier_of(o["conf"], high, medium)])


def score_ips(state, today, high=HIGH, medium=MEDIUM, bonus=CORROBORATION_BONUS):
    """Drop expired observations from `state` (in place) and return
    {ip: {"score", "tier", "exp", "sources": {src: conf}}} for live IPs."""
    by_ip = defaultdict(dict)
    exp_by_ip = {}
    dead = []
    for (ip, src), o in state.items():
        exp = expiry(o, high, medium)
        if exp < today:
            dead.append((ip, src))
            continue
        by_ip[ip][src] = o["conf"]
        if exp > exp_by_ip.get(ip, date.min):
            exp_by_ip[ip] = exp
    for k in dead:
        del state[k]

    out = {}
    for ip, sources in by_ip.items():
        score = max(sources.values())
        if len(sources) >= 2:
            score += bonus
        score = min(score, 100)
        tier = tier_of(score, high, medium)
        out[ip] = {"score": score, "tier": tier, "exp": exp_by_ip[ip], "sources": sources}
    return out, len(dead)


def tier_line(ip, rec, with_meta=True, with_expiry=False):
    prov = "|".join(
        "%s:%d" % (s, c)
        for s, c in sorted(rec["sources"].items(), key=lambda kv: (-kv[1], kv[0]))
    )
    if not with_meta:
        return "%s:%s" % (ip, prov)
    # No expiry date by default: it moves forward every day an IP is re-seen,
    # which would rewrite every line of the medium file (~1 MB) every night.
    # Score, tier and TTL change only when the evidence changes.
    meta = "score-%d,tier-%s,ttl-%d" % (rec["score"], rec["tier"], TTL_DAYS[rec["tier"]])
    if with_expiry:
        meta += ",exp-%s" % rec["exp"].isoformat()
    return "%s:%s|%s" % (ip, prov, meta)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def run(args):
    today = date.fromisoformat(args.date) if args.date else date.today()
    out_dir = Path(args.out_dir)
    excludes = load_excludes(args.exclude)
    meta_tiers = {t.strip() for t in args.meta_tiers.split(",") if t.strip()}

    feeds = {}
    if nonempty(args.ipsum):
        feeds["ipsum"] = read_ipsum_levels(args.ipsum)
    if nonempty(args.threatfox):
        feeds["threatfox"] = read_threatfox_ips(args.threatfox, args.min_confidence, args.allow)
    if nonempty(args.feodo):
        feeds["feodo"] = read_feodo(args.feodo)
    if nonempty(args.urlhaus):
        feeds["urlhaus"] = read_urlhaus_ips(args.urlhaus)

    dropped = Counter()
    for src, hits in feeds.items():
        for ip in list(hits):
            if not is_public_ipv4(ip):
                del hits[ip]
                dropped["non_public"] += 1
            elif excluded(ip, excludes):
                del hits[ip]
                dropped["excluded"] += 1

    state = load_state(args.state)
    before = {ip for ip, _ in state}
    # Excludes added since the last run must purge history too, or a
    # carried-over observation would keep an allow-listed IP live for 30 days.
    if excludes:
        for k in [k for k in state if excluded(k[0], excludes)]:
            del state[k]
    for src, hits in feeds.items():
        observe(state, src, hits, today)

    live, n_expired_obs = score_ips(state, today, args.high, args.medium, args.bonus)
    after = set(live)

    # Per-source split: every live observation, `ip:source:conf`.
    per_source = defaultdict(list)
    for (ip, src), o in state.items():
        if ip in live:
            per_source[src].append("%s:%s:%d" % (ip, src, o["conf"]))
    src_dir = out_dir / "ip-sources"
    for src, lines in per_source.items():
        ix.write_cdb_lines(lines, src_dir / ("%s.txt" % src))

    # Tier files. When NO feed could be read this run, an empty high tier
    # keeps its previous file (preserve_on_empty), like the existing lists: an
    # empty CDB list pushed to Wazuh blinds rule 100100. When feeds WERE read,
    # an empty result is real (e.g. everything excluded) and is written; the
    # build guard in build_lists.sh then decides whether to publish it.
    by_tier = defaultdict(list)
    for ip, rec in live.items():
        by_tier[rec["tier"]].append(tier_line(ip, rec, rec["tier"] in meta_tiers, args.with_expiry))
    counts = {}
    for t in TIERS:
        counts[t] = ix.write_cdb_lines(
            by_tier[t], out_dir / ("malicious-ips-%s.txt" % t),
            preserve_on_empty=(t == "high" and not feeds),
        )

    if not feeds:
        print("[!] no feed could be read - check the paths above", file=sys.stderr)
    if not args.dry_run:
        save_state(args.state, state, today.isoformat())

    summary = {
        "date": today.isoformat(),
        "feeds_read": sorted(feeds),
        "feed_ips_today": {s: len(h) for s, h in sorted(feeds.items())},
        "live_by_source": {s: len(v) for s, v in sorted(per_source.items())},
        "tiers": counts,
        "thresholds": {"high": args.high, "medium": args.medium,
                       "corroboration_bonus": args.bonus, "ttl_days": TTL_DAYS},
        "new_ips": len(after - before),
        "expired_ips": len(before - after),
        "expired_observations": n_expired_obs,
        "dropped": dict(dropped),
    }
    (out_dir / "ip_tiers_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print("IP tiers " + json.dumps(summary, sort_keys=True))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--ipsum")
    p.add_argument("--threatfox")
    p.add_argument("--feodo")
    p.add_argument("--urlhaus")
    p.add_argument("--allow", default="infra_allow.txt",
                   help="infra allowlist used by the ThreatFox reader")
    p.add_argument("--exclude", default="ip_exclude.txt",
                   help="IPs/CIDRs never to publish (missing file = none)")
    p.add_argument("--state", default="state/ip_state.tsv")
    p.add_argument("--out-dir", default=".")
    p.add_argument("--date", help="run date YYYY-MM-DD (default: today)")
    p.add_argument("--min-confidence", type=int, default=75,
                   help="ThreatFox confidence floor, same as ioc_extract.py")
    p.add_argument("--high", type=int, default=HIGH)
    p.add_argument("--medium", type=int, default=MEDIUM)
    p.add_argument("--bonus", type=int, default=CORROBORATION_BONUS)
    p.add_argument("--meta-tiers", default="high,medium",
                   help="tiers whose lines carry the score/ttl/exp segment; the low "
                        "tier is ~130k lines, so metadata there costs ~5 MB a day")
    p.add_argument("--with-expiry", action="store_true",
                   help="append exp-YYYY-MM-DD to each line (rewrites lines daily)")
    p.add_argument("--dry-run", action="store_true", help="do not write the state file")
    args = p.parse_args(argv)
    if args.medium >= args.high:
        p.error("--medium must be below --high")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
