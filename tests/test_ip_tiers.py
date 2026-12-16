"""Tests for ip_tiers.py: per-source split, scoring, tiers, TTL expiry, state.

The failure modes locked down here:
  * a single-list IPsum IP (level 1) reaching the Wazuh (high) tier;
  * a feed outage dropping its IPs on day one instead of letting them age out;
  * a steady feed rewriting the whole state file every day (repo growth);
  * the metadata segment breaking the provenance parsers (Python and lookup.js).
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ioc_extract  # noqa: E402
import ip_tiers  # noqa: E402


def lines(path):
    return [l for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


class TierMath(unittest.TestCase):
    def test_tier_boundaries(self):
        self.assertEqual(ip_tiers.tier_of(80), "high")
        self.assertEqual(ip_tiers.tier_of(79), "medium")
        self.assertEqual(ip_tiers.tier_of(50), "medium")
        self.assertEqual(ip_tiers.tier_of(49), "low")

    def test_ipsum_level_one_is_low(self):
        self.assertEqual(ip_tiers.tier_of(ip_tiers.ipsum_conf(1)), "low")

    def test_ipsum_levels_map_monotonically(self):
        confs = [ip_tiers.ipsum_conf(l) for l in range(1, 13)]
        self.assertEqual(confs, sorted(confs))
        self.assertEqual(ip_tiers.ipsum_conf(12), ip_tiers.IPSUM_CONF_MAX)

    def test_non_public_addresses_dropped(self):
        for ip in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1",
                   "169.254.1.1", "224.0.0.1", "192.0.2.1", "0.0.0.0"):
            self.assertFalse(ip_tiers.is_public_ipv4(ip), ip)
        self.assertTrue(ip_tiers.is_public_ipv4("8.8.8.8"))


class Scoring(unittest.TestCase):
    def setUp(self):
        self.today = date(2026, 12, 16)

    def obs(self, state, src, hits, day=None):
        ip_tiers.observe(state, src, hits, day or self.today)

    def test_corroboration_bonus_and_cap(self):
        s = {}
        self.obs(s, "threatfox", {"1.1.1.1": 100, "2.2.2.2": 75})
        self.obs(s, "ipsum", {"1.1.1.1": 20, "2.2.2.2": 20})
        live, _ = ip_tiers.score_ips(s, self.today)
        self.assertEqual(live["1.1.1.1"]["score"], 100)       # capped
        self.assertEqual(live["2.2.2.2"]["score"], 85)        # 75 + 10
        self.assertEqual(live["2.2.2.2"]["tier"], "high")

    def test_single_source_gets_no_bonus(self):
        s = {}
        self.obs(s, "threatfox", {"2.2.2.2": 75})
        live, _ = ip_tiers.score_ips(s, self.today)
        self.assertEqual(live["2.2.2.2"]["score"], 75)
        self.assertEqual(live["2.2.2.2"]["tier"], "medium")

    def test_each_observation_expires_on_its_own_ttl(self):
        s = {}
        self.obs(s, "feodo", {"3.3.3.3": 90})   # high  -> 30 days
        self.obs(s, "ipsum", {"3.3.3.3": 20})   # low   -> 7 days
        live, _ = ip_tiers.score_ips(s, date(2026, 12, 23))  # day 7: both live
        self.assertEqual(live["3.3.3.3"]["score"], 100)
        live, _ = ip_tiers.score_ips(s, date(2026, 12, 24))  # day 8: ipsum gone
        self.assertEqual(live["3.3.3.3"]["sources"], {"feodo": 90})
        self.assertEqual(live["3.3.3.3"]["score"], 90)
        live, n = ip_tiers.score_ips(s, date(2027, 1, 16))   # day 31: all gone
        self.assertNotIn("3.3.3.3", live)
        self.assertEqual(s, {})

    def test_resighting_refreshes_ttl_and_follows_confidence(self):
        s = {}
        self.obs(s, "threatfox", {"4.4.4.4": 100})
        self.obs(s, "threatfox", {"4.4.4.4": 75}, date(2026, 12, 20))
        o = s[("4.4.4.4", "threatfox")]
        self.assertEqual((o["conf"], o["first"], o["last"]), (75, "2026-12-16", "2026-12-20"))

    def test_tier_line_parses_back(self):
        rec = {"score": 85, "tier": "high", "exp": date(2027, 1, 15),
               "sources": {"ipsum": 20, "threatfox": 75}}
        line = ip_tiers.tier_line("5.5.5.5", rec)
        self.assertEqual(line, "5.5.5.5:threatfox:75|ipsum:20|score-85,tier-high,ttl-30")
        self.assertTrue(ip_tiers.tier_line("5.5.5.5", rec, with_expiry=True)
                        .endswith(",ttl-30,exp-2027-01-15"))
        value, tag = ioc_extract.parse_tagged(line)
        self.assertEqual(value, "5.5.5.5")
        self.assertTrue(tag.startswith("threatfox:75|"))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ipsum = self.tmp / "top_malicious.txt"
        self.ipsum.write_text(
            "# IPsum\n# IP\tnumber of (black)lists\n"
            "9.9.9.1\t8\n"      # 90 -> high
            "9.9.9.2\t6\n"      # 80 -> high
            "9.9.9.3\t4\n"      # 60 -> medium
            "9.9.9.4\t1\n"      # 20 -> low
            "10.0.0.5\t9\n",    # private -> dropped
            encoding="utf-8")
        self.feodo = self.tmp / "feodo_tracker.txt"
        self.feodo.write_text("# Feodo\n9.9.9.4\n", encoding="utf-8")  # 90 + bonus
        self.state = self.tmp / "state" / "ip_state.tsv"
        self.out = self.tmp / "out"
        self.out.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_tiers(self, day, *extra):
        argv = ["--state", str(self.state), "--out-dir", str(self.out),
                "--date", day, "--allow", str(self.tmp / "none"),
                "--exclude", str(self.tmp / "none"), *extra]
        self.assertEqual(ip_tiers.main(argv), 0)
        return json.loads((self.out / "ip_tiers_summary.json").read_text())

    def keys(self, tier):
        return sorted(l.split(":", 1)[0] for l in lines(self.out / ("malicious-ips-%s.txt" % tier)))

    def test_tiers_and_sources(self):
        summary = self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum), "--feodo", str(self.feodo))
        self.assertEqual(self.keys("high"), ["9.9.9.1", "9.9.9.2", "9.9.9.4"])
        self.assertEqual(self.keys("medium"), ["9.9.9.3"])
        self.assertEqual(self.keys("low"), [])
        self.assertEqual(summary["dropped"], {"non_public": 1})
        self.assertEqual(lines(self.out / "ip-sources" / "feodo.txt"), ["9.9.9.4:feodo:90"])
        self.assertIn("9.9.9.4:ipsum:20", lines(self.out / "ip-sources" / "ipsum.txt"))

    def test_steady_feed_leaves_tier_files_unchanged(self):
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum), "--feodo", str(self.feodo))
        day1 = {t: lines(self.out / ("malicious-ips-%s.txt" % t)) for t in ("high", "medium")}
        self.run_tiers("2026-12-17", "--ipsum", str(self.ipsum), "--feodo", str(self.feodo))
        day2 = {t: lines(self.out / ("malicious-ips-%s.txt" % t)) for t in ("high", "medium")}
        self.assertEqual(day1, day2)

    def test_low_tier_has_no_metadata_by_default(self):
        self.ipsum.write_text("9.9.9.4\t1\n", encoding="utf-8")
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum))
        self.assertEqual(lines(self.out / "malicious-ips-low.txt"), ["9.9.9.4:ipsum:20"])

    def test_steady_feed_leaves_state_bytes_unchanged_except_header(self):
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum))
        day1 = lines(self.state)
        self.run_tiers("2026-12-17", "--ipsum", str(self.ipsum))
        day2 = lines(self.state)
        self.assertEqual(day1[1:], day2[1:])
        self.assertNotEqual(day1[0], day2[0])

    def test_feed_outage_keeps_ips_until_ttl(self):
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum), "--feodo", str(self.feodo))
        # Feodo file missing for the next runs: 9.9.9.4 stays high for 30 days.
        self.run_tiers("2026-12-20", "--ipsum", str(self.ipsum))
        self.assertIn("9.9.9.4", self.keys("high"))
        self.run_tiers("2027-01-16", "--ipsum", str(self.ipsum))
        self.assertNotIn("9.9.9.4", self.keys("high"))
        self.assertIn("9.9.9.4", self.keys("low"))  # still in IPsum, level 1

    def test_empty_high_tier_keeps_previous_file(self):
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum))
        before = lines(self.out / "malicious-ips-high.txt")
        self.assertTrue(before)
        # Every observation expired, nothing new: high must NOT be truncated.
        self.run_tiers("2027-03-01")
        self.assertEqual(lines(self.out / "malicious-ips-high.txt"), before)

    def test_exclude_purges_carried_over_history(self):
        self.run_tiers("2026-12-16", "--ipsum", str(self.ipsum))
        excl = self.tmp / "ip_exclude.txt"
        excl.write_text("9.9.9.0/30  # lab test range\n", encoding="utf-8")
        # Feeds still list them, and history carries them, yet both must go.
        self.run_tiers("2026-12-17", "--ipsum", str(self.ipsum), "--exclude", str(excl))
        self.assertEqual(self.keys("high"), [])
        self.assertEqual(self.keys("medium"), [])
        self.assertNotIn("9.9.9.1", lines(self.state)[2:] and [l.split("\t")[0] for l in lines(self.state)[2:]])


@unittest.skipUnless(shutil.which("node"), "node not installed - lookup.js check skipped")
class LookupJsCompat(unittest.TestCase):
    """lookup.js must still name the strongest feed, not the metadata segment."""

    def test_parse_line_and_tag(self):
        line = "1.2.3.4:threatfox:100|ipsum:80|score-100,tier-high,ttl-30,exp-2027-01-15"
        script = (
            "require(process.argv[1]);"
            "var L=globalThis.IOCLookup;"
            "var r=L.parseLine(process.argv[2]);"
            "console.log(JSON.stringify([r.value, L.parseTag(r.tag)]));"
        )
        out = subprocess.run(
            ["node", "-e", script, str(ROOT / "lookup.js"), line],
            capture_output=True, text=True, timeout=60, check=True,
        ).stdout
        value, tag = json.loads(out)
        self.assertEqual(value, "1.2.3.4")
        self.assertEqual(tag, {"source": "threatfox", "confidence": "100"})


if __name__ == "__main__":
    unittest.main()
