"""Tests for evidence.py: Evidence_Directory layout, quarantine, rebuild (task 4.3).

Requirements 1.11, 9.5, 9.6, 9.9, 9.10, 9.12. Synthetic records from
``report_scenario``; writes only to temporary directories; socket guard on.
These prove local file-writing behavior only, never live behavior.
"""
import json
import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime, timezone

from spike.byt_spike import evidence as E
from spike.byt_spike.ledger import Ledger, Quote, Reported, init_ledger
from spike.byt_spike.monid_adapter import identity_for
from spike.tests import net_guard
from spike.tests import report_scenario as RS

ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    net_guard.uninstall()


class EvidenceDirTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="byt-evidence-")
        self.runs, self.cases, self.manifest = RS.build()
        self.res = E.write_evidence(self.root, self.runs, self.cases,
                                    RS.decision(self.cases), mock=True,
                                    sanitizer=RS.make_sanitizer(), now=RS.NOW,
                                    manifest_sha256=RS.MANIFEST_SHA)

    def tearDown(self):
        shutil.rmtree(self.root)
        self.assertEqual(net_guard.attempts, [])

    def test_layout(self):
        self.assertEqual(os.path.basename(self.res.path), "mock-20261219T163000Z")
        self.assertEqual(os.path.dirname(self.res.path), self.root)
        for sub in ("runs", "captures", "locations", "fields", "quarantine"):
            self.assertTrue(os.path.isdir(os.path.join(self.res.path, sub)), sub)
        self.assertTrue(os.path.isfile(os.path.join(self.res.path, "report.md")))
        self.assertTrue(os.path.isfile(os.path.join(self.res.path, "report.json")))
        runs = sorted(os.listdir(os.path.join(self.res.path, "runs")))
        self.assertEqual(len(runs), 9)
        self.assertIn("B1__C1-telstra__lookup-pre.json", runs)
        self.assertEqual(sorted(os.listdir(os.path.join(self.res.path, "fields"))),
                         ["C1-telstra.json", "C2-ledger.json", "C3-facebook.json"])
        self.assertEqual(len(os.listdir(os.path.join(self.res.path, "locations"))), 6)
        # C3 render was never sent, so only two capture files exist.
        self.assertEqual(sorted(os.listdir(os.path.join(self.res.path, "captures"))),
                         ["B1__C1-telstra__render.json", "B1__C2-ledger__render.json"])

    def test_json_sorted_keys(self):
        for path in RS.all_files(self.res.path):
            if path.endswith(".json") and "/quarantine/" not in path:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                obj = json.loads(text)
                self.assertEqual(text, json.dumps(obj, sort_keys=True, indent=2,
                                                  ensure_ascii=False) + "\n", path)

    def test_raw_bytes_only_in_quarantine(self):
        q = os.path.join(self.res.path, "quarantine") + os.sep
        raw_seen = {"html": False, "png": False}
        for path in RS.all_files(self.res.path):
            with open(path, "rb") as f:
                data = f.read()
            inside = path.startswith(q)
            if not inside:
                self.assertNotIn(b"\x89PNG", data, path)
                self.assertNotIn(b"<form", data, path)
            else:
                raw_seen["html"] |= b"<form" in data
                raw_seen["png"] |= data.startswith(b"\x89PNG")
        self.assertEqual(raw_seen, {"html": True, "png": True})

    def test_screenshot_withheld_by_hash(self):
        with open(os.path.join(self.res.path, "captures", "B1__C1-telstra__render.json")) as f:
            cap = json.load(f)
        shot = cap["screenshot"]
        self.assertFalse(shot["shareable"])
        self.assertEqual(shot["withheld"], E.WITHHELD_REASON)
        self.assertEqual(len(shot["sha256"]), 64)
        self.assertTrue(shot["stored_at"].startswith("quarantine/"))
        with open(self.res.report_md, encoding="utf-8") as f:
            md = f.read()
        self.assertIn(shot["sha256"], md)
        self.assertIn("withheld pending operator review", md)

    def test_location_payload_preserved_with_timestamp(self):
        path = os.path.join(self.res.path, "locations", "B1__C1-telstra__lookup-pre.json")
        with open(path) as f:
            loc = json.load(f)
        self.assertEqual(loc["label"], "sampled exit\u2014not same-session confirmation")
        self.assertEqual(loc["level"], "sampled")
        self.assertEqual(loc["normalized_country"], "IN")
        self.assertEqual(loc["observed"]["ip"], "203.0.x.x")
        for key in ("observed_at", "request_sent_at", "response_received_at"):
            self.assertRegex(loc[key], ISO_RE)
        raw_path = os.path.join(self.res.path, loc["payload"]["stored_at"])
        self.assertTrue(raw_path.startswith(os.path.join(self.res.path, "quarantine")))
        with open(raw_path, encoding="utf-8") as f:
            raw = json.load(f)
        self.assertEqual(raw["country"], "IN")
        self.assertEqual(raw["ip"], "203.0.113.45")        # raw kept, quarantine only
        self.assertEqual(raw["note"], "<redacted>")          # seeded secret scrubbed
        self.assertTrue(loc["payload"]["scrubbed_before_quarantine"])
        with open(self.res.report_md, encoding="utf-8") as f:
            md = f.read()
        self.assertIn("locations/B1__C1-telstra__lookup-pre.json", md)

    def test_timestamps_iso_utc(self):
        m = self.res.model
        self.assertRegex(m["generated_at"], ISO_RE)
        for r in m["requests"]:
            for k in ("request_sent_at", "response_received_at"):
                if r[k] is not None:
                    self.assertRegex(r[k], ISO_RE)
            if r["quote"]:
                self.assertRegex(r["quote"]["readAt"], ISO_RE)

    def test_existing_dir_not_reused(self):
        with self.assertRaises(FileExistsError):
            E.write_evidence(self.root, self.runs, self.cases, RS.decision(self.cases),
                             mock=True, sanitizer=RS.make_sanitizer(), now=RS.NOW)


class LiveNamingTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="byt-evidence-")

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_live_dir_and_title(self):
        runs, cases, _ = RS.build()
        res = E.write_evidence(self.root, runs, cases, RS.decision(cases, mock=False),
                               mock=False, sanitizer=RS.make_sanitizer(), now=RS.NOW)
        self.assertEqual(os.path.basename(res.path), "20261219T163000Z")
        with open(res.report_md, encoding="utf-8") as f:
            md = f.read()
        self.assertNotIn("MOCK", md)
        self.assertTrue(md.startswith("# Validation Report BYT-SPIKE-00-B1\n"))

    def test_mock_flag_mismatch_writes_nothing(self):
        runs, cases, _ = RS.build()
        with self.assertRaises(ValueError):
            E.write_evidence(self.root, runs, cases, RS.decision(cases, mock=True),
                             mock=False, sanitizer=RS.make_sanitizer(), now=RS.NOW)
        self.assertEqual(os.listdir(self.root), [])


class RebuildTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="byt-evidence-")

    def tearDown(self):
        shutil.rmtree(self.root)

    def test_rebuild_uses_ledger_cost(self):
        runs, cases, manifest = RS.build()
        san = RS.make_sanitizer()
        res = E.write_evidence(self.root, runs, cases, RS.decision(cases), mock=True,
                               sanitizer=san, now=RS.NOW)
        stored = E.load_stored_evidence(res.path)
        ident = identity_for(manifest.request(RS.UNREPORTED_ID))

        ledger_path = os.path.join(self.root, "ledger.jsonl")
        init_ledger(ledger_path, "BYT-SPIKE-00-B1", RS.MANIFEST_SHA)
        with Ledger.open_locked(ledger_path, ledger_path + ".lock", "BYT-SPIKE-00-B1",
                                RS.MANIFEST_SHA) as led:
            led.reserve(ident, RS.UNREPORTED_ID, Quote(amount_usd="0.001"))
            led.mark_sent(ident, None)
            # Before reconcile the ledger also has no reported cost.
            model, md = E.build_report_from({ident: led.entry(ident)}, stored, sanitizer=san)
            block = _block(md, RS.UNREPORTED_ID)
            self.assertIn("- Actual charge: unknown", block)
            # After a reconcile metadata read reports the cost.
            led.settle(ident, Reported("0.001"), 200, None)
            md_path, _ = E.rebuild_report(res.path, {ident: led.entry(ident)}, sanitizer=san,
                                          now=datetime(2026, 12, 19, 17, 0, tzinfo=timezone.utc))
        with open(md_path, encoding="utf-8") as f:
            md = f.read()
        self.assertIn("- Actual charge: 0.001 USD", _block(md, RS.UNREPORTED_ID))
        self.assertIn("2026-12-19T17:00:00Z", md)
        self.assertTrue(md.startswith("# " + E.MOCK_STAMP))
        for s in E.CONTROL_STATEMENTS:
            self.assertIn(s, md)
        self.assertEqual(net_guard.attempts, [])


def _block(md, request_id):
    start = md.index("### `%s`" % request_id)
    end = md.find("\n### ", start + 1)
    return md[start:end if end != -1 else None]


if __name__ == "__main__":
    unittest.main()
