"""Tests for the Validation_Report content written by evidence.py (task 4.3).

Requirements 6.12, 8.1-8.6, 9.1-9.4, 9.7, 9.8, 9.11, 10.5. Synthetic records
from ``report_scenario``; temporary directories only; socket guard on. These
prove local report wording and redaction only, never live behavior.
"""
import json
import os
import re
import shutil
import tempfile
import unittest

from spike.byt_spike import evidence as E
from spike.byt_spike import outcome as O
from spike.tests import net_guard
from spike.tests import report_scenario as RS
from spike.tests.test_evidence import _block

FORBIDDEN_RE = re.compile(r"\b(safe|clean|verified)\b", re.I)
# Fixed statements whose wording is allowed: both deny a judgment, neither
# describes a target page as safe, clean or verified.
ALLOWED_PHRASES = ("safe or malicious", "not independently verified malicious sites")


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    net_guard.uninstall()


class ReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="byt-report-")
        cls.runs, cls.cases, _ = RS.build()
        cls.decision = RS.decision(cls.cases)
        cls.res = E.write_evidence(cls.root, cls.runs, cls.cases, cls.decision, mock=True,
                                   sanitizer=RS.make_sanitizer(), now=RS.NOW,
                                   manifest_sha256=RS.MANIFEST_SHA)
        with open(cls.res.report_md, encoding="utf-8") as f:
            cls.md = f.read()
        with open(cls.res.report_json, encoding="utf-8") as f:
            cls.js = json.load(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root)

    def test_mock_stamp_and_prefix(self):
        first = self.md.splitlines()[0]
        self.assertTrue(first.startswith("# MOCK RUN \u2014 NOT EVIDENCE OF LIVE BEHAVIOR"))
        self.assertEqual(self.js["title"], first[2:])
        self.assertTrue(self.js["mock"])
        self.assertEqual(self.js["decision"]["display_outcome"], "MOCK: FAIL")
        self.assertIn("`MOCK: FAIL`", self.md)
        self.assertIn(E.LIMITATION_MOCK, self.md)

    def test_case_statuses(self):
        status = {c["case"]: c for c in self.js["cases"]}
        self.assertEqual(status["C1-telstra"]["status"], "evidence_captured")
        self.assertEqual(status["C2-ledger"]["unavailable_reason"], "bot_check")
        self.assertEqual(status["C3-facebook"]["unavailable_reason"], "cap_exceeded")
        c3 = _block(self.md, "C3-facebook")
        self.assertIn("- Form extraction: not performed", c3)
        self.assertIn("Unavailable_Reason: `cap_exceeded`", c3)
        self.assertIsNone(status["C3-facebook"]["fields"])
        c1 = _block(self.md, "C1-telstra")
        self.assertIn("`password`", c1)
        self.assertIn("`otp`", c1)
        self.assertIn("https://collect.invalid/post", c1)
        self.assertIn(E.FIELDS_SCOPE_NOTE, self.md)

    def test_every_request_listed(self):
        ids = [r["request_id"] for r in self.js["requests"]]
        self.assertEqual(len(ids), 9)
        for rid in ids:
            block = _block(self.md, rid)
            self.assertIn("`mrscraper` `/scrape/screenshot`", block)
            self.assertIn("- Body (sanitized):", block)
            self.assertIn("- Current_Quote: 0.001 USD PER_CALL", block)
            self.assertIn("- Duration:", block)
            self.assertIn("- Response types:", block)
            self.assertIn("- Monid runId:", block)
        self.assertIn("- Actual charge: 0.001 USD", _block(self.md, "B1/C1-telstra/render"))
        self.assertIn("- Actual charge: not sent", _block(self.md, "B1/C3-facebook/render"))

    def test_unknown_cost_never_zero_or_quote(self):
        block = _block(self.md, RS.UNREPORTED_ID)
        self.assertIn("- Actual charge: unknown\n", block)
        self.assertNotIn("Actual charge: 0", block)
        req = [r for r in self.js["requests"] if r["request_id"] == RS.UNREPORTED_ID][0]
        self.assertEqual(req["charge"], "unknown")
        self.assertEqual(req["cost"]["kind"], "unreported")
        self.assertNotIn("valueUsd", req["cost"])

    def test_fixed_statements(self):
        for s in E.CONTROL_STATEMENTS:
            self.assertIn(s, self.md)
        self.assertIn("epfindia.gov.in", self.md)
        self.assertIn("HTTP 403 from a US exit on December 19, 2026, as observed by the "
                      "Operator", self.md)
        self.assertIn("not India-targeted and validate capture mechanics only", self.md)
        self.assertIn("feed-reported candidates", self.md)
        self.assertIn(O.STATEMENT_STOP, self.md)
        for s in (E.LIMITATION_ONE_SHOT, E.LIMITATION_KEYS, E.LIMITATION_OUTPUT_ONLY):
            self.assertIn(s, self.md)

    def test_geo_cloaking_not_demonstrated(self):
        self.assertIn("Geo-cloaking resistance: not demonstrated", self.md)
        claims = {c["claim"]: c for c in self.js["decision"]["claims"]}
        self.assertEqual(claims["Geo-cloaking resistance"]["status"], "not demonstrated")
        self.assertIn("Indian-targeted anti-cloaking: not claimed", self.md)

    def test_location_label_and_level(self):
        c1 = _block(self.md, "C1-telstra")
        self.assertIn("sampled exit\u2014not same-session confirmation", c1)
        self.assertIn("Location evidence level: `sampled`", c1)
        self.assertNotIn("same_session", self.md)

    def test_page_text_escaped(self):
        self.assertNotIn("<script>", self.md)
        self.assertNotIn("<img", self.md)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.md)
        self.assertIn("&lt;img", self.md)

    def test_no_page_judgment_wording(self):
        for text in (self.md, json.dumps(self.js, ensure_ascii=False)):
            for phrase in ALLOWED_PHRASES:
                text = text.replace(phrase, "")
            self.assertIsNone(FORBIDDEN_RE.search(text), FORBIDDEN_RE.search(text))

    def test_seeded_secret_absent_from_every_file(self):
        files = list(RS.all_files(self.res.path))
        self.assertGreater(len(files), 20)
        for path in files:
            with open(path, "rb") as f:
                data = f.read()
            for needle in (RS.SECRET, RS.MONID_TOKEN, "monid_live_", RS.BEARER_VALUE):
                self.assertNotIn(needle.encode("utf-8"), data, "%s in %s" % (needle, path))
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
