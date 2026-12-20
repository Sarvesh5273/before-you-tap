"""Full nine-request mock batch through ``validate.main(["run"])`` (D5, task 5.2).

Requirements 6.13, 7.1, 7.4, 9.1, 9.3.

MockTransport only, the socket guard installed, a fake credential loader, and
temp authorization / ledger / lock / evidence paths. The authorization file is
written programmatically to a temp path, bound to the real manifest hash; the
TTY ``authorize`` command is never used. The real manifest is read only. Nothing
under artifacts/validation is written. No Keychain, no MonidTransport.

These scripted responses prove local behavior only. They are not evidence of
live rendering, a real Indian exit, or a phishing inspection.
"""
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from decimal import Decimal

from spike import validate as V
from spike.byt_spike import evidence, outcome, states
from spike.byt_spike import manifest as M
from spike.byt_spike.ledger import BATCH_ID, init_ledger
from spike.byt_spike.location import SAMPLED_LABEL
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.transport import HttpResult
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo, png_b64

REAL_MANIFEST = M.default_manifest_path()
REAL_ARTIFACTS = os.path.dirname(REAL_MANIFEST)
PROJECT_ROOT = os.path.dirname(os.path.dirname(REAL_ARTIFACTS))
REQUIREMENTS = os.path.join(PROJECT_ROOT, "requirements.md")

NULL_COST_ID = "B1/C2-ledger/lookup-pre"

LOGIN_HTML = ("<html><head><title>Sign in</title></head><body>"
              "<form action=\"/collect\"><label for=\"p\">Password</label>"
              "<input id=\"p\" type=\"password\" name=\"pw\"></form></body></html>")
PLAIN_HTML = ("<html><head><title>Account</title></head><body>"
              "<form action=\"/next\"><label for=\"e\">Email</label>"
              "<input id=\"e\" type=\"email\" name=\"email\"></form></body></html>")
CF_CHALLENGE_HTML = ("<html><head><title>Just a moment...</title></head><body>"
                     "<div id=\"challenge\">Checking your browser</div>"
                     "<script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate\"></script>"
                     "</body></html>")

STOP_STATEMENT = outcome.STATEMENT_STOP
FIXED_CONTROL = evidence.CONTROL_STATEMENTS


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


def sha_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def listing(root):
    out = []
    for dirpath, dirs, names in os.walk(root):
        out.extend(os.path.relpath(os.path.join(dirpath, n), root) for n in dirs + names)
    return sorted(out)


def inspect_ok():
    return HttpResult(200, json={"price": {"type": "PER_CALL", "currency": "USD",
                                           "amount": Decimal("0.001")}})


def run_result(n, html, cost=Decimal("0.001")):
    body = {"runId": "01JFMOCK%018d" % n, "status": "COMPLETED",
            "providerResponse": {"httpStatus": 200},
            "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
            "cost": None if cost is None else {"value": cost, "currency": "USD"},
            "output": {"html": html, "screenshot": png_b64(8, 6)}}
    return HttpResult(200, json=body)


class FakeLoader:
    """Stands in for the Keychain loader. Returns an opaque object, never a key."""

    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return object()


class MockBatchBase(unittest.TestCase):
    def setUp(self):
        self.real_listing = listing(REAL_ARTIFACTS)
        self.req_sha = sha_of(REQUIREMENTS)
        self.dir = tempfile.mkdtemp(prefix="byt-mockbatch-")
        self.auth_path = os.path.join(self.dir, "auth.json")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.lock_path = os.path.join(self.dir, "ledger.lock")
        self.root = os.path.join(self.dir, "evidence")
        self.manifest = M.load_manifest(REAL_MANIFEST)
        self.transport = MockTransport()
        self.loader = FakeLoader()
        net_guard.reset_attempts()
        self._write_auth()
        init_ledger(self.ledger_path, BATCH_ID, self.manifest.sha256)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(sha_of(REQUIREMENTS), self.req_sha)
        self.assertEqual(listing(REAL_ARTIFACTS), self.real_listing)

    def _write_auth(self):
        # Temp path only; never the real authorization path, never via the TTY command.
        self.assertNotEqual(os.path.abspath(self.auth_path), os.path.abspath(M.default_auth_path()))
        rec = {"batchName": BATCH_ID, "manifestSha256": self.manifest.sha256,
               "capUsd": "0.02", "pricePerCallUsd": "0.001",
               "requestIds": list(M.EXPECTED_REQUEST_IDS), "authorizedBy": "Sarvesh",
               "authorizedAt": "2026-12-19T17:00:00Z",
               "typedConfirmation": {"batchName": BATCH_ID,
                                     "manifestSha256Prefix": self.manifest.sha256[:12],
                                     "capUsd": "0.02"}}
        with open(self.auth_path, "w") as f:
            json.dump(rec, f)

    def run_batch(self, scripted):
        """scripted: request_id -> (html, cost). Scripts in manifest order."""
        import io
        for i, r in enumerate(self.manifest.requests):
            html, cost = scripted[r.id]
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            self.transport.script("POST", "/v1/run", run_result(i + 1, html, cost))
        self.stdout = io.StringIO()
        deps = V.Deps(manifest_path=REAL_MANIFEST, auth_path=self.auth_path,
                      ledger_path=self.ledger_path, lock_path=self.lock_path,
                      evidence_root=self.root, transport=self.transport,
                      credential_loader=self.loader, sleep=lambda s: None,
                      stdout=self.stdout)
        rc = V.main(["run"], deps=deps)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(self.loader.calls, 1)
        # Exact call counts: one inspect and one run per request, nothing else.
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/inspect")), 9)
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/run")), 9)
        self.assertEqual(len(self.transport.calls), 18)
        self.assertEqual(self.transport.pending(), {})
        sent = [c.body["input"]["body"] for c in self.transport.calls_to("POST", "/v1/run")]
        self.assertEqual(sent, [r.body for r in self.manifest.requests])
        dirs = sorted(os.listdir(self.root))
        self.assertEqual(len(dirs), 1)
        self.assertTrue(dirs[0].startswith(evidence.MOCK_DIR_PREFIX))
        evdir = os.path.join(self.root, dirs[0])
        with open(os.path.join(evdir, evidence.REPORT_JSON), encoding="utf-8") as f:
            rep = json.load(f)
        with open(os.path.join(evdir, evidence.REPORT_MD), encoding="utf-8") as f:
            md = f.read()
        return rep, md

    def cases(self, rep):
        return {c["case"]: c for c in rep["cases"]}

    def assert_common_report(self, rep, md):
        self.assertTrue(rep["mock"])
        self.assertIn(evidence.MOCK_STAMP, rep["title"])
        self.assertTrue(md.startswith("# " + evidence.MOCK_STAMP))
        self.assertTrue(rep["decision"]["display_outcome"].startswith("MOCK: "))
        for s in FIXED_CONTROL:
            self.assertIn(s, rep["control_statements"])
            self.assertIn(s, md)
        self.assertTrue(any("epfindia.gov.in" in s and "403" in s for s in FIXED_CONTROL))
        self.assertTrue(any("not India-targeted" in s for s in FIXED_CONTROL))
        self.assertTrue(any("feed-reported candidates" in s for s in FIXED_CONTROL))
        self.assertTrue(any("safe or malicious" in s for s in FIXED_CONTROL))
        geo = [c for c in rep["decision"]["claims"] if c["claim"] == "Geo-cloaking resistance"]
        self.assertEqual(geo[0]["status"], "not demonstrated")
        self.assertIn("Geo-cloaking resistance: not demonstrated", md)
        # Sampled label on every location record and every case's location.
        self.assertEqual(len(rep["locations"]), 6)
        for loc in rep["locations"]:
            self.assertEqual(loc["label"], SAMPLED_LABEL)
            self.assertEqual(loc["level"], "sampled")
        for c in rep["cases"]:
            self.assertEqual(c["location"]["label"], SAMPLED_LABEL)
        self.assertIn(SAMPLED_LABEL, md)
        # Every request listed with role, sanitized body, quote and cost.
        self.assertEqual([r["request_id"] for r in rep["requests"]],
                         list(M.EXPECTED_REQUEST_IDS))
        by_id = {r.id: r for r in self.manifest.requests}
        for r in rep["requests"]:
            self.assertEqual(r["role"], by_id[r["request_id"]].role)
            self.assertEqual(r["body"], by_id[r["request_id"]].body)
            self.assertEqual(r["quote"]["amountUsd"], "0.001")
            self.assertEqual(r["quote"]["type"], "PER_CALL")
            self.assertIn("cost", r)
            self.assertIsNone(r["gate"])
            self.assertIn("### `%s`" % r["request_id"], md)
        self.assertNotEqual(rep["decision"]["outcome"], outcome.PASS)


class MixedBatchTests(MockBatchBase):
    """C1 captured, C2 HTTP 200 bot check, C3 partial with a US post lookup."""

    def setUp(self):
        super().setUp()
        scripted = {
            "B1/C1-telstra/lookup-pre": (ipinfo("IN"), Decimal("0.001")),
            "B1/C1-telstra/render": (LOGIN_HTML, Decimal("0.001")),
            "B1/C1-telstra/lookup-post": (ipinfo("IN", ip="203.0.113.99", city="Pune"),
                                          Decimal("0.001")),
            NULL_COST_ID: (ipinfo("IN"), None),
            "B1/C2-ledger/render": (CF_CHALLENGE_HTML, Decimal("0.001")),
            "B1/C2-ledger/lookup-post": (ipinfo("IN"), Decimal("0.001")),
            "B1/C3-facebook/lookup-pre": (ipinfo("IN"), Decimal("0.001")),
            "B1/C3-facebook/render": (PLAIN_HTML, Decimal("0.001")),
            "B1/C3-facebook/lookup-post": (ipinfo("US", city="Ashburn"), Decimal("0.001")),
        }
        self.rep, self.md = self.run_batch(scripted)

    def test_case_statuses_and_components(self):
        cs = self.cases(self.rep)
        c1, c2, c3 = cs["C1-telstra"], cs["C2-ledger"], cs["C3-facebook"]

        self.assertEqual(c1["status"], states.EVIDENCE_CAPTURED)
        self.assertTrue(c1["capture_success"])
        self.assertIsNone(c1["unavailable_reason"])
        self.assertEqual(c1["missing_components"], [])
        self.assertEqual(c1["form_extraction"], "performed")
        self.assertIn("password", {f["category"] for f in c1["fields"]})
        self.assertTrue(c1["location"]["adequate"])

        self.assertEqual(c2["status"], states.UNAVAILABLE)
        self.assertEqual(c2["unavailable_reason"], states.BOT_CHECK)
        self.assertIsNone(c2["fields"])
        self.assertEqual(c2["form_extraction"], "not performed")
        self.assertFalse(c2["capture_success"])
        c2_render = [c for c in self.rep["captures"]
                     if c["request_id"] == "B1/C2-ledger/render"][0]
        self.assertEqual(c2_render["http_status"], 200)
        self.assertTrue(c2_render["bot_check"])

        self.assertEqual(c3["status"], states.PARTIAL_EVIDENCE)
        self.assertTrue(c3["capture_success"])
        self.assertIsNone(c3["unavailable_reason"])
        self.assertIn(states.MISSING_LOCATION_POST, c3["missing_components"])
        self.assertIn(states.MISSING_LOCATION_AGREEMENT, c3["missing_components"])
        self.assertNotIn(states.MISSING_LOCATION_PRE, c3["missing_components"])
        self.assertNotIn(states.MISSING_SCREENSHOT, c3["missing_components"])
        self.assertFalse(c3["location"]["adequate"])
        post = [l for l in self.rep["locations"]
                if l["request_id"] == "B1/C3-facebook/lookup-post"][0]
        self.assertEqual(post["normalized_country"], "US")
        self.assertFalse(post["adequate"])

    def test_outcome_india_exit_unconfirmed(self):
        d = self.rep["decision"]
        self.assertEqual(d["outcome"], outcome.INDIA_EXIT_UNCONFIRMED)
        self.assertEqual(d["display_outcome"],
                         "MOCK: RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED")
        self.assertEqual(sorted(d["capture_cases"]), ["C1-telstra", "C3-facebook"])
        self.assertEqual(d["counted_cases"], [])
        self.assertIn(STOP_STATEMENT, d["statements"])
        self.assertIn("The Indian-exit differentiator is not validated.", STOP_STATEMENT)
        self.assertIn("The Forkline fallback is considered only after the Operator reviews "
                      "this evidence.", STOP_STATEMENT)
        self.assertNotIn(outcome.STATEMENT_PROGRESSION_ONLY, d["statements"])
        self.assertNotIn(outcome.STATEMENT_SAMPLED_LIMITS, d["statements"])
        self.assertIn(STOP_STATEMENT, self.md)
        self.assertIn("MOCK: RENDERED_INSPECTION_PROVEN; INDIA_EXIT_UNCONFIRMED", self.md)
        self.assert_common_report(self.rep, self.md)

    def test_null_cost_is_unknown_not_zero_or_quote(self):
        reqs = {r["request_id"]: r for r in self.rep["requests"]}
        null = reqs[NULL_COST_ID]
        self.assertEqual(null["cost"]["kind"], "unreported")
        self.assertNotIn("valueUsd", null["cost"])
        self.assertEqual(null["charge"], "unknown")
        self.assertNotIn(null["charge"], ("0", "0 USD", "0.001 USD", "0.000 USD"))
        for rid, r in reqs.items():
            if rid != NULL_COST_ID:
                self.assertEqual(r["cost"], {"kind": "reported", "valueUsd": "0.001"})
                self.assertEqual(r["charge"], "0.001 USD")
        self.assertIn("- Actual charge: unknown", self.md)
        # The ledger still counts the unknown entry at its quote, never at zero.
        with open(self.ledger_path, encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()][1:]
        settled = [e for e in events if e.get("event") in ("SETTLED", "FAILED")]
        self.assertEqual(len(settled), 9)
        self.assertEqual(sum(1 for e in events if e.get("event") == "RESERVED"), 9)


class AllCapturedBatchTests(MockBatchBase):
    """All three captures succeed with all six lookups IN: PASS_LIMITED, never PASS."""

    def test_pass_limited_never_pass(self):
        scripted = {}
        for r in self.manifest.requests:
            html = LOGIN_HTML if r.role == "render" else ipinfo("IN")
            scripted[r.id] = (html, Decimal("0.001"))
        rep, md = self.run_batch(scripted)
        cs = self.cases(rep)
        for name in ("C1-telstra", "C2-ledger", "C3-facebook"):
            self.assertEqual(cs[name]["status"], states.EVIDENCE_CAPTURED)
            self.assertTrue(cs[name]["capture_success"])
            self.assertEqual(cs[name]["missing_components"], [])
        d = rep["decision"]
        self.assertEqual(d["outcome"], outcome.PASS_LIMITED)
        self.assertEqual(d["display_outcome"], "MOCK: PASS_LIMITED")
        self.assertNotEqual(d["outcome"], outcome.PASS)
        self.assertEqual(sorted(d["counted_cases"]),
                         ["C1-telstra", "C2-ledger", "C3-facebook"])
        self.assertIn(outcome.STATEMENT_PROGRESSION_ONLY, d["statements"])
        self.assertIn(outcome.STATEMENT_SAMPLED_LIMITS, d["statements"])
        self.assertNotIn(STOP_STATEMENT, d["statements"])
        self.assertIn(outcome.STATEMENT_PROGRESSION_ONLY, md)
        self.assertIn(outcome.STATEMENT_SAMPLED_LIMITS, md)
        self.assertIn("MOCK: PASS_LIMITED", md)
        self.assert_common_report(rep, md)


if __name__ == "__main__":
    unittest.main()
