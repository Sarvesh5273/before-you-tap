"""End-to-end CLI tests for spike/validate.py (D4, task 4.4). Requirements 10.1-10.4.

MockTransport only, temp authorization / ledger / evidence paths, a fake
credential loader, and the socket guard installed. The real manifest is read
(read-only); the real authorization file, ledger and evidence root are never
touched. Mock results prove local behavior only.
"""
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from decimal import Decimal

from spike import validate as V
from spike.byt_spike import evidence
from spike.byt_spike import manifest as M
from spike.byt_spike.credentials import CredentialUnavailable
from spike.byt_spike.ledger import (BATCH_ID, Ledger, Quote, Reported, Unreported,
                                    init_ledger)
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.transport import HttpResult
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo, png_b64

REAL_MANIFEST = M.default_manifest_path()
REAL_ARTIFACTS = os.path.dirname(REAL_MANIFEST)
RUN_ID = "01JFAKE0000000000000000000"
LOGIN_HTML = ("<html><body><form action=\"/collect\"><label for=\"p\">Password</label>"
              "<input id=\"p\" type=\"password\" name=\"pw\"></form></body></html>")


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


def run_ok(html, n):
    return HttpResult(200, json={
        "runId": "01JFAKE%019d" % n, "status": "COMPLETED",
        "providerResponse": {"httpStatus": 200},
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "cost": {"value": Decimal("0.001"), "currency": "USD"},
        "output": {"html": html, "screenshot": png_b64()}})


class FakeLoader:
    def __init__(self, fail=False):
        self.calls = 0
        self.fail = fail

    def __call__(self):
        self.calls += 1
        if self.fail:
            raise CredentialUnavailable("keychain lookup failed (exit status 44)")
        return object()


class CliBase(unittest.TestCase):
    def setUp(self):
        self.real_listing = listing(REAL_ARTIFACTS)
        self.dir = tempfile.mkdtemp(prefix="byt-cli-")
        self.auth_path = os.path.join(self.dir, "auth.json")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.lock_path = os.path.join(self.dir, "ledger.lock")
        self.root = os.path.join(self.dir, "evidence")
        self.manifest = M.load_manifest(REAL_MANIFEST)
        self.transport = MockTransport()
        self.loader = FakeLoader()
        self.stdout = io.StringIO()
        net_guard.reset_attempts()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(listing(REAL_ARTIFACTS), self.real_listing)

    def deps(self, **kw):
        base = dict(manifest_path=REAL_MANIFEST, auth_path=self.auth_path,
                    ledger_path=self.ledger_path, lock_path=self.lock_path,
                    evidence_root=self.root, transport=self.transport,
                    credential_loader=self.loader, sleep=lambda s: None,
                    stdout=self.stdout)
        base.update(kw)
        return V.Deps(**base)

    def main(self, *argv, **kw):
        return V.main(list(argv), deps=self.deps(**kw))

    def write_auth(self):
        rec = {"batchName": BATCH_ID, "manifestSha256": self.manifest.sha256,
               "capUsd": "0.02", "pricePerCallUsd": "0.001",
               "requestIds": list(M.EXPECTED_REQUEST_IDS), "authorizedBy": "Sarvesh",
               "authorizedAt": "2026-12-19T17:00:00Z",
               "typedConfirmation": {"batchName": BATCH_ID,
                                     "manifestSha256Prefix": self.manifest.sha256[:12],
                                     "capUsd": "0.02"}}
        with open(self.auth_path, "w") as f:
            json.dump(rec, f)

    def make_ledger(self):
        init_ledger(self.ledger_path, BATCH_ID, self.manifest.sha256)

    def ledger_bytes(self):
        with open(self.ledger_path, "rb") as f:
            return f.read()

    def report(self):
        dirs = sorted(os.listdir(self.root))
        self.assertEqual(len(dirs), 1)
        with open(os.path.join(self.root, dirs[0], "report.json")) as f:
            return dirs[0], json.load(f)

    def script_full_batch(self):
        for i, r in enumerate(self.manifest.requests):
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            html = LOGIN_HTML if r.role == "render" else ipinfo("IN")
            self.transport.script("POST", "/v1/run", run_ok(html, i + 1))


class DryRunTests(CliBase):
    def test_dry_run_lists_nine_ids_no_network_no_files(self):
        before = listing(self.dir)
        self.assertEqual(self.main("dry-run"), 0)
        text = self.stdout.getvalue()
        ids = re.findall(r"^\s+\d+\. (B1/\S+)$", text, re.M)
        self.assertEqual(tuple(ids), M.EXPECTED_REQUEST_IDS)
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(listing(self.dir), before)
        for needle in (self.manifest.sha256, "$0.001", "$0.009", "$0.02",
                       M.STATUS_PENDING):
            self.assertIn(needle, text)


class RunGateTests(CliBase):
    def test_missing_authorization_all_not_authorized(self):
        self.make_ledger()
        ledger_before = self.ledger_bytes()
        self.assertEqual(self.main("run"), V.EXIT_REFUSED)
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(self.ledger_bytes(), ledger_before)
        name, rep = self.report()
        self.assertTrue(name.startswith("mock-"))
        self.assertEqual([r["gate"] for r in rep["requests"]], ["not_authorized"] * 9)
        self.assertEqual({c["unavailable_reason"] for c in rep["cases"]}, {"not_authorized"})
        self.assertEqual({r["charge"] for r in rep["requests"]}, {"not sent"})

    def test_held_lock_all_ledger_unavailable(self):
        self.write_auth()
        self.make_ledger()
        holder = Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                    self.manifest.sha256)
        try:
            ledger_before = self.ledger_bytes()
            self.assertEqual(self.main("run"), V.EXIT_REFUSED)
        finally:
            holder.close()
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(self.ledger_bytes(), ledger_before)
        _, rep = self.report()
        self.assertEqual([r["gate"] for r in rep["requests"]], ["ledger_unavailable"] * 9)

    def test_missing_ledger_all_ledger_unavailable(self):
        self.write_auth()
        self.assertEqual(self.main("run"), V.EXIT_REFUSED)
        self.assertEqual(self.transport.calls, [])
        self.assertFalse(os.path.exists(self.ledger_path))
        _, rep = self.report()
        self.assertEqual({r["gate"] for r in rep["requests"]}, {"ledger_unavailable"})

    def test_credential_failure_aborts_before_network(self):
        self.write_auth()
        self.make_ledger()
        ledger_before = self.ledger_bytes()
        loader = FakeLoader(fail=True)
        self.assertEqual(self.main("run", credential_loader=loader), V.EXIT_REFUSED)
        self.assertEqual(loader.calls, 1)
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(self.ledger_bytes(), ledger_before)
        self.assertFalse(os.path.exists(self.root))  # nothing marked captured
        # The lock was released.
        Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                           self.manifest.sha256).close()


class RunBatchTests(CliBase):
    def test_full_mock_batch_and_report_rebuild(self):
        self.write_auth()
        self.make_ledger()
        self.script_full_batch()
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.loader.calls, 1)
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/run")), 9)
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/inspect")), 9)
        self.assertEqual(self.transport.pending(), {})
        sent = [c.body["input"]["body"] for c in self.transport.calls_to("POST", "/v1/run")]
        self.assertEqual(sent, [r.body for r in self.manifest.requests])
        name, rep = self.report()
        self.assertTrue(name.startswith("mock-"))
        self.assertIn(evidence.MOCK_STAMP, rep["title"])
        self.assertTrue(rep["decision"]["display_outcome"].startswith("MOCK: "))
        self.assertEqual(rep["decision"]["outcome"], "PASS_LIMITED")
        self.assertEqual({c["status"] for c in rep["cases"]}, {"evidence_captured"})

        # A second run refuses every request as a duplicate and sends nothing new.
        second = MockTransport()
        self.assertEqual(self.main("run", transport=second,
                                   now=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc)),
                         0)
        self.assertEqual(second.calls, [])
        latest = sorted(os.listdir(self.root))[-1]
        with open(os.path.join(self.root, latest, "report.json")) as f:
            dup = json.load(f)
        self.assertEqual({r["gate"] for r in dup["requests"]}, {"duplicate_request"})
        self.assertEqual({c["prior_result"]["status"] for c in dup["cases"]},
                         {"evidence_captured"})

        # Report rebuild: no network, no credential, no transport calls.
        third = MockTransport()
        loader = FakeLoader()
        evdir = os.path.join(self.root, name)
        self.assertEqual(self.main("report", "--evidence-dir", evdir, transport=third,
                                   credential_loader=loader), 0)
        self.assertEqual(third.calls, [])
        self.assertEqual(loader.calls, 0)
        with open(os.path.join(evdir, "report.json")) as f:
            rebuilt = json.load(f)
        self.assertIn("rebuilt_at", rebuilt)
        self.assertIn(evidence.MOCK_STAMP, rebuilt["title"])


class ReconcileTests(CliBase):
    def test_reconcile_reads_metadata_only(self):
        self.make_ledger()
        reqs = self.manifest.requests
        from spike.byt_spike.monid_adapter import identity_for
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            q = Quote(amount_usd="0.001", read_at="2026-12-19T00:00:00Z")
            pending = identity_for(reqs[0])
            led.reserve(pending, reqs[0].id, q)
            led.mark_sent(pending, RUN_ID)
            led.settle(pending, Unreported("cost not reported by Monid"), 200, None)
            done = identity_for(reqs[1])
            led.reserve(done, reqs[1].id, q)
            led.mark_sent(done, "01JFAKE0000000000000000001")
            led.settle(done, Reported("0.001"), 200, None)
        reserved_before = self.ledger_bytes().count(b'"RESERVED"')
        self.transport.script("GET", "/v1/runs/" + RUN_ID, HttpResult(200, json={
            "runId": RUN_ID, "status": "COMPLETED", "providerResponse": {"httpStatus": 200},
            "cost": {"value": Decimal("0.001"), "currency": "USD"}}))
        self.assertEqual(self.main("reconcile"), 0)
        self.assertEqual([(c.method, c.path) for c in self.transport.calls],
                         [("GET", "/v1/runs/" + RUN_ID)])
        self.assertEqual(self.ledger_bytes().count(b'"RESERVED"'), reserved_before)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            self.assertEqual(led.entry(pending).cost, Reported(Decimal("0.001")))
            self.assertEqual(led.committed_spend(), Decimal("0.002"))


class InitLedgerTests(CliBase):
    def test_init_ledger_once_without_credential(self):
        self.assertEqual(self.main("init-ledger"), 0)
        self.assertTrue(os.path.isfile(self.ledger_path))
        self.assertEqual(self.main("init-ledger"), V.EXIT_REFUSED)
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(self.transport.calls, [])


if __name__ == "__main__":
    unittest.main()
