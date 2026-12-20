"""D5 spend and gate scenarios (task 5.1). Requirements 3.2, 3.4, 3.6, 3.7, 3.9,
3.10, 3.12, 3.14.

Every scenario runs end-to-end through ``validate.main([...], deps=...)`` with
``MockTransport``, temp authorization / ledger / lock / evidence paths, and a
fake credential loader. Scenarios that need an altered outgoing body call
``monid_adapter.run_one`` directly, because the CLI only ever builds bodies
from the manifest. Each scenario asserts exact counts of ``POST /v1/inspect``,
``POST /v1/run`` and ``GET /v1/runs/*`` calls and of ledger events.

The real manifest is read only; the real authorization file, ledger and
evidence root are never touched. No network, no Keychain, no MonidTransport.
Mock results prove local behavior only.
"""
import fcntl
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from spike import validate as V
from spike.byt_spike import manifest as M
from spike.byt_spike import monid_adapter as A
from spike.byt_spike.ledger import BATCH_ID, Ledger, Quote, Reported, Unreported, init_ledger
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.transport import HttpResult, TransportTimeout
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo, png_b64

REAL_MANIFEST = M.default_manifest_path()
REAL_ARTIFACTS = os.path.dirname(REAL_MANIFEST)
LOGIN_HTML = ("<html><body><form action=\"/collect\"><label for=\"p\">Password</label>"
              "<input id=\"p\" type=\"password\" name=\"pw\"></form></body></html>")
ASYNC_RUN_ID = "01JFAKEASYNC00000000000000"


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


def inspect_ok(amount="0.001"):
    return HttpResult(200, json={"price": {"type": "PER_CALL", "currency": "USD",
                                           "amount": Decimal(amount)}})


def run_ok(html, n, cost="0.001"):
    return HttpResult(200, json={
        "runId": "01JFAKE%019d" % n, "status": "COMPLETED",
        "providerResponse": {"httpStatus": 200},
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "cost": {"value": Decimal(cost), "currency": "USD"},
        "output": {"html": html, "screenshot": png_b64()}})


class FakeSecret:
    def __repr__(self):
        return "<redacted>"

    __str__ = __repr__


class FakeLoader:
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return FakeSecret()


class SpendBase(unittest.TestCase):
    def setUp(self):
        self.real_listing = listing(REAL_ARTIFACTS)
        self.dir = tempfile.mkdtemp(prefix="byt-spend-")
        self.auth_path = os.path.join(self.dir, "auth.json")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.lock_path = os.path.join(self.dir, "ledger.lock")
        self.root = os.path.join(self.dir, "evidence")
        self.manifest = M.load_manifest(REAL_MANIFEST)
        self.transport = MockTransport()
        self.loader = FakeLoader()
        self.stdout = io.StringIO()
        self._tick = 0
        net_guard.reset_attempts()

    def tearDown(self):
        try:
            os.chmod(self.ledger_path, 0o600)
        except OSError:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(listing(REAL_ARTIFACTS), self.real_listing)

    # -- harness ----------------------------------------------------------

    def _now(self):
        self._tick += 1
        return datetime(2026, 12, 19, 18, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=self._tick)

    def main(self, *argv, **kw):
        base = dict(manifest_path=REAL_MANIFEST, auth_path=self.auth_path,
                    ledger_path=self.ledger_path, lock_path=self.lock_path,
                    evidence_root=self.root, transport=self.transport,
                    credential_loader=self.loader, sleep=lambda s: None,
                    now=self._now, stdout=self.stdout)
        base.update(kw)
        return V.main(list(argv), deps=V.Deps(**base))

    def auth_record(self, **overrides):
        rec = {"batchName": BATCH_ID, "manifestSha256": self.manifest.sha256,
               "capUsd": "0.02", "pricePerCallUsd": "0.001",
               "requestIds": list(M.EXPECTED_REQUEST_IDS), "authorizedBy": "Sarvesh",
               "authorizedAt": "2026-12-19T17:00:00Z",
               "typedConfirmation": {"batchName": BATCH_ID,
                                     "manifestSha256Prefix": self.manifest.sha256[:12],
                                     "capUsd": "0.02"}}
        rec.update(overrides)
        return rec

    def write_auth(self, **overrides):
        with open(self.auth_path, "w") as f:
            json.dump(self.auth_record(**overrides), f)

    def make_ledger(self, sha=None):
        init_ledger(self.ledger_path, BATCH_ID, sha or self.manifest.sha256)

    def ledger_bytes(self):
        with open(self.ledger_path, "rb") as f:
            return f.read()

    def events(self):
        lines = self.ledger_bytes().decode("utf-8").splitlines()[1:]
        return [json.loads(l) for l in lines]

    def event_counts(self):
        return Counter(e["event"] for e in self.events())

    def counts(self, transport=None):
        t = transport or self.transport
        return {
            "inspect": len(t.calls_to("POST", "/v1/inspect")),
            "run": len(t.calls_to("POST", "/v1/run")),
            "get": len([c for c in t.calls
                        if c.method == "GET" and c.path.startswith("/v1/runs/")]),
            "total": len(t.calls),
        }

    def latest_report(self):
        names = sorted(os.listdir(self.root))
        with open(os.path.join(self.root, names[-1], "report.json")) as f:
            return json.load(f)

    def gates(self, rep):
        return [r["gate"] for r in rep["requests"]]

    def script_request(self, req, n, inspect=None, run=None, transport=None):
        t = transport or self.transport
        t.script("POST", "/v1/inspect", inspect or inspect_ok())
        if run is not False:
            html = LOGIN_HTML if req.role == "render" else ipinfo("IN")
            t.script("POST", "/v1/run", run or run_ok(html, n))

    def script_full_batch(self, transport=None):
        for i, r in enumerate(self.manifest.requests):
            self.script_request(r, i + 1, transport=transport)

    def assert_no_calls_all_gated(self, gate, rc=V.EXIT_REFUSED):
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertEqual(self.counts(), {"inspect": 0, "run": 0, "get": 0, "total": 0})
        self.assertEqual(self.loader.calls, 0)
        rep = self.latest_report()
        self.assertEqual(self.gates(rep), [gate] * 9)
        self.assertEqual({c["unavailable_reason"] for c in rep["cases"]}, {gate})
        return rep


# ---------------------------------------------------------------------------
# Duplicate execution and distinct pre/post identities (3.7)
# ---------------------------------------------------------------------------

class DuplicateTests(SpendBase):
    def test_second_run_sends_nothing_and_reports_prior_result(self):
        self.write_auth()
        self.make_ledger()
        self.script_full_batch()
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.counts(), {"inspect": 9, "run": 9, "get": 0, "total": 18})
        self.assertEqual(self.event_counts(), Counter(RESERVED=9, SENT=9, SETTLED=9))
        ledger_after_first = self.ledger_bytes()

        second = MockTransport()
        self.assertEqual(self.main("run", transport=second), 0)
        self.assertEqual(self.counts(second), {"inspect": 0, "run": 0, "get": 0, "total": 0})
        self.assertEqual(self.ledger_bytes(), ledger_after_first)
        rep = self.latest_report()
        self.assertEqual(self.gates(rep), ["duplicate_request"] * 9)
        self.assertEqual({c["unavailable_reason"] for c in rep["cases"]}, {"duplicate_request"})
        self.assertEqual({c["prior_result"]["status"] for c in rep["cases"]},
                         {"evidence_captured"})

    def test_pre_and_post_lookups_each_execute_once(self):
        self.write_auth()
        self.make_ledger()
        self.script_full_batch()
        self.assertEqual(self.main("run"), 0)
        runs = self.transport.calls_to("POST", "/v1/run")
        self.assertEqual(len(runs), 9)
        # All six lookups send the identical body, yet each runs exactly once.
        lookup_bodies = [c.body for c in runs if c.body["input"]["body"]["url"] == A.LOOKUP_URL]
        self.assertEqual(len(lookup_bodies), 6)
        self.assertEqual(len({json.dumps(b, sort_keys=True) for b in lookup_bodies}), 1)
        reserved = [e for e in self.events() if e["event"] == "RESERVED"]
        self.assertEqual([e["requestId"] for e in reserved], list(M.EXPECTED_REQUEST_IDS))
        self.assertEqual(len({e["identity"] for e in reserved}), 9)
        for case in ("C1-telstra", "C2-ledger", "C3-facebook"):
            pre = self.manifest.request("B1/%s/lookup-pre" % case)
            post = self.manifest.request("B1/%s/lookup-post" % case)
            self.assertEqual(pre.body, post.body)
            self.assertNotEqual(A.identity_for(pre), A.identity_for(post))
        self.assertNotIn("duplicate_request", self.gates(self.latest_report()))


# ---------------------------------------------------------------------------
# Over-cap (3.9)
# ---------------------------------------------------------------------------

class OverCapTests(SpendBase):
    def test_committed_spend_pushes_later_requests_over_cap(self):
        self.write_auth()
        self.make_ledger()
        # Prior state: $0.015 committed. Two reported costs and one entry with
        # unreported cost, counted at its $0.005 quote (never as zero).
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            for i, (q, cost) in enumerate((("0.005", Reported("0.005")),
                                           ("0.005", Reported("0.005")),
                                           ("0.005", Unreported("cost not reported")))):
                ident = "prior-%d" % i
                led.reserve(ident, "prior/%d" % i, Quote(amount_usd=q, read_at="2026-12-19T00:00:00Z"))
                led.mark_sent(ident, None)
                led.settle(ident, cost, 200, None)
            self.assertEqual(led.committed_spend(), Decimal("0.015"))
        before = self.event_counts()

        reqs = self.manifest.requests
        for i, r in enumerate(reqs):
            # Five fit exactly ($0.015 + 5 x $0.001 = $0.020); the rest get an inspect only.
            self.script_request(r, i + 1, run=None if i < 5 else False)
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.counts(), {"inspect": 9, "run": 5, "get": 0, "total": 14})
        self.assertEqual(self.transport.pending(), {})
        sent_ids = [c.body["input"]["body"] for c in self.transport.calls_to("POST", "/v1/run")]
        self.assertEqual(sent_ids, [r.body for r in reqs[:5]])
        rep = self.latest_report()
        self.assertEqual(self.gates(rep), [None] * 5 + ["cap_exceeded"] * 4)
        after = self.event_counts()
        self.assertEqual(after["RESERVED"] - before["RESERVED"], 5)
        self.assertEqual(after["SENT"] - before["SENT"], 5)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            self.assertEqual(led.committed_spend(), Decimal("0.020"))
            self.assertLessEqual(led.committed_spend(), Decimal("0.02"))


# ---------------------------------------------------------------------------
# Ledger unavailable (3.6)
# ---------------------------------------------------------------------------

class LedgerUnavailableTests(SpendBase):
    def test_missing_ledger(self):
        self.write_auth()
        rc = self.main("run")
        self.assert_no_calls_all_gated("ledger_unavailable", rc)
        self.assertFalse(os.path.exists(self.ledger_path))

    @unittest.skipIf(os.geteuid() == 0, "root ignores file permissions")
    def test_unreadable_ledger(self):
        self.write_auth()
        self.make_ledger()
        os.chmod(self.ledger_path, 0)
        rc = self.main("run")
        self.assert_no_calls_all_gated("ledger_unavailable", rc)
        os.chmod(self.ledger_path, 0o600)
        self.assertEqual(self.event_counts(), Counter())

    def test_held_lock(self):
        self.write_auth()
        self.make_ledger()
        before = self.ledger_bytes()
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rc = self.main("run")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assert_no_calls_all_gated("ledger_unavailable", rc)
        self.assertEqual(self.ledger_bytes(), before)


# ---------------------------------------------------------------------------
# Missing and increased quote (3.4)
# ---------------------------------------------------------------------------

class QuoteTests(SpendBase):
    def _run_with_first_inspect(self, bad_inspect):
        self.write_auth()
        self.make_ledger()
        reqs = self.manifest.requests
        self.script_request(reqs[0], 1, inspect=bad_inspect, run=False)
        for i, r in enumerate(reqs[1:], start=2):
            self.script_request(r, i)
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.counts(), {"inspect": 9, "run": 8, "get": 0, "total": 17})
        self.assertEqual(self.transport.pending(), {})
        # The refused request was never sent and never reserved.
        sent = [c.body["input"]["body"]["screenshot"] for c in self.transport.calls_to("POST", "/v1/run")]
        self.assertEqual(len(sent), 8)
        reserved = [e["requestId"] for e in self.events() if e["event"] == "RESERVED"]
        self.assertNotIn(reqs[0].id, reserved)
        self.assertEqual(self.event_counts(), Counter(RESERVED=8, SENT=8, SETTLED=8))
        rep = self.latest_report()
        self.assertEqual(self.gates(rep), ["no_current_quote"] + [None] * 8)
        self.assertEqual(rep["requests"][0]["charge"], "not sent")

    def test_missing_quote(self):
        self._run_with_first_inspect(HttpResult(200, json={}))

    def test_increased_quote(self):
        self._run_with_first_inspect(inspect_ok("0.0011"))

    def test_per_result_quote(self):
        self._run_with_first_inspect(HttpResult(200, json={"price": {
            "type": "PER_RESULT", "currency": "USD", "amount": Decimal("0.001")}}))


# ---------------------------------------------------------------------------
# Unauthorized and manifest mismatch (3.1, 3.2)
# ---------------------------------------------------------------------------

class AuthorizationTests(SpendBase):
    def _assert_not_authorized(self):
        self.make_ledger()
        before = self.ledger_bytes()
        rc = self.main("run")
        self.assert_no_calls_all_gated("not_authorized", rc)
        self.assertEqual(self.ledger_bytes(), before)

    def test_no_authorization_file(self):
        self._assert_not_authorized()

    def test_wrong_cap(self):
        self.write_auth(capUsd="0.03")
        self._assert_not_authorized()

    def test_wrong_ids(self):
        self.write_auth(requestIds=list(M.EXPECTED_REQUEST_IDS)[:8])
        self._assert_not_authorized()

    def test_reordered_ids(self):
        self.write_auth(requestIds=list(reversed(M.EXPECTED_REQUEST_IDS)))
        self._assert_not_authorized()


class ManifestMismatchTests(SpendBase):
    def _altered_manifest(self):
        with open(REAL_MANIFEST, "rb") as f:
            raw = f.read()
        idx = raw.rfind(b"}")
        altered = raw[:idx] + b" " + raw[idx:]  # one extra byte, still valid JSON
        path = os.path.join(self.dir, "altered.batch.json")
        with open(path, "wb") as f:
            f.write(altered)
        self.assertNotEqual(sha_of(path), M.EXPECTED_MANIFEST_SHA256)
        return path

    def test_pinned_hash_mismatch_refuses_before_anything(self):
        path = self._altered_manifest()
        self.write_auth()
        self.make_ledger()
        before = self.ledger_bytes()
        rc = self.main("run", manifest_path=path)
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertEqual(self.counts(), {"inspect": 0, "run": 0, "get": 0, "total": 0})
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(self.ledger_bytes(), before)
        self.assertFalse(os.path.exists(self.root))
        self.assertIn("REFUSED", self.stdout.getvalue())

    def test_authorization_bound_to_other_hash_is_not_authorized(self):
        # With the pin skipped, the authorization (bound to the real hash)
        # no longer matches the altered manifest.
        path = self._altered_manifest()
        self.write_auth()
        init_ledger(self.ledger_path, BATCH_ID, sha_of(path))
        before = self.ledger_bytes()
        rc = self.main("run", manifest_path=path, expected_manifest_sha256=None)
        self.assert_no_calls_all_gated("not_authorized", rc)
        self.assertEqual(self.ledger_bytes(), before)


# ---------------------------------------------------------------------------
# Unsupported parameters and altered bodies (3.2, 3.11)
# ---------------------------------------------------------------------------

class UnsupportedParameterTests(SpendBase):
    def setUp(self):
        super().setUp()
        self.make_ledger()

    def _assert_rejected(self, request_id, outgoing):
        before = self.ledger_bytes()
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            rec = A.run_one(self.transport, led, self.manifest, request_id, outgoing,
                            sleep=lambda s: None)
        self.assertEqual(rec.gate, "not_authorized")
        self.assertFalse(rec.sent)
        self.assertEqual(self.counts(), {"inspect": 0, "run": 0, "get": 0, "total": 0})
        self.assertEqual(self.ledger_bytes(), before)

    def _body(self, req):
        return json.loads(json.dumps(A.build_run_body(req)))

    def test_each_forbidden_key(self):
        for req in (self.manifest.requests[0], self.manifest.requests[1]):
            for key, value in (("browserRendering", True), ("maxAge", 0),
                               ("maxRetries", 0), ("cookies", [{"name": "a", "value": "b"}])):
                with self.subTest(request=req.id, key=key):
                    out = self._body(req)
                    out["input"]["body"][key] = value
                    self._assert_rejected(req.id, out)

    def test_boolean_screenshot(self):
        for req in self.manifest.requests:
            with self.subTest(request=req.id):
                out = self._body(req)
                out["input"]["body"]["screenshot"] = True
                self._assert_rejected(req.id, out)

    def test_changed_url_and_unknown_id(self):
        render = self.manifest.requests[1]
        out = self._body(render)
        out["input"]["body"]["url"] = "https://example.invalid/"
        self._assert_rejected(render.id, out)
        self._assert_rejected("B1/C9-other/render", self._body(render))
        # A lookup body sent under a render ID is not that request's body.
        self._assert_rejected(render.id, self._body(self.manifest.requests[0]))


# ---------------------------------------------------------------------------
# Timeout with no retry (3.10)
# ---------------------------------------------------------------------------

class NoRetryTests(SpendBase):
    def test_timeout_sends_once_and_counts_at_quote(self):
        self.write_auth()
        self.make_ledger()
        reqs = self.manifest.requests
        self.script_request(reqs[0], 1, run=TransportTimeout("client timeout after 90 s"))
        for i, r in enumerate(reqs[1:], start=2):
            self.script_request(r, i)
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.counts(), {"inspect": 9, "run": 9, "get": 0, "total": 18})
        self.assertEqual(self.transport.pending(), {})
        ident = A.identity_for(reqs[0])
        mine = [e for e in self.events() if e["identity"] == ident]
        self.assertEqual([e["event"] for e in mine], ["RESERVED", "SENT", "FAILED"])
        self.assertEqual(mine[2]["failure"], "timeout")
        self.assertEqual(mine[2]["cost"]["kind"], "unreported")
        self.assertNotIn("valueUsd", mine[2]["cost"])
        self.assertEqual(self.event_counts(), Counter(RESERVED=9, SENT=9, SETTLED=8, FAILED=1))
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            self.assertIsInstance(led.entry(ident).cost, Unreported)
            # 8 reported x $0.001 + the timed-out request at its $0.001 quote.
            self.assertEqual(led.committed_spend(), Decimal("0.009"))
        rep = self.latest_report()
        self.assertEqual(rep["requests"][0]["failure"], "timeout")
        self.assertEqual(rep["requests"][0]["charge"], "unknown")

        # A later run never retries the timed-out identity.
        second = MockTransport()
        self.assertEqual(self.main("run", transport=second), 0)
        self.assertEqual(self.counts(second)["total"], 0)
        self.assertEqual(self.gates(self.latest_report())[0], "duplicate_request")


# ---------------------------------------------------------------------------
# Metadata reads are not ledgered as paid (3.12)
# ---------------------------------------------------------------------------

class MetadataReadTests(SpendBase):
    def test_async_polling_is_get_only(self):
        self.write_auth()
        self.make_ledger()
        reqs = self.manifest.requests
        self.script_request(reqs[0], 1, run=HttpResult(202, json={
            "runId": ASYNC_RUN_ID, "status": "RUNNING"}))
        self.transport.script("GET", "/v1/runs/" + ASYNC_RUN_ID,
                              HttpResult(200, json={"runId": ASYNC_RUN_ID, "status": "RUNNING"}),
                              HttpResult(200, json={
                                  "runId": ASYNC_RUN_ID, "status": "COMPLETED",
                                  "providerResponse": {"httpStatus": 200},
                                  "cost": {"value": Decimal("0.001"), "currency": "USD"},
                                  "output": {"html": ipinfo("IN"), "screenshot": png_b64()}}))
        for i, r in enumerate(reqs[1:], start=2):
            self.script_request(r, i)
        self.assertEqual(self.main("run"), 0)
        self.assertEqual(self.counts(), {"inspect": 9, "run": 9, "get": 2, "total": 20})
        self.assertEqual(self.transport.pending(), {})
        self.assertEqual(self.event_counts(), Counter(RESERVED=9, SENT=9, SETTLED=9))
        ident = A.identity_for(reqs[0])
        self.assertEqual([e["event"] for e in self.events() if e["identity"] == ident],
                         ["RESERVED", "SENT", "SETTLED"])
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            self.assertEqual(led.entry(ident).cost, Reported(Decimal("0.001")))
            self.assertEqual(led.committed_spend(), Decimal("0.009"))

    def test_reconcile_is_get_only_and_reserves_nothing(self):
        self.make_ledger()
        req = self.manifest.requests[0]
        ident = A.identity_for(req)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            led.reserve(ident, req.id, Quote(amount_usd="0.001", read_at="2026-12-19T00:00:00Z"))
            led.mark_sent(ident, ASYNC_RUN_ID)
            led.settle(ident, Unreported("cost not reported by Monid"), 200, None)
        before = self.event_counts()
        self.transport.script("GET", "/v1/runs/" + ASYNC_RUN_ID, HttpResult(200, json={
            "runId": ASYNC_RUN_ID, "status": "COMPLETED", "providerResponse": {"httpStatus": 200},
            "cost": {"value": Decimal("0.001"), "currency": "USD"}}))
        self.assertEqual(self.main("reconcile"), 0)
        self.assertEqual(self.counts(), {"inspect": 0, "run": 0, "get": 1, "total": 1})
        after = self.event_counts()
        self.assertEqual(after["RESERVED"], before["RESERVED"])
        self.assertEqual(after["SENT"], before["SENT"])
        self.assertEqual(after["SETTLED"], before["SETTLED"] + 1)
        # Reconcile again: the cost is now reported, so nothing is read.
        self.assertEqual(self.main("reconcile"), 0)
        self.assertEqual(self.counts()["total"], 1)


if __name__ == "__main__":
    unittest.main()
