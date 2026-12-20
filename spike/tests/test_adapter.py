"""Tests for the Monid adapter and MonidTransport allowlist (D2, task 2.3).

Requirements 2.5, 2.7, 3.3, 3.4, 3.10, 3.11, 3.12. MockTransport only, temp
ledgers only, socket guard installed. MonidTransport is constructed with a
fake Secret solely to show that refusals happen before any socket is opened.
"""
import copy
import json
import os
import shutil
import tempfile
import unittest
from decimal import Decimal

from spike.byt_spike import monid_adapter as A
from spike.byt_spike.credentials import Secret
from spike.byt_spike.ledger import (CAP_USD, Ledger, Quote, Reported, Unreported,
                                    init_ledger)
from spike.byt_spike.manifest import BATCH_NAME, NotAuthorized, load_manifest
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.transport import (HttpResult, MonidTransport, PathNotAllowed,
                                       TransportError, TransportTimeout)
from spike.tests import net_guard

RUN_ID = "01JFAKE0000000000000000000"  # 26 chars, ULID alphabet
assert len(RUN_ID) == 26


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


MANIFEST = None


def manifest():
    global MANIFEST
    if MANIFEST is None:
        MANIFEST = load_manifest()
    return MANIFEST


def inspect_ok(amount=Decimal("0.001"), type_="PER_CALL", currency="USD"):
    return HttpResult(200, json={"price": {"type": type_, "currency": currency,
                                           "amount": amount}},
                      received_at="2026-12-19T00:00:00.000000Z")


def inspect_nested_ok(value="0.001", type_="PER_CALL", currency="USD"):
    return HttpResult(200, json={"price": {
        "type": type_, "amount": {"currency": currency, "value": value},
        "notes": ["per-call pricing"]}},
        received_at="2026-12-19T00:00:00.000000Z")


def run_record(status="COMPLETED", http=200, cost=Decimal("0.001"), run_id=RUN_ID):
    rec = {"runId": run_id, "status": status, "providerResponse": {"httpStatus": http},
           "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
           "createdAt": "2026-12-19T00:00:01Z", "startedAt": "2026-12-19T00:00:02Z",
           "completedAt": "2026-12-19T00:00:03Z",
           "output": {"html": "<html><body><p>x</p></body></html>", "screenshot": "AA=="}}
    rec["cost"] = None if cost is None else {"value": cost, "currency": "USD"}
    return rec


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def clock(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class LedgerCase(unittest.TestCase):
    def setUp(self):
        net_guard.reset_attempts()
        self.dir = tempfile.mkdtemp(prefix="byt-adapter-")
        self.lpath = os.path.join(self.dir, "ledger.jsonl")
        init_ledger(self.lpath, BATCH_NAME, manifest().sha256)
        self.ledger = Ledger.open_locked(self.lpath, os.path.join(self.dir, "l.lock"),
                                         BATCH_NAME, manifest().sha256)
        self.t = MockTransport()
        self.fc = FakeClock()

    def tearDown(self):
        self.ledger.close()
        shutil.rmtree(self.dir)
        self.assertEqual(net_guard.attempts, [], "socket attempts recorded")

    def events(self):
        with open(self.lpath) as f:
            return [json.loads(l) for l in f.read().splitlines()[1:]]

    def body(self, rid):
        return A.build_run_body(manifest().request(rid))

    def go(self, rid, outgoing=None):
        return A.run_one(self.t, self.ledger, manifest(), rid,
                         self.body(rid) if outgoing is None else outgoing,
                         sleep=self.fc.sleep, clock=self.fc.clock)


RENDER = "B1/C1-telstra/render"
PRE = "B1/C1-telstra/lookup-pre"
POST = "B1/C1-telstra/lookup-post"


class TestValidateRequest(unittest.TestCase):
    def test_all_nine_manifest_bodies_accepted(self):
        m = manifest()
        for r in m.requests:
            self.assertIs(A.validate_request(m, r.id, A.build_run_body(r)).id, r.id)
        self.assertEqual(len(m.requests), 9)

    def mutations(self):
        """(label, request_id, outgoing) that must each be refused."""
        out = []
        for rid in (PRE, RENDER):
            base = A.build_run_body(manifest().request(rid))

            def mut(label, fn, rid=rid, base=base):
                o = copy.deepcopy(base)
                fn(o)
                out.append(("%s:%s" % (rid, label), rid, o))

            for key, val in (("browserRendering", True), ("maxAge", 0), ("maxRetries", 0),
                             ("cookies", []), ("extra", "x")):
                mut("add " + key, lambda o, k=key, v=val: o["input"]["body"].__setitem__(k, v))
            for key in sorted(A.ALLOWED_BODY_KEYS):
                mut("drop " + key, lambda o, k=key: o["input"]["body"].pop(k))
            b = lambda o: o["input"]["body"]
            mut("screenshot true", lambda o: b(o).__setitem__("screenshot", True))
            mut("screenshot other", lambda o: b(o).__setitem__("screenshot", "viewport"))
            mut("geo us", lambda o: b(o).__setitem__("geoCode", "us"))
            mut("proxy us", lambda o: b(o).__setitem__("proxyCountry", "us"))
            mut("geo IN upper", lambda o: b(o).__setitem__("geoCode", "IN"))
            mut("timeout 30", lambda o: b(o).__setitem__("timeout", 30))
            mut("timeout float", lambda o: b(o).__setitem__("timeout", 60.0))
            mut("timeout str", lambda o: b(o).__setitem__("timeout", "60"))
            mut("timeout bool", lambda o: b(o).__setitem__("timeout", True))
            mut("url changed", lambda o: b(o).__setitem__("url", "https://example.com/"))
            mut("provider", lambda o: o.__setitem__("provider", "litescrape"))
            mut("endpoint", lambda o: o.__setitem__("endpoint", "/scrape/html"))
            mut("top extra", lambda o: o.__setitem__("maxRetries", 0))
            mut("input extra", lambda o: o["input"].__setitem__("cookies", []))
            mut("body not dict", lambda o: o["input"].__setitem__("body", []))
        # Role-specific shape rules.
        pre = A.build_run_body(manifest().request(PRE))
        p1 = copy.deepcopy(pre); p1["input"]["body"]["screenshot"] = "full"
        out.append(("lookup full", PRE, p1))
        r = A.build_run_body(manifest().request(RENDER))
        r1 = copy.deepcopy(r); r1["input"]["body"]["screenshot"] = "top"
        out.append(("render top", RENDER, r1))
        # Lookup body sent under the render ID and vice versa.
        out.append(("swap ids", RENDER, pre))
        out.append(("unknown id", "B1/C9-x/render", r))
        out.append(("non-dict", RENDER, "string"))
        return out

    def test_every_mutation_refused_with_zero_transport_calls(self):
        muts = self.mutations()
        self.assertGreater(len(muts), 40)
        for label, rid, outgoing in muts:
            with self.subTest(label):
                with self.assertRaises(NotAuthorized):
                    A.validate_request(manifest(), rid, outgoing)

    def test_run_one_refuses_mutation_before_transport_and_ledger(self):
        d = tempfile.mkdtemp(prefix="byt-adapter-")
        try:
            lp = os.path.join(d, "l.jsonl")
            init_ledger(lp, BATCH_NAME, manifest().sha256)
            with Ledger.open_locked(lp, lp + ".lock", BATCH_NAME, manifest().sha256) as led:
                t = MockTransport()
                for label, rid, outgoing in self.mutations():
                    with self.subTest(label):
                        rec = A.run_one(t, led, manifest(), rid, outgoing)
                        self.assertEqual(rec.gate, A.NOT_AUTHORIZED)
                self.assertEqual(t.calls, [])
                self.assertEqual(led.committed_spend(), Decimal("0"))
            with open(lp) as f:
                self.assertEqual(len(f.read().splitlines()), 1)  # header only
        finally:
            shutil.rmtree(d)

    def test_pre_and_post_identities_distinct(self):
        m = manifest()
        self.assertEqual(m.request(PRE).body, m.request(POST).body)
        self.assertNotEqual(A.identity_for(m.request(PRE)), A.identity_for(m.request(POST)))
        self.assertEqual(len({A.identity_for(r) for r in m.requests}), 9)


class TestQuote(LedgerCase):
    def assert_refused(self, *responses):
        self.t.script("POST", "/v1/inspect", *responses)
        rec = self.go(RENDER)
        self.assertEqual(rec.gate, A.NO_CURRENT_QUOTE)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/inspect")), 1)
        self.assertEqual(self.t.calls_to("POST", "/v1/run"), [])
        self.assertEqual(self.events(), [])

    def test_inspect_body(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        q = A.current_quote(self.t)
        self.assertEqual(q.amount_usd, Decimal("0.001"))
        self.assertEqual(self.t.calls[0].body,
                         {"provider": "mrscraper", "endpoint": "/scrape/screenshot"})

    def test_observed_nested_price_decimal_string_is_accepted(self):
        self.t.script("POST", "/v1/inspect", inspect_nested_ok())
        q = A.current_quote(self.t)
        self.assertEqual(q.amount_usd, Decimal("0.001"))
        self.assertEqual(q.price_type, "PER_CALL")
        self.assertEqual(q.currency, "USD")
        self.assertEqual(self.t.calls_to("POST", "/v1/run"), [])
        self.assertEqual(self.events(), [])

    def test_nested_json_numeric_values_are_accepted(self):
        cases = (
            ("JSON decimal number", Decimal("0.001"), Decimal("0.001")),
            ("JSON integer zero", 0, Decimal("0")),
        )
        for label, value, expected in cases:
            with self.subTest(label=label):
                self.t = MockTransport()
                self.t.script("POST", "/v1/inspect", inspect_nested_ok(value=value))
                q = A.current_quote(self.t)
                self.assertEqual(q.amount_usd, expected)
                self.assertEqual(len(self.t.calls), 1)
                self.assertEqual(self.t.calls_to("POST", "/v1/run"), [])
                self.assertEqual(self.events(), [])

    def test_nested_and_mixed_price_representations_fail_closed(self):
        cases = (
            ("wrong price type", inspect_nested_ok(type_="PER_RESULT")),
            ("non-USD", inspect_nested_ok(currency="EUR")),
            ("boolean nested value", inspect_nested_ok(value=True)),
            ("array nested value", inspect_nested_ok(value=[])),
            ("invalid decimal", inspect_nested_ok(value="not-a-decimal")),
            ("NaN string", inspect_nested_ok(value="NaN")),
            ("positive infinity string", inspect_nested_ok(value="Infinity")),
            ("negative infinity string", inspect_nested_ok(value="-Infinity")),
            ("numeric NaN", inspect_nested_ok(value=float("nan"))),
            ("numeric positive infinity", inspect_nested_ok(value=Decimal("Infinity"))),
            ("numeric negative infinity", inspect_nested_ok(value=float("-inf"))),
            ("negative string", inspect_nested_ok(value="-0.001")),
            ("negative number", inspect_nested_ok(value=Decimal("-0.001"))),
            ("over-cap string", inspect_nested_ok(value="0.001000000000000000001")),
            ("over-cap number", inspect_nested_ok(value=Decimal("0.0011"))),
            ("missing nested currency", HttpResult(200, json={"price": {
                "type": "PER_CALL", "amount": {"value": "0.001"}}})),
            ("missing nested value", HttpResult(200, json={"price": {
                "type": "PER_CALL", "amount": {"currency": "USD"}}})),
            ("matching flat and nested values", HttpResult(200, json={"price": {
                "type": "PER_CALL", "currency": "USD",
                "amount": {"currency": "USD", "value": "0.001"}}})),
            ("conflicting flat and nested currencies", HttpResult(200, json={"price": {
                "type": "PER_CALL", "currency": "USD",
                "amount": {"currency": "EUR", "value": "0.001"}}})),
            ("ambiguous extra nested amount", HttpResult(200, json={"price": {
                "type": "PER_CALL", "amount": {
                    "currency": "USD", "value": "0.001",
                    "amount": Decimal("0.002")}}})),
        )
        for label, response in cases:
            with self.subTest(label=label):
                self.t = MockTransport()
                self.assert_refused(response)

    def test_missing_price(self):
        self.assert_refused(HttpResult(200, json={}))

    def test_increased_price(self):
        self.assert_refused(inspect_ok(Decimal("0.0011")))

    def test_non_per_call(self):
        self.assert_refused(inspect_ok(type_="PER_RESULT"))

    def test_non_usd(self):
        self.assert_refused(inspect_ok(currency="EUR"))

    def test_string_or_bool_amount(self):
        self.assert_refused(inspect_ok(amount="0.001"))

    def test_bool_amount(self):
        self.assert_refused(inspect_ok(amount=True))

    def test_inspect_http_error(self):
        self.assert_refused(HttpResult(500, json={"price": {"type": "PER_CALL",
                                                            "currency": "USD", "amount": 0}}))

    def test_inspect_connection_error(self):
        self.assert_refused(TransportError("down"))

    def test_lower_price_accepted(self):
        self.t.script("POST", "/v1/inspect", inspect_ok(Decimal("0.0005")))
        self.t.script("POST", "/v1/run", HttpResult(200, json=run_record(cost=Decimal("0.0005"))))
        rec = self.go(RENDER)
        self.assertIsNone(rec.gate)
        self.assertEqual(rec.quote.amount_usd, Decimal("0.0005"))


class TestExecute(LedgerCase):
    def test_sync_200(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", HttpResult(200, json=run_record()))
        rec = self.go(RENDER)
        self.assertIsNone(rec.gate)
        self.assertIsNone(rec.failure)
        self.assertEqual(rec.cost, Reported(Decimal("0.001")))
        self.assertEqual(rec.monid_run_id, RUN_ID)
        self.assertEqual(rec.provider_http_status, 200)
        self.assertEqual(rec.monid_completed_at, "2026-12-19T00:00:03Z")
        runs = self.t.calls_to("POST", "/v1/run")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].body, self.body(RENDER))
        self.assertEqual(runs[0].timeout_s, 90.0)
        self.assertEqual([e["event"] for e in self.events()], ["RESERVED", "SENT", "SETTLED"])
        self.assertEqual(self.ledger.committed_spend(), Decimal("0.001"))

    def test_reserved_before_send(self):
        seen = []
        led, lp = self.ledger, self.lpath

        class Probe(MockTransport):
            def post_json(s, path, body, timeout_s):
                if path == "/v1/run":
                    with open(lp) as f:
                        seen.append(json.loads(f.read().splitlines()[-1])["event"])
                return MockTransport.post_json(s, path, body, timeout_s)

        self.t = Probe()
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", HttpResult(200, json=run_record()))
        self.go(RENDER)
        self.assertEqual(seen, ["RESERVED"])

    def test_async_202_polling_not_ledgered_as_paid(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", HttpResult(202, json={"runId": RUN_ID,
                                                               "status": "PENDING"}))
        self.t.script("GET", "/v1/runs/" + RUN_ID,
                      HttpResult(200, json={"runId": RUN_ID, "status": "RUNNING"}),
                      TransportError("blip"),
                      HttpResult(200, json=run_record()))
        rec = self.go(RENDER)
        self.assertIsNone(rec.failure)
        self.assertEqual(rec.metadata_reads, 3)
        self.assertEqual(self.fc.sleeps, [5.0, 5.0, 5.0])
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 1)
        self.assertEqual(len(self.t.calls_to("GET", "/v1/runs/" + RUN_ID)), 3)
        ev = self.events()
        self.assertEqual([e["event"] for e in ev], ["RESERVED", "SENT", "SETTLED"])
        self.assertEqual(sum(1 for e in ev if e["event"] == "RESERVED"), 1)
        self.assertEqual(self.ledger.committed_spend(), Decimal("0.001"))

    def test_polling_is_bounded(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", HttpResult(202, json={"runId": RUN_ID}))
        self.t.script("GET", "/v1/runs/" + RUN_ID,
                      *[HttpResult(200, json={"runId": RUN_ID, "status": "RUNNING"})] * 50)
        rec = self.go(RENDER)
        self.assertEqual(rec.failure, A.FAIL_TIMEOUT)
        self.assertEqual(rec.metadata_reads, 24)  # 120 s / 5 s
        self.assertIsInstance(rec.cost, Unreported)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 1)
        self.assertEqual(self.ledger.committed_spend(), Decimal("0.001"))

    def test_timeout_no_retry(self):
        self.t.script("POST", "/v1/inspect", inspect_ok(), inspect_ok())
        self.t.script("POST", "/v1/run", TransportTimeout("90s"),
                      HttpResult(200, json=run_record()))
        rec = self.go(RENDER)
        self.assertEqual(rec.failure, A.FAIL_TIMEOUT)
        self.assertIsInstance(rec.cost, Unreported)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 1)
        self.assertEqual(self.t.calls_to("GET", "/v1/runs/" + RUN_ID), [])
        self.assertEqual(self.ledger.committed_spend(), Decimal("0.001"))
        # A second attempt at the same request is refused as a duplicate.
        again = self.go(RENDER)
        self.assertEqual(again.gate, A.DUPLICATE_REQUEST)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 1)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/inspect")), 1)

    def test_connection_error_is_provider_error_no_retry(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", TransportError("reset"))
        rec = self.go(RENDER)
        self.assertEqual(rec.failure, A.FAIL_PROVIDER_ERROR)
        self.assertIsInstance(rec.cost, Unreported)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 1)

    def test_null_cost_stays_unreported(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run", HttpResult(200, json=run_record(cost=None)))
        rec = self.go(RENDER)
        self.assertIsInstance(rec.cost, Unreported)
        settled = self.events()[-1]
        self.assertEqual(settled["cost"]["kind"], "unreported")
        self.assertNotIn("valueUsd", settled["cost"])
        self.assertEqual(self.ledger.committed_spend(), Decimal("0.001"))

    def test_reported_zero_stays_reported_zero(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run",
                      HttpResult(200, json=run_record(status="FAILED", http=403, cost=0)))
        rec = self.go(RENDER)
        self.assertEqual(rec.cost, Reported(Decimal("0")))
        self.assertEqual(rec.failure, A.FAIL_PROVIDER_ERROR)
        self.assertEqual(rec.provider_http_status, 403)
        self.assertEqual(self.events()[-1]["cost"], {"kind": "reported", "valueUsd": "0"})
        self.assertEqual(self.ledger.committed_spend(), Decimal("0"))

    def test_non_2xx_null_cost_carries_billing_note(self):
        self.t.script("POST", "/v1/inspect", inspect_ok())
        self.t.script("POST", "/v1/run",
                      HttpResult(200, json=run_record(status="FAILED", http=500, cost=None)))
        rec = self.go(RENDER)
        self.assertIsInstance(rec.cost, Unreported)
        self.assertIn(A.BILLING_NOTE, rec.cost.note)

    def test_cap_exceeded_before_reserve(self):
        # Fill committed spend to 0.02 with reserved-only entries at 0.001.
        for i in range(20):
            self.ledger.reserve("x%02d" % i, "fill", Quote(Decimal("0.001")))
        self.t.script("POST", "/v1/inspect", inspect_ok())
        rec = self.go(RENDER)
        self.assertEqual(rec.gate, A.CAP_EXCEEDED)
        self.assertEqual(self.t.calls_to("POST", "/v1/run"), [])
        self.assertEqual(self.ledger.committed_spend(), CAP_USD)

    def test_pre_and_post_each_run_once(self):
        for rid in (PRE, POST):
            self.t.script("POST", "/v1/inspect", inspect_ok())
            self.t.script("POST", "/v1/run", HttpResult(200, json=run_record()))
            self.assertIsNone(self.go(rid).gate)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 2)
        self.assertEqual(self.go(PRE).gate, A.DUPLICATE_REQUEST)
        self.assertEqual(len(self.t.calls_to("POST", "/v1/run")), 2)


class TestMonidTransportAllowlist(unittest.TestCase):
    def setUp(self):
        net_guard.reset_attempts()
        self.mt = MonidTransport(Secret("fake-not-a-real-key"))

    def tearDown(self):
        self.assertEqual(net_guard.attempts, [])

    def test_requires_secret(self):
        with self.assertRaises(TypeError):
            MonidTransport("plain-string")

    def test_repr_has_no_secret(self):
        self.assertNotIn("fake-not-a-real-key", repr(self.mt))

    def test_refuses_paths_before_network(self):
        bad_posts = ["/v1/runs/" + RUN_ID, "/v1/inspect/", "/v1/run?x=1", "/v2/run",
                     "https://evil.example/v1/run", "/v1/wallet", "", "/V1/RUN"]
        for p in bad_posts:
            with self.subTest(post=p), self.assertRaises(PathNotAllowed):
                self.mt.post_json(p, {}, 1)
        bad_gets = ["/v1/run", "/v1/inspect", "/v1/runs/", "/v1/runs/" + RUN_ID.lower(),
                    "/v1/runs/" + RUN_ID + "/output", "/v1/runs/" + RUN_ID[:-1],
                    "/v1/runs/01JFAKE000000000000000000I", "/v1/runs/../wallet" + "0" * 16]
        for p in bad_gets:
            with self.subTest(get=p), self.assertRaises(PathNotAllowed):
                self.mt.get_json(p, 1)

    def test_allowlisted_path_hits_guard_not_other_host(self):
        # An allowlisted path proceeds to urllib, which the socket guard blocks.
        with self.assertRaises((TransportError, net_guard.NetworkBlocked)):
            self.mt.get_json("/v1/runs/" + RUN_ID, 1)
        self.assertTrue(net_guard.attempts)
        self.assertTrue(all("api.monid.ai" in a for a in net_guard.attempts), net_guard.attempts)
        net_guard.reset_attempts()


if __name__ == "__main__":
    unittest.main()
