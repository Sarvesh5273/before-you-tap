"""Mock-only tests for the explicit Monid quote metadata diagnostic."""

import io
import json
import os
import shutil
import tempfile
import unittest
from decimal import Decimal
from unittest import mock

from spike import validate as V
from spike.byt_spike import monid_adapter as A
from spike.byt_spike.credentials import (CredentialUnavailable, Secret,
                                         load_monid_key)
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.sanitize import Sanitizer
from spike.byt_spike.transport import (HttpResult, MonidTransport, TransportError,
                                       TransportTimeout)
from spike.tests import net_guard

SECRET = "plain-test-only-secret-9f8e"
TARGET = "https://target-must-not-be-read.invalid/private"


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


class FakeLoader:
    def __init__(self, sanitizer, fail=False):
        self.sanitizer = sanitizer
        self.fail = fail
        self.calls = 0

    def __call__(self):
        self.calls += 1
        self.sanitizer.register_secret(SECRET)
        if self.fail:
            raise CredentialUnavailable("sensitive loader output " + SECRET)
        return Secret(SECRET)


class DiagnoseQuoteTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="byt-diagnose-quote-")
        net_guard.reset_attempts()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])

    def invoke(self, response, *, use_factory=False, fail_credential=False):
        transport = MockTransport().script("POST", "/v1/inspect", response)
        sanitizer = Sanitizer()
        loader = FakeLoader(sanitizer, fail=fail_credential)
        stdout = io.StringIO()
        factory_secrets = []

        def factory(secret):
            factory_secrets.append(secret)
            return transport

        kwargs = dict(
            manifest_path=os.path.join(self.dir, "manifest-must-not-be-read.json"),
            auth_path=os.path.join(self.dir, "authorization-must-not-be-read.json"),
            ledger_path=os.path.join(self.dir, "ledger-must-not-exist.jsonl"),
            lock_path=os.path.join(self.dir, "ledger-must-not-exist.lock"),
            evidence_root=os.path.join(self.dir, "evidence-must-not-exist"),
            transport=transport if not use_factory else None,
            transport_factory=factory if use_factory else None,
            credential_loader=loader,
            sanitizer=sanitizer,
            stdout=stdout,
        )
        forbidden = AssertionError("diagnostic entered a forbidden batch path")
        with mock.patch.object(V, "_load_manifest", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "open_locked", side_effect=forbidden), \
                mock.patch.object(V, "init_ledger", side_effect=forbidden), \
                mock.patch.object(A, "run_one", side_effect=forbidden), \
                mock.patch.object(A, "execute", side_effect=forbidden):
            rc = V.main(["diagnose-quote"], deps=V.Deps(**kwargs))

        text = stdout.getvalue()
        self.assertNotIn(SECRET, text)
        self.assertNotIn(TARGET, text)
        self.assertEqual(loader.calls, 1)
        self.assertEqual(os.listdir(self.dir), [])
        if fail_credential:
            self.assertEqual(transport.calls, [])
            return rc, text, None, transport
        expected_body = {"provider": "mrscraper", "endpoint": "/scrape/screenshot"}
        self.assertEqual(len(transport.calls), 1)
        call = transport.calls[0]
        self.assertEqual((call.method, call.path), ("POST", "/v1/inspect"))
        self.assertEqual(call.body, expected_body)
        self.assertNotIn("url", call.body)
        self.assertNotIn("input", call.body)
        self.assertEqual(call.timeout_s, A.INSPECT_TIMEOUT_S)
        self.assertEqual(transport.pending(), {})
        if use_factory:
            self.assertEqual(len(factory_secrets), 1)
            self.assertIsInstance(factory_secrets[0], Secret)
        facts = json.loads(text.splitlines()[-1])
        return rc, text, facts, transport

    def test_valid_quote_uses_credential_factory_and_only_inspects_once(self):
        response = HttpResult(200, json={"price": {
            "type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")}})
        rc, text, facts, _ = self.invoke(response, use_factory=True)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertIn("metadata only, not a paid render", text)
        self.assertIn("no retry, /v1/run, ledger access, or target URL reads", text)
        self.assertEqual(facts["outcome"], "current_quote_available")
        self.assertTrue(facts["quote_usable"])
        self.assertTrue(facts["metadata_only"])
        self.assertFalse(facts["paid_render"])
        self.assertEqual(facts["inspect_attempts"], 1)
        self.assertEqual(facts["http_status"], 200)
        self.assertEqual(facts["price_amount"], "0.001")
        self.assertEqual(facts["price"], {"type": "PER_CALL", "currency": "USD",
                                          "amount": "0.001"})
        self.assertEqual(facts["issues"], [])
        self.assertEqual(facts["price_representation"], "flat")

    def test_observed_nested_live_shape_is_accepted_and_secret_safe(self):
        response = HttpResult(200, json={
            "price": {
                "type": "PER_CALL",
                "amount": {"currency": "USD", "value": "0.001"},
                "notes": ["per-call pricing", "operator reference " + SECRET],
            },
            "providerDiagnostic": {"message": "outside-price-must-not-appear"},
            "target": TARGET,
        })
        rc, text, facts, _ = self.invoke(response)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(facts["outcome"], "current_quote_available")
        self.assertTrue(facts["quote_usable"])
        self.assertEqual(facts["issues"], [])
        self.assertEqual(facts["price_representation"], "nested")
        self.assertEqual(facts["price_currency"], "USD")
        self.assertEqual(facts["price_amount"], "0.001")
        self.assertEqual(facts["price_value_json_type"], "string")
        self.assertEqual(facts["price"], {
            "type": "PER_CALL",
            "amount": {"currency": "USD", "value": "0.001"},
            "notes": ["per-call pricing", "operator reference <redacted>"],
        })
        self.assertNotIn("outside-price-must-not-appear", text)

    def test_nested_value_json_type_is_recorded_before_sanitization(self):
        cases = (
            ("decimal", Decimal("0.001"), "0.001", "0.001"),
            ("integer", 0, 0, "0"),
        )
        for label, value, sanitized_value, expected_amount in cases:
            with self.subTest(number_type=label):
                response = HttpResult(200, json={"price": {
                    "type": "PER_CALL", "amount": {"currency": "USD", "value": value}}})
                rc, _, facts, _ = self.invoke(response)
                self.assertEqual(rc, V.EXIT_OK)
                self.assertEqual(facts["outcome"], "current_quote_available")
                self.assertEqual(facts["issues"], [])
                self.assertEqual(facts["price_value_json_type"], "number")
                self.assertEqual(facts["price"]["amount"]["value"], sanitized_value)
                self.assertEqual(facts["price_amount"], expected_amount)

        response = HttpResult(200, json={"price": {
            "type": "PER_CALL", "amount": {"currency": "USD", "value": True}}})
        rc, _, facts, _ = self.invoke(response)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(facts["outcome"], "no_current_quote")
        self.assertEqual(facts["price_value_json_type"], "boolean")
        self.assertEqual(facts["issues"],
                         ["price_amount_value_not_number_or_decimal_string"])

    def test_alternate_price_keys_are_visible_and_other_response_data_is_suppressed(self):
        outside = "outside-price-must-not-appear"
        outside_secret = "outside-price-unregistered-secret"
        response = HttpResult(200, json={
            "price": {
                "type": "PER_CALL",
                "currencyIso": "USD",
                "amountUsd": Decimal("0.001"),
                "value": Decimal("0.0005"),
                "unit": "call",
                "amount": {"value": Decimal("0.001"), "unit": "call"},
                "nested": {"apiKey": SECRET, "password": "price-password"},
                "note": "metered by " + SECRET,
            },
            "providerDiagnostic": {"message": outside, "credential": outside_secret},
            "target": TARGET,
        })
        rc, text, facts, _ = self.invoke(response)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(facts["issues"], ["price_currency_missing",
                                           "price_amount_object_not_exact"])
        self.assertEqual(facts["price_value_json_type"], "number")
        self.assertEqual(facts["price_amount"], "0.001")
        self.assertEqual(facts["price"], {
            "type": "PER_CALL",
            "currencyIso": "USD",
            "amountUsd": "0.001",
            "value": "0.0005",
            "unit": "call",
            "amount": {"value": "0.001", "unit": "call"},
            "nested": {"apiKey": "<redacted>", "password": "<redacted>"},
            "note": "metered by <redacted>",
        })
        for suppressed in (outside, outside_secret, "providerDiagnostic", "\"target\""):
            self.assertNotIn(suppressed, text)

    def test_timeout_and_transport_error_are_distinct_and_secret_safe(self):
        for exc_type in (TransportTimeout, TransportError):
            with self.subTest(exc_type=exc_type.__name__):
                response = exc_type("raw error " + SECRET + " " + TARGET)
                rc, text, facts, _ = self.invoke(response)
                self.assertEqual(rc, V.EXIT_OK)
                self.assertEqual(facts["transport_error_type"], exc_type.__name__)
                self.assertEqual(facts["issues"], ["transport_error"])
                self.assertEqual(facts["inspect_attempts"], 1)
                self.assertIsNone(facts["http_status"])
                self.assertNotIn("raw error", text)

    def test_unexpected_error_message_is_not_exposed_or_retried(self):
        rc, text, facts, _ = self.invoke(RuntimeError("unexpected " + SECRET))
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(facts["issues"], ["unexpected_client_error"])
        self.assertEqual(facts["client_error_type"], "RuntimeError")
        self.assertNotIn("unexpected " + SECRET, text)

    def test_http_status_is_reported_without_arbitrary_error_body(self):
        response = HttpResult(429, json={"error": "rate limited " + SECRET,
                                         "target": TARGET})
        rc, text, facts, _ = self.invoke(response)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(facts["http_status"], 429)
        self.assertEqual(facts["response_body"], "json")
        self.assertEqual(facts["response_json_shape"], "object")
        self.assertEqual(facts["issues"], ["http_status_not_2xx"])
        self.assertNotIn("rate limited", text)

    def test_non_json_and_non_object_json_are_distinguished_without_text(self):
        cases = (
            (HttpResult(200, text="raw response " + SECRET + " " + TARGET),
             "non_json_response", "non_json"),
            (HttpResult(200, json=[SECRET, TARGET]),
             "json_response_not_object", "json"),
            (HttpResult(200, json=SECRET),
             "json_response_not_object", "json"),
            (HttpResult(200, json=None),
             "json_response_not_object", "json"),
        )
        for response, issue, body_kind in cases:
            with self.subTest(issue=issue, shape=response.json):
                rc, text, facts, _ = self.invoke(response)
                self.assertEqual(rc, V.EXIT_OK)
                self.assertEqual(facts["issues"], [issue])
                self.assertEqual(facts["response_body"], body_kind)
                self.assertNotIn("raw response", text)

    def test_price_shape_and_required_fields_have_specific_reasons(self):
        cases = (
            ({}, ["price_missing"], None),
            ({"price": []}, ["price_not_object"], None),
            ({"price": {}}, ["price_type_missing", "price_currency_missing",
                             "price_amount_missing"], None),
            ({"price": {"type": "PER_CALL", "currency": "USD",
                        "amount": {"currency": "USD", "value": "0.001"}}},
             ["price_flat_and_nested_values"], "0.001"),
            ({"price": {"type": "PER_RESULT", "currency": "USD",
                        "amount": Decimal("0.001")}},
             ["price_type_not_PER_CALL"], "0.001"),
            ({"price": {"type": "PER_CALL", "currency": "EUR",
                        "amount": Decimal("0.001")}},
             ["price_currency_not_USD"], "0.001"),
            ({"price": {"type": "PER_CALL", "currency": "USD",
                        "amount": "0.001"}},
             ["price_amount_not_numeric"], None),
            ({"price": {"type": "PER_CALL", "currency": "USD", "amount": True}},
             ["price_amount_not_numeric"], None),
            ({"price": {"type": "PER_CALL", "currency": "USD",
                        "amount": Decimal("0.002")}},
             ["price_amount_above_0.001_USD"], "0.002"),
            ({"price": {"type": "PER_CALL", "currency": "USD",
                        "amount": Decimal("-0.001")}},
             ["price_amount_negative"], "-0.001"),
            ({"price": {"type": "PER_CALL", "currency": "USD",
                        "amount": Decimal("NaN")}},
             ["price_amount_not_finite"], None),
        )
        for data, issues, amount in cases:
            with self.subTest(issues=issues, data=data):
                rc, _, facts, _ = self.invoke(HttpResult(200, json=data))
                self.assertEqual(rc, V.EXIT_OK)
                self.assertEqual(facts["outcome"], "no_current_quote")
                self.assertFalse(facts["quote_usable"])
                self.assertEqual(facts["issues"], issues)
                if amount is None:
                    self.assertNotIn("price_amount", facts)
                else:
                    self.assertEqual(facts["price_amount"], amount)

    def test_secret_echoed_in_price_metadata_is_redacted(self):
        response = HttpResult(200, json={"price": {
            "type": SECRET, "currency": SECRET, "amount": Decimal("0.001")}})
        rc, text, facts, _ = self.invoke(response)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertNotIn(SECRET, text)
        self.assertEqual(facts["issues"], ["price_type_not_PER_CALL",
                                           "price_currency_not_USD"])

    def test_credential_failure_sends_nothing_and_does_not_echo_error(self):
        rc, text, facts, _ = self.invoke(RuntimeError("unused"), fail_credential=True)
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertIsNone(facts)
        self.assertIn("no inspect request sent", text)
        self.assertNotIn("sensitive loader output", text)

    def test_default_dependencies_refuse_without_transport_or_credential(self):
        stdout = io.StringIO()
        rc = V.main(["diagnose-quote"], deps=V.Deps(stdout=stdout))
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertIn("no transport configured", stdout.getvalue())
        self.assertEqual(net_guard.attempts, [])

    def test_live_dependencies_keep_existing_keychain_and_transport(self):
        deps = V.live_deps()
        self.assertIs(deps.credential_loader, load_monid_key)
        self.assertIs(deps.transport_factory, MonidTransport)
        self.assertIsNone(deps.transport)
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
