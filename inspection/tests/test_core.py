import base64
import unittest
from unittest import mock

from inspection.core import InspectionService, UrlValidationError, extract_fields, validate_and_redact_url
from inspection.providers import ControlledDemoProvider


RESPONSE_KEYS = {
    "schemaVersion", "id", "requestedUrl", "status", "isControlledDemo", "observedAt",
    "screenshotDataUrl", "fields", "location", "missingComponents", "unavailableReason",
    "notes", "nextActions",
}


class UrlValidationTests(unittest.TestCase):
    def test_normalizes_and_redacts_only_sensitive_query_values(self):
        result = validate_and_redact_url(
            "HTTPS://Example.COM/login?next=%2Fhome&token=secret&session_id=abc#password=fragment")
        self.assertEqual(result, "https://example.com/login?next=%2Fhome&token=REDACTED&session_id=REDACTED")
        self.assertNotIn("secret", result)
        self.assertNotIn("fragment", result)

    def test_rejects_local_and_non_http_targets(self):
        targets = (
            "http://localhost/captured", "http://127.0.0.1/captured", "http://[::1]/captured",
            "http://10.0.0.2/captured", "http://printer.local/captured", "http://intranet/captured",
            "file:///etc/passwd", "javascript:alert(1)", "https://user:pass@example.com/captured",
            "https://example.com:99999/captured", "https://example.com\\@127.0.0.1/captured",
        )
        for target in targets:
            with self.subTest(target=target), self.assertRaises(UrlValidationError):
                validate_and_redact_url(target)

    def test_rejects_oversized_and_whitespace_padded_urls(self):
        with self.assertRaises(UrlValidationError):
            validate_and_redact_url(" https://example.com/captured")
        with self.assertRaises(UrlValidationError):
            validate_and_redact_url("https://example.com/" + "a" * 2048)


class ExtractionTests(unittest.TestCase):
    def test_extracts_dom_controls_and_redacts_form_action(self):
        html = """<html><body><p>Do not infer password or cvv from prose.</p>
        <form action='/submit?token=secret&next=home'>
        <label for='pw'>Password</label><input id='pw' type='password'>
        <input name='otpCode' placeholder='Verification code'>
        <textarea name='cardNumber'></textarea><select name='cc-exp'></select>
        </form></body></html>"""
        findings = extract_fields(html)
        self.assertEqual([item["category"] for item in findings], ["password", "otp", "payment"])
        self.assertEqual(findings[0]["rule"], "type=password")
        self.assertEqual(findings[1]["rule"], "name~otp")
        self.assertTrue(all(item["formAction"] == "/submit?token=REDACTED&next=home" for item in findings))

    def test_prose_and_unrelated_fields_do_not_create_findings(self):
        findings = extract_fields("<body><p>password OTP card number CVV</p><input name='company'></body>")
        self.assertEqual(findings, [])

    def test_one_control_can_have_multiple_category_findings(self):
        findings = extract_fields("<input type='password' name='securityCode' autocomplete='cc-csc'>")
        self.assertEqual({item["category"] for item in findings}, {"password", "otp", "payment"})


class ControlledDemoServiceTests(unittest.TestCase):
    def setUp(self):
        self.service = InspectionService(ControlledDemoProvider())

    def inspect(self, scenario):
        return self.service.inspect("https://example.com/%s?token=do-not-return" % scenario)

    def test_captured_contract_and_components(self):
        result = self.inspect("captured")
        self.assertEqual(set(result), RESPONSE_KEYS)
        self.assertEqual(result["schemaVersion"], 1)
        self.assertEqual(result["status"], "evidence_captured")
        self.assertIs(result["isControlledDemo"], True)
        self.assertEqual(result["missingComponents"], [])
        self.assertIsNone(result["unavailableReason"])
        self.assertEqual(result["location"]["level"], "sampled")
        self.assertIn("not same-session", result["location"]["label"])
        self.assertEqual(result["location"]["normalizedCountry"], "IN")
        self.assertEqual([item["category"] for item in result["fields"]], ["password", "otp", "payment"])
        self.assertNotIn("do-not-return", str(result))
        self.assertIn("CONTROLLED DEMO", result["notes"][0])
        prefix, encoded = result["screenshotDataUrl"].split(",", 1)
        self.assertEqual(prefix, "data:image/png;base64")
        self.assertTrue(base64.b64decode(encoded, validate=True).startswith(b"\x89PNG\r\n\x1a\n"))

    def test_partial_retains_fields_and_names_missing_location(self):
        result = self.inspect("partial")
        self.assertEqual(result["status"], "partial_evidence")
        self.assertEqual(result["missingComponents"], ["location"])
        self.assertTrue(result["fields"])
        self.assertIsNotNone(result["screenshotDataUrl"])
        self.assertEqual(result["location"]["level"], "unconfirmed")
        self.assertIsNone(result["unavailableReason"])

    def test_unavailable_never_fakes_form_or_screenshot_findings(self):
        result = self.inspect("unavailable")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["fields"], [])
        self.assertEqual(result["missingComponents"], [])
        self.assertIsNone(result["screenshotDataUrl"])
        self.assertIsNone(result["location"])
        self.assertEqual(result["unavailableReason"], "controlled_demo_capture_unavailable")

    def test_all_controlled_results_disclaim_cloaking_and_offer_official_help(self):
        for scenario in ("captured", "partial", "unavailable"):
            with self.subTest(scenario=scenario):
                result = self.inspect(scenario)
                self.assertEqual(set(result), RESPONSE_KEYS)
                self.assertIn("Anti-cloaking/geo-cloaking resistance is not demonstrated.",
                              result["notes"])
                self.assertEqual([action["id"] for action in result["nextActions"]],
                                 ["copy_summary", "open_official_resource", "new_inspection"])
                official = result["nextActions"][1]
                self.assertEqual(official["url"], "https://cybercrime.gov.in/")
                self.assertIn("https://sancharsaathi.gov.in/sfc/", official["label"])
                self.assertIn("within 30 days", official["label"])
                self.assertIn("call 1930", official["label"])
                self.assertNotIn("recover", official["label"].lower())

    def test_scenarios_are_stable_and_provider_makes_no_socket_calls(self):
        with mock.patch("socket.socket", side_effect=AssertionError("unexpected network access")):
            first = self.inspect("captured")
            second = self.inspect("captured")
        self.assertEqual(first["status"], second["status"])
        self.assertEqual(first["fields"], second["fields"])
        self.assertEqual(first["screenshotDataUrl"], second["screenshotDataUrl"])


if __name__ == "__main__":
    unittest.main()
