import base64
import hashlib
import json
from pathlib import Path
import shutil
import socket
import tempfile
import unittest

from inspection.authorized import AuthorizedEvidenceProvider
from inspection.core import InspectionService


BUNDLE = Path(__file__).resolve().parents[2] / "evidence" / "authorized" / "bundle.json"
C1_URL = "http://www.telstra-mail-kyc-suite.weebly.com/"
C3_URL = "https://facebook-login-center.vercel.app/"


class AuthorizedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads(BUNDLE.read_text(encoding="utf-8"))
        self.provider = AuthorizedEvidenceProvider(BUNDLE)
        self.service = InspectionService(self.provider)

    def test_real_c1_bundle_preserves_fields_screenshot_and_provenance(self):
        result = self.service.inspect(C1_URL)
        self.assertIs(result["isControlledDemo"], False)
        self.assertEqual(result["status"], "evidence_captured")
        self.assertEqual([field["category"] for field in result["fields"]], ["password", "otp"])
        self.assertEqual(result["location"]["normalizedCountry"], "IN")
        self.assertTrue(result["location"]["adequate"])
        self.assertIn("pass_limited", result["notes"][2].lower())
        self.assertIn("01MA9Z395GVFFH073RDBY6KAHV", result["notes"][1])
        self.assertIn("0.001 USD", result["notes"][1])
        self.assertTrue(any("no new remote inspection or charge" in note for note in result["notes"]))
        prefix, encoded = result["screenshotDataUrl"].split(",", 1)
        self.assertEqual(prefix, "data:image/png;base64")
        data = base64.b64decode(encoded, validate=True)
        expected = self.document["cases"][0]["screenshot"]
        self.assertEqual(hashlib.sha256(data).hexdigest(), expected["sha256"])

    def test_real_c3_bundle_is_not_synthetic(self):
        result = self.service.inspect(C3_URL)
        self.assertEqual(result["status"], "evidence_captured")
        self.assertEqual([field["category"] for field in result["fields"]], ["password"])
        self.assertIn("01MA9Z8NT2Y6V1VNVGEJCBX10Y", result["notes"][1])
        self.assertTrue(result["screenshotDataUrl"].startswith("data:image/jpeg;base64,"))

    def test_unknown_url_is_unavailable_never_controlled_demo(self):
        result = self.service.inspect("https://example.com/no-authorized-capture")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["unavailableReason"], "no_authorized_capture")
        self.assertIs(result["isControlledDemo"], False)
        self.assertEqual(result["fields"], [])
        self.assertIsNone(result["screenshotDataUrl"])
        self.assertNotIn("CONTROLLED DEMO", " ".join(result["notes"]))

    def test_provider_only_reads_bundle_and_images(self):
        original_socket = socket.socket
        def blocked(*args, **kwargs):
            raise AssertionError("authorized evidence provider attempted a socket")
        socket.socket = blocked
        try:
            self.service.inspect(C1_URL)
        finally:
            socket.socket = original_socket

    def test_screenshot_tampering_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="byt-authorized-test-") as directory:
            bundle = Path(directory) / "bundle.json"
            shutil.copytree(BUNDLE.parent, directory, dirs_exist_ok=True)
            path = Path(directory) / self.document["cases"][0]["screenshot"]["file"]
            path.write_bytes(path.read_bytes() + b"tampered")
            with self.assertRaisesRegex(ValueError, "integrity mismatch"):
                AuthorizedEvidenceProvider(bundle)


if __name__ == "__main__":
    unittest.main()
