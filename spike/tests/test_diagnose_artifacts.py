"""Mock-only safety and structure tests for diagnose-artifacts."""

import io
import json
import os
import shutil
import tempfile
import unittest
from decimal import Decimal
from unittest import mock

from spike import validate as V
from spike.byt_spike import manifest as M
from spike.byt_spike import monid_adapter as A
from spike.byt_spike.credentials import CredentialUnavailable, Secret
from spike.byt_spike.ledger import BATCH_ID, Ledger, Quote, Reported, init_ledger
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.sanitize import Sanitizer
from spike.byt_spike.transport import HttpResult, TransportTimeout
from spike.tests import net_guard

SECRET = "plain-artifact-test-secret-9f8e"
HTML_PAYLOAD = "<html>CONFIDENTIAL_HTML_PAYLOAD</html>"
BASE64_PAYLOAD = "RAW_BASE64_IMAGE_PAYLOAD_MUST_NOT_APPEAR"
SIGNATURE = "unregistered-signature-must-not-appear"
RAW_DETAIL = "arbitrary-non-url-response-value-must-not-appear"


def run_id(index):
    return "01JFAKE%019d" % index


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


class FetchBomb:
    def __init__(self):
        self.calls = 0

    def fetch(self, url):
        self.calls += 1
        raise AssertionError("artifact download attempted")


class DiagnoseArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="byt-diagnose-artifacts-")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.lock_path = os.path.join(self.dir, "ledger.lock")
        self.evidence_root = os.path.join(self.dir, "evidence")
        self.manifest = M.load_manifest(M.default_manifest_path())
        self.render_runs = [(r.id, run_id(r.seq)) for r in self.manifest.requests
                            if r.role == A.RENDER_ROLE]
        self.all_run_ids = {run_id(r.seq) for r in self.manifest.requests}
        net_guard.reset_attempts()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])

    def prepare_ledger(self, include_renders=True):
        init_ledger(self.ledger_path, BATCH_ID, self.manifest.sha256)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as ledger:
            for req in self.manifest.requests:
                if req.role == A.RENDER_ROLE and not include_renders:
                    continue
                identity = A.identity_for(req)
                ledger.reserve(identity, req.id, Quote(Decimal("0.001")))
                ledger.mark_sent(identity, run_id(req.seq))
                ledger.settle(identity, Reported(Decimal("0.001")), 200, None)
        with open(self.ledger_path, "rb") as f:
            return f.read()

    def invoke(self, responses=None, *, include_renders=True, use_factory=False,
               fail_credential=False):
        ledger_before = self.prepare_ledger(include_renders=include_renders)
        transport = MockTransport()
        for request_id, stored_run_id in self.render_runs:
            if responses and stored_run_id in responses:
                transport.script("GET", "/v1/runs/" + stored_run_id,
                                 responses[stored_run_id])
        sanitizer = Sanitizer()
        self.loader = FakeLoader(sanitizer, fail=fail_credential)
        self.fetcher = FetchBomb()
        self.factory_secrets = []
        stdout = io.StringIO()

        def factory(secret):
            self.factory_secrets.append(secret)
            return transport

        deps = V.Deps(
            manifest_path=M.default_manifest_path(),
            auth_path=os.path.join(self.dir, "authorization-must-not-be-written.json"),
            ledger_path=self.ledger_path,
            lock_path=self.lock_path,
            evidence_root=self.evidence_root,
            transport=None if use_factory else transport,
            transport_factory=factory if use_factory else None,
            credential_loader=self.loader,
            artifact_fetcher=self.fetcher,
            sanitizer=sanitizer,
            stdout=stdout,
        )
        forbidden = AssertionError("diagnostic entered a forbidden write or paid path")
        with mock.patch.object(A, "current_quote", side_effect=forbidden), \
                mock.patch.object(A, "run_one", side_effect=forbidden), \
                mock.patch.object(A, "execute", side_effect=forbidden), \
                mock.patch.object(V, "init_ledger", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "reserve", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "mark_sent", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "settle", side_effect=forbidden), \
                mock.patch.object(V, "_fetch_linked_artifacts", side_effect=forbidden), \
                mock.patch.object(V.evidence, "write_evidence", side_effect=forbidden), \
                mock.patch.object(V.capture, "check_render", side_effect=forbidden), \
                mock.patch.object(V.forms, "extract_fields", side_effect=forbidden), \
                mock.patch.object(M, "write_authorization_interactive", side_effect=forbidden):
            rc = V.main(["diagnose-artifacts"], deps=deps)

        text = stdout.getvalue()
        with open(self.ledger_path, "rb") as f:
            self.assertEqual(f.read(), ledger_before)
        self.assertFalse(os.path.exists(self.evidence_root))
        self.assertEqual(self.fetcher.calls, 0)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(HTML_PAYLOAD, text)
        self.assertNotIn(BASE64_PAYLOAD, text)
        self.assertFalse([c for c in transport.calls if c.method == "POST"])
        called_ids = {c.path.rsplit("/", 1)[-1] for c in transport.calls}
        self.assertTrue(called_ids <= set(self.all_run_ids))
        if include_renders:
            self.assertTrue(called_ids <= {rid for _, rid in self.render_runs})
        self.assertEqual(net_guard.attempts, [])
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256):
            pass
        facts = [json.loads(line) for line in text.splitlines() if line.startswith("{")]
        self.last_transport = transport
        return rc, text, facts

    def rich_response(self, stored_run_id):
        return HttpResult(200, json={
            "runId": stored_run_id,
            "status": "COMPLETED",
            "output": {
                "html": HTML_PAYLOAD,
                "screenshot": BASE64_PAYLOAD,
                "screenshot_base64": BASE64_PAYLOAD,
                "image": {
                    "downloadUrl": "https://sfs.monid.ai/render.png?signature="
                                   + SIGNATURE + "&credential=" + SECRET,
                    "mimeType": "image/png",
                    "size": 12345,
                    "metadata": {
                        "href": "https://cdn.example.test/nested?signature=" + SIGNATURE,
                    },
                    "base64": BASE64_PAYLOAD,
                    "variants": [{
                        "url": "https://cdn.example.test/variant?token=" + SECRET,
                        "width": 640,
                    }],
                },
                "image_jpeg": {
                    "url": "https://sfs.monid.ai/render.jpg?signature=" + SIGNATURE,
                    "base64Data": BASE64_PAYLOAD,
                    "nested": {"downloadUrl": "https://cdn.example.test/jpeg"},
                    "height": 480,
                },
                "raw_detail": RAW_DETAIL,
                "secret": SECRET,
            },
        })

    def test_exact_three_render_gets_structure_redaction_and_no_writes(self):
        responses = {rid: self.rich_response(rid) for _, rid in self.render_runs}
        rc, text, facts = self.invoke(responses, use_factory=True)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(self.loader.calls, 1)
        self.assertEqual(len(self.factory_secrets), 1)
        self.assertIsInstance(self.factory_secrets[0], Secret)
        self.assertEqual([(c.method, c.path) for c in self.last_transport.calls],
                         [("GET", "/v1/runs/" + rid) for _, rid in self.render_runs])
        self.assertEqual(self.last_transport.pending(), {})
        self.assertTrue(all(c.timeout_s == A.POLL_REQUEST_TIMEOUT_S
                            for c in self.last_transport.calls))
        self.assertEqual([(f["request_id"], f["run_id"]) for f in facts], self.render_runs)
        self.assertIn("metadata only, not a paid render", text)
        self.assertNotIn(SIGNATURE, text)
        self.assertNotIn(RAW_DETAIL, text)
        self.assertNotIn("mimeType\", \"image/png", text)

        for fact in facts:
            self.assertTrue(fact["metadata_only"])
            self.assertFalse(fact["paid_render"])
            self.assertEqual(fact["metadata_attempts"], 1)
            self.assertEqual(fact["http_status"], 200)
            self.assertEqual(fact["run_status"], "COMPLETED")
            self.assertEqual(fact["output_base64_keys"], ["screenshot_base64"])
            self.assertTrue(fact["output_base64_data_omitted"])
            self.assertIn("html", fact["output_keys"])
            self.assertIn("raw_detail", fact["output_keys"])

            image = fact["image"]
            self.assertTrue(image["present"])
            self.assertEqual(image["json_type"], "object")
            self.assertEqual(image["keys"], ["base64", "downloadUrl", "metadata",
                                             "mimeType", "size", "variants"])
            url = image["fields"]["downloadUrl"]["url"]
            self.assertIn("signature=<redacted>", url)
            self.assertIn("credential=<redacted>", url)
            self.assertEqual(image["fields"]["downloadUrl"]["string_kind"], "url")
            self.assertEqual(image["fields"]["mimeType"]["string_kind"], "non_url")
            self.assertNotIn("value", image["fields"]["mimeType"])
            self.assertEqual(image["fields"]["size"]["json_type"], "number")
            base64 = image["fields"]["base64"]
            self.assertTrue(base64["base64_related"])
            self.assertTrue(base64["data_omitted"])
            self.assertEqual(base64["string_kind"], "omitted")
            href = image["fields"]["metadata"]["fields"]["href"]
            self.assertIn("signature=<redacted>", href["url"])
            variant = image["fields"]["variants"]["items"][0]
            self.assertEqual(variant["fields"]["width"]["json_type"], "number")
            self.assertIn("token=<redacted>", variant["fields"]["url"]["url"])

            jpeg = fact["image_jpeg"]
            self.assertTrue(jpeg["present"])
            self.assertEqual(jpeg["fields"]["height"]["json_type"], "number")
            self.assertTrue(jpeg["fields"]["base64Data"]["data_omitted"])
            self.assertIn("signature=<redacted>", jpeg["fields"]["url"]["url"])
            nested_url = jpeg["fields"]["nested"]["fields"]["downloadUrl"]["url"]
            self.assertEqual(nested_url, "https://cdn.example.test/jpeg")

    def test_failures_do_not_retry_and_string_or_null_image_shapes_are_safe(self):
        first, second, third = self.render_runs
        responses = {
            first[1]: TransportTimeout("raw timeout " + SECRET),
            second[1]: HttpResult(500, text="raw server body " + HTML_PAYLOAD + SECRET),
            third[1]: HttpResult(200, json={
                "runId": third[1], "status": "COMPLETED",
                "output": {
                    "html": HTML_PAYLOAD,
                    "image": "https://sfs.monid.ai/direct.png?signature=" + SIGNATURE,
                    "image_jpeg": None,
                },
            }),
        }
        rc, text, facts = self.invoke(responses)
        self.assertEqual(rc, V.EXIT_OK)
        self.assertEqual(self.loader.calls, 1)
        self.assertEqual([c.path for c in self.last_transport.calls],
                         ["/v1/runs/" + rid for _, rid in self.render_runs])
        self.assertEqual(self.last_transport.pending(), {})
        self.assertEqual(facts[0]["metadata_error"], "TransportTimeout")
        self.assertEqual(facts[0]["metadata_attempts"], 1)
        self.assertEqual(facts[1]["metadata_error"], "http_status_not_2xx")
        self.assertEqual(facts[1]["http_status"], 500)
        self.assertNotIn("raw timeout", text)
        self.assertNotIn("raw server body", text)
        self.assertEqual(facts[2]["image"]["json_type"], "string")
        self.assertEqual(facts[2]["image"]["string_kind"], "url")
        self.assertIn("signature=<redacted>", facts[2]["image"]["url"])
        self.assertEqual(facts[2]["image_jpeg"],
                         {"json_type": "null", "present": True})
        self.assertNotIn(SIGNATURE, text)

    def test_lookup_only_ledger_never_uses_other_run_ids_or_credentials(self):
        rc, text, facts = self.invoke(include_renders=False)
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertEqual(self.loader.calls, 0)
        self.assertEqual(self.last_transport.calls, [])
        self.assertIn("no existing render run IDs", text)
        self.assertEqual(len(facts), 3)
        for fact, (request_id, _) in zip(facts, self.render_runs):
            self.assertEqual(fact["request_id"], request_id)
            self.assertIsNone(fact["run_id"])
            self.assertEqual(fact["metadata_attempts"], 0)
            self.assertEqual(fact["metadata_error"], "render_run_id_missing_or_invalid")

    def test_credential_failure_sends_nothing_and_preserves_ledger(self):
        responses = {rid: self.rich_response(rid) for _, rid in self.render_runs}
        rc, text, facts = self.invoke(responses, fail_credential=True)
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertEqual(self.loader.calls, 1)
        self.assertEqual(self.last_transport.calls, [])
        self.assertEqual(facts, [])
        self.assertIn("no metadata requests sent", text)
        self.assertNotIn("sensitive loader output", text)


if __name__ == "__main__":
    unittest.main()
