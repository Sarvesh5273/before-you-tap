"""D6 preflight: each signed-link redaction layer tested on its own.

Layer 1 (source): ``artifact_fetch.sanitize_url`` redacts every query and
fragment value structurally when a fetch result or capture record is built.

Layer 2 (sink): the ``Sanitizer`` in ``Deps.sanitizer``, applied by
``evidence.py`` to every object before writing and by ``validate._Out`` to
every printed line.

Each test runs the full mock batch with the *other* layer disabled and checks
that the signed value is absent from every written file and from stdout. Each
test also runs a control with both layers disabled and checks the signed value
*does* appear. The control proves the disabled layer is really off and the
test is not vacuous, so breaking the layer under test makes its test fail.

The signed link is placed only in ``output.image`` (not in the page HTML), so
the only route to disk is the capture/fetch record that Layer 1 produces.

Mock only: socket guard installed, temp directories, fake credential loader,
MockTransport and MockArtifactFetcher. Nothing here is live evidence.
"""
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from spike import validate as V
from spike.byt_spike import artifact_fetch as F
from spike.byt_spike import manifest as M
from spike.byt_spike.ledger import BATCH_ID, init_ledger
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.sanitize import Sanitizer
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo
from spike.tests.test_artifact_fetch import PNG, all_text, run_linked, signed
from spike.tests.test_validate_cli import (LOGIN_HTML, REAL_ARTIFACTS, REAL_MANIFEST,
                                           FakeLoader, inspect_ok, listing, sha_of)

SIG = "LAYERSIG_7c1e9a"
CRED = "AKIALAYERFAKE"


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


class PassthroughSanitizer(Sanitizer):
    """Layer 2 disabled: nothing is scrubbed on write or print."""

    def sanitize(self, obj):
        return obj

    def scrub_text(self, text):
        return text


def _identity_sanitize_url(url, sanitizer=None):
    """Layer 1 disabled: the raw signed URL is passed through unchanged."""
    return url if isinstance(url, str) else "<non-string url>"


def _signed(name):
    return signed(name, sig=SIG).replace("AKIAFAKE", CRED)


class LayerIsolationTests(unittest.TestCase):
    def setUp(self):
        self.real_listing = listing(REAL_ARTIFACTS)
        self.manifest = M.load_manifest(REAL_MANIFEST)
        self.dirs = []
        net_guard.reset_attempts()

    def tearDown(self):
        for d in self.dirs:
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(listing(REAL_ARTIFACTS), self.real_listing)

    def _write_auth(self, path):
        import json
        rec = {"batchName": BATCH_ID, "manifestSha256": self.manifest.sha256,
               "capUsd": "0.02", "pricePerCallUsd": "0.001",
               "requestIds": list(M.EXPECTED_REQUEST_IDS), "authorizedBy": "Sarvesh",
               "authorizedAt": "2026-12-19T17:00:00Z",
               "typedConfirmation": {"batchName": BATCH_ID,
                                     "manifestSha256Prefix": self.manifest.sha256[:12],
                                     "capUsd": "0.02"}}
        with open(path, "w") as f:
            json.dump(rec, f)

    def _leaks(self, layer1_on, layer2_on):
        """Run the full mock batch; return the list of places the signed value leaked."""
        d = tempfile.mkdtemp(prefix="byt-layers-")
        self.dirs.append(d)
        auth, ledger = os.path.join(d, "auth.json"), os.path.join(d, "ledger.jsonl")
        self._write_auth(auth)
        init_ledger(ledger, BATCH_ID, self.manifest.sha256)
        transport, fetcher = MockTransport(), F.MockArtifactFetcher()
        for i, r in enumerate(self.manifest.requests):
            transport.script("POST", "/v1/inspect", inspect_ok())
            if r.role == "render":
                url = _signed("%s.png" % r.id.split("/")[1])
                fetcher.script(url, F.RawResponse(body=PNG))
                # Link only in output.image; LOGIN_HTML does not contain it.
                transport.script("POST", "/v1/run", run_linked(LOGIN_HTML, i + 1, "image", url))
            else:
                transport.script("POST", "/v1/run", run_linked(ipinfo("IN"), i + 1))
        stdout = io.StringIO()
        deps = V.Deps(manifest_path=REAL_MANIFEST, auth_path=auth, ledger_path=ledger,
                      lock_path=os.path.join(d, "ledger.lock"),
                      evidence_root=os.path.join(d, "evidence"), transport=transport,
                      credential_loader=FakeLoader(), sleep=lambda s: None,
                      stdout=stdout, artifact_fetcher=fetcher,
                      sanitizer=Sanitizer() if layer2_on else PassthroughSanitizer())
        patches = [] if layer1_on else [
            mock.patch.object(F, "sanitize_url", _identity_sanitize_url)]
        for p in patches:
            p.start()
        try:
            rc = V.main(["run"], deps=deps)
        finally:
            for p in patches:
                p.stop()
        self.assertEqual(rc, 0)
        self.assertEqual(len(fetcher.calls), 3)          # the three render links
        self.assertEqual(len(transport.calls_to("POST", "/v1/run")), 9)
        leaks = []
        for path, data in all_text(d):
            if path == auth:
                continue
            if SIG.encode() in data or CRED.encode() in data:
                leaks.append(os.path.relpath(path, d))
        out = stdout.getvalue()
        if SIG in out or CRED in out:
            leaks.append("<stdout>")
        return leaks

    def test_layer1_source_redaction_alone(self):
        """Layer 2 off: sanitize_url alone must keep the signed value off disk."""
        control = self._leaks(layer1_on=False, layer2_on=False)
        self.assertTrue(control, "control: with both layers off the signed value "
                                 "must reach output, else this test proves nothing")
        self.assertEqual(self._leaks(layer1_on=True, layer2_on=False), [])

    def test_layer2_sink_sanitizer_alone(self):
        """Layer 1 off: the write/print Sanitizer alone must keep it off disk."""
        control = self._leaks(layer1_on=False, layer2_on=False)
        self.assertTrue(control, "control: with both layers off the signed value "
                                 "must reach output, else this test proves nothing")
        self.assertEqual(self._leaks(layer1_on=False, layer2_on=True), [])

    def test_sanitize_url_structural_without_shared_sanitizer(self):
        """Layer 1 unit check: redaction does not depend on the Sanitizer's regex."""
        out = F.sanitize_url(_signed("x.png"), PassthroughSanitizer())
        self.assertNotIn(SIG, out)
        self.assertNotIn(CRED, out)
        self.assertIn("X-Amz-Signature=<redacted>", out)
        self.assertTrue(out.startswith("https://sfs.monid.ai/artifacts/x.png?"))
        # Idempotent: a second pass changes nothing.
        self.assertEqual(F.sanitize_url(out, PassthroughSanitizer()), out)


if __name__ == "__main__":
    unittest.main()
