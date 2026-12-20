"""Socket-guarded, temporary-evidence tests for operator artifact recovery."""

import base64
import copy
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from unittest import mock

from spike import validate as V
from spike.byt_spike import artifact_fetch as F
from spike.byt_spike import evidence as E
from spike.byt_spike import manifest as M
from spike.byt_spike import monid_adapter as A
from spike.byt_spike import outcome
from spike.byt_spike.credentials import Secret
from spike.byt_spike.ledger import BATCH_ID, Ledger, Quote, Reported, init_ledger
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.sanitize import Sanitizer
from spike.byt_spike.transport import HttpResult, TransportTimeout
from spike.byt_spike.capture import slug
from spike.tests import net_guard
from spike.tests.test_capture import JPEG, png

SECRET = "plain-recovery-test-secret-7f39"
SIGNATURE = "UNREGISTERED_SIGNATURE_MUST_NOT_APPEAR"
LOGIN_HTML = ("<html><body><!-- " + SECRET + " --><form action=\"/collect\">"
              "<label for=\"p\">Password</label><input id=\"p\" type=\"password\" name=\"pw\">"
              "</form></body></html>")
SOURCE_NOW = datetime(2026, 12, 20, 14, 57, 15, tzinfo=timezone.utc)
RECOVERY_NOW = datetime(2026, 12, 20, 16, 0, 0, tzinfo=timezone.utc)


def stored_run_id(seq):
    return "01JFAKE%019d" % seq


def ipinfo(city="Mumbai"):
    return json.dumps({"ip": "203.0.113.45", "city": city, "region": "Maharashtra",
                       "country": "IN", "org": "AS64500 Example Telecom",
                       "timezone": "Asia/Kolkata", "note": SECRET})


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


class FakeLoader:
    def __init__(self, sanitizer):
        self.sanitizer = sanitizer
        self.calls = 0

    def __call__(self):
        self.calls += 1
        self.sanitizer.register_secret(SECRET)
        return Secret(SECRET)


class RecoverArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="byt-recover-artifacts-"))
        self.ledger_path = os.path.join(self.root, "ledger.jsonl")
        self.lock_path = os.path.join(self.root, "ledger.lock")
        self.manifest = M.load_manifest(M.default_manifest_path())
        self.sanitizer = Sanitizer()
        self.sanitizer.register_secret(SECRET)
        self.original_runs = []
        self.current_urls = {}
        self.png = png(4, 4)
        self.shot_b64 = base64.b64encode(self.png).decode("ascii")
        self.build_source()
        self.source_dir = self.source_result.path
        net_guard.reset_attempts()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])

    def urls(self, req, prefix):
        base = "https://sfs.monid.ai/artifacts/%s-%s" % (slug(req.id), prefix)
        query = "X-Amz-Signature=" + SIGNATURE + "&token=" + SECRET
        return {"image": base + ".png?" + query, "image_jpeg": base + ".jpg?" + query}

    def build_source(self):
        self.source_runs_by_id = {}
        for req in self.manifest.requests:
            minute = 10 + req.seq
            quote = Quote(Decimal("0.001"),
                          read_at="2026-12-20T14:%02d:00.000000Z" % minute)
            rec = A.RunRecord(req.id, req.role, A.identity_for(req), req.body, quote=quote)
            rec.request_sent_at = "2026-12-20T14:%02d:10.000000Z" % minute
            rec.response_received_at = "2026-12-20T14:%02d:15.000000Z" % minute
            rec.monid_created_at = "2026-12-20T14:%02d:10.500Z" % minute
            rec.monid_started_at = "2026-12-20T14:%02d:11.000Z" % minute
            rec.monid_completed_at = "2026-12-20T14:%02d:14.500Z" % minute
            rec.run_http_status = 200
            rec.provider_http_status = 200
            rec.monid_status = "COMPLETED"
            rec.monid_run_id = stored_run_id(req.seq)
            rec.duration_ms = 5000
            rec.cost = Reported("0.001")
            rec.notes = ["source Authorization: Bearer " + SECRET]
            if req.role == A.RENDER_ROLE:
                old_urls = self.urls(req, "source-expired")
                self.current_urls[req.id] = self.urls(req, "current")
                rec.output = {"html": LOGIN_HTML,
                              "image": {"download_link": old_urls["image"]},
                              "image_jpeg": {"download_link": old_urls["image_jpeg"]}}
            elif req.id == "B1/C2-ledger/lookup-pre":
                rec.failure = A.FAIL_PROVIDER_ERROR
                rec.failure_detail = "monid status FAILED, provider HTTP 503"
                rec.monid_status = "FAILED"
                rec.provider_http_status = 503
                rec.output = {"html": json.dumps({"error": "temporarily unavailable"}),
                              "screenshot": self.shot_b64}
            else:
                rec.output = {"html": ipinfo(city="source-city"), "screenshot": self.shot_b64}
            self.original_runs.append(rec)
            self.source_runs_by_id[rec.request_id] = rec

        source_cases = V.classify(self.original_runs)
        self.source_result = E.write_evidence(
            self.root, self.original_runs, source_cases, outcome.decide(source_cases, mock=False),
            mock=False, sanitizer=self.sanitizer, now=SOURCE_NOW,
            manifest_sha256=self.manifest.sha256)
        self.assertEqual(self.source_result.model["decision"]["outcome"], outcome.FAIL)
        init_ledger(self.ledger_path, BATCH_ID, self.manifest.sha256)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as ledger:
            for rec in self.original_runs:
                ledger.reserve(rec.identity, rec.request_id, rec.quote)
                ledger.mark_sent(rec.identity, rec.monid_run_id)
                ledger.settle(rec.identity, rec.cost, rec.provider_http_status, rec.failure)
        with open(self.ledger_path, "rb") as f:
            self.ledger_before = f.read()

    def snapshot_source(self):
        snapshot = {}
        for dirpath, _, names in os.walk(self.source_dir):
            for name in names:
                path = os.path.join(dirpath, name)
                with open(path, "rb") as f:
                    snapshot[os.path.relpath(path, self.source_dir)] = hashlib.sha256(
                        f.read()).hexdigest()
        return snapshot

    def metadata_results(self, change_c2=True):
        results = {}
        for rec in self.original_runs:
            output = copy.deepcopy(rec.output)
            if rec.role == A.RENDER_ROLE:
                for key in ("image", "image_jpeg"):
                    output[key]["download_link"] = self.current_urls[rec.request_id][key]
            data = {"runId": rec.monid_run_id, "status": rec.monid_status,
                    "providerResponse": {"httpStatus": rec.provider_http_status},
                    "output": output}
            if change_c2 and rec.request_id == "B1/C2-ledger/lookup-pre":
                data["status"] = "COMPLETED"
                data["providerResponse"]["httpStatus"] = 200
                data["output"] = {"html": ipinfo(city="different-current-city"),
                                  "screenshot": self.shot_b64}
            results[rec.monid_run_id] = HttpResult(200, json=data)
        return results

    def invoke(self, *, fetch_failures=(), metadata_overrides=None, change_c2=True):
        source_before = self.snapshot_source()
        transport = MockTransport()
        results = self.metadata_results(change_c2=change_c2)
        results.update(metadata_overrides or {})
        for rec in self.original_runs:
            transport.script("GET", "/v1/runs/" + rec.monid_run_id,
                             results[rec.monid_run_id])
        fetcher = F.MockArtifactFetcher(self.sanitizer)
        for request_id, urls in self.current_urls.items():
            for url in urls.values():
                is_png = url.split("?", 1)[0].endswith(".png")
                body = self.png if is_png else JPEG
                media_type = "image/png" if is_png else "image/jpeg"
                response = (F.RawResponse(status=403, body=b"", content_type=None)
                            if request_id in fetch_failures and url == urls["image"]
                            else F.RawResponse(body=body, content_type=media_type))
                fetcher.script(url, response)
        loader = FakeLoader(self.sanitizer)
        stdout = io.StringIO()
        factory_secrets = []

        def factory(secret):
            factory_secrets.append(secret)
            return transport

        deps = V.Deps(manifest_path=M.default_manifest_path(),
                      auth_path=os.path.join(self.root, "authorization-must-not-change.json"),
                      ledger_path=self.ledger_path, lock_path=self.lock_path,
                      evidence_root=self.root, transport=None, transport_factory=factory,
                      credential_loader=loader, artifact_fetcher=fetcher,
                      sanitizer=self.sanitizer, stdout=stdout,
                      now=lambda: RECOVERY_NOW)
        forbidden = AssertionError("recovery entered a paid or ledger-write path")
        with mock.patch.object(A, "current_quote", side_effect=forbidden), \
                mock.patch.object(A, "run_one", side_effect=forbidden), \
                mock.patch.object(A, "execute", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "reserve", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "mark_sent", side_effect=forbidden), \
                mock.patch.object(V.Ledger, "settle", side_effect=forbidden):
            rc = V.main(["recover-artifacts", "--source-evidence-dir", self.source_dir],
                        deps=deps)
        text = stdout.getvalue()
        self.assertEqual(self.snapshot_source(), source_before)
        with open(self.ledger_path, "rb") as f:
            self.assertEqual(f.read(), self.ledger_before)
        self.assertEqual(loader.calls, 1)
        self.assertEqual(len(factory_secrets), 1)
        self.assertIsInstance(factory_secrets[0], Secret)
        expected_paths = ["/v1/runs/" + rec.monid_run_id for rec in self.original_runs]
        self.assertEqual([c.path for c in transport.calls], expected_paths)
        self.assertTrue(all(c.method == "GET" for c in transport.calls))
        self.assertEqual(transport.pending(), {})
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SIGNATURE, text)
        self.assertEqual(net_guard.attempts, [])
        self.transport = transport
        self.fetcher = fetcher
        path = os.path.join(self.root, "recovery-20261220T160000Z")
        return rc, text, path

    def read_recovery(self, path):
        with open(os.path.join(path, "report.json"), encoding="utf-8") as f:
            model = json.load(f)
        with open(os.path.join(path, "report.md"), encoding="utf-8") as f:
            markdown = f.read()
        for dirpath, _, names in os.walk(path):
            for name in names:
                filename = os.path.join(dirpath, name)
                with open(filename, "rb") as f:
                    data = f.read()
                self.assertNotIn(SECRET.encode(), data)
                self.assertNotIn(SIGNATURE.encode(), data)
        return model, markdown

    def test_success_recovers_valid_images_and_preserves_changed_c2_source_facts(self):
        rc, text, path = self.invoke()
        self.assertEqual(rc, V.EXIT_OK)
        model, markdown = self.read_recovery(path)
        self.assertTrue(model["title"].startswith("ARTIFACT RECOVERY"))
        self.assertEqual(model["decision"]["outcome"], outcome.PASS_LIMITED)
        self.assertEqual(model["decision"]["counted_cases"], ["C1-telstra", "C3-facebook"])
        self.assertNotEqual(os.path.realpath(path), os.path.realpath(self.source_dir))
        self.assertTrue(model["recovery"]["no_new_paid_runs"])
        self.assertEqual(model["recovery"]["paid_run_count"], 0)
        self.assertEqual(model["recovery"]["inspect_call_count"], 0)
        self.assertEqual(model["recovery"]["ledger_change_count"], 0)
        self.assertEqual(model["recovery"]["metadata_read_count"], 9)
        self.assertEqual(model["recovery"]["source_evidence_dir"], self.source_dir)
        self.assertEqual(model["recovery"]["source_cases"], self.source_result.model["cases"])
        self.assertEqual(len(self.fetcher.calls), 3)
        expected_urls = [F.sanitize_url(self.current_urls[r.id]["image"], self.sanitizer)
                         for r in self.manifest.requests if r.role == A.RENDER_ROLE]
        self.assertEqual([c.url_sanitized for c in self.fetcher.calls], expected_urls)
        self.assertTrue(all(".jpg" not in c.url_sanitized for c in self.fetcher.calls))

        captures = {c["request_id"]: c for c in model["captures"]}
        for req in self.manifest.requests:
            if req.role != A.RENDER_ROLE:
                continue
            capture = captures[req.id]
            self.assertTrue(capture["screenshot_ok"])
            self.assertEqual(capture["screenshot_source"], "image")
            self.assertIn("image:dict", capture["response_types"])
            self.assertIn("image_jpeg:dict", capture["response_types"])
            self.assertIn("image:fetched:image/png", capture["response_types"])
            self.assertEqual(len(capture["screenshot_fetch"]["attempts"]), 1)
            shot_path = os.path.join(path, capture["screenshot"]["stored_at"])
            self.assertTrue(shot_path.startswith(os.path.join(path, "quarantine")))
            with open(shot_path, "rb") as f:
                self.assertEqual(f.read(), self.png)

        source_requests = {r["request_id"]: r for r in self.source_result.model["requests"]}
        recovery_requests = {r["request_id"]: r for r in model["requests"]}
        for request_id, source_run in source_requests.items():
            recovered = recovery_requests[request_id]
            for key in ("identity", "monid_run_id", "quote", "cost", "failure",
                        "request_sent_at", "response_received_at", "metadata_reads"):
                self.assertEqual(recovered[key], source_run[key], (request_id, key))
        c2_pre = recovery_requests["B1/C2-ledger/lookup-pre"]
        self.assertEqual(c2_pre["failure"], A.FAIL_PROVIDER_ERROR)
        self.assertEqual(c2_pre["monid_status"], "FAILED")
        self.assertEqual(c2_pre["provider_http_status"], 503)
        obs = next(o for o in model["recovery"]["metadata_reads"]
                   if o["request_id"] == "B1/C2-ledger/lookup-pre")
        self.assertFalse(obs["html_matches_source"])
        self.assertFalse(obs["status_matches_source"])
        self.assertEqual(obs["monid_status"], "COMPLETED")
        self.assertIn("B1/C2-ledger/lookup-pre", markdown)
        self.assertIn("HTML matches source `false`", markdown)
        self.assertIn("Original source case facts", markdown)

    def test_failed_images_do_not_fallback_or_force_success(self):
        rc, text, path = self.invoke(fetch_failures={"B1/C1-telstra/render",
                                                     "B1/C3-facebook/render"},
                                     change_c2=False)
        self.assertEqual(rc, V.EXIT_REFUSED)
        model, _ = self.read_recovery(path)
        self.assertEqual(model["decision"]["outcome"], outcome.FAIL)
        self.assertEqual(len(self.fetcher.calls), 3)
        self.assertTrue(all(".jpg" not in c.url_sanitized for c in self.fetcher.calls))
        captures = {c["request_id"]: c for c in model["captures"]}
        self.assertFalse(captures["B1/C1-telstra/render"]["screenshot_ok"])
        self.assertFalse(captures["B1/C3-facebook/render"]["screenshot_ok"])
        for request_id in ("B1/C1-telstra/render", "B1/C3-facebook/render"):
            self.assertEqual(len(captures[request_id]["screenshot_fetch"]["attempts"]), 1)
            self.assertEqual(captures[request_id]["screenshot_fetch"]["http_status"], 403)
        self.assertTrue(captures["B1/C2-ledger/render"]["screenshot_ok"])
        self.assertIn("Decision_Outcome: FAIL", text)

    def test_metadata_failure_is_not_retried_or_hidden(self):
        override = {self.original_runs[0].monid_run_id: TransportTimeout(
            "sensitive timeout " + SECRET)}
        rc, _, path = self.invoke(metadata_overrides=override, change_c2=False)
        self.assertEqual(rc, V.EXIT_OK)
        model, _ = self.read_recovery(path)
        first = model["recovery"]["metadata_reads"][0]
        self.assertEqual(first["metadata_error"], "TransportTimeout")
        self.assertEqual(first["metadata_attempts"], 1)
        self.assertEqual(len(self.transport.calls), 9)
        self.assertEqual(model["decision"]["outcome"], outcome.INDIA_EXIT_UNCONFIRMED)

    def test_source_run_id_mismatch_refuses_before_network_or_recovery_write(self):
        run_dir = os.path.join(self.source_dir, "runs")
        target = None
        for name in os.listdir(run_dir):
            path = os.path.join(run_dir, name)
            with open(path, encoding="utf-8") as f:
                record = json.load(f)
            if record["request_id"] == "B1/C1-telstra/render":
                target = path
                record["monid_run_id"] = self.original_runs[0].monid_run_id
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(record, f, sort_keys=True, indent=2)
                break
        self.assertIsNotNone(target)
        transport = MockTransport()
        fetcher = F.MockArtifactFetcher(self.sanitizer)
        loader = FakeLoader(self.sanitizer)
        stdout = io.StringIO()
        deps = V.Deps(manifest_path=M.default_manifest_path(), ledger_path=self.ledger_path,
                      lock_path=self.lock_path, evidence_root=self.root, transport=transport,
                      credential_loader=loader, artifact_fetcher=fetcher,
                      sanitizer=self.sanitizer, stdout=stdout, now=lambda: RECOVERY_NOW)
        rc = V.main(["recover-artifacts", "--source-evidence-dir", self.source_dir], deps=deps)
        self.assertEqual(rc, V.EXIT_REFUSED)
        self.assertIn("source run identity or stored run ID does not match", stdout.getvalue())
        self.assertEqual(transport.calls, [])
        self.assertEqual(loader.calls, 0)
        self.assertEqual(fetcher.calls, [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "recovery-20261220T160000Z")))
        with open(self.ledger_path, "rb") as f:
            self.assertEqual(f.read(), self.ledger_before)


if __name__ == "__main__":
    unittest.main()
