"""Tests for manifest loading and Operator authorization (D2, task 2.1).

Requirements 3.1, 3.2. Every test works on temp copies of the manifest and
temp authorization paths. The real authorization file is never written.
"""

import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from spike.byt_spike import manifest as M
from spike.tests import net_guard

REAL_MANIFEST = M.default_manifest_path()
REAL_AUTH = M.default_auth_path()


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def read_json(path):
    return json.loads(read_bytes(path).decode("utf-8"))


def sha_of(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()


class TTY(io.StringIO):
    def __init__(self, tty=True):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


class AuthTestBase(unittest.TestCase):
    def setUp(self):
        self.real_auth_existed = os.path.exists(REAL_AUTH)
        self.real_manifest_sha = sha_of(REAL_MANIFEST)
        self.dir = tempfile.mkdtemp(prefix="byt-auth-")
        self.manifest_path = os.path.join(self.dir, "batch.json")
        shutil.copyfile(REAL_MANIFEST, self.manifest_path)
        self.auth_path = os.path.join(self.dir, "authorization.json")
        self.manifest = M.load_manifest(self.manifest_path)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        # The real manifest and authorization file are never touched.
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(os.path.exists(REAL_AUTH), self.real_auth_existed)

    def valid_record(self):
        return {
            "batchName": "BYT-SPIKE-00-B1",
            "manifestSha256": self.manifest.sha256,
            "capUsd": "0.02",
            "pricePerCallUsd": "0.001",
            "requestIds": list(M.EXPECTED_REQUEST_IDS),
            "authorizedBy": "Sarvesh",
            "authorizedAt": "2026-12-19T17:00:00Z",
            "typedConfirmation": {
                "batchName": "BYT-SPIKE-00-B1",
                "manifestSha256Prefix": self.manifest.sha256[:12],
                "capUsd": "0.02",
            },
        }

    def write_auth(self, record):
        with open(self.auth_path, "w", encoding="utf-8") as f:
            json.dump(record, f)

    def answers(self, *values):
        it = iter(values)
        return lambda prompt: next(it)

    def authorize(self, *typed, stdin_tty=True, stdout_tty=True):
        return M.write_authorization_interactive(
            self.manifest, self.auth_path, stdin=TTY(stdin_tty), stdout=TTY(stdout_tty),
            input_fn=self.answers(*typed))


class TestManifest(AuthTestBase):
    def test_real_manifest_loads_with_pinned_hash(self):
        m = M.load_manifest(REAL_MANIFEST)
        self.assertEqual(m.sha256, M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(m.request_ids, M.EXPECTED_REQUEST_IDS)
        self.assertEqual(len(m.request_ids), 9)
        self.assertEqual(str(m.cap_usd), "0.02")
        self.assertEqual(str(m.price_per_call_usd), "0.001")
        self.assertEqual(m.request("B1/C2-ledger/render").body["url"],
                         "https://support-wallet-ledger-live-login-cd-five.vercel.app/"
                         "ledger%20form/verify.html/")
        self.assertIsNone(m.request("B1/C4-other/render"))

    def test_load_does_not_write_manifest(self):
        before = os.stat(self.manifest_path).st_mtime_ns
        m = M.load_manifest(self.manifest_path)
        m.data["status"] = "AUTHORIZED"  # copies only
        m.request("B1/C1-telstra/render").body["maxAge"] = 0
        self.assertEqual(os.stat(self.manifest_path).st_mtime_ns, before)
        self.assertEqual(sha_of(self.manifest_path), M.EXPECTED_MANIFEST_SHA256)
        self.assertNotIn("maxAge", m.request("B1/C1-telstra/render").body)
        self.assertEqual(m.data["status"], "PENDING_OPERATOR_AUTHORIZATION")
        self.assertIsNone(m.data["authorization"])

    def test_changed_manifest_bytes_refused(self):
        with open(self.manifest_path, "ab") as f:
            f.write(b" ")
        with self.assertRaises(M.ManifestHashMismatch):
            M.load_manifest(self.manifest_path)
        self.assertTrue(issubclass(M.ManifestHashMismatch, M.NotAuthorized))

    def test_missing_manifest_refused(self):
        with self.assertRaises(M.NotAuthorized):
            M.load_manifest(os.path.join(self.dir, "absent.json"))

    def test_structurally_wrong_manifest_refused(self):
        data = read_json(self.manifest_path)
        variants = []
        v = json.loads(json.dumps(data)); v["requests"] = v["requests"][:8]; variants.append(v)
        v = json.loads(json.dumps(data)); v["requests"][1]["id"] = "B1/C9-x/render"; variants.append(v)
        v = json.loads(json.dumps(data)); v["quote"]["amountUsd"] = 0.002; variants.append(v)
        v = json.loads(json.dumps(data)); v["hardMaximumTotalUsd"] = 0.05; variants.append(v)
        v = json.loads(json.dumps(data)); v["provider"] = "other"; variants.append(v)
        for i, v in enumerate(variants):
            p = os.path.join(self.dir, "variant-%d.json" % i)
            with open(p, "w", encoding="utf-8") as f:
                json.dump(v, f)
            with self.assertRaises(M.NotAuthorized, msg="variant %d" % i):
                M.load_manifest(p, expected_sha256=None)


class TestLoadAuthorization(AuthTestBase):
    def test_missing_file_is_pending(self):
        with self.assertRaises(M.NotAuthorized):
            M.load_authorization(self.auth_path, self.manifest)
        self.assertEqual(M.effective_status(self.manifest, self.auth_path),
                         "PENDING_OPERATOR_AUTHORIZATION")

    def test_real_batch_is_pending(self):
        # No authorization exists for the real batch during development.
        if self.real_auth_existed:
            self.skipTest("operator authorization file present")
        self.assertEqual(M.effective_status(M.load_manifest(REAL_MANIFEST), REAL_AUTH),
                         "PENDING_OPERATOR_AUTHORIZATION")

    def test_valid_record_accepted(self):
        self.write_auth(self.valid_record())
        a = M.load_authorization(self.auth_path, self.manifest)
        self.assertEqual(a.request_ids, M.EXPECTED_REQUEST_IDS)
        self.assertTrue(a.covers("B1/C3-facebook/lookup-post"))
        self.assertFalse(a.covers("B1/C3-facebook/lookup-extra"))
        self.assertEqual(M.effective_status(self.manifest, self.auth_path), "AUTHORIZED")

    def test_each_field_mismatch_refused(self):
        ids = list(M.EXPECTED_REQUEST_IDS)
        mutations = {
            "batchName": "BYT-SPIKE-00-B2",
            "manifestSha256": "0" * 64,
            "capUsd": "0.03",
            "pricePerCallUsd": "0.002",
            "requestIds": ids[:8],
            "authorizedBy": "Kiro",
            "authorizedAt": "2026-12-19 17:00:00",
        }
        cases = [(k, v) for k, v in mutations.items()]
        cases += [
            ("requestIds", list(reversed(ids))),
            ("requestIds", ids + ["B1/C1-telstra/render"]),
            ("capUsd", 0.02),  # float, not a decimal string
            ("pricePerCallUsd", 0.001),
            ("manifestSha256", self.manifest.sha256.upper()),
            ("typedConfirmation", {"batchName": "BYT-SPIKE-00-B1",
                                   "manifestSha256Prefix": "000000000000",
                                   "capUsd": "0.02"}),
            ("typedConfirmation", None),
        ]
        for key, value in cases:
            rec = self.valid_record()
            rec[key] = value
            self.write_auth(rec)
            with self.assertRaises(M.NotAuthorized, msg="%s=%r" % (key, value)):
                M.load_authorization(self.auth_path, self.manifest)
            self.assertEqual(M.effective_status(self.manifest, self.auth_path),
                             "PENDING_OPERATOR_AUTHORIZATION")
        for key in self.valid_record():
            rec = self.valid_record()
            del rec[key]
            self.write_auth(rec)
            with self.assertRaises(M.NotAuthorized, msg="missing %s" % key):
                M.load_authorization(self.auth_path, self.manifest)

    def test_authorization_unbound_after_manifest_change(self):
        self.write_auth(self.valid_record())
        with open(self.manifest_path, "ab") as f:
            f.write(b"\n")
        changed = M.load_manifest(self.manifest_path, expected_sha256=None)
        self.assertNotEqual(changed.sha256, self.manifest.sha256)
        with self.assertRaises(M.NotAuthorized):
            M.load_authorization(self.auth_path, changed)

    def test_corrupt_file_refused(self):
        with open(self.auth_path, "w") as f:
            f.write("{not json")
        with self.assertRaises(M.NotAuthorized):
            M.load_authorization(self.auth_path, self.manifest)


class TestInteractiveAuthorize(AuthTestBase):
    def good_answers(self):
        return ("BYT-SPIKE-00-B1", self.manifest.sha256[:12], "0.02")

    def test_refuses_without_tty(self):
        for stdin_tty, stdout_tty in ((False, True), (True, False), (False, False)):
            asked = []
            with self.assertRaises(M.NotAuthorized):
                M.write_authorization_interactive(
                    self.manifest, self.auth_path, stdin=TTY(stdin_tty),
                    stdout=TTY(stdout_tty), input_fn=lambda p: asked.append(p) or "")
            self.assertEqual(asked, [])  # refused before any prompt
            self.assertFalse(os.path.exists(self.auth_path))

    def test_refuses_with_patched_sys_streams(self):
        with mock.patch("sys.stdin") as si, mock.patch("sys.stdout") as so:
            si.isatty.return_value = False
            so.isatty.return_value = False
            with self.assertRaises(M.NotAuthorized):
                M.write_authorization_interactive(self.manifest, self.auth_path,
                                                  input_fn=self.answers(*self.good_answers()))
        self.assertFalse(os.path.exists(self.auth_path))

    def test_wrong_typed_values_write_nothing(self):
        good = self.good_answers()
        bad_sets = [
            ("BYT-SPIKE-00-B2", good[1], good[2]),
            (good[0], self.manifest.sha256[:11], good[2]),
            (good[0], "0" * 12, good[2]),
            (good[0], good[1], "0.2"),
            (good[0], good[1], "0.020"),
        ]
        for typed in bad_sets:
            with self.assertRaises(M.NotAuthorized, msg=repr(typed)):
                self.authorize(*typed)
            self.assertFalse(os.path.exists(self.auth_path))

    def test_tty_with_correct_confirmations_writes_valid_authorization(self):
        a = self.authorize(*self.good_answers())
        self.assertEqual(a.authorized_by, "Sarvesh")
        self.assertRegex(a.authorized_at, r"Z$")
        self.assertEqual(oct(os.stat(self.auth_path).st_mode & 0o777), "0o600")
        on_disk = read_json(self.auth_path)
        self.assertEqual(on_disk["manifestSha256"], self.manifest.sha256)
        self.assertEqual(on_disk["requestIds"], list(M.EXPECTED_REQUEST_IDS))
        self.assertEqual(on_disk["capUsd"], "0.02")
        self.assertEqual(on_disk["pricePerCallUsd"], "0.001")
        self.assertEqual(on_disk["typedConfirmation"]["manifestSha256Prefix"],
                         self.manifest.sha256[:12])
        self.assertEqual(M.effective_status(self.manifest, self.auth_path), "AUTHORIZED")
        self.assertEqual(sha_of(self.manifest_path), M.EXPECTED_MANIFEST_SHA256)

    def test_never_overwrites_existing_authorization(self):
        self.authorize(*self.good_answers())
        before = read_bytes(self.auth_path)
        with self.assertRaises(M.NotAuthorized):
            self.authorize(*self.good_answers())
        self.assertEqual(read_bytes(self.auth_path), before)


if __name__ == "__main__":
    unittest.main()
