"""Tests for credentials.py and sanitize.py (D2, task 2.2; Requirement 9.11).

The real Keychain is never read: ``subprocess.run`` is replaced by a fake in
every credential test, and a guard fails the test if the real one is reached.
Only fake secrets are used.
"""
import json
import subprocess
import unittest
from unittest import mock

from spike.byt_spike import credentials as C
from spike.byt_spike import sanitize as S
from spike.tests import net_guard

FAKE = "monid_live_FAKE_TEST_ONLY_123"
FAKE_PLAIN = "fake-plain-secret-TEST-ONLY-9f8e"  # no monid_live_ prefix


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


class FakeRun:
    """Records calls; returns a scripted CompletedProcess or raises."""

    def __init__(self, stdout=b"", returncode=0, exc=None):
        self.stdout, self.returncode, self.exc = stdout, returncode, exc
        self.calls = []

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(args, self.returncode, self.stdout, None)


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.sanitizer = S.Sanitizer()

    def load(self, fake):
        with mock.patch.object(C.subprocess, "run", fake):
            return C.load_monid_key(self.sanitizer)

    def test_argv_and_stderr_discarded(self):
        fake = FakeRun(stdout=(FAKE + "\n").encode())
        secret = self.load(fake)
        self.assertEqual(len(fake.calls), 1)
        args, kwargs = fake.calls[0]
        self.assertIsInstance(args, list)
        self.assertEqual(args[1:], ["find-generic-password", "-s",
                                    "burn-the-chat-monid-validation", "-w"])
        self.assertTrue(args[0].endswith("security"))
        self.assertFalse(kwargs.get("shell", False))
        self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIn("timeout", kwargs)
        self.assertEqual(secret.reveal_for_auth_header(), FAKE)

    def test_repr_str_format_redacted(self):
        secret = self.load(FakeRun(stdout=FAKE.encode()))
        for rendered in (repr(secret), str(secret), "%s" % secret,
                         "{}".format(secret), f"{secret!r}", repr([secret])):
            self.assertNotIn(FAKE, rendered)
            self.assertIn("<redacted>", rendered)
        with self.assertRaises(AttributeError):
            secret.x = 1
        with self.assertRaises(TypeError):
            import pickle
            pickle.dumps(secret)

    def test_registers_with_sanitizer(self):
        self.load(FakeRun(stdout=(FAKE_PLAIN + "\n").encode()))
        out = self.sanitizer.sanitize({"note": "key is " + FAKE_PLAIN})
        self.assertNotIn(FAKE_PLAIN, json.dumps(out))

    def test_nonzero_exit_excludes_output(self):
        fake = FakeRun(stdout=b"partial " + FAKE.encode(), returncode=44)
        with self.assertRaises(C.CredentialUnavailable) as cm:
            self.load(fake)
        self.assertNotIn(FAKE, str(cm.exception))
        self.assertNotIn("partial", str(cm.exception))

    def test_timeout_excludes_output_and_chain(self):
        exc = subprocess.TimeoutExpired(cmd="security", timeout=1, output=FAKE.encode())
        with self.assertRaises(C.CredentialUnavailable) as cm:
            self.load(FakeRun(exc=exc))
        self.assertNotIn(FAKE, str(cm.exception))
        self.assertIsNone(cm.exception.__cause__)
        self.assertTrue(cm.exception.__suppress_context__)

    def test_missing_binary(self):
        with self.assertRaises(C.CredentialUnavailable):
            self.load(FakeRun(exc=FileNotFoundError("security")))

    def test_empty_value(self):
        with self.assertRaises(C.CredentialUnavailable):
            self.load(FakeRun(stdout=b"\n"))

    def test_no_keychain_access_at_import(self):
        # Fresh interpreter: subprocess.run/Popen raise if used during import.
        import os
        import sys
        code = ("import subprocess\n"
                "def boom(*a, **k): raise SystemExit('keychain touched at import')\n"
                "subprocess.run = boom\nsubprocess.Popen = boom\n"
                "import spike.byt_spike.credentials\nprint('ok')\n")
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        proc = subprocess.run([sys.executable, "-c", code], cwd=root,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), b"ok")


class SanitizerTests(unittest.TestCase):
    def setUp(self):
        self.s = S.Sanitizer()
        self.s.register_secret(FAKE_PLAIN)

    def dump(self, obj):
        return json.dumps(self.s.sanitize(obj))

    def test_literal(self):
        out = self.dump("prefix " + FAKE_PLAIN + " suffix")
        self.assertNotIn(FAKE_PLAIN, out)
        self.assertIn("prefix <redacted> suffix", out)

    def test_monid_live_token(self):
        self.assertEqual(self.s.sanitize("k=" + FAKE + "!"), "k=<redacted>!")

    def test_bearer(self):
        out = self.s.sanitize("Bearer abc.def-ghi")
        self.assertEqual(out, "Bearer <redacted>")

    def test_headers_case_insensitive(self):
        out = self.s.sanitize({"headers": {
            "AUTHORIZATION": "Basic Zm9vOmJhcg==", "cookie": "sid=1",
            "Set-Cookie": "sid=2; Path=/", "Content-Type": "application/json"}})
        h = out["headers"]
        self.assertEqual(h["AUTHORIZATION"], "<redacted>")
        self.assertEqual(h["cookie"], "<redacted>")
        self.assertEqual(h["Set-Cookie"], "<redacted>")
        self.assertEqual(h["Content-Type"], "application/json")

    def test_header_lines_in_text(self):
        out = self.s.sanitize("GET /\nAuthorization: Basic Zm9v\nSet-Cookie: sid=9\nX: y")
        self.assertNotIn("Zm9v", out)
        self.assertNotIn("sid=9", out)
        self.assertIn("X: y", out)

    def test_secret_named_keys(self):
        obj = {k: "value-" + k for k in
               ("token", "apiKey", "API_KEY", "Secret", "password", "Cookie", "session")}
        obj["url_count"] = 3
        out = self.s.sanitize(obj)
        for k in obj:
            if k != "url_count":
                self.assertEqual(out[k], "<redacted>", k)
        self.assertEqual(out["url_count"], 3)

    def test_url_query_values(self):
        out = self.s.sanitize("see https://ex.test/p?a=1&token=xyz&flag#frag=2 end")
        self.assertEqual(
            out, "see https://ex.test/p?a=<redacted>&token=<redacted>&<redacted>"
                 "#frag=<redacted> end")
        self.assertEqual(self.s.sanitize("https://ipinfo.io/json"), "https://ipinfo.io/json")

    def test_url_query_after_literal_secret(self):
        # Regression (found in 4.3): a registered secret in an early query value
        # must not stop redaction of later query values in the same URL.
        out = self.s.sanitize("go https://ex.test/p?token=" + FAKE_PLAIN
                              + "&x=leak1&y=leak2#f=leak3 done")
        self.assertEqual(out, "go https://ex.test/p?token=<redacted>&x=<redacted>"
                              "&y=<redacted>#f=<redacted> done")
        self.assertNotIn("leak", out)
        self.assertNotIn(FAKE_PLAIN, out)
        # Secret in the path, query after it.
        out = self.s.sanitize("https://ex.test/" + FAKE_PLAIN + "/p?a=leak1")
        self.assertEqual(out, "https://ex.test/<redacted>/p?a=<redacted>")

    def test_url_redaction_idempotent(self):
        for text in ("see https://ex.test/p?a=1&token=xyz&flag#frag=2 end",
                     "https://ex.test/p?token=" + FAKE_PLAIN + "&x=1",
                     "https://ex.test/?k=" + FAKE_PLAIN,
                     "Bearer abc Authorization: zz https://h.test/?q=" + FAKE):
            once = self.s.sanitize(text)
            self.assertEqual(self.s.sanitize(once), once, text)
            self.assertNotIn("<redacted><redacted>", once)
            self.assertNotIn("<redacted><redacted>", self.s.sanitize(once))

    def test_nested_structures_and_no_mutation(self):
        obj = {"a": [{"b": ("x", FAKE_PLAIN)}, "Bearer " + FAKE],
               "c": {"d": {"session": {"deep": 1}}},
               "e": "https://x.test/?k=" + FAKE_PLAIN,
               FAKE_PLAIN: "key-is-secret", "n": None, "f": 1.5, "t": True,
               "raw": b"bytes"}
        before = repr(obj)
        out = self.dump(obj)
        self.assertNotIn(FAKE_PLAIN, out)
        self.assertNotIn(FAKE, out)
        self.assertNotIn("monid_live_", out)
        self.assertEqual(repr(obj), before)

    def test_url_encoded_literal(self):
        self.s.register_secret("a b/c+d")
        out = self.s.sanitize("q a%20b%2Fc%2Bd and a+b%2Fc%2Bd")
        self.assertNotIn("a%20b", out)
        self.assertNotIn("a+b%2F", out)

    def test_escape_page_text(self):
        self.assertEqual(S.escape_page_text('<a href="x">&</a>'),
                         "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;")
        self.assertEqual(S.escape_page_text(None), "")


if __name__ == "__main__":
    unittest.main()
