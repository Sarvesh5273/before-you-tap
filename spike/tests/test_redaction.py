"""Seeded-secret redaction scan (D5, task 5.3). Requirement 9.13.

A known fake credential and other fake secrets are seeded into MockTransport
responses (HttpResult headers and JSON, page HTML, ipinfo payloads, final and
redirect URLs, secret-named keys). The real CLI entry point then runs
``run``, ``report``, ``reconcile`` and ``report`` again with temp paths and a
programmatically written temp authorization bound to the real manifest hash.
Every written file (including quarantine/), the temp ledger, the
authorization file, captured stdout/stderr, Python logging output, warnings
and the MockTransport call log are scanned for the seeded values.

MockTransport and the socket guard only: no network, no provider, no real
Keychain. This proves local redaction behavior only.
"""
import contextlib
import hashlib
import io
import json
import logging
import os
import re
import shutil
import tempfile
import traceback
import unittest
import warnings
from decimal import Decimal
from urllib.parse import quote, quote_plus

from spike import validate as V
from spike.byt_spike import manifest as M
from spike.byt_spike.credentials import Secret
from spike.byt_spike.ledger import BATCH_ID, init_ledger
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.sanitize import REDACTED, Sanitizer
from spike.byt_spike.transport import HttpResult
from spike.tests import net_guard
from spike.tests.report_scenario import png_b64

REAL_MANIFEST = M.default_manifest_path()
REAL_ARTIFACTS = os.path.dirname(REAL_MANIFEST)

# Seeded fake values. None of these is a real credential.
FAKE_SECRET = "monid_live_FAKE_REDACTION_TEST_7f3a"
OTHER_TOKEN = "monid_live_OTHERtoken_55aa"
BEARER_VALUE = "fakeBearer-REDACTION-88zz"
COOKIE_VALUE = "COOKIEVAL_sess_4411"
SET_COOKIE_VALUE = "SETCOOKIEVAL_sid_4422"
AUTH_HEADER_VALUE = "AUTHHDRVAL_basic_4433"
QUERY_TOKEN = "RAWQUERY_token_9101"
QUERY_APIKEY = "RAWQUERY_apikey_9102"
REDIRECT_TOKEN = "RAWREDIRECT_token_9103"
KEY_VALUES = {  # values placed under secret-named JSON keys
    "token": "KEYVAL_token_7001", "apiKey": "KEYVAL_apiKey_7002",
    "api_key": "KEYVAL_api_key_7003", "secret": "KEYVAL_secret_7004",
    "password": "KEYVAL_password_7005", "cookie": "KEYVAL_cookie_7006",
    "session": "KEYVAL_session_7007",
}

# Literal needles that must never appear anywhere scanned.
LITERAL_NEEDLES = sorted({
    FAKE_SECRET, quote(FAKE_SECRET, safe=""), quote_plus(FAKE_SECRET),
    OTHER_TOKEN, BEARER_VALUE, COOKIE_VALUE, SET_COOKIE_VALUE, AUTH_HEADER_VALUE,
    QUERY_TOKEN, QUERY_APIKEY, REDIRECT_TOKEN, *KEY_VALUES.values(),
})
# Pattern needles.
MONID_TOKEN_PATTERN = re.compile(r"monid_live_[A-Za-z0-9_\-]+")
BEARER_PATTERN = re.compile(r"Bearer\s+(?!<redacted>|&lt;redacted&gt;)\S+", re.IGNORECASE)
PATTERN_NEEDLES = (MONID_TOKEN_PATTERN, BEARER_PATTERN)

RUN_ID_UNREPORTED = "01JFAKE0000000000000000009"  # ULID, cost left unreported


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


def find_leaks(text):
    """Return a list of (needle, context) for every seeded value found in text."""
    hits = []
    for n in LITERAL_NEEDLES:
        i = text.find(n)
        if i >= 0:
            hits.append((n, text[max(0, i - 40): i + len(n) + 40]))
    for p in PATTERN_NEEDLES:
        for m in p.finditer(text):
            hits.append((p.pattern, text[max(0, m.start() - 40): m.end() + 40]))
    return hits


class FakeCredentialLoader:
    """Stands in for credentials.load_monid_key: registers, then wraps."""

    def __init__(self, sanitizer):
        self.sanitizer = sanitizer
        self.calls = 0

    def __call__(self):
        self.calls += 1
        self.sanitizer.register_secret(FAKE_SECRET)
        return Secret(FAKE_SECRET)


def leaky_headers():
    return {
        "Authorization": "Bearer " + BEARER_VALUE,
        "Cookie": "sid=" + COOKIE_VALUE,
        "Set-Cookie": "sid=%s; Path=/; HttpOnly" % SET_COOKIE_VALUE,
        "Location": "https://redirect.invalid/next?token=%s" % REDIRECT_TOKEN,
        "X-Debug": "key %s and %s" % (FAKE_SECRET, OTHER_TOKEN),
        "Content-Type": "application/json",
    }


def render_html():
    return (
        "<html><head><title>Sign in</title>"
        "<meta name=\"k\" content=\"%(secret)s\"></head><body>"
        "<!-- Authorization: %(auth)s -->\n"
        "<!-- Cookie: sid=%(cookie)s -->\n"
        "<p>Ref %(secret)s / %(enc)s / %(other)s / Bearer %(bearer)s</p>"
        "<a href=\"https://phish.invalid/go?token=%(qt)s&apiKey=%(qa)s\">next</a>"
        "<form action=\"https://collect.invalid/post?token=%(qt)s\">"
        "<label for=\"pw\">Password</label><input id=\"pw\" type=\"password\" name=\"pw\">"
        "<input type=\"hidden\" name=\"k\" value=\"%(secret)s\">"
        "</form></body></html>"
        % {"secret": FAKE_SECRET, "enc": quote_plus(FAKE_SECRET), "other": OTHER_TOKEN,
           "bearer": BEARER_VALUE, "auth": AUTH_HEADER_VALUE, "cookie": COOKIE_VALUE,
           "qt": QUERY_TOKEN, "qa": QUERY_APIKEY})


def ipinfo_payload():
    return json.dumps({
        "ip": "203.0.113.45", "city": "Mumbai", "region": "Maharashtra", "country": "IN",
        "org": "AS64500 Example Telecom", "timezone": "Asia/Kolkata",
        "readme": "https://ipinfo.io/missingauth?token=%s" % QUERY_TOKEN,
        "note": "%s Bearer %s %s" % (FAKE_SECRET, BEARER_VALUE, OTHER_TOKEN),
    })


def run_response(n, html, *, report_cost=True):
    run_id = RUN_ID_UNREPORTED if not report_cost else "01JFAKE%019d" % n
    data = {
        "runId": run_id, "status": "COMPLETED",
        "providerResponse": {"httpStatus": 200, "headers": leaky_headers()},
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "cost": ({"value": Decimal("0.001"), "currency": "USD"} if report_cost else None),
        "debug": "used Bearer %s with %s" % (BEARER_VALUE, FAKE_SECRET),
        "output": {
            "html": html, "screenshot": png_b64(),
            "finalUrl": "https://final.invalid/%s/p?token=%s&apiKey=%s"
                        % (FAKE_SECRET, QUERY_TOKEN, QUERY_APIKEY),
            "redirect": "https://redirect.invalid/next?token=%s" % REDIRECT_TOKEN,
            "redirectChain": ["https://a.invalid/?apiKey=%s" % QUERY_APIKEY,
                              "https://b.invalid/?token=%s" % REDIRECT_TOKEN],
            "headers": leaky_headers(),
            "meta": dict(KEY_VALUES),
        },
    }
    data.update(KEY_VALUES)
    return HttpResult(200, json=data, headers=leaky_headers(),
                      received_at="2026-12-19T17:00:%02d.000000Z" % n)


def inspect_response():
    return HttpResult(200, json={
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "token": KEY_VALUES["token"], "note": "Bearer " + BEARER_VALUE},
        headers=leaky_headers())


class RedactionEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.real_listing = listing(REAL_ARTIFACTS)
        self.dir = tempfile.mkdtemp(prefix="byt-redaction-")
        self.auth_path = os.path.join(self.dir, "auth.json")
        self.ledger_path = os.path.join(self.dir, "ledger.jsonl")
        self.lock_path = os.path.join(self.dir, "ledger.lock")
        self.root = os.path.join(self.dir, "evidence")
        self.manifest = M.load_manifest(REAL_MANIFEST)
        net_guard.reset_attempts()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.assertEqual(net_guard.attempts, [])
        self.assertEqual(sha_of(REAL_MANIFEST), M.EXPECTED_MANIFEST_SHA256)
        self.assertEqual(listing(REAL_ARTIFACTS), self.real_listing)

    def write_auth(self):
        rec = {"batchName": BATCH_ID, "manifestSha256": self.manifest.sha256,
               "capUsd": "0.02", "pricePerCallUsd": "0.001",
               "requestIds": list(M.EXPECTED_REQUEST_IDS), "authorizedBy": "Sarvesh",
               "authorizedAt": "2026-12-19T17:00:00Z",
               "typedConfirmation": {"batchName": BATCH_ID,
                                     "manifestSha256Prefix": self.manifest.sha256[:12],
                                     "capUsd": "0.02"}}
        with open(self.auth_path, "w") as f:
            json.dump(rec, f)

    def invoke(self, argv, transport, sanitizer, loader):
        """Run validate.main capturing deps stdout, sys stdout/stderr, logs, warnings."""
        out, sys_out, sys_err, log_buf = (io.StringIO() for _ in range(4))
        handler = logging.StreamHandler(log_buf)
        handler.setLevel(logging.DEBUG)
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        logging.captureWarnings(True)
        try:
            with warnings.catch_warnings(record=True) as caught, \
                    contextlib.redirect_stdout(sys_out), contextlib.redirect_stderr(sys_err):
                warnings.simplefilter("always")
                deps = V.Deps(manifest_path=REAL_MANIFEST, auth_path=self.auth_path,
                              ledger_path=self.ledger_path, lock_path=self.lock_path,
                              evidence_root=self.root, transport=transport,
                              credential_loader=loader, sleep=lambda s: None,
                              sanitizer=sanitizer, stdout=out)
                code = V.main(argv, deps=deps)
        finally:
            logging.captureWarnings(False)
            root.removeHandler(handler)
            root.setLevel(old_level)
        texts = {"deps.stdout": out.getvalue(), "sys.stdout": sys_out.getvalue(),
                 "sys.stderr": sys_err.getvalue(), "logging": log_buf.getvalue(),
                 "warnings": "\n".join(str(w.message) for w in caught)}
        return code, texts

    def scan_files(self):
        leaks = {}
        paths = [self.auth_path, self.ledger_path]
        for dirpath, _, names in os.walk(self.root):
            paths.extend(os.path.join(dirpath, n) for n in names)
        for p in paths:
            with open(p, "rb") as f:
                text = f.read().decode("utf-8", errors="replace")
            hits = find_leaks(text)
            if hits:
                leaks[os.path.relpath(p, self.dir)] = hits
        return paths, leaks

    def test_seeded_secrets_never_written_or_printed(self):
        self.write_auth()
        init_ledger(self.ledger_path, BATCH_ID, self.manifest.sha256)

        transport = MockTransport()
        for i, r in enumerate(self.manifest.requests):
            transport.script("POST", "/v1/inspect", inspect_response())
            html = render_html() if r.role == "render" else ipinfo_payload()
            # The last request leaves cost unreported so reconcile has work.
            transport.script("POST", "/v1/run",
                             run_response(i + 1, html, report_cost=(i != 8)))

        # Control: every needle is present in the seeded inputs, so the scan can fire.
        seeded = render_html() + ipinfo_payload() + json.dumps(
            run_response(1, "").json, default=str) + json.dumps(leaky_headers())
        found = {n for n, _ in find_leaks(seeded)}
        self.assertTrue(set(LITERAL_NEEDLES) - {quote(FAKE_SECRET, safe=""),
                                                quote_plus(FAKE_SECRET)} <= found)
        self.assertTrue({p.pattern for p in PATTERN_NEEDLES} <= found)

        captured = {}
        run_san = Sanitizer()
        run_loader = FakeCredentialLoader(run_san)
        code, texts = self.invoke(["run"], transport, run_san, run_loader)
        self.assertEqual(code, 0, texts)
        self.assertEqual(run_loader.calls, 1)
        self.assertEqual(len(transport.calls_to("POST", "/v1/run")), 9)
        self.assertEqual(transport.pending(), {})
        captured.update({"run/" + k: v for k, v in texts.items()})

        # report: a fresh process would have no registered secret.
        code, texts = self.invoke(["report"], MockTransport(), Sanitizer(), None)
        self.assertEqual(code, 0, texts)
        captured.update({"report1/" + k: v for k, v in texts.items()})

        # reconcile: metadata read whose response also carries seeded values.
        rec_transport = MockTransport()
        rec_transport.script("GET", "/v1/runs/" + RUN_ID_UNREPORTED, HttpResult(
            200, json={"runId": RUN_ID_UNREPORTED, "status": "COMPLETED",
                       "providerResponse": {"httpStatus": 200, "headers": leaky_headers()},
                       "cost": {"value": Decimal("0.001"), "currency": "USD"},
                       "debug": "Bearer %s %s" % (BEARER_VALUE, FAKE_SECRET),
                       **KEY_VALUES},
            headers=leaky_headers()))
        rec_san = Sanitizer()
        rec_loader = FakeCredentialLoader(rec_san)
        code, texts = self.invoke(["reconcile"], rec_transport, rec_san, rec_loader)
        self.assertEqual(code, 0, texts)
        self.assertEqual([(c.method, c.path) for c in rec_transport.calls],
                         [("GET", "/v1/runs/" + RUN_ID_UNREPORTED)])
        captured.update({"reconcile/" + k: v for k, v in texts.items()})

        code, texts = self.invoke(["report"], MockTransport(), Sanitizer(), None)
        self.assertEqual(code, 0, texts)
        captured.update({"report2/" + k: v for k, v in texts.items()})

        # Every written file, including quarantine/, the ledger and the auth file.
        paths, file_leaks = self.scan_files()
        rels = [os.path.relpath(p, self.root) for p in paths]
        for sub in ("quarantine/", "runs/", "captures/", "locations/", "fields/"):
            self.assertTrue(any(sub in r for r in rels), "no files under %s" % sub)
        self.assertTrue(any(r.endswith("report.md") for r in rels))
        self.assertTrue(any(r.endswith("report.json") for r in rels))
        self.assertEqual(file_leaks, {})

        # Seeded content really reached the written evidence (scan is not vacuous).
        with open(paths[1], encoding="utf-8") as f:
            self.assertIn("SETTLED", f.read())
        all_written = ""
        for p in paths:
            with open(p, "rb") as f:
                all_written += f.read().decode("utf-8", errors="replace")
        self.assertIn(REDACTED, all_written)
        self.assertIn("token=" + REDACTED, all_written)
        quarantined = [p for p in paths if os.sep + "quarantine" + os.sep in p]
        self.assertTrue(quarantined)
        self.assertIn('type="password"', all_written)  # raw page HTML was stored

        # Every captured stream and log.
        stream_leaks = {k: find_leaks(v) for k, v in captured.items() if find_leaks(v)}
        self.assertEqual(stream_leaks, {})
        self.assertIn("Decision_Outcome", captured["run/deps.stdout"])

        # MockTransport never received the credential or an Authorization header.
        for t in (transport, rec_transport):
            log = repr(t.calls) + json.dumps([c.body for c in t.calls], default=str)
            self.assertNotIn(FAKE_SECRET, log)
            self.assertNotIn("Authorization", log)
            self.assertEqual(MONID_TOKEN_PATTERN.findall(log), [])


class SecretReprTest(unittest.TestCase):
    def test_secret_redacted_in_formatting_and_exceptions(self):
        s = Secret(FAKE_SECRET)
        rendered = [str(s), repr(s), "%s" % s, "%r" % (s,), "{}".format(s),
                    f"{s}", f"{s!r}", f"{s:>50}", str([s]), str({"k": s})]
        try:
            raise RuntimeError("failed with %s" % s)
        except RuntimeError as e:
            rendered.append(str(e))
            rendered.append("".join(traceback.format_exception(type(e), e, e.__traceback__)))
        try:
            raise ValueError(s)
        except ValueError as e:
            rendered.append(str(e))
            rendered.append(repr(e))
        for text in rendered:
            self.assertNotIn(FAKE_SECRET, text)
            self.assertIn(REDACTED, text)


if __name__ == "__main__":
    unittest.main()
