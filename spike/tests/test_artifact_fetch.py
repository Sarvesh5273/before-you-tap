"""Tests for linked screenshot artifacts (artifact_fetch.py) and reconcile
failure preservation.

Everything runs with the socket guard installed. No real host is contacted,
no Keychain is read, and the real artifacts/validation tree is never written.
``HttpsArtifactFetcher`` is used only with a patched opener, or under the
socket guard to show that its real socket path fails closed. Mock results
prove local behavior only; they say nothing about live sfs.monid.ai behavior.
"""
import io
import json
import os
import ssl
import types
import unittest
import urllib.error
import urllib.request
from collections import Counter
from decimal import Decimal

from spike import validate as V
from spike.byt_spike import artifact_fetch as F
from spike.byt_spike import capture as C
from spike.byt_spike import evidence, states
from spike.byt_spike import monid_adapter as A
from spike.byt_spike.ledger import BATCH_ID, Ledger, Quote, Reported, Unreported
from spike.byt_spike.mock_provider import MockTransport
from spike.byt_spike.monid_adapter import RunRecord
from spike.byt_spike.transport import HttpResult
from spike.tests import net_guard
from spike.tests.report_scenario import ipinfo, png_b64
from spike.tests.test_capture import JPEG, LOGIN, png
from spike.tests.test_validate_cli import (LOGIN_HTML, CliBase, FakeLoader, inspect_ok,
                                           listing)

SIG = "SIGSECRET123"
BASE = "https://sfs.monid.ai/artifacts/"


def signed(name, sig=SIG):
    return "%s%s?X-Amz-Credential=AKIAFAKE%%2Fscope&X-Amz-Signature=%s" % (BASE, name, sig)


URL_PNG = signed("shot.png")
URL_JPG = signed("shot.jpg")
PNG = png(4, 3)


def setUpModule():
    net_guard.install()


def tearDownModule():
    net_guard.uninstall()


def rec_with(output, role="render", rid="B1/C1-telstra/render", failure=None):
    r = RunRecord(rid, role, "ident", {})
    r.output = output
    r.provider_http_status = 200
    r.request_sent_at = "2026-12-19T17:00:00Z"
    r.monid_completed_at = "2026-12-19T17:00:05Z"
    r.failure = failure
    return r


def fetch_into(runs, fetcher, mock=True):
    stdout = io.StringIO()
    deps = V.Deps(artifact_fetcher=fetcher, stdout=stdout)
    V._fetch_linked_artifacts(deps, V._Out(deps), runs, mock)
    return stdout.getvalue()


GOOD_LOC = types.SimpleNamespace(adequate=True, pre=types.SimpleNamespace(adequate=True),
                                 post=types.SimpleNamespace(adequate=True))


# ---------------------------------------------------------------------------
# Fakes for HttpsArtifactFetcher (no sockets)
# ---------------------------------------------------------------------------

class FakeResp:
    def __init__(self, body=b"", status=200, headers=None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}
        self.reads = 0
        self.closed = False

    def getcode(self):
        return self.status

    def read(self, n=-1):
        self.reads += 1
        return self._buf.read(n)

    def close(self):
        self.closed = True


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append((req, timeout))
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def https_with(result, **kw):
    f = F.HttpsArtifactFetcher(**kw)
    f._opener = FakeOpener(result)
    return f


class Base(unittest.TestCase):
    def setUp(self):
        net_guard.reset_attempts()

    def tearDown(self):
        self.assertEqual(net_guard.attempts, [])


# ---------------------------------------------------------------------------
# Source precedence and resolution
# ---------------------------------------------------------------------------

class PrecedenceTests(Base):
    def test_base64_path_unchanged_and_link_not_fetched(self):
        fetcher = F.MockArtifactFetcher()
        r = rec_with({"html": LOGIN, "screenshot": png_b64(), "image": URL_PNG})
        fetch_into([r], fetcher)
        self.assertEqual(fetcher.calls, [])
        ev = C.check_render(r)
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_source, "base64")
        self.assertIsNone(ev.screenshot_link)
        self.assertIn("image:link", ev.response_types)

    def test_nested_download_link_expiry_does_not_change_url_safety(self):
        url = (BASE + "expired.png?X-Amz-Date=20000101T000000Z&X-Amz-Expires=1"
               "&X-Amz-Signature=" + SIG)
        fetcher = https_with(FakeResp(PNG, headers={"Content-Type": "image/png"}))
        rec = rec_with({"html": LOGIN, "image": {"download_link": url}})
        fetch_into([rec], fetcher, mock=False)
        self.assertEqual(len(fetcher._opener.requests), 1)
        ev = C.check_render(rec)
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_source, "image")
        self.assertEqual(ev.response_types, ["html:text/html", "image:dict",
                                             "image:fetched:image/png"])
        self.assertIn("X-Amz-Date=<redacted>", ev.screenshot_link)
        self.assertNotIn(SIG, ev.screenshot_link)

    def test_nested_link_extraction_preserves_direct_compatibility_and_order(self):
        self.assertEqual(C.screenshot_links({
            "image": {"download_link": URL_PNG}, "image_jpeg": URL_JPG}),
            [("image", URL_PNG), ("image_jpeg", URL_JPG)])
        for value in ({}, {"url": URL_PNG}, {"download_link": 42},
                      {"download_link": ""}, ["download_link", URL_PNG], None):
            self.assertEqual(C.screenshot_links({"image": value}), [])

    def test_nested_download_link_uses_existing_host_allowlist(self):
        fetcher = F.MockArtifactFetcher()
        rec = rec_with({"html": LOGIN, "image": {
            "download_link": "https://evil.example/a.png?sig=" + SIG}})
        fetch_into([rec], fetcher)
        self.assertEqual(fetcher.calls, [])
        self.assertEqual(len(fetcher.refused), 1)
        self.assertFalse(C.check_render(rec).screenshot_ok)
        self.assertIn(F.R_HOST, rec.screenshot_fetch["reason"])

    def test_image_url_png_fetched(self):
        fetcher = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(body=PNG))
        r = rec_with({"html": LOGIN, "image": URL_PNG})
        fetch_into([r], fetcher)
        self.assertEqual(len(fetcher.calls), 1)
        ev = C.check_render(r)
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_source, "image")
        self.assertEqual(ev.screenshot.media_type, "image/png")
        self.assertEqual(ev.screenshot.byte_size, len(PNG))
        self.assertNotIn(SIG, ev.screenshot_link)
        self.assertIn("X-Amz-Signature=<redacted>", ev.screenshot_link)
        self.assertEqual(ev.response_types, ["html:text/html", "image:link",
                                             "image:fetched:image/png"])
        cr = states.map_case(None, ev, [], GOOD_LOC, case="C1-telstra")
        self.assertEqual(cr.status, states.EVIDENCE_CAPTURED)

    def test_image_jpeg_fallback(self):
        fetcher = F.MockArtifactFetcher().script(URL_JPG, F.RawResponse(
            body=JPEG, content_type="image/jpeg"))
        r = rec_with({"html": LOGIN, "image_jpeg": URL_JPG})
        fetch_into([r], fetcher)
        ev = C.check_render(r)
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_source, "image_jpeg")
        self.assertEqual(ev.screenshot.media_type, "image/jpeg")

    def test_image_failure_falls_back_to_image_jpeg(self):
        fetcher = (F.MockArtifactFetcher()
                   .script(URL_PNG, F.RawResponse(status=404, body=b"", content_type=None))
                   .script(URL_JPG, F.RawResponse(body=JPEG, content_type="image/jpeg")))
        r = rec_with({"html": LOGIN, "image": URL_PNG, "image_jpeg": URL_JPG})
        fetch_into([r], fetcher)
        self.assertEqual(len(fetcher.calls), 2)
        ev = C.check_render(r)
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_source, "image_jpeg")
        self.assertEqual([a["source"] for a in r.screenshot_fetch["attempts"]],
                         ["image", "image_jpeg"])

    def test_invalid_base64_then_link_records_both_reasons(self):
        fetcher = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(
            body=b"<html>x</html>", content_type="text/html"))
        r = rec_with({"html": LOGIN, "screenshot": "@@bad@@", "image": URL_PNG})
        fetch_into([r], fetcher)
        ev = C.check_render(r)
        self.assertFalse(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_base64_reason, "screenshot is not valid base64")
        self.assertIn("text/html is not an image", ev.screenshot_fetch_reason)
        self.assertIn("screenshot is not valid base64", ev.screenshot_reason)
        self.assertIn("image link:", ev.screenshot_reason)

    def test_no_fetcher_configured(self):
        r = rec_with({"html": LOGIN, "image": URL_PNG})
        out = fetch_into([r], None)
        ev = C.check_render(r)
        self.assertFalse(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_fetch_reason, F.R_NOT_CONFIGURED)
        self.assertNotIn(SIG, out)
        cr = states.map_case(None, ev, [], GOOD_LOC, case="C1-telstra")
        self.assertEqual(cr.status, states.PARTIAL_EVIDENCE)
        self.assertEqual(cr.missing_components, ["screenshot"])

    def test_real_fetcher_refused_in_mock_run(self):
        f = https_with(FakeResp(PNG, headers={"Content-Type": "image/png"}))
        r = rec_with({"html": LOGIN, "image": URL_PNG})
        fetch_into([r], f, mock=True)
        self.assertEqual(f._opener.requests, [])
        self.assertFalse(C.check_render(r).screenshot_ok)
        self.assertIn("real fetcher refused", r.screenshot_fetch["reason"])

    def test_gated_or_failed_records_never_fetch(self):
        fetcher = F.MockArtifactFetcher()
        gated = rec_with({"html": LOGIN, "image": URL_PNG})
        gated.gate = states.DUPLICATE_REQUEST
        failed = rec_with({"html": LOGIN, "image": URL_PNG}, failure="provider_error")
        unsent = rec_with({"html": LOGIN, "image": URL_PNG})
        unsent.request_sent_at = None
        fetch_into([gated, failed, unsent], fetcher)
        self.assertEqual(fetcher.calls, [])
        self.assertIsNone(gated.fetched_screenshot)
        self.assertIn("request failed", failed.screenshot_fetch["reason"])


# ---------------------------------------------------------------------------
# Host allowlist
# ---------------------------------------------------------------------------

BAD_URLS = (
    ("http://sfs.monid.ai/a.png?X-Amz-Signature=" + SIG, F.R_NOT_HTTPS),
    ("https://other.example/a.png?X-Amz-Signature=" + SIG, F.R_HOST),
    ("https://sfs.monid.ai.evil.com/a.png?X-Amz-Signature=" + SIG, F.R_HOST),
    ("https://evil.sfs.monid.ai/a.png", F.R_HOST),
    ("https://user:pw@sfs.monid.ai/a.png?X-Amz-Signature=" + SIG, F.R_HOST),
    ("https://sfs.monid.ai@evil.com/a.png", F.R_HOST),
    ("https://sfs.monid.ai:8443/a.png", F.R_HOST),
    ("https://sfs.monid.ai./a.png", F.R_HOST),
    ("ftp://sfs.monid.ai/a.png", F.R_NOT_HTTPS),
    ("https://sfs.monid.ai\\@evil.com/a.png", F.R_BAD_URL),
    ("", F.R_BAD_URL),
)


class AllowlistTests(Base):
    def test_invalid_hosts_refused_before_any_call(self):
        for url, reason in BAD_URLS:
            f = https_with(FakeResp(PNG))
            res = f.fetch(url)
            self.assertFalse(res.ok, url)
            self.assertEqual(res.reason, reason, url)
            self.assertEqual(f._opener.requests, [], url)
            self.assertNotIn(SIG, res.url_sanitized)
            self.assertNotIn("pw@", res.url_sanitized)
            m = F.MockArtifactFetcher().script(url, F.RawResponse(body=PNG))
            self.assertEqual(m.fetch(url).reason, reason)
            self.assertEqual(m.calls, [])
            self.assertEqual(len(m.refused), 1)

    def test_allowed_forms(self):
        for url in ("https://sfs.monid.ai/a.png", "https://SFS.Monid.AI/a.png",
                    "https://sfs.monid.ai:443/a.png?x=1"):
            F.check_artifact_url(url)

    def test_link_with_bad_host_in_output_not_captured(self):
        fetcher = F.MockArtifactFetcher()
        r = rec_with({"html": LOGIN, "image": "https://evil.example/a.png?sig=" + SIG})
        fetch_into([r], fetcher)
        ev = C.check_render(r)
        self.assertFalse(ev.screenshot_ok)
        self.assertEqual(fetcher.calls, [])
        self.assertIn(F.R_HOST, ev.screenshot_reason)
        self.assertNotIn(SIG, json.dumps(r.screenshot_fetch))


# ---------------------------------------------------------------------------
# Redirect, TLS, non-image, oversize, empty
# ---------------------------------------------------------------------------

class ResponseTests(Base):
    def test_redirect_not_followed_mock(self):
        m = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(status=302, body=b""))
        res = m.fetch(URL_PNG)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, F.R_REDIRECT)

    def test_redirect_not_followed_https(self):
        err = urllib.error.HTTPError(URL_PNG, 302, "Found",
                                     {"Location": "https://evil.example/"}, None)
        res = https_with(err).fetch(URL_PNG)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, F.R_REDIRECT)
        self.assertEqual(res.http_status, 302)
        self.assertNotIn(SIG, repr(res))

    def test_no_redirect_handler_returns_none(self):
        h = F._NoRedirect()
        self.assertIsNone(h.redirect_request(None, None, 302, "Found", {}, "https://x/"))

    def test_cert_failure_mock_and_https(self):
        m = F.MockArtifactFetcher().script(URL_PNG, ssl.SSLCertVerificationError("bad cert"))
        self.assertEqual(m.fetch(URL_PNG).reason, "TLS error: SSLCertVerificationError")
        for exc in (ssl.SSLCertVerificationError("certificate verify failed " + SIG),
                    urllib.error.URLError(ssl.SSLCertVerificationError("verify failed"))):
            res = https_with(exc).fetch(URL_PNG)
            self.assertFalse(res.ok)
            self.assertEqual(res.reason, "TLS error: SSLCertVerificationError")
            self.assertNotIn(SIG, res.reason)

    def test_timeout_and_connection_error(self):
        import socket
        self.assertEqual(https_with(socket.timeout("t")).fetch(URL_PNG).reason,
                         "artifact fetch timeout")
        self.assertEqual(https_with(urllib.error.URLError(ConnectionRefusedError()))
                         .fetch(URL_PNG).reason, "connection error: ConnectionRefusedError")

    def test_tls_verification_on(self):
        f = F.HttpsArtifactFetcher()
        https = [h for h in f._opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertEqual(len(https), 1)
        ctx = https[0]._context
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        proxies = [h for h in f._opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertTrue(all(p.proxies == {} for p in proxies))
        self.assertFalse(any(isinstance(h, urllib.request.HTTPCookieProcessor)
                             for h in f._opener.handlers))
        self.assertTrue(any(isinstance(h, F._NoRedirect) for h in f._opener.handlers))

    def test_html_instead_of_image(self):
        cases = (
            F.RawResponse(body=b"<html><body>login</body></html>", content_type="text/html"),
            F.RawResponse(body=PNG, content_type="text/html; charset=utf-8"),
            F.RawResponse(body=b"<html><body>x</body></html>", content_type="image/png"),
            F.RawResponse(body=b"plain text", content_type=None),
            F.RawResponse(body=png(1, 1), content_type="image/png"),
        )
        for raw in cases:
            m = F.MockArtifactFetcher().script(URL_PNG, raw)
            r = rec_with({"html": LOGIN, "image": URL_PNG})
            fetch_into([r], m)
            ev = C.check_render(r)
            self.assertFalse(ev.screenshot_ok, raw)
            self.assertIsNotNone(ev.screenshot)   # hash of the received bytes kept
            self.assertEqual(ev.screenshot.media_type, "application/octet-stream")
            cr = states.map_case(None, ev, [], GOOD_LOC, case="C1-telstra")
            self.assertEqual(cr.status, states.PARTIAL_EVIDENCE)
            self.assertIn("screenshot", cr.missing_components)
            self.assertFalse(cr.capture_success)

    def test_html_via_https_fetcher(self):
        resp = FakeResp(b"<!doctype html><html></html>", headers={"Content-Type": "text/html"})
        res = https_with(resp).fetch(URL_PNG)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, "content type text/html is not an image")
        self.assertTrue(resp.closed)

    def test_oversize_content_length(self):
        m = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(
            body=PNG, content_length=F.MAX_ARTIFACT_BYTES + 1))
        self.assertEqual(m.fetch(URL_PNG).reason, F.R_TOO_LARGE_HEADER)
        resp = FakeResp(PNG, headers={"Content-Type": "image/png",
                                      "Content-Length": str(F.MAX_ARTIFACT_BYTES + 1)})
        res = https_with(resp).fetch(URL_PNG)
        self.assertEqual(res.reason, F.R_TOO_LARGE_HEADER)
        self.assertEqual(resp.reads, 0)
        self.assertIsNone(res.data)

    def test_oversize_streamed(self):
        body = PNG + b"\x00" * 500
        resp = FakeResp(body, headers={"Content-Type": "image/png"})
        res = https_with(resp, max_bytes=100).fetch(URL_PNG)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, F.R_TOO_LARGE)
        self.assertIsNone(res.data)
        self.assertLessEqual(resp._buf.tell(), 101)

    def test_png_ok_via_https_fetcher(self):
        resp = FakeResp(PNG, headers={"Content-Type": "image/png",
                                      "Content-Length": str(len(PNG))})
        res = https_with(resp).fetch(URL_PNG)
        self.assertTrue(res.ok)
        self.assertEqual(res.data, PNG)
        self.assertEqual(res.media_type, "image/png")

    def test_empty_body(self):
        m = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(body=b""))
        self.assertEqual(m.fetch(URL_PNG).reason, F.R_EMPTY)
        res = https_with(FakeResp(b"", headers={"Content-Type": "image/png"})).fetch(URL_PNG)
        self.assertEqual(res.reason, F.R_EMPTY)

    def test_no_credentials_sent(self):
        f = https_with(FakeResp(PNG, headers={"Content-Type": "image/png"}))
        f.fetch(URL_PNG)
        (req, timeout), = f._opener.requests
        self.assertEqual(timeout, F.FETCH_TIMEOUT_S)
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        self.assertEqual(req.full_url, URL_PNG)
        headers = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(headers, {"accept": F.ACCEPT_HEADER, "user-agent": F.USER_AGENT})
        for name in ("authorization", "cookie", "proxy-authorization"):
            self.assertNotIn(name, headers)

    def test_real_socket_path_fails_closed_under_guard(self):
        res = F.HttpsArtifactFetcher().fetch(URL_PNG)
        self.assertFalse(res.ok)
        self.assertIsNone(res.data)
        self.assertNotIn(SIG, res.reason + res.url_sanitized)
        # The guard blocked the attempt; no real socket was created.
        self.assertEqual(len(net_guard.attempts), 1)
        self.assertIn("NetworkBlocked", res.reason)
        net_guard.reset_attempts()


class MissingComponentTests(Base):
    def test_missing_image_and_screenshot_is_partial(self):
        r = rec_with({"html": LOGIN})
        fetch_into([r], F.MockArtifactFetcher())
        ev = C.check_render(r)
        self.assertEqual(ev.screenshot_source, "absent")
        cr = states.map_case(None, ev, [], GOOD_LOC, case="C1-telstra")
        self.assertEqual(cr.status, states.PARTIAL_EVIDENCE)
        self.assertEqual(cr.missing_components, ["screenshot"])

    def test_image_without_html_is_unavailable(self):
        fetcher = F.MockArtifactFetcher().script(URL_PNG, F.RawResponse(body=PNG))
        r = rec_with({"image": URL_PNG})
        fetch_into([r], fetcher)
        ev = C.check_render(r)
        self.assertTrue(ev.screenshot_ok)
        cr = states.map_case(None, ev, None, GOOD_LOC, case="C1-telstra")
        self.assertEqual(cr.status, states.UNAVAILABLE)
        self.assertEqual(cr.unavailable_reason, states.UNPARSEABLE)
        self.assertIsNone(cr.fields)
        self.assertFalse(cr.capture_success)


# ---------------------------------------------------------------------------
# End to end through validate.main
# ---------------------------------------------------------------------------

def run_linked(html, n, link_key=None, url=None, b64=True):
    output = {"html": html}
    if link_key:
        output[link_key] = url
    elif b64:
        output["screenshot"] = png_b64()
    return HttpResult(200, json={
        "runId": "01JFAKE%019d" % n, "status": "COMPLETED",
        "providerResponse": {"httpStatus": 200},
        "price": {"type": "PER_CALL", "currency": "USD", "amount": Decimal("0.001")},
        "cost": {"value": Decimal("0.001"), "currency": "USD"},
        "output": output})


def all_text(root):
    for dirpath, _, names in os.walk(root):
        for n in names:
            with open(os.path.join(dirpath, n), "rb") as f:
                yield os.path.join(dirpath, n), f.read()


class EndToEndTests(CliBase):
    def setUp(self):
        super().setUp()
        self.fetcher = F.MockArtifactFetcher()

    def events(self):
        with open(self.ledger_path) as f:
            return [json.loads(l) for l in f.read().splitlines()[1:]]

    def script_linked_batch(self):
        """Renders carry `image` links; C1's lookup-pre carries an `image_jpeg` link."""
        links = {}
        for i, r in enumerate(self.manifest.requests):
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            if r.role == "render":
                url = signed("%s.png" % r.id.split("/")[1])
                links[r.id] = url
                self.fetcher.script(url, F.RawResponse(body=PNG))
                # The signed link also appears in the page HTML, so the
                # quarantined HTML must be scrubbed too.
                html = LOGIN_HTML.replace("</form>", '</form><img src="%s">' % url)
                self.transport.script("POST", "/v1/run",
                                      run_linked(html, i + 1, "image", url))
            elif r.id == "B1/C1-telstra/lookup-pre":
                url = signed("lookup.jpg")
                links[r.id] = url
                self.fetcher.script(url, F.RawResponse(body=JPEG, content_type="image/jpeg"))
                self.transport.script("POST", "/v1/run",
                                      run_linked(ipinfo("IN"), i + 1, "image_jpeg", url))
            else:
                self.transport.script("POST", "/v1/run", run_linked(ipinfo("IN"), i + 1))
        return links

    def test_linked_batch_spend_isolation_report_and_duplicate(self):
        self.write_auth()
        self.make_ledger()
        links = self.script_linked_batch()
        self.assertEqual(self.main("run", artifact_fetcher=self.fetcher), 0)
        # Spend: exactly 9 inspect + 9 run, no GETs; fetches only via the fetcher.
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/inspect")), 9)
        self.assertEqual(len(self.transport.calls_to("POST", "/v1/run")), 9)
        self.assertEqual(len(self.transport.calls), 18)
        self.assertEqual(len(self.fetcher.calls), len(links))
        self.assertEqual(self.fetcher.refused, [])
        ev = Counter(e["event"] for e in self.events())
        self.assertEqual(ev, Counter(RESERVED=9, SENT=9, SETTLED=9))
        name, rep = self.report()
        self.assertTrue(name.startswith("mock-"))
        self.assertIn(evidence.MOCK_STAMP, rep["title"])
        self.assertEqual(rep["decision"]["outcome"], "PASS_LIMITED")
        self.assertEqual({c["status"] for c in rep["cases"]}, {"evidence_captured"})
        # Parent run IDs, costs and quotes unchanged; nothing counted as a metadata read.
        self.assertEqual([r["monid_run_id"] for r in rep["requests"]],
                         ["01JFAKE%019d" % (i + 1) for i in range(9)])
        self.assertEqual({r["charge"] for r in rep["requests"]}, {"0.001 USD"})
        self.assertEqual({r["quote"]["amountUsd"] for r in rep["requests"]}, {"0.001"})
        self.assertEqual({r["metadata_reads"] for r in rep["requests"]}, {0})
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            self.assertEqual(led.committed_spend(), Decimal("0.009"))
        # Capture records: source, sanitized link, quarantined bytes, withheld.
        evdir = os.path.join(self.root, name)
        for cap in rep["captures"]:
            self.assertEqual(cap["screenshot_source"], "image")
            self.assertTrue(cap["screenshot_ok"])
            self.assertIn("<redacted>", cap["screenshot_link"])
            self.assertTrue(cap["screenshot_fetch"]["ok"])
            shot = cap["screenshot"]
            self.assertEqual(shot["withheld"], evidence.WITHHELD_REASON)
            self.assertFalse(shot["shareable"])
            self.assertTrue(shot["stored_at"].startswith("quarantine/"))
            with open(os.path.join(evdir, shot["stored_at"]), "rb") as f:
                self.assertEqual(f.read(), PNG)
            self.assertIn("image:fetched:image/png",
                          [r for r in rep["requests"]
                           if r["request_id"] == cap["request_id"]][0]["response_types"])
        lj = [l for l in rep["locations"] if l["request_id"] == "B1/C1-telstra/lookup-pre"][0]
        self.assertEqual(lj["screenshot_source"], "image_jpeg")
        self.assertEqual(lj["screenshot"]["media_type"], "image/jpeg")
        self.assertTrue(lj["adequate"])
        with open(os.path.join(evdir, "report.md"), encoding="utf-8") as f:
            md = f.read()
        self.assertIn("Screenshot source: `image`", md)
        # Signed values never written or printed.
        for path, data in all_text(self.dir):
            self.assertNotIn(SIG.encode(), data, path)
            self.assertNotIn(b"AKIAFAKE", data, path)
        self.assertNotIn(SIG, self.stdout.getvalue())

        # `report` rebuild: zero transport calls, zero fetches.
        third, fetch3, loader = MockTransport(), F.MockArtifactFetcher(), FakeLoader()
        self.assertEqual(self.main("report", "--evidence-dir", evdir, transport=third,
                                   artifact_fetcher=fetch3, credential_loader=loader), 0)
        self.assertEqual((third.calls, fetch3.calls, fetch3.refused, loader.calls),
                         ([], [], [], 0))
        with open(os.path.join(evdir, "report.json")) as f:
            rebuilt = json.load(f)
        self.assertEqual([c["screenshot_source"] for c in rebuilt["captures"]],
                         ["image"] * 3)

        # Second `run`: duplicate_request before any send or fetch.
        from datetime import datetime, timezone
        second, fetch2 = MockTransport(), F.MockArtifactFetcher()
        self.assertEqual(self.main("run", transport=second, artifact_fetcher=fetch2,
                                   now=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc)), 0)
        self.assertEqual((second.calls, fetch2.calls), ([], []))
        latest = sorted(os.listdir(self.root))[-1]
        with open(os.path.join(self.root, latest, "report.json")) as f:
            dup = json.load(f)
        self.assertEqual({r["gate"] for r in dup["requests"]}, {"duplicate_request"})
        self.assertEqual(Counter(e["event"] for e in self.events()), ev)
        for path, data in all_text(self.dir):
            self.assertNotIn(SIG.encode(), data, path)

    def test_failed_fetches_leave_spend_unchanged(self):
        self.write_auth()
        self.make_ledger()
        for i, r in enumerate(self.manifest.requests):
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            if r.role == "render":
                url = signed("%s.png" % r.id.split("/")[1])
                self.fetcher.script(url, ssl.SSLCertVerificationError("x"))
                self.transport.script("POST", "/v1/run",
                                      run_linked(LOGIN_HTML, i + 1, "image", url))
            else:
                self.transport.script("POST", "/v1/run", run_linked(ipinfo("IN"), i + 1))
        self.assertEqual(self.main("run", artifact_fetcher=self.fetcher), 0)
        self.assertEqual(len(self.transport.calls), 18)
        self.assertEqual(len(self.fetcher.calls), 3)
        _, rep = self.report()
        self.assertEqual({c["status"] for c in rep["cases"]}, {"partial_evidence"})
        self.assertEqual({tuple(c["missing_components"]) for c in rep["cases"]},
                         {("screenshot",)})
        self.assertEqual(rep["decision"]["outcome"], "FAIL")
        self.assertEqual({r["charge"] for r in rep["requests"]}, {"0.001 USD"})
        self.assertEqual(Counter(e["event"] for e in self.events()),
                         Counter(RESERVED=9, SENT=9, SETTLED=9))


# ---------------------------------------------------------------------------
# Reconcile failure preservation
# ---------------------------------------------------------------------------

RID = "01JFAKE0000000000000000000"


class ReconcileFailureTests(CliBase):
    def seed(self, failure, cost=None, http_status=None):
        self.make_ledger()
        req = self.manifest.requests[0]
        ident = A.identity_for(req)
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            led.reserve(ident, req.id, Quote(amount_usd="0.001",
                                             read_at="2026-12-19T00:00:00Z"))
            led.mark_sent(ident, RID)
            led.settle(ident, cost or Unreported("no response received; counted at quote"),
                       http_status, failure)
        return ident

    def read_back(self, ident):
        with Ledger.open_locked(self.ledger_path, self.lock_path, BATCH_ID,
                                self.manifest.sha256) as led:
            return led.entry(ident)

    def last_event(self):
        with open(self.ledger_path) as f:
            return json.loads(f.read().splitlines()[-1])

    def reconcile_with(self, record):
        self.transport.script("GET", "/v1/runs/" + RID, HttpResult(200, json=record))
        fetcher = F.MockArtifactFetcher()
        self.assertEqual(self.main("reconcile", artifact_fetcher=fetcher), 0)
        self.assertEqual([(c.method, c.path) for c in self.transport.calls],
                         [("GET", "/v1/runs/" + RID)])
        self.assertEqual((fetcher.calls, fetcher.refused), ([], []))

    def test_timeout_failure_kept_when_read_says_completed(self):
        ident = self.seed("timeout")
        self.reconcile_with({"runId": RID, "status": "COMPLETED",
                             "providerResponse": {"httpStatus": 200},
                             "cost": {"value": Decimal("0.001"), "currency": "USD"},
                             "output": {"html": LOGIN_HTML, "image": URL_PNG}})
        e = self.read_back(ident)
        self.assertEqual(e.failure, "timeout")
        self.assertEqual(e.cost, Reported(Decimal("0.001")))
        ev = self.last_event()
        self.assertEqual((ev["event"], ev["failure"]), ("FAILED", "timeout"))

    def test_timeout_failure_kept_when_read_says_failed_cost_unknown(self):
        ident = self.seed("timeout")
        self.reconcile_with({"runId": RID, "status": "FAILED",
                             "providerResponse": {"httpStatus": 502}, "cost": None})
        e = self.read_back(ident)
        self.assertEqual(e.failure, "timeout")
        self.assertIsInstance(e.cost, Unreported)
        self.assertEqual(self.last_event()["event"], "FAILED")

    def test_failed_status_recorded_on_unfailed_entry(self):
        ident = self.seed(None, http_status=200)
        self.reconcile_with({"runId": RID, "status": "FAILED",
                             "providerResponse": {"httpStatus": 200},
                             "cost": {"value": 0, "currency": "USD"}})
        e = self.read_back(ident)
        self.assertEqual(e.failure, "monid_status_FAILED")
        self.assertEqual(e.cost, Reported(Decimal("0")))
        ev = self.last_event()
        self.assertEqual((ev["event"], ev["failure"]), ("FAILED", "monid_status_FAILED"))

    def test_non_2xx_provider_recorded_on_unfailed_entry(self):
        ident = self.seed(None, http_status=200)
        self.reconcile_with({"runId": RID, "status": "COMPLETED",
                             "providerResponse": {"httpStatus": 500}, "cost": None})
        self.assertEqual(self.read_back(ident).failure, "provider_http_500")

    def test_report_after_reconcile_keeps_case_status(self):
        self.write_auth()
        self.make_ledger()
        render_n = None
        for i, r in enumerate(self.manifest.requests):
            self.transport.script("POST", "/v1/inspect", inspect_ok())
            if r.id == "B1/C1-telstra/render":
                render_n = i
                self.transport.script("POST", "/v1/run", HttpResult(200, json={
                    "runId": RID, "status": "FAILED",
                    "providerResponse": {"httpStatus": 500}, "cost": None}))
            else:
                self.transport.script("POST", "/v1/run", run_linked(
                    LOGIN_HTML if r.role == "render" else ipinfo("IN"), i + 1))
        self.assertIsNotNone(render_n)
        self.assertEqual(self.main("run"), 0)
        name, rep = self.report()
        before = [(c["case"], c["status"], c["unavailable_reason"]) for c in rep["cases"]]
        # No output was returned. Since the D6 preflight fix, map_case reads the
        # run's provider HTTP 500 directly, so the case is blocked (not
        # provider_error). This test's purpose is that reconcile preserves it.
        self.assertEqual(before[0], ("C1-telstra", "unavailable", "blocked"))
        # Metadata read claims COMPLETED with output and a cost.
        rec = HttpResult(200, json={"runId": RID, "status": "COMPLETED",
                                    "providerResponse": {"httpStatus": 200},
                                    "cost": {"value": Decimal("0.001"), "currency": "USD"},
                                    "output": {"html": LOGIN_HTML, "screenshot": png_b64()}})
        recon = MockTransport().script("GET", "/v1/runs/" + RID, rec)
        fetcher = F.MockArtifactFetcher()
        self.assertEqual(self.main("reconcile", transport=recon, artifact_fetcher=fetcher), 0)
        self.assertEqual(len(recon.calls), 1)
        self.assertEqual(fetcher.calls, [])
        evdir = os.path.join(self.root, name)
        self.assertEqual(self.main("report", "--evidence-dir", evdir,
                                   transport=MockTransport()), 0)
        with open(os.path.join(evdir, "report.json")) as f:
            rebuilt = json.load(f)
        after = [(c["case"], c["status"], c["unavailable_reason"]) for c in rebuilt["cases"]]
        self.assertEqual(after, before)
        self.assertEqual(rebuilt["decision"], rep["decision"])
        req = [r for r in rebuilt["requests"] if r["request_id"] == "B1/C1-telstra/render"][0]
        self.assertEqual(req["failure"], "provider_error")
        self.assertEqual(req["ledger"]["failure"], "provider_error")
        self.assertEqual(req["charge"], "0.001 USD")
        cap = [c for c in rebuilt["captures"] if c["request_id"] == "B1/C1-telstra/render"]
        self.assertEqual(cap, [c for c in rep["captures"]
                               if c["request_id"] == "B1/C1-telstra/render"])


if __name__ == "__main__":
    unittest.main()
