"""Tests for states.py (D3, task 3.3).

Requirements 4.2, 4.3, 6.1, 6.2, 6.3, 6.8, 6.9, 6.10, 6.11 (and the
fixture-driven part of 6.13). Local fixtures and in-code images only, socket
guard installed. Render evidence is built through the real
``capture.check_render`` from a ``RunRecord``; location inputs are simple
test doubles that satisfy ``states.LocationLike`` (D4 implements
location.py). These prove local behavior only.
"""
import base64
import os
import struct
import unittest
import zlib
from types import SimpleNamespace

from spike.byt_spike import capture as C
from spike.byt_spike import states as S
from spike.byt_spike.forms import extract_fields
from spike.byt_spike.monid_adapter import RunRecord
from spike.tests import net_guard

HTML_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "html")
RID = "B1/C1-telstra/render"
CASE = "C1-telstra"


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    net_guard.uninstall()


def fixture(name: str) -> str:
    with open(os.path.join(HTML_DIR, name), encoding="utf-8") as f:
        return f.read()


def _chunk(kind: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))


def png(width: int = 4, height: int = 3) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x00\x00\x00" * width for _ in range(height))
    return (C.PNG_MAGIC + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw))
            + _chunk(b"IEND", b""))


SHOT = base64.b64encode(png()).decode("ascii")
LOGIN = fixture("capture_login_page.html")


def render(output, status=200):
    rec = RunRecord(RID, "render", "id", {})
    rec.output = output
    rec.provider_http_status = status
    rec.monid_completed_at = "2026-12-19T17:00:00Z"
    return C.check_render(rec)


def loc(pre=True, post=True, agree=None):
    """Test double satisfying states.LocationLike."""
    if agree is None:
        agree = pre and post
    return SimpleNamespace(adequate=agree, pre=SimpleNamespace(adequate=pre),
                           post=SimpleNamespace(adequate=post))


GOOD_LOC = loc()


def strings_of(result):
    """Every status/label/message string the mapper produced (not page data)."""
    out = [result.status, result.unavailable_reason, result.detail, result.form_extraction]
    out += result.missing_components + result.notes
    if result.prior_result is not None:
        out += strings_of(result.prior_result)
    return [s for s in out if isinstance(s, str)]


class Base(unittest.TestCase):
    def assert_unavailable(self, result, reason):
        self.assertEqual(result.status, S.UNAVAILABLE)
        self.assertEqual(result.unavailable_reason, reason)
        self.assertIsNone(result.fields)
        self.assertEqual(result.form_extraction, S.FORM_NOT_PERFORMED)
        self.assertEqual(result.missing_components, [])
        self.assertFalse(result.capture_success)
        self.assert_honest(result)

    def assert_honest(self, result):
        for s in strings_of(result):
            for word in S.FORBIDDEN_WORDS:
                self.assertNotIn(word, s.lower(), "%r in %r" % (word, s))


class GateReasonTests(Base):
    """Rule 1: each gate refusal gives unavailable with that reason."""

    def test_each_gate_reason(self):
        for gate in (S.LEDGER_UNAVAILABLE, S.NOT_AUTHORIZED, S.NO_CURRENT_QUOTE,
                     S.CAP_EXCEEDED):
            with self.subTest(gate=gate):
                r = S.map_case(gate, None, None, None, case=CASE)
                self.assert_unavailable(r, gate)

    def test_gate_wins_over_good_render(self):
        good = render({"html": LOGIN, "screenshot": SHOT})
        r = S.map_case(S.CAP_EXCEEDED, good, extract_fields(LOGIN), GOOD_LOC, case=CASE)
        self.assert_unavailable(r, S.CAP_EXCEEDED)

    def test_duplicate_reports_prior_result_alongside(self):
        prior = S.map_case(None, render({"html": LOGIN, "screenshot": SHOT}),
                           extract_fields(LOGIN), GOOD_LOC, case=CASE)
        r = S.map_case(S.DUPLICATE_REQUEST, None, None, None, case=CASE, prior_result=prior)
        self.assert_unavailable(r, S.DUPLICATE_REQUEST)
        self.assertIs(r.prior_result, prior)
        self.assertEqual(r.prior_result.status, S.EVIDENCE_CAPTURED)


class AttemptReasonTests(Base):
    """Rules 2 to 5, fixture-driven."""

    def test_timeout(self):
        r = S.map_case(None, None, None, GOOD_LOC, case=CASE, failure="timeout",
                       failure_detail="client timeout after 90 s")
        self.assert_unavailable(r, S.TIMEOUT)

    def test_blocked_http_4xx_and_5xx(self):
        for status in (403, 451, 503):
            with self.subTest(status=status):
                ev = render({"html": LOGIN, "screenshot": SHOT}, status=status)
                # adapter labels provider non-2xx as provider_error; mapper refines to blocked
                r = S.map_case(None, ev, extract_fields(LOGIN), GOOD_LOC, case=CASE,
                               failure="provider_error")
                self.assert_unavailable(r, S.BLOCKED)
                self.assertIn(str(status), r.detail)

    def test_blocked_network_or_provider_block(self):
        r = S.map_case(None, None, None, GOOD_LOC, case=CASE, failure="blocked")
        self.assert_unavailable(r, S.BLOCKED)

    def test_provider_error(self):
        r = S.map_case(None, None, None, GOOD_LOC, case=CASE, failure="provider_error",
                       failure_detail="monid status FAILED, provider HTTP None")
        self.assert_unavailable(r, S.PROVIDER_ERROR)

    def test_no_render_without_failure_is_provider_error(self):
        self.assert_unavailable(S.map_case(None, None, None, GOOD_LOC, case=CASE),
                                S.PROVIDER_ERROR)

    def test_cached(self):
        ev = render({"html": LOGIN, "screenshot": SHOT, "cached": True})
        r = S.map_case(None, ev, extract_fields(LOGIN), GOOD_LOC, case=CASE)
        self.assert_unavailable(r, S.CACHED)

    def test_bot_check_on_http_200(self):
        for name in ("capture_cloudflare_challenge.html", "capture_cloudflare_block.html",
                     "capture_datadome.html", "capture_px_captcha.html",
                     "capture_recaptcha_only.html"):
            with self.subTest(fixture=name):
                html = fixture(name)
                ev = render({"html": html, "screenshot": SHOT}, status=200)
                r = S.map_case(None, ev, extract_fields(html), GOOD_LOC, case=CASE)
                self.assert_unavailable(r, S.BOT_CHECK)

    def test_empty(self):
        ev = render({"html": "   \n", "screenshot": SHOT})
        self.assert_unavailable(S.map_case(None, ev, None, GOOD_LOC, case=CASE), S.EMPTY)

    def test_unparseable(self):
        html = fixture("capture_empty_body.html")
        ev = render({"html": html, "screenshot": SHOT})
        self.assert_unavailable(S.map_case(None, ev, None, GOOD_LOC, case=CASE),
                                S.UNPARSEABLE)

    def test_screenshot_only_absent_html_is_unavailable(self):
        """Req 4.3: a screenshot alone credits no capture and no form finding."""
        ev = render({"screenshot": SHOT})
        self.assertTrue(ev.screenshot_ok)
        r = S.map_case(None, ev, None, GOOD_LOC, case=CASE)
        self.assert_unavailable(r, S.UNPARSEABLE)
        self.assertEqual(r.detail, C.HTML_ABSENT_DETAIL)
        self.assertEqual(r.screenshot_sha256, ev.screenshot.sha256)

    def test_forbidden_words_removed_from_provider_detail(self):
        r = S.map_case(None, None, None, GOOD_LOC, case=CASE, failure="provider_error",
                       failure_detail="page looked Safe and CLEAN, verified upstream")
        self.assert_unavailable(r, S.PROVIDER_ERROR)


class PartialAndCapturedTests(Base):
    def test_html_without_screenshot_is_partial(self):
        ev = render({"html": LOGIN})
        fields = extract_fields(LOGIN)
        r = S.map_case(None, ev, fields, GOOD_LOC, case=CASE)
        self.assertEqual(r.status, S.PARTIAL_EVIDENCE)
        self.assertEqual(r.missing_components, [S.MISSING_SCREENSHOT])
        self.assertEqual(r.fields, fields)
        self.assertEqual(r.form_extraction, S.FORM_PERFORMED)
        self.assertFalse(r.capture_success)
        self.assertIsNone(r.unavailable_reason)
        self.assert_honest(r)

    def test_html_with_failed_location_is_partial_and_capture_success(self):
        ev = render({"html": LOGIN, "screenshot": SHOT})
        fields = extract_fields(LOGIN)
        r = S.map_case(None, ev, fields, loc(pre=True, post=False), case=CASE)
        self.assertEqual(r.status, S.PARTIAL_EVIDENCE)
        self.assertEqual(r.missing_components,
                         [S.MISSING_LOCATION_POST, S.MISSING_LOCATION_AGREEMENT])
        self.assertEqual([f.category for f in r.fields], ["password"])
        self.assertTrue(r.capture_success)
        self.assert_honest(r)

    def test_missing_location_names_all_location_components(self):
        ev = render({"html": LOGIN, "screenshot": SHOT})
        r = S.map_case(None, ev, extract_fields(LOGIN), None, case=CASE)
        self.assertEqual(r.missing_components,
                         [S.MISSING_LOCATION_PRE, S.MISSING_LOCATION_POST,
                          S.MISSING_LOCATION_AGREEMENT])

    def test_disagreeing_adequate_lookups_name_agreement_only(self):
        ev = render({"html": LOGIN, "screenshot": SHOT})
        r = S.map_case(None, ev, extract_fields(LOGIN), loc(True, True, agree=False),
                       case=CASE)
        self.assertEqual(r.missing_components, [S.MISSING_LOCATION_AGREEMENT])

    def test_failed_form_extraction_is_partial(self):
        ev = render({"html": LOGIN, "screenshot": SHOT})
        r = S.map_case(None, ev, None, GOOD_LOC, case=CASE)
        self.assertEqual(r.status, S.PARTIAL_EVIDENCE)
        self.assertEqual(r.missing_components, [S.MISSING_FORM_EXTRACTION])
        self.assertIsNone(r.fields)
        self.assertEqual(r.form_extraction, S.FORM_NOT_PERFORMED)

    def test_full_success_is_evidence_captured(self):
        html = fixture("forms_otp.html")
        ev = render({"html": html, "screenshot": SHOT})
        fields = extract_fields(html)
        r = S.map_case(None, ev, fields, GOOD_LOC, case=CASE)
        self.assertEqual(r.status, S.EVIDENCE_CAPTURED)
        self.assertEqual(r.missing_components, [])
        self.assertTrue(r.capture_success)
        self.assertEqual(r.form_extraction, S.FORM_PERFORMED)
        self.assertEqual(r.fields, fields)
        self.assertIsNone(r.unavailable_reason)
        self.assert_honest(r)

    def test_benign_page_reports_empty_list_not_none(self):
        html = fixture("forms_benign.html")
        ev = render({"html": html, "screenshot": SHOT})
        r = S.map_case(None, ev, extract_fields(html), GOOD_LOC, case=CASE)
        self.assertEqual(r.status, S.EVIDENCE_CAPTURED)
        self.assertEqual(r.fields, [])


class CaptureSuccessTests(unittest.TestCase):
    def test_formula(self):
        self.assertTrue(S.capture_success(render({"html": LOGIN, "screenshot": SHOT})))
        self.assertFalse(S.capture_success(render({"html": LOGIN})))
        self.assertFalse(S.capture_success(render({"screenshot": SHOT})))
        bot = fixture("capture_datadome.html")
        self.assertFalse(S.capture_success(render({"html": bot, "screenshot": SHOT})))
        self.assertFalse(S.capture_success(None))


class TotalityAndWordingTests(Base):
    """Every combination below yields exactly one status; no forbidden wording."""

    def test_combinations(self):
        renders = [None,
                   render({"html": LOGIN, "screenshot": SHOT}),
                   render({"html": LOGIN}),
                   render({"screenshot": SHOT}),
                   render({"html": ""}),
                   render({"html": LOGIN, "screenshot": SHOT}, status=500),
                   render({"html": LOGIN, "screenshot": SHOT, "cacheStatus": "HIT"}),
                   render({"html": fixture("capture_px_captcha.html"), "screenshot": SHOT})]
        gates = [None] + sorted(S.GATE_REASONS)
        failures = [None, "timeout", "provider_error", "blocked"]
        locations = [None, GOOD_LOC, loc(False, True), loc(True, True, agree=False)]
        n = 0
        for g in gates:
            for ev in renders:
                for fl in failures:
                    for lc in locations:
                        for fields in (None, extract_fields(LOGIN)):
                            r = S.map_case(g, ev, fields, lc, case=CASE, failure=fl)
                            n += 1
                            self.assertIn(r.status, S.CASE_STATUSES)
                            self.assert_honest(r)
                            if r.status == S.UNAVAILABLE:
                                self.assertIn(r.unavailable_reason, S.UNAVAILABLE_REASONS)
                                self.assertIsNone(r.fields)
                                self.assertEqual(r.form_extraction, S.FORM_NOT_PERFORMED)
                            else:
                                self.assertIsNone(r.unavailable_reason)
                                self.assertTrue(ev is not None and ev.parseable_html)
                            if r.status == S.PARTIAL_EVIDENCE:
                                self.assertTrue(r.missing_components)
                                self.assertTrue(set(r.missing_components)
                                                <= set(S.MISSING_COMPONENTS))
                            if r.status == S.EVIDENCE_CAPTURED:
                                self.assertTrue(r.capture_success)
                                self.assertIs(lc, GOOD_LOC)
                                self.assertIsNotNone(r.fields)
        self.assertEqual(n, len(gates) * len(renders) * len(failures) * len(locations) * 2)
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
