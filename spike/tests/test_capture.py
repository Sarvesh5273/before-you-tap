"""Tests for capture.py (D3, task 3.1).

Requirements 4.1, 4.4, 6.4, 6.5, 6.6, 6.7. Local fixtures only, socket guard
installed. Image bytes are generated in-code (struct + zlib) so the PNG
dimensions under test are explicit.
"""
import base64
import hashlib
import os
import struct
import unittest
import zlib

from spike.byt_spike import capture as C
from spike.byt_spike.monid_adapter import RunRecord
from spike.tests import net_guard

HTML_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "html")
RID = "B1/C1-telstra/render"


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


def png(width: int, height: int) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x00\x00\x00" * width for _ in range(height))
    return (C.PNG_MAGIC + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw))
            + _chunk(b"IEND", b""))


JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
NOT_IMAGE = b"GIF89a-not-accepted-here"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def run(output, status=200, completed="2026-12-19T17:00:00Z") -> RunRecord:
    rec = RunRecord(RID, "render", "id", {})
    rec.output = output
    rec.provider_http_status = status
    rec.monid_completed_at = completed
    return rec


LOGIN = fixture("capture_login_page.html")


class ScreenshotTests(unittest.TestCase):
    def test_png_2x2_accepted_with_hash_and_size(self):
        data = png(2, 3)
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(data)}))
        self.assertTrue(ev.screenshot_ok)
        self.assertIsNone(ev.screenshot_reason)
        ref = ev.screenshot
        self.assertEqual(ref.media_type, "image/png")
        self.assertEqual(ref.byte_size, len(data))
        self.assertEqual(ref.sha256, hashlib.sha256(data).hexdigest())
        self.assertFalse(ref.shareable)
        self.assertTrue(ref.stored_at.startswith("quarantine/"))
        self.assertNotIn("://", ref.stored_at)

    def test_png_1x1_rejected(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(png(1, 1))}))
        self.assertFalse(ev.screenshot_ok)
        self.assertIn("too small", ev.screenshot_reason)
        self.assertIsNotNone(ev.screenshot)  # hash still recorded

    def test_png_wide_but_one_pixel_high_rejected(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(png(800, 1))}))
        self.assertFalse(ev.screenshot_ok)

    def test_jpeg_accepted_with_data_url_prefix(self):
        ev = C.check_render(run({"html": LOGIN,
                                 "screenshot": "data:image/jpeg;base64," + b64(JPEG)}))
        self.assertTrue(ev.screenshot_ok)
        self.assertEqual(ev.screenshot.media_type, "image/jpeg")
        self.assertEqual(ev.screenshot.sha256, hashlib.sha256(JPEG).hexdigest())

    def test_non_image_bytes_rejected(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(NOT_IMAGE)}))
        self.assertFalse(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_reason, "not PNG or JPEG magic bytes")
        self.assertEqual(ev.screenshot.media_type, "application/octet-stream")

    def test_invalid_base64_and_non_image_data_url(self):
        for value, reason in (("@@not base64@@", "screenshot is not valid base64"),
                              ("data:text/html;base64," + b64(png(4, 4)),
                               "data URL is not an image type"),
                              (True, "screenshot is not a base64 string"),
                              ("", "screenshot is empty")):
            ev = C.check_render(run({"html": LOGIN, "screenshot": value}))
            self.assertFalse(ev.screenshot_ok, value)
            self.assertEqual(ev.screenshot_reason, reason)
            self.assertIsNone(ev.screenshot)

    def test_missing_screenshot(self):
        ev = C.check_render(run({"html": LOGIN}))
        self.assertFalse(ev.screenshot_ok)
        self.assertEqual(ev.screenshot_reason, "screenshot absent")
        self.assertTrue(ev.parseable_html)  # HTML-without-screenshot path stays parseable


class HtmlTests(unittest.TestCase):
    def test_login_page_parseable_with_artifact_ref(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(png(2, 2))}))
        self.assertTrue(ev.parseable_html)
        self.assertEqual(ev.html_state, C.HTML_OK)
        self.assertEqual(ev.html.media_type, "text/html")
        self.assertEqual(ev.html.sha256, hashlib.sha256(LOGIN.encode()).hexdigest())
        self.assertEqual(ev.html.byte_size, len(LOGIN.encode()))
        self.assertIsNone(ev.bot_check)

    def test_empty_and_whitespace_are_empty(self):
        for html in ("", "  \n\t "):
            ev = C.check_render(run({"html": html}))
            self.assertEqual(ev.html_state, C.HTML_EMPTY)
            self.assertFalse(ev.parseable_html)

    def test_missing_or_non_string_html_is_unparseable_html_absent(self):
        for output in ({}, {"html": None}, {"html": 42}, {"html": ["<p>x</p>"]}, None,
                       "<html>string output</html>"):
            ev = C.check_render(run(output))
            self.assertEqual(ev.html_state, C.HTML_UNPARSEABLE, output)
            self.assertEqual(ev.html_detail, C.HTML_ABSENT_DETAIL)
            self.assertIsNone(ev.html)

    def test_screenshot_with_absent_html_not_parseable(self):
        ev = C.check_render(run({"screenshot": b64(png(2, 2))}))
        self.assertTrue(ev.screenshot_ok)
        self.assertFalse(ev.parseable_html)
        self.assertEqual(ev.html_detail, C.HTML_ABSENT_DETAIL)

    def test_body_without_elements_unparseable(self):
        state, detail = C.html_state(fixture("capture_empty_body.html"))
        self.assertEqual(state, C.HTML_UNPARSEABLE)
        self.assertEqual(detail, "no element inside body")
        self.assertEqual(C.html_state("just some text")[0], C.HTML_UNPARSEABLE)
        self.assertEqual(C.html_state("<html><head><title>t</title></head></html>")[0],
                         C.HTML_UNPARSEABLE)

    def test_implied_body_counts(self):
        self.assertTrue(C.is_parseable_html(fixture("capture_no_body_tag.html")))

    def test_elements_after_body_close_do_not_count(self):
        self.assertFalse(C.is_parseable_html("<body></body><p>late</p>"))


class BotCheckTests(unittest.TestCase):
    def test_signatures(self):
        cases = {
            "capture_cloudflare_challenge.html": C.BOT_CLOUDFLARE_CHALLENGE,
            "capture_cloudflare_block.html": C.BOT_CLOUDFLARE_BLOCK,
            "capture_datadome.html": C.BOT_DATADOME,
            "capture_px_captcha.html": C.BOT_PERIMETERX,
            "capture_recaptcha_only.html": C.BOT_CAPTCHA_ONLY,
        }
        for name, expected in cases.items():
            self.assertEqual(C.detect_bot_check(fixture(name)), expected, name)

    def test_http_200_never_overrides_bot_check(self):
        ev = C.check_render(run({"html": fixture("capture_cloudflare_challenge.html"),
                                 "screenshot": b64(png(4, 4))}, status=200))
        self.assertEqual(ev.http_status, 200)
        self.assertEqual(ev.bot_check, C.BOT_CLOUDFLARE_CHALLENGE)

    def test_recaptcha_with_real_login_is_not_bot_check(self):
        self.assertIsNone(C.detect_bot_check(fixture("capture_recaptcha_with_login.html")))

    def test_other_widgets_alone(self):
        for cls in ("h-captcha", "cf-turnstile"):
            html = '<body><div class="%s"></div><button>go</button></body>' % cls
            self.assertEqual(C.detect_bot_check(html), C.BOT_CAPTCHA_ONLY)

    def test_benign_page_and_non_string(self):
        self.assertIsNone(C.detect_bot_check(LOGIN))
        self.assertIsNone(C.detect_bot_check(None))
        self.assertIsNone(C.detect_bot_check(""))


class CacheAndUrlTests(unittest.TestCase):
    def test_no_indicator_not_reported(self):
        ev = C.check_render(run({"html": LOGIN}))
        self.assertFalse(ev.cached)
        self.assertEqual(ev.freshness, C.NOT_REPORTED)
        self.assertEqual(ev.final_url, C.NOT_REPORTED)

    def test_explicit_cache_hit_and_miss(self):
        self.assertTrue(C.check_render(run({"html": LOGIN, "cached": True})).cached)
        ev = C.check_render(run({"html": LOGIN, "cacheStatus": "HIT"}))
        self.assertTrue(ev.cached)
        self.assertEqual(ev.freshness, "cacheStatus=HIT")
        ev = C.check_render(run({"html": LOGIN, "cached": False}))
        self.assertFalse(ev.cached)
        self.assertEqual(ev.freshness, "cached=false")

    def test_ambiguous_values_are_not_cache_indicators(self):
        for out in ({"cached": "yes"}, {"cache": 1}, {"cacheStatus": "maybe"}):
            out["html"] = LOGIN
            ev = C.check_render(run(out))
            self.assertFalse(ev.cached)
            self.assertEqual(ev.freshness, C.NOT_REPORTED)

    def test_final_url_recorded_only_when_present(self):
        ev = C.check_render(run({"html": LOGIN, "finalUrl": "https://x.test/after?a=1"}))
        self.assertEqual(ev.final_url, "https://x.test/after?a=1")
        self.assertEqual(C.check_render(run({"html": LOGIN, "finalUrl": 3})).final_url,
                         C.NOT_REPORTED)


class ResponseShapeTests(unittest.TestCase):
    def test_response_types_and_capture_time(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(png(2, 2)),
                                 "title": "x", "meta": {}}))
        self.assertEqual(ev.response_types,
                         ["html:text/html", "meta", "screenshot:image/png", "title"])
        self.assertEqual(ev.captured_at, "2026-12-19T17:00:00Z")
        self.assertEqual(ev.request_id, RID)

    def test_artifact_paths_are_relative_quarantine(self):
        ev = C.check_render(run({"html": LOGIN, "screenshot": b64(png(2, 2))}))
        self.assertEqual(ev.html.stored_at, "quarantine/B1__C1-telstra__render.html.html")
        self.assertEqual(ev.screenshot.stored_at,
                         "quarantine/B1__C1-telstra__render.screenshot.png")

    def test_no_network_attempted(self):
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
