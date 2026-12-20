"""Tests for location.py (D4, task 4.1).

Requirements 1.1-1.10. Synthetic ipinfo fixtures only (see
``fixtures/ipinfo/README.md``), socket guard installed, no provider calls.
Lookup run records are real ``monid_adapter.RunRecord`` objects built in
code. These prove local parsing and labeling behavior only. They never prove
a real Indian exit.
"""
import base64
import dataclasses
import os
import struct
import unittest
import zlib

from spike.byt_spike import location as L
from spike.byt_spike import states as S
from spike.byt_spike.monid_adapter import RunRecord
from spike.tests import net_guard

IPINFO_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "ipinfo")
PRE_ID = "B1/C1-telstra/lookup-pre"
POST_ID = "B1/C1-telstra/lookup-post"
RENDER_ID = "B1/C1-telstra/render"
LOOKUP_CFG = {"url": "https://ipinfo.io/json", "screenshot": "top", "geoCode": "in",
              "proxyCountry": "in", "timeout": 60}
RENDER_CFG = {"url": "https://example.invalid/", "screenshot": "full", "geoCode": "in",
              "proxyCountry": "in", "timeout": 60}


def setUpModule():
    net_guard.install()
    net_guard.reset_attempts()


def tearDownModule():
    net_guard.uninstall()


def fixture(name: str) -> str:
    with open(os.path.join(IPINFO_DIR, name), encoding="utf-8") as f:
        return f.read()


def png_b64(w=4, h=4) -> str:
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    data = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + chunk
            + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF))
    return base64.b64encode(data).decode("ascii")


def lookup_run(html, request_id=PRE_ID, role=L.ROLE_PRE, body=None, **kw) -> RunRecord:
    rec = RunRecord(request_id=request_id, role=role, identity="synthetic",
                    body=dict(body or LOOKUP_CFG))
    rec.run_http_status = kw.pop("run_http_status", 200)
    rec.provider_http_status = kw.pop("provider_http_status", 200)
    rec.monid_status = kw.pop("monid_status", "COMPLETED")
    rec.request_sent_at = kw.pop("request_sent_at", "2026-12-19T16:30:00.000000Z")
    rec.response_received_at = kw.pop("response_received_at", "2026-12-19T16:30:05.000000Z")
    rec.monid_completed_at = kw.pop("monid_completed_at", "2026-12-19T16:30:04.500Z")
    output = {"html": html, "screenshot": png_b64()}
    output.update(kw.pop("extra_output", {}))
    rec.output = kw.pop("output", output)
    for k, v in kw.items():
        setattr(rec, k, v)
    return rec


def ev(name, **kw) -> L.LocationEvidence:
    return L.parse_lookup(lookup_run(fixture(name), **kw))


class ParseLookupTest(unittest.TestCase):
    def test_in_payload_adequate(self):
        e = ev("in_mumbai.json")
        self.assertTrue(e.adequate)
        self.assertIsNone(e.inadequate_reason)
        self.assertEqual(e.normalized_country, "IN")
        self.assertEqual(e.country_field, "IN")
        self.assertEqual(e.observed, {"ip": "203.0.x.x", "city": "Mumbai",
                                      "region": "Maharashtra",
                                      "org": "AS64500 Example Telecom",
                                      "timezone": "Asia/Kolkata"})
        self.assertEqual(e.observed_at, "2026-12-19T16:30:04.500Z")
        self.assertEqual(e.payload.kind, "location_payload")
        self.assertTrue(e.payload.stored_at.startswith("quarantine/"))
        self.assertEqual(len(e.payload.sha256), 64)
        self.assertEqual(e.screenshot.media_type, "image/png")
        self.assertEqual(e.freshness, "not reported")

    def test_lowercase_padded_in_normalized(self):
        e = ev("lowercase_in.json")
        self.assertEqual(e.country_field, " in ")
        self.assertEqual(e.normalized_country, "IN")
        self.assertTrue(e.adequate)

    def test_us_payload_not_in(self):
        e = ev("us_ashburn.json")
        self.assertEqual(e.normalized_country, "US")
        self.assertFalse(e.adequate)
        self.assertIn(L.R_NOT_IN, e.inadequate_reason)

    def test_requested_geo_never_used(self):
        # geoCode/proxyCountry "in" on the request, US in the payload -> not IN.
        run = lookup_run(fixture("us_ashburn.json"))
        self.assertEqual(run.body["geoCode"], "in")
        self.assertEqual(run.body["proxyCountry"], "in")
        e = L.parse_lookup(run)
        self.assertEqual(e.normalized_country, "US")
        self.assertFalse(e.adequate)

    def test_other_fields_never_derive_country(self):
        # IN-looking region/timezone/city but no country field -> None.
        e = ev("missing_country.json")
        self.assertIsNone(e.normalized_country)
        self.assertIsNone(e.country_field)
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_COUNTRY_MISSING)

    def test_empty_country(self):
        e = ev("empty_country.json")
        self.assertIsNone(e.normalized_country)
        self.assertEqual(e.inadequate_reason, L.R_COUNTRY_MISSING)

    def test_bogon(self):
        e = ev("bogon.json")
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_BOGON)

    def test_error_payload(self):
        e = ev("error.json")
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_ERROR)

    def test_non_json(self):
        e = ev("non_json.html")
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_UNPARSEABLE)
        self.assertIsNone(e.normalized_country)

    def test_json_in_pre(self):
        e = ev("pre_wrapped.html")
        self.assertTrue(e.adequate)
        self.assertEqual(e.observed["city"], "Pune")
        self.assertEqual(e.observed["ip"], "203.0.x.x")

    def test_escaped_json_in_body(self):
        e = ev("body_escaped.html")
        self.assertTrue(e.adequate)
        self.assertEqual(e.observed["org"], "AS64503 Example & Co")

    def test_non_2xx_run(self):
        e = ev("in_mumbai.json", provider_http_status=503)
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_NON_2XX)
        self.assertEqual(e.normalized_country, "IN")  # recorded, but not adequate
        e2 = ev("in_mumbai.json", run_http_status=500)
        self.assertEqual(e2.inadequate_reason, L.R_NON_2XX)

    def test_failed_or_unsent_run(self):
        self.assertTrue(ev("in_mumbai.json", failure="timeout")
                        .inadequate_reason.startswith(L.R_FAILED))
        self.assertTrue(ev("in_mumbai.json", gate="cap_exceeded")
                        .inadequate_reason.startswith(L.R_NOT_SENT))
        self.assertEqual(ev("in_mumbai.json", monid_status="FAILED").inadequate_reason,
                         L.R_NOT_COMPLETED)

    def test_cached_indicator(self):
        e = ev("in_mumbai.json", extra_output={"cached": True})
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_CACHED)
        self.assertEqual(e.freshness, "cached=true")
        # explicit miss is fine
        self.assertTrue(ev("in_mumbai.json", extra_output={"cacheStatus": "MISS"}).adequate)

    def test_absent_html_and_non_object(self):
        e = L.parse_lookup(lookup_run(None, output={"screenshot": png_b64()}))
        self.assertEqual(e.inadequate_reason, L.R_NO_PAYLOAD)
        self.assertIsNone(e.payload)
        self.assertEqual(L.parse_lookup(lookup_run('["IN"]')).inadequate_reason, L.R_NOT_OBJECT)

    def test_duplicate_country_keys_rejected(self):
        e = L.parse_lookup(lookup_run('{"country": "US", "country": "IN"}'))
        self.assertFalse(e.adequate)
        self.assertEqual(e.inadequate_reason, L.R_DUPLICATE_KEYS)

    def test_invalid_country_forms(self):
        for raw in ('"IND"', '"I1"', '1', 'true', '{"code": "IN"}'):
            e = L.parse_lookup(lookup_run('{"country": %s}' % raw))
            self.assertIsNone(e.normalized_country, raw)
            self.assertFalse(e.adequate, raw)

    def test_screenshot_never_read_for_country(self):
        # A valid screenshot with an unparseable payload stays inadequate.
        e = ev("non_json.html")
        self.assertIsNotNone(e.screenshot)
        self.assertFalse(e.adequate)


class MaskIpTest(unittest.TestCase):
    def test_masking(self):
        self.assertEqual(L.mask_ip("103.21.244.9"), "103.21.x.x")
        self.assertEqual(L.mask_ip("2001:0db8:0000::1"), "2001:db8:x:x:x:x:x:x")
        self.assertEqual(L.mask_ip("not-an-ip"), "<unparseable ip>")
        self.assertEqual(L.mask_ip(42), "<unparseable ip>")
        self.assertIsNone(L.mask_ip(None))

    def test_full_ip_never_in_evidence(self):
        e = ev("in_mumbai.json")
        self.assertNotIn("203.0.113.45", repr(dataclasses.asdict(e)))


class EvaluatePairTest(unittest.TestCase):
    def pair(self, pre_name="in_mumbai.json", post_name="in_chennai.json", **kw):
        pre = ev(pre_name)
        post = ev(post_name, request_id=POST_ID, role=L.ROLE_POST)
        args = dict(pre_cfg=LOOKUP_CFG, render_cfg=RENDER_CFG, post_cfg=LOOKUP_CFG,
                    order_ok=True)
        args.update(kw)
        return L.evaluate_pair(pre, post, **args)

    def test_ip_city_asn_differences_not_disagreement(self):
        se = self.pair()
        self.assertNotEqual(se.pre.observed["ip"], se.post.observed["ip"])
        self.assertNotEqual(se.pre.observed["city"], se.post.observed["city"])
        self.assertNotEqual(se.pre.observed["org"], se.post.observed["org"])
        self.assertTrue(se.adequate)
        self.assertEqual(se.reasons, ())

    def test_label_always_present(self):
        for se in (self.pair(), self.pair(post_name="us_ashburn.json"),
                   self.pair(order_ok=False)):
            self.assertEqual(se.label, "sampled exit\u2014not same-session confirmation")
            self.assertEqual(se.level, "sampled")
        with self.assertRaises(TypeError):
            L.SampledExit(pre=None, post=None, config_identical=True, order_ok=True,
                          adequate=True, label="same-session")

    def test_non_in_side_unconfirmed(self):
        se = self.pair(post_name="us_ashburn.json")
        self.assertFalse(se.adequate)
        self.assertTrue(se.pre.adequate)
        self.assertFalse(se.post.adequate)
        self.assertTrue(any(r.startswith("post lookup") for r in se.reasons))

    def test_inadequate_lookup_unconfirmed(self):
        for name in ("missing_country.json", "bogon.json", "error.json", "non_json.html"):
            self.assertFalse(self.pair(pre_name=name).adequate, name)

    def test_config_mismatch(self):
        for key, val in (("geoCode", "us"), ("proxyCountry", "us"), ("timeout", 30),
                         ("timeout", 60.0)):
            cfg = dict(RENDER_CFG, **{key: val})
            se = self.pair(render_cfg=cfg)
            self.assertFalse(se.config_identical, (key, val))
            self.assertFalse(se.adequate, (key, val))
        missing = {k: v for k, v in LOOKUP_CFG.items() if k != "timeout"}
        self.assertFalse(self.pair(post_cfg=missing).adequate)
        # url and screenshot differ between lookup and render; that is allowed
        self.assertTrue(self.pair().config_identical)

    def test_order_flag_required(self):
        se = self.pair(order_ok=False)
        self.assertFalse(se.adequate)
        self.assertFalse(se.order_ok)
        self.assertFalse(self.pair(order_ok="yes").adequate)

    def test_satisfies_states_location_like(self):
        se = self.pair()
        self.assertIsInstance(se.adequate, bool)
        self.assertIsInstance(se.pre.adequate, bool)
        self.assertIsInstance(se.post.adequate, bool)
        self.assertEqual(S._location_missing(se), [])
        bad = self.pair(post_name="us_ashburn.json")
        self.assertEqual(S._location_missing(bad),
                         [S.MISSING_LOCATION_POST, S.MISSING_LOCATION_AGREEMENT])


class OrderTest(unittest.TestCase):
    def runs(self, pre_done="2026-12-19T16:30:05Z", render_sent="2026-12-19T16:30:06Z",
             render_done="2026-12-19T16:31:00Z", post_sent="2026-12-19T16:31:01Z"):
        pre = lookup_run("{}", response_received_at=pre_done)
        render = lookup_run("<p>x</p>", request_id=RENDER_ID, role=L.ROLE_RENDER,
                            body=RENDER_CFG, request_sent_at=render_sent,
                            response_received_at=render_done)
        post = lookup_run("{}", request_id=POST_ID, role=L.ROLE_POST, request_sent_at=post_sent)
        return pre, render, post

    def test_valid_order(self):
        self.assertTrue(L.order_ok_from_runs(*self.runs(), same_run=True))
        self.assertTrue(L.order_ok_from_runs(*self.runs(pre_done="2026-12-19T21:59:59+05:30"),
                                             same_run=True))

    def test_not_same_run(self):
        self.assertFalse(L.order_ok_from_runs(*self.runs(), same_run=False))

    def test_pre_completed_after_render_sent(self):
        self.assertFalse(L.order_ok_from_runs(*self.runs(pre_done="2026-12-19T16:30:07Z"),
                                              same_run=True))

    def test_post_sent_before_render_done(self):
        self.assertFalse(L.order_ok_from_runs(*self.runs(post_sent="2026-12-19T16:30:59Z"),
                                              same_run=True))

    def test_missing_or_bad_timestamps(self):
        for kw in ({"pre_done": None}, {"render_sent": None}, {"render_done": None},
                   {"post_sent": None}, {"post_sent": "yesterday"},
                   {"post_sent": "2026-12-19T16:31:01"}):  # naive time rejected
            self.assertFalse(L.order_ok_from_runs(*self.runs(**kw), same_run=True), kw)

    def test_wrong_roles(self):
        pre, render, post = self.runs()
        self.assertFalse(L.order_ok_from_runs(post, render, pre, same_run=True))


class NoSameSessionTest(unittest.TestCase):
    def test_no_same_session_path(self):
        public = [n for n in dir(L) if not n.startswith("_")]
        self.assertFalse([n for n in public if "session" in n.lower()
                          and n != "SAMPLED_LABEL"], public)
        for cls in (L.LocationEvidence, L.SampledExit):
            names = [f.name for f in dataclasses.fields(cls)]
            self.assertFalse([n for n in names if "session" in n.lower()], names)

    def test_every_pair_is_sampled_level(self):
        pre = ev("in_mumbai.json")
        post = ev("in_mumbai.json", request_id=POST_ID, role=L.ROLE_POST)
        se = L.evaluate_pair(pre, post, LOOKUP_CFG, RENDER_CFG, LOOKUP_CFG, True)
        self.assertEqual(se.level, "sampled")
        self.assertNotIn("same_session", repr(se).lower().replace("same-session confirmation", ""))

    def test_no_network_attempts(self):
        self.assertEqual(net_guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
