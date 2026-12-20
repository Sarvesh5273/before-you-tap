"""Shared synthetic batch for test_evidence.py and test_report.py (task 4.3).

Builds real ``RunRecord`` objects for the nine manifest requests and runs
them through the real capture, forms, location, states and outcome code.
No transport, network, Keychain or provider is involved. These records are
synthetic and prove local report-writing behavior only.

Scenario:
* C1-telstra: capture success (login page with password and OTP fields),
  both lookups IN. Page text carries markup and a seeded fake secret.
* C2-ledger: HTTP 200 bot-check page. The pre lookup's cost is Unreported.
* C3-facebook: render refused with ``cap_exceeded`` (not sent); pre lookup US.
"""
import base64
import os
import struct
import zlib
from datetime import datetime, timezone

from spike.byt_spike import capture, forms, location, outcome, states
from spike.byt_spike.ledger import NotSent, Quote, Reported, Unreported
from spike.byt_spike.manifest import load_manifest
from spike.byt_spike.monid_adapter import RunRecord, identity_for
from spike.byt_spike.sanitize import Sanitizer

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANIFEST_PATH = os.path.join(PROJECT_ROOT, "artifacts", "validation", "BYT-SPIKE-00-B1.batch.json")
MANIFEST_SHA = "0eea25f60a1e18c6652b879fd0d93c78e21364e5c1bc4223636f61f55fd7c68e"

SECRET = "s3cr3t-SEEDED-fake-value-9f2a"
MONID_TOKEN = "monid_live_FAKEtoken1234567890"
BEARER_VALUE = "fakeBearerValue-77xq"
NOW = datetime(2026, 12, 19, 16, 30, 0, tzinfo=timezone.utc)

UNREPORTED_ID = "B1/C2-ledger/lookup-pre"

C1_HTML = (
    "<html><head><title>Sign in</title></head><body>"
    "<!-- %s -->"
    "<p>Enter your details. %s</p>"
    "<form action=\"https://collect.invalid/post\">"
    "<label for=\"pw\">Password</label><input id=\"pw\" type=\"password\" name=\"pw\">"
    "<input name=\"code\" autocomplete=\"one-time-code\" "
    "placeholder=\"&lt;script&gt;alert(1)&lt;/script&gt; code\">"
    "<input type=\"hidden\" name=\"k\" value=\"%s\">"
    "</form></body></html>" % (SECRET, MONID_TOKEN, SECRET)
)
BOT_HTML = ("<html><head><title>Just a moment...</title></head>"
            "<body><div id=\"challenge\">Checking your browser</div></body></html>")


def ipinfo(country, ip="203.0.113.45", city="Mumbai"):
    return ('{"ip": "%s", "city": "%s", "region": "Maharashtra", "country": "%s", '
            '"org": "AS64500 Example Telecom", "timezone": "Asia/Kolkata", "note": "%s"}'
            % (ip, city, country, SECRET))


def png_b64(w=4, h=4):
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    data = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + chunk
            + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF))
    return base64.b64encode(data).decode("ascii")


def make_sanitizer():
    s = Sanitizer()
    s.register_secret(SECRET)
    return s


def _quote(seq):
    return Quote(amount_usd="0.001", read_at="2026-12-19T16:%02d:00.000000Z" % (30 + seq))


def _run(req, output=None, cost=None, gate=None):
    rec = RunRecord(req.id, req.role, identity_for(req), req.body, quote=_quote(req.seq))
    if gate is not None:
        rec.gate = gate
        rec.cost = NotSent()
        return rec
    minute = 30 + req.seq
    rec.request_sent_at = "2026-12-19T16:%02d:10.000000Z" % minute
    rec.response_received_at = "2026-12-19T16:%02d:15.000000Z" % minute
    rec.monid_created_at = "2026-12-19T16:%02d:10.500Z" % minute
    rec.monid_started_at = "2026-12-19T16:%02d:11.000Z" % minute
    rec.monid_completed_at = "2026-12-19T16:%02d:14.500Z" % minute
    rec.run_http_status = 200
    rec.provider_http_status = 200
    rec.monid_status = "COMPLETED"
    rec.monid_run_id = "01JF%022d" % req.seq
    rec.duration_ms = 5000
    rec.cost = cost if cost is not None else Reported("0.001")
    rec.output = output
    rec.notes.append("debug Authorization: Bearer %s" % BEARER_VALUE)
    return rec


def build():
    """Return (runs, cases, manifest) for the scenario."""
    manifest = load_manifest(MANIFEST_PATH)
    req = {r.id: r for r in manifest.requests}
    shot = png_b64()
    runs = []
    for r in manifest.requests:
        case = capture.slug(r.id)
        if r.role == "render":
            if "C1" in case:
                out = {"html": C1_HTML, "screenshot": shot,
                       "finalUrl": "https://final.invalid/p?token=%s&x=<img src=x>" % SECRET,
                       "headers": {"Authorization": "Bearer " + BEARER_VALUE}}
                runs.append(_run(r, out))
            elif "C2" in case:
                runs.append(_run(r, {"html": BOT_HTML, "screenshot": shot}))
            else:
                runs.append(_run(r, gate=states.CAP_EXCEEDED))
        else:
            country = "US" if r.id == "B1/C3-facebook/lookup-pre" else "IN"
            cost = Unreported("cost not reported by Monid") if r.id == UNREPORTED_ID else None
            runs.append(_run(r, {"html": ipinfo(country), "screenshot": shot}, cost=cost))

    by_id = {r.request_id: r for r in runs}
    cases = []
    for name in ("C1-telstra", "C2-ledger", "C3-facebook"):
        pre = by_id["B1/%s/lookup-pre" % name]
        ren = by_id["B1/%s/render" % name]
        post = by_id["B1/%s/lookup-post" % name]
        rev = capture.check_render(ren) if ren.output is not None else None
        fields = forms.extract_fields(ren.output["html"]) if rev and rev.parseable_html else None
        order = location.order_ok_from_runs(pre, ren, post, same_run=True)
        sx = location.evaluate_pair(location.parse_lookup(pre), location.parse_lookup(post),
                                    pre.body, ren.body, post.body, order)
        cases.append(states.map_case(ren.gate, rev, fields, sx, case=name,
                                     failure=ren.failure, failure_detail=ren.failure_detail))
    return runs, cases, manifest


def decision(cases, mock=True):
    return outcome.decide(cases, mock=mock)


def all_files(root):
    for dirpath, _, names in os.walk(root):
        for n in names:
            yield os.path.join(dirpath, n)
