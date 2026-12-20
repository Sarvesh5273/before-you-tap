"""Evidence_Directory and Validation_Report writer for BYT-SPIKE-00-B1 (D4, task 4.3).

Requirements 1.11, 6.12, 8.1-8.6, 9.1, 9.2, 9.4-9.10, 9.12, 10.5.

Layout (``root`` is a parameter; ``validate.py run`` passes
``artifacts/validation``, tests pass a temporary directory)::

    <root>/<UTC ts, e.g. 20261219T163000Z>/      live run
    <root>/mock-<UTC ts>/                         mock run
    <root>/recovery-<UTC ts>/                     artifact recovery from existing runs
        report.md            sanitized human report
        report.json          same content, machine-readable
        runs/<slug>.json     sanitized Run_Metadata per request
        captures/<slug>.json types, sizes, sha256, final URL, freshness
        locations/<slug>.json sanitized lookup evidence with label and timestamps
        fields/<case>.json   Sensitive_Field findings or "not performed"
        quarantine/          git-ignored raw html, screenshot bytes, raw lookup payloads

Rules:

* Every object passes through the Sanitizer exactly once before it is
  written (a second pass over a redacted URL query would append another
  marker). JSON is written with sorted keys. Raw bytes are written only under ``quarantine/``.
* Raw HTML and lookup payload text are scrubbed with the Sanitizer's
  ``scrub_text`` before they are quarantined, so registered secrets never
  reach disk. ``sha256`` / ``byte_size`` describe the bytes Monid returned;
  ``stored_sha256`` / ``stored_byte_size`` describe the bytes on disk, and
  ``scrubbed_before_quarantine`` says whether they differ.
* Screenshots are never shareable here. The report shows only their hash
  and "withheld pending operator review" (Req 9.12). This holds for base64
  screenshots and for bytes fetched from an ``image`` / ``image_jpeg`` link
  on sfs.monid.ai (``RunRecord.fetched_screenshot``): the raw bytes go only
  to ``quarantine/``. ``captures/`` and the reports record the
  ``screenshot_source``, the sanitized link (signed query values are
  ``<redacted>``) and the fetch outcome. The unsanitized link is never
  written anywhere.
* An Unreported cost is shown as "unknown", never as 0 or as the quote
  (Req 9.3). A refused request's cost is "not sent".
* Page-derived and other untrusted text in ``report.md`` goes through
  ``escape_page_text`` and sits inside a code span (Req 10.5).
* ``build_report_from`` rebuilds the report from ledger entries and the
  stored evidence files, without any network call.

This module only reads in-memory records and writes files. It never sends a
request, opens a browser, or executes page content.
"""
import dataclasses
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from . import capture as C
from . import location as L
from .ledger import BATCH_ID, NotSent, Reported, Unreported
from .manifest import ENDPOINT, PROVIDER
from .sanitize import DEFAULT_SANITIZER, Sanitizer, escape_page_text

SCHEMA = "byt-spike-00-b1/report/v1"
MOCK_STAMP = "MOCK RUN \u2014 NOT EVIDENCE OF LIVE BEHAVIOR"
MOCK_DIR_PREFIX = "mock-"
RECOVERY_DIR_PREFIX = "recovery-"
RECOVERY_TITLE_PREFIX = "ARTIFACT RECOVERY \u2014 "
DIR_TS_FORMAT = "%Y%m%dT%H%M%SZ"
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

SUBDIRS = ("runs", "captures", "locations", "fields", C.QUARANTINE_DIR)
REPORT_MD = "report.md"
REPORT_JSON = "report.json"

WITHHELD_REASON = "withheld pending operator review"
CHARGE_UNKNOWN = "unknown"
CHARGE_NOT_SENT = "not sent"
FORM_NOT_PERFORMED = "not performed"

FIELDS_SCOPE_NOTE = (
    "Findings describe form structure only. Password, OTP and payment fields also appear "
    "on legitimate sites, so a finding is not evidence of fraud."
)

# Fixed control statements (Req 8.1, 8.2, 8.5, 6.12; design.md evidence.py).
STATEMENT_GEO_CONTROL = (
    "epfindia.gov.in is the Geo_Control_Page candidate. It returned HTTP 403 from a US exit "
    "on December 19, 2026, as observed by the Operator. That observation alone does not "
    "show the page serves different content to Indian visitors."
)
STATEMENT_OPENPHISH = (
    "The OpenPhish samples are not India-targeted and validate capture mechanics only."
)
STATEMENT_FEED_CANDIDATES = (
    "The three case URLs are feed-reported candidates, not independently verified "
    "malicious sites."
)
STATEMENT_GEO_CLOAKING = (
    "Geo-cloaking resistance: not demonstrated (B1 contains no GEO comparison)."
)
STATEMENT_DISAPPEARANCE = (
    "Page disappearance or HTTP failure does not show whether a site was safe or malicious."
)
CONTROL_STATEMENTS = (STATEMENT_GEO_CONTROL, STATEMENT_OPENPHISH, STATEMENT_FEED_CANDIDATES,
                      STATEMENT_GEO_CLOAKING, STATEMENT_DISAPPEARANCE)

LIMITATION_ONE_SHOT = (
    "Monid's /v1/run wrapper is a one-shot provider with no session proof, so no "
    "Same_Session_Evidence exists. Location evidence is at most a sampled exit "
    "(sampled exit\u2014not same-session confirmation)."
)
LIMITATION_MOCK = (
    "This is a mock run. Mock results prove local behavior only. They are not evidence of "
    "live rendering, a real Indian exit, or a phishing inspection."
)
LIMITATION_LIVE = (
    "Mock test results prove local behavior only. Only the records of this live run are "
    "live evidence."
)
LIMITATION_KEYS = (
    "Cache-indicator and final-URL key names are unverified against real Monid responses. "
    "Absent keys are reported as \"not reported\"."
)
LIMITATION_OUTPUT_ONLY = (
    "RunRecord keeps only the provider output object, so cache or final-URL indicators "
    "outside output are not read."
)
LIMITATION_SCREENSHOTS = (
    "Screenshots stay in the git-ignored quarantine folder and are shown here only by "
    "hash until the Operator reviews them."
)

LIMITATION_LINKED_SCREENSHOTS = (
    "Whether live Monid output carries the screenshot as base64, an image link or an "
    "image_jpeg link is unverified. Linked artifacts are fetched only from "
    "https://sfs.monid.ai without credentials or redirects; their live TLS, redirect, "
    "content-type, expiry and size behaviour is unverified."
)

_ROLE_ORDER = {"lookup-pre": 0, "render": 1, "lookup-post": 2}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def utc_iso(dt: Optional[datetime] = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime(ISO_FORMAT)


def evidence_dir_name(now: datetime, mock: bool) -> str:
    """``20261219T163000Z`` for a live run, ``mock-20261219T163000Z`` for a mock run."""
    ts = now.astimezone(timezone.utc).strftime(DIR_TS_FORMAT)
    return (MOCK_DIR_PREFIX + ts) if mock else ts


def case_of(request_id: Any) -> str:
    """``B1/C1-telstra/render`` -> ``C1-telstra``; anything else -> ``""``."""
    parts = str(request_id or "").split("/")
    return parts[1] if len(parts) == 3 and parts[0] == "B1" else ""


def _plain(obj: Any) -> Any:
    """JSON-ready copy: dataclasses -> dicts, Decimal -> str, tuples -> lists."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _plain(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_plain(v) for v in obj]
    return obj


def cost_json(cost: Any) -> dict:
    if isinstance(cost, Reported):
        return {"kind": "reported", "valueUsd": str(cost.value)}
    if isinstance(cost, Unreported):
        return {"kind": "unreported", "note": cost.note}
    if isinstance(cost, NotSent):
        return {"kind": "not_sent"}
    return {"kind": "unreported", "note": "cost fact missing"}


def charge_display(cj: Any) -> str:
    """Reported -> ``"<value> USD"``; Unreported -> ``"unknown"``; NotSent -> ``"not sent"``."""
    kind = cj.get("kind") if isinstance(cj, dict) else None
    if kind == "reported" and isinstance(cj.get("valueUsd"), str):
        return "%s USD" % cj["valueUsd"]
    if kind == "not_sent":
        return CHARGE_NOT_SENT
    return CHARGE_UNKNOWN


def _quote_json(quote: Any) -> Optional[dict]:
    if quote is None:
        return None
    return {"amountUsd": str(quote.amount_usd), "type": quote.price_type,
            "currency": quote.currency, "source": quote.source, "readAt": quote.read_at}


def _ref_json(ref: Optional[C.ArtifactRef]) -> Optional[dict]:
    return None if ref is None else _plain(ref)


def _dump(obj: Any) -> str:
    return json.dumps(_plain(obj), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _write_text_atomic(path: str, text: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _write_json(path: str, obj: Any) -> None:
    """Write already-sanitized ``obj``. Callers sanitize exactly once, because a
    second Sanitizer pass over a redacted URL query appends another marker."""
    _write_text_atomic(path, _dump(obj))


def _unique_slug(base: str, used: set) -> str:
    s, n = base, 2
    while s in used:
        s = "%s-%d" % (base, n)
        n += 1
    used.add(s)
    return s


# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------

def _quarantine_write(evdir: str, ref: C.ArtifactRef, data: bytes, scrubbed: bool) -> dict:
    """Write raw bytes under quarantine/ only. Return the ref summary with stored facts."""
    qroot = os.path.realpath(os.path.join(evdir, C.QUARANTINE_DIR))
    rel = ref.stored_at
    path = os.path.realpath(os.path.join(evdir, rel))
    if not path.startswith(qroot + os.sep):
        raise ValueError("artifact path escapes quarantine")
    n = 2
    while os.path.exists(path):
        root, ext = os.path.splitext(os.path.realpath(os.path.join(evdir, ref.stored_at)))
        path = "%s.%d%s" % (root, n, ext)
        rel = os.path.relpath(path, os.path.realpath(evdir))
        n += 1
    with open(path, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    out = _ref_json(ref)
    out.update({"stored_at": rel.replace(os.sep, "/"), "shareable": False,
                "stored_sha256": hashlib.sha256(data).hexdigest(),
                "stored_byte_size": len(data), "scrubbed_before_quarantine": scrubbed})
    return out


def _quarantine_text(evdir: str, ref: Optional[C.ArtifactRef], text: Any,
                     sanitizer: Sanitizer) -> Optional[dict]:
    if ref is None or not isinstance(text, str):
        return None
    clean = sanitizer.scrub_text(text)
    return _quarantine_write(evdir, ref, clean.encode("utf-8", "surrogatepass"), clean != text)


def _quarantine_screenshot(evdir: Optional[str], ref: Optional[C.ArtifactRef],
                           data: Optional[bytes]) -> Optional[dict]:
    """Quarantine screenshot bytes (decoded base64 or a fetched link artifact)."""
    if ref is None:
        return None
    if evdir is None:
        out = _ref_json(ref)
    else:
        out = _quarantine_write(evdir, ref, data or b"", False)
    out["shareable"] = False
    out["withheld"] = WITHHELD_REASON
    return out


# ---------------------------------------------------------------------------
# Model building
# ---------------------------------------------------------------------------

def _request_entry(run: Any, slug: str, response_types: List[str]) -> dict:
    cj = cost_json(getattr(run, "cost", None))
    return {
        "request_id": run.request_id,
        "case": case_of(run.request_id),
        "role": run.role,
        "identity": run.identity,
        "provider": PROVIDER,
        "endpoint": ENDPOINT,
        "body": run.body,
        "quote": _quote_json(run.quote),
        "cost": cj,
        "charge": charge_display(cj),
        "gate": run.gate,
        "failure": run.failure,
        "failure_detail": run.failure_detail,
        "run_http_status": run.run_http_status,
        "provider_http_status": run.provider_http_status,
        "monid_run_id": run.monid_run_id,
        "monid_status": run.monid_status,
        "price": run.price,
        "monid_created_at": run.monid_created_at,
        "monid_started_at": run.monid_started_at,
        "monid_completed_at": run.monid_completed_at,
        "request_sent_at": run.request_sent_at,
        "response_received_at": run.response_received_at,
        "duration_ms": run.duration_ms,
        "metadata_reads": run.metadata_reads,
        "response_types": response_types,
        "notes": list(run.notes),
        "run_file": "runs/%s.json" % slug,
    }


def _fetch_json(fetch: Any) -> Optional[dict]:
    """Sanitized fetch facts only; never bytes, never the unsanitized URL."""
    if not isinstance(fetch, dict):
        return None
    keep = ("source", "url_sanitized", "ok", "reason", "http_status", "content_type",
            "byte_size", "sha256", "media_type")
    out = {k: fetch.get(k) for k in keep}
    attempts = fetch.get("attempts")
    if isinstance(attempts, list):
        out["attempts"] = [{k: a.get(k) for k in keep} for a in attempts
                           if isinstance(a, dict)]
    return out


def _location_json(le: L.LocationEvidence, payload: Optional[dict],
                   screenshot: Optional[dict], run: Any, slug: str) -> dict:
    return {
        "request_id": le.request_id,
        "role": le.role,
        "level": L.LEVEL_SAMPLED,
        "label": L.SAMPLED_LABEL,
        "country_field": le.country_field,
        "normalized_country": le.normalized_country,
        "observed": le.observed,
        "adequate": le.adequate,
        "inadequate_reason": le.inadequate_reason,
        "observed_at": le.observed_at,
        "request_sent_at": getattr(run, "request_sent_at", None),
        "response_received_at": getattr(run, "response_received_at", None),
        "freshness": le.freshness,
        "payload": payload,
        "screenshot": screenshot,
        "screenshot_source": le.screenshot_source,
        "screenshot_link": le.screenshot_link,
        "screenshot_reason": le.screenshot_reason,
        "screenshot_fetch": _fetch_json(getattr(run, "screenshot_fetch", None)),
        "location_file": "locations/%s.json" % slug,
    }


def _capture_json(rev: C.RenderEvidence, html: Optional[dict], shot: Optional[dict],
                  slug: str, case_status: Optional[str]) -> dict:
    return {
        "request_id": rev.request_id,
        "html": html,
        "screenshot": shot,
        "html_state": rev.html_state,
        "html_detail": rev.html_detail,
        "parseable_html": rev.parseable_html,
        "screenshot_ok": rev.screenshot_ok,
        "screenshot_reason": rev.screenshot_reason,
        "screenshot_source": rev.screenshot_source,
        "screenshot_link": rev.screenshot_link,
        "screenshot_fetch_reason": rev.screenshot_fetch_reason,
        "screenshot_base64_reason": rev.screenshot_base64_reason,
        "screenshot_fetch": _fetch_json(rev.screenshot_fetch),
        "bot_check": rev.bot_check,
        "cached": rev.cached,
        "freshness": rev.freshness,
        "final_url": rev.final_url,
        "captured_at": rev.captured_at,
        "http_status": rev.http_status,
        "response_types": rev.response_types,
        "case_status": case_status,
        "capture_file": "captures/%s.json" % slug,
    }


def _field_json(f: Any) -> dict:
    return {"category": f.category, "rule": f.rule, "attributes": dict(f.attributes),
            "form_action": f.form_action, "element_index": f.element_index}


def _sampled_json(loc: Any) -> Optional[dict]:
    if loc is None:
        return None
    return {"level": getattr(loc, "level", None), "label": getattr(loc, "label", None),
            "adequate": getattr(loc, "adequate", False) is True,
            "config_identical": getattr(loc, "config_identical", None),
            "order_ok": getattr(loc, "order_ok", None),
            "reasons": list(getattr(loc, "reasons", ()) or ()),
            "pre_request_id": getattr(getattr(loc, "pre", None), "request_id", None),
            "post_request_id": getattr(getattr(loc, "post", None), "request_id", None)}


def _case_json(cr: Any) -> dict:
    prior = getattr(cr, "prior_result", None)
    fields = None if cr.fields is None else [_field_json(f) for f in cr.fields]
    return {
        "case": cr.case,
        "status": cr.status,
        "unavailable_reason": cr.unavailable_reason,
        "detail": cr.detail,
        "missing_components": list(cr.missing_components),
        "form_extraction": cr.form_extraction,
        "fields": fields,
        "capture_success": cr.capture_success,
        "screenshot_sha256": cr.screenshot_sha256,
        "notes": list(cr.notes),
        "prior_result": None if prior is None else {
            "status": prior.status, "unavailable_reason": prior.unavailable_reason,
            "missing_components": list(prior.missing_components)},
        "location": _sampled_json(cr.location),
        "fields_file": "fields/%s.json" % C.slug(cr.case),
    }


def _decision_json(decision: Any) -> dict:
    return {"outcome": decision.outcome, "display_outcome": decision.display_outcome,
            "mock": decision.mock, "counted_cases": list(decision.counted_cases),
            "capture_cases": list(decision.capture_cases),
            "statements": list(decision.statements), "claims": _plain(decision.claims)}


def _limitations(mock: bool) -> List[str]:
    return [LIMITATION_ONE_SHOT, LIMITATION_MOCK if mock else LIMITATION_LIVE,
            LIMITATION_KEYS, LIMITATION_OUTPUT_ONLY, LIMITATION_SCREENSHOTS,
            LIMITATION_LINKED_SCREENSHOTS]


def _title(mock: bool) -> str:
    base = "Validation Report %s" % BATCH_ID
    return "%s \u2014 %s" % (MOCK_STAMP, base) if mock else base


def _base_model(mock: bool, generated_at: str, dir_name: str,
                manifest_sha256: Optional[str]) -> dict:
    return {"schema": SCHEMA, "batch_id": BATCH_ID, "manifest_sha256": manifest_sha256,
            "mock": mock, "title": _title(mock), "generated_at": generated_at,
            "evidence_dir": dir_name, "requests": [], "cases": [], "captures": [],
            "locations": [], "decision": None,
            "control_statements": list(CONTROL_STATEMENTS),
            "limitations": _limitations(mock), "fields_scope_note": FIELDS_SCOPE_NOTE}


def _assemble(runs: Sequence[Any], cases: Sequence[Any], decision: Any, *, mock: bool,
              sanitizer: Sanitizer, generated_at: str, dir_name: str,
              manifest_sha256: Optional[str], evdir: Optional[str]) -> Tuple[dict, dict]:
    """Return (model, files) where files maps relative path -> object to write."""
    if bool(getattr(decision, "mock", False)) != bool(mock):
        raise ValueError("decision.mock does not match the mock flag")
    model = _base_model(mock, generated_at, dir_name, manifest_sha256)
    files: Dict[str, Any] = {}
    status_by_case = {c.case: c.status for c in cases}
    loc_by_request: Dict[str, L.LocationEvidence] = {}
    for cr in cases:
        loc = getattr(cr, "location", None)
        for side in ("pre", "post"):
            le = getattr(loc, side, None)
            if isinstance(le, L.LocationEvidence) and le.request_id:
                loc_by_request[le.request_id] = le

    used: set = set()
    for run in runs:
        slug = _unique_slug(C.slug(run.request_id), used)
        output = run.output if isinstance(run.output, dict) else {}
        has_output = run.output is not None
        rev = C.check_render(run) if has_output else None
        entry = _request_entry(run, slug, rev.response_types if rev else [])
        model["requests"].append(entry)
        files["runs/%s.json" % slug] = entry

        if run.role in (L.ROLE_PRE, L.ROLE_POST):
            le = loc_by_request.get(run.request_id) or L.parse_lookup(run)
            payload = None
            if le.payload is not None:
                payload = (_quarantine_text(evdir, le.payload, output.get("html"), sanitizer)
                           if evdir else _ref_json(le.payload))
            shot = _quarantine_screenshot(evdir, le.screenshot,
                                          C.resolve_run_screenshot(run).data)
            lj = _location_json(le, payload, shot, run, slug)
            model["locations"].append(lj)
            files["locations/%s.json" % slug] = lj
        elif rev is not None:
            html = None
            if rev.html is not None:
                html = (_quarantine_text(evdir, rev.html, output.get("html"), sanitizer)
                        if evdir else _ref_json(rev.html))
            shot = _quarantine_screenshot(evdir, rev.screenshot,
                                          C.resolve_run_screenshot(run).data)
            cj = _capture_json(rev, html, shot, slug, status_by_case.get(case_of(run.request_id)))
            model["captures"].append(cj)
            files["captures/%s.json" % slug] = cj

    for cr in cases:
        cj = _case_json(cr)
        model["cases"].append(cj)
        files[cj["fields_file"]] = {
            "case": cr.case, "form_extraction": cr.form_extraction,
            "fields": cj["fields"] if cj["fields"] is not None else FORM_NOT_PERFORMED,
            "scope_note": FIELDS_SCOPE_NOTE}
    model["decision"] = _decision_json(decision)
    return _plain(model), files


def build_report_model(runs: Sequence[Any], cases: Sequence[Any], decision: Any, *,
                       mock: bool, sanitizer: Optional[Sanitizer] = None,
                       generated_at: Optional[str] = None, dir_name: str = "",
                       manifest_sha256: Optional[str] = None) -> dict:
    """Pure: the sanitized report model, without writing anything."""
    sanitizer = sanitizer or DEFAULT_SANITIZER
    model, _ = _assemble(runs, cases, decision, mock=mock, sanitizer=sanitizer,
                         generated_at=generated_at or utc_iso(), dir_name=dir_name,
                         manifest_sha256=manifest_sha256, evdir=None)
    return sanitizer.sanitize(model)


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------

def code(text: Any) -> str:
    """Escaped plain text inside a code span (Req 10.5)."""
    if text is None:
        return "`none`"
    if not isinstance(text, str):
        text = json.dumps(text, sort_keys=True, ensure_ascii=False)
    s = escape_page_text(text).replace("`", "&#96;").replace("\r", " ").replace("\n", " ")
    return "`%s`" % s


def _ref_line(label: str, ref: Optional[dict]) -> str:
    if not ref:
        return "- %s: not obtained" % label
    line = "- %s: type %s, %s bytes, sha256 %s, file %s" % (
        label, code(ref.get("media_type")), ref.get("byte_size"), code(ref.get("sha256")),
        code(ref.get("stored_at")))
    if ref.get("withheld"):
        line += ", %s" % ref["withheld"]
    if ref.get("scrubbed_before_quarantine"):
        line += ", secrets scrubbed before quarantine (stored sha256 %s)" % code(
            ref.get("stored_sha256"))
    return line


def _fetch_outcome(fetch: Any) -> str:
    if not isinstance(fetch, dict):
        return "no fetch"
    if fetch.get("ok"):
        return "fetched %s, %s bytes" % (fetch.get("media_type"), fetch.get("byte_size"))
    return "not captured: %s" % fetch.get("reason")


def render_markdown(model: dict) -> str:
    out: List[str] = []
    w = out.append
    w("# %s" % model["title"])
    w("")
    if model.get("mock"):
        w("**%s.** Mock results prove local behavior only." % MOCK_STAMP)
        w("")
    w("- Batch: %s" % code(model.get("batch_id")))
    w("- Manifest SHA-256: %s" % code(model.get("manifest_sha256")))
    w("- Generated at (UTC): %s" % code(model.get("generated_at")))
    if model.get("rebuilt_at"):
        w("- Rebuilt from ledger and stored evidence at (UTC): %s" % code(model["rebuilt_at"]))
    w("- Evidence_Directory: %s" % code(model.get("evidence_dir")))
    w("")
    recovery = model.get("recovery")
    if isinstance(recovery, dict):
        w("## Artifact recovery provenance")
        w("")
        w("**Recovery from existing run records only; no new paid Monid run or quote inspection.**")
        w("- Source Evidence_Directory: %s" % code(recovery.get("source_evidence_dir")))
        w("- Source report SHA-256: %s" % code(recovery.get("source_report_sha256")))
        w("- New paid /v1/run calls: %s; /v1/inspect calls: %s; ledger changes: %s" % (
            code(recovery.get("paid_run_count")), code(recovery.get("inspect_call_count")),
            code(recovery.get("ledger_change_count"))))
        w("- Source run IDs unchanged: %s; original client timestamps preserved: %s" % (
            code(recovery.get("source_run_ids_unchanged")),
            code(recovery.get("source_client_timestamps_preserved"))))
        w("- Authorization record: %s" % code(recovery.get("authorization_record")))
        w("- Artifact fetch policy: %s" % code(recovery.get("artifact_fetch_policy")))
        w("- Existing-run metadata reads (%s):" % code(recovery.get("metadata_read_count")))
        for obs in recovery.get("metadata_reads") or []:
            if not isinstance(obs, dict):
                continue
            w("  - %s / %s: wrapper HTTP %s, Monid status %s, status matches source %s, "
              "HTML matches source %s, metadata error %s, metadata HTML SHA-256 %s" % (
                  code(obs.get("request_id")), code(obs.get("run_id")),
                  code(obs.get("http_status")), code(obs.get("monid_status")),
                  code(obs.get("status_matches_source")), code(obs.get("html_matches_source")),
                  code(obs.get("metadata_error")), code(obs.get("metadata_html_sha256"))))
        w("- Original source case facts:")
        for case in recovery.get("source_cases") or []:
            if isinstance(case, dict):
                w("  - %s: %s, reason %s, detail %s" % (
                    code(case.get("case")), code(case.get("status")),
                    code(case.get("unavailable_reason")), code(case.get("detail"))))
        w("")

    d = model.get("decision") or {}
    w("## Decision_Outcome")
    w("")
    w("**%s**" % code(d.get("display_outcome")))
    w("")
    w("- Capture_Success cases: %s" % code(d.get("capture_cases")))
    w("- Cases counted toward PASS / PASS_LIMITED: %s" % code(d.get("counted_cases")))
    for s in d.get("statements") or []:
        w("- %s" % s)
    w("")

    w("## Claim_Register")
    w("")
    for c in d.get("claims") or []:
        line = "- %s: %s" % (c.get("claim"), c.get("status"))
        if c.get("basis"):
            line += " (basis: %s)" % c["basis"]
        w(line)
    w("")

    w("## Control statements")
    w("")
    for s in model.get("control_statements") or []:
        w("- %s" % s)
    w("")

    w("## Requests")
    w("")
    for r in model.get("requests") or []:
        w("### %s" % code(r.get("request_id")))
        w("")
        w("- Role: %s" % code(r.get("role")))
        w("- Provider / endpoint: %s %s" % (code(r.get("provider")), code(r.get("endpoint"))))
        w("- Body (sanitized): %s" % code(r.get("body")))
        q = r.get("quote")
        if q:
            w("- Current_Quote: %s USD %s (source %s, read at %s)" % (
                q.get("amountUsd"), q.get("type"), q.get("source"), code(q.get("readAt"))))
        else:
            w("- Current_Quote: none obtained")
        w("- Actual charge: %s" % r.get("charge"))
        w("- Refusal before send: %s" % code(r.get("gate")))
        w("- Failure: %s (detail %s)" % (code(r.get("failure")), code(r.get("failure_detail"))))
        w("- Monid runId: %s, status %s" % (code(r.get("monid_run_id")),
                                          code(r.get("monid_status"))))
        w("- HTTP status: wrapper %s, provider %s" % (code(r.get("run_http_status")),
                                                      code(r.get("provider_http_status"))))
        w("- Duration: %s ms" % code(r.get("duration_ms")))
        w("- Request sent at: %s; response received at: %s" % (
            code(r.get("request_sent_at")), code(r.get("response_received_at"))))
        w("- Monid created / started / completed: %s / %s / %s" % (
            code(r.get("monid_created_at")), code(r.get("monid_started_at")),
            code(r.get("monid_completed_at"))))
        w("- Metadata reads (not paid requests): %s" % code(r.get("metadata_reads")))
        w("- Response types: %s" % code(r.get("response_types")))
        if r.get("ledger"):
            w("- Ledger: %s" % code(r["ledger"]))
        w("- Run_Metadata file: %s" % code(r.get("run_file")))
        w("")

    caps = {c.get("request_id"): c for c in model.get("captures") or []}
    locs = {l.get("request_id"): l for l in model.get("locations") or []}
    w("## Cases")
    w("")
    w(model.get("fields_scope_note", FIELDS_SCOPE_NOTE))
    w("")
    for c in model.get("cases") or []:
        name = c.get("case")
        w("### %s" % code(name))
        w("")
        w("- Case_Status: %s" % code(c.get("status")))
        if c.get("status") == "unavailable":
            w("- Unavailable_Reason: %s (detail %s)" % (code(c.get("unavailable_reason")),
                                                       code(c.get("detail"))))
        if c.get("missing_components"):
            w("- Missing_Component_List: %s" % code(c.get("missing_components")))
        if c.get("prior_result"):
            w("- Earlier stored result: %s" % code(c["prior_result"]))
        w("- Form extraction: %s" % c.get("form_extraction"))
        fields = c.get("fields")
        if fields is None:
            w("- Sensitive_Fields: none reported (form extraction %s)" %
              c.get("form_extraction"))
        elif not fields:
            w("- Sensitive_Fields: no password, OTP or payment element found in the "
              "returned DOM")
        else:
            w("- Sensitive_Fields:")
            for f in fields:
                w("  - %s by rule %s, attributes %s, form action %s, element %s" % (
                    code(f.get("category")), code(f.get("rule")), code(f.get("attributes")),
                    code(f.get("form_action")), code(f.get("element_index"))))
        w("- Fields file: %s" % code(c.get("fields_file")))
        for n in c.get("notes") or []:
            w("- Note: %s" % code(n))

        cap = caps.get("B1/%s/render" % name)
        if cap:
            w("- Capture (%s):" % code(cap.get("capture_file")))
            w("  " + _ref_line("HTML", cap.get("html")))
            w("  " + _ref_line("Screenshot", cap.get("screenshot")))
            w("  - HTML state: %s; screenshot reason: %s; bot check: %s" % (
                code(cap.get("html_state")), code(cap.get("screenshot_reason")),
                code(cap.get("bot_check"))))
            w("  - Screenshot source: %s; link (sanitized): %s; fetch outcome: %s" % (
                code(cap.get("screenshot_source")), code(cap.get("screenshot_link")),
                code(_fetch_outcome(cap.get("screenshot_fetch")))))
            w("  - Final URL: %s; freshness: %s; captured at: %s" % (
                code(cap.get("final_url")), code(cap.get("freshness")),
                code(cap.get("captured_at"))))
        else:
            w("- Capture: no render output recorded")

        sx = c.get("location")
        w("- Location evidence level: %s (%s)" % (
            code((sx or {}).get("level") or L.LEVEL_SAMPLED), L.SAMPLED_LABEL))
        if sx:
            w("  - Sampled_Exit adequate: %s; config identical: %s; order ok: %s" % (
                code(sx.get("adequate")), code(sx.get("config_identical")),
                code(sx.get("order_ok"))))
            if sx.get("reasons"):
                w("  - Reasons: %s" % code(sx.get("reasons")))
        else:
            w("  - No Sampled_Exit was evaluated; location unconfirmed")
        for role in ("lookup-pre", "lookup-post"):
            lj = locs.get("B1/%s/%s" % (name, role))
            if not lj:
                w("  - %s: no lookup recorded" % role)
                continue
            w("  - %s (%s): level %s, label %s, country field %s, normalized %s, "
              "adequate %s, reason %s, observed %s, observed at %s, sent at %s, "
              "received at %s" % (
                  role, code(lj.get("location_file")), code(lj.get("level")),
                  code(lj.get("label")), code(lj.get("country_field")),
                  code(lj.get("normalized_country")), code(lj.get("adequate")),
                  code(lj.get("inadequate_reason")), code(lj.get("observed")),
                  code(lj.get("observed_at")), code(lj.get("request_sent_at")),
                  code(lj.get("response_received_at"))))
            w("    " + _ref_line("Raw payload", lj.get("payload")))
            w("    " + _ref_line("Lookup screenshot", lj.get("screenshot")))
            w("    - Lookup screenshot source: %s; link (sanitized): %s; fetch outcome: %s"
              % (code(lj.get("screenshot_source")), code(lj.get("screenshot_link")),
                 code(_fetch_outcome(lj.get("screenshot_fetch")))))
        w("")

    w("## Limitations")
    w("")
    for s in model.get("limitations") or []:
        w("- %s" % s)
    w("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class EvidenceResult:
    path: str
    report_md: str
    report_json: str
    model: dict


def _create_named_evidence_dir(root: str, name: str) -> str:
    os.makedirs(root, exist_ok=True)
    path = os.path.join(root, name)
    os.mkdir(path)
    for sub in SUBDIRS:
        os.mkdir(os.path.join(path, sub))
    return path


def create_evidence_dir(root: str, mock: bool, now: Optional[datetime] = None) -> str:
    """Create ``<root>/<ts>/`` (or ``mock-<ts>``) with its subfolders. Refuses to reuse one."""
    now = now or datetime.now(timezone.utc)
    return _create_named_evidence_dir(root, evidence_dir_name(now, mock))


def create_recovery_evidence_dir(root: str, now: Optional[datetime] = None) -> str:
    now = now or datetime.now(timezone.utc)
    name = RECOVERY_DIR_PREFIX + now.astimezone(timezone.utc).strftime(DIR_TS_FORMAT)
    return _create_named_evidence_dir(root, name)


def _write_reports(evdir: str, model: dict) -> Tuple[str, str]:
    """Write report.json and report.md from an already-sanitized model. The
    Markdown is rendered from sanitized strings and then escaped, so it is not
    scrubbed again (a URL pass over escaped text would mangle the entities)."""
    md_path = os.path.join(evdir, REPORT_MD)
    json_path = os.path.join(evdir, REPORT_JSON)
    _write_json(json_path, model)
    _write_text_atomic(md_path, render_markdown(model))
    return md_path, json_path


def write_evidence(root: str, runs: Sequence[Any], cases: Sequence[Any], decision: Any, *,
                   mock: bool, sanitizer: Optional[Sanitizer] = None,
                   now: Optional[datetime] = None,
                   manifest_sha256: Optional[str] = None,
                   recovery: Optional[dict] = None) -> EvidenceResult:
    """Write the full Evidence_Directory and both reports. Returns their paths."""
    sanitizer = sanitizer or DEFAULT_SANITIZER
    now = now or datetime.now(timezone.utc)
    if bool(getattr(decision, "mock", False)) != bool(mock):
        raise ValueError("decision.mock does not match the mock flag")
    if recovery is not None and (mock or not isinstance(recovery, dict)):
        raise ValueError("recovery provenance requires a live recovery dict")
    evdir = (create_recovery_evidence_dir(root, now) if recovery is not None
             else create_evidence_dir(root, mock, now))
    model, files = _assemble(runs, cases, decision, mock=mock, sanitizer=sanitizer,
                             generated_at=utc_iso(now), dir_name=os.path.basename(evdir),
                             manifest_sha256=manifest_sha256, evdir=evdir)
    if recovery is not None:
        model["title"] = RECOVERY_TITLE_PREFIX + model["title"]
        model["recovery"] = _plain(recovery)
    for rel, obj in files.items():
        _write_json(os.path.join(evdir, rel), sanitizer.sanitize(_plain(obj)))
    model = sanitizer.sanitize(model)
    md, js = _write_reports(evdir, model)
    return EvidenceResult(evdir, md, js, model)


# ---------------------------------------------------------------------------
# Rebuild without network (validate.py report)
# ---------------------------------------------------------------------------

def _read_json_dir(path: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not os.path.isdir(path):
        return out
    for name in sorted(os.listdir(path)):
        if name.endswith(".json"):
            with open(os.path.join(path, name), encoding="utf-8") as f:
                out[name[:-5]] = json.load(f)
    return out


def load_stored_evidence(evidence_dir: str) -> dict:
    """Read report.json and the sanitized per-item files (never quarantine)."""
    with open(os.path.join(evidence_dir, REPORT_JSON), encoding="utf-8") as f:
        report = json.load(f)
    return {"report": report,
            "runs": _read_json_dir(os.path.join(evidence_dir, "runs")),
            "captures": _read_json_dir(os.path.join(evidence_dir, "captures")),
            "locations": _read_json_dir(os.path.join(evidence_dir, "locations")),
            "fields": _read_json_dir(os.path.join(evidence_dir, "fields"))}


def build_report_from(ledger_entries: Mapping[str, Any], stored_evidence: dict, *,
                      sanitizer: Optional[Sanitizer] = None,
                      now: Optional[datetime] = None) -> Tuple[dict, str]:
    """Rebuild (model, markdown) from ledger entries and stored evidence.

    ``ledger_entries`` maps Request_Identity -> ledger entry (``Ledger.entry``).
    The ledger is authoritative for charge and failure facts, for example after
    ``reconcile`` read a reported cost. Nothing here touches the network.
    """
    sanitizer = sanitizer or DEFAULT_SANITIZER
    model = json.loads(json.dumps(stored_evidence["report"]))
    runs = stored_evidence.get("runs") or {}
    requests = []
    for r in model.get("requests") or []:
        slug = os.path.basename(str(r.get("run_file", "")))[:-5]
        r = dict(runs.get(slug, r))
        entry = ledger_entries.get(r.get("identity")) if r.get("identity") else None
        if entry is not None:
            # Stored files were sanitized when written; only the ledger-derived
            # values are new here, so only they pass through the Sanitizer.
            r["cost"] = sanitizer.sanitize(cost_json(getattr(entry, "cost", None)))
            r["charge"] = charge_display(r["cost"])
            if r.get("failure") is None and getattr(entry, "failure", None) is not None:
                r["failure"] = sanitizer.sanitize(str(entry.failure))
            if r.get("monid_run_id") is None and getattr(entry, "monid_run_id", None):
                r["monid_run_id"] = sanitizer.sanitize(str(entry.monid_run_id))
            r["ledger"] = sanitizer.sanitize({
                "quoteUsd": str(getattr(entry, "quote", "")),
                "sent": bool(getattr(entry, "sent", False)),
                "settled": bool(getattr(entry, "settled", False)),
                "failure": getattr(entry, "failure", None),
                "httpStatus": getattr(entry, "http_status", None)})
        else:
            r["charge"] = charge_display(r.get("cost"))
        requests.append(r)
    model["requests"] = requests
    for key, store in (("captures", "captures"), ("locations", "locations")):
        stored = stored_evidence.get(store) or {}
        if stored:
            model[key] = [stored[k] for k in sorted(stored)]
    mock = bool(model.get("mock"))
    model["title"] = _title(mock)
    model["control_statements"] = list(CONTROL_STATEMENTS)
    model["limitations"] = _limitations(mock)
    model["rebuilt_at"] = utc_iso(now)
    return model, render_markdown(model)


def rebuild_report(evidence_dir: str, ledger_entries: Mapping[str, Any], *,
                   sanitizer: Optional[Sanitizer] = None,
                   now: Optional[datetime] = None) -> Tuple[str, str]:
    """Rewrite report.md and report.json in place from ledger + stored evidence."""
    sanitizer = sanitizer or DEFAULT_SANITIZER
    model, _ = build_report_from(ledger_entries, load_stored_evidence(evidence_dir),
                                 sanitizer=sanitizer, now=now)
    return _write_reports(evidence_dir, model)
