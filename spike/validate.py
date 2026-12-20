#!/usr/bin/env python3
"""Validation_Script for BYT-SPIKE-00-B1 (D4, task 4.4). Python 3.9 stdlib only.

Commands (see design.md "Commands"):

    dry-run      No network, no files. Prints the nine requests and the spend facts.
    diagnose-quote  One explicit metadata POST /v1/inspect; never /v1/run,
                    never retries, reads target URLs, or touches the ledger.
    diagnose-artifacts  Explicit metadata GETs for three stored render run IDs;
                        no inspect/run, ledger writes, evidence, or downloads.
    recover-artifacts  Rebuild a new recovery Evidence_Directory from existing
                       records, metadata and exact linked images; never /v1/run.
    init-ledger  No network. Creates the empty Spend_Ledger; refuses if it exists.
    authorize    No network. TTY-only; Sarvesh types the confirmations.
    run          Monid only, plus linked screenshot artifacts on sfs.monid.ai.
                 Executes the batch under every check.
    reconcile    Monid only, metadata reads (GET /v1/runs/:runId). Never /v1/run.
                 Never fetches artifacts. Never clears a recorded failure.
    report       No network. Rebuilds the report from the ledger and stored evidence.
                 Never re-fetches artifacts.

``run`` order: manifest hash -> authorization -> ledger lock -> credential
(read in-process only now) -> per-request checks in manifest order
(``monid_adapter.run_one``) -> ledger closed -> linked screenshot fetch
(``_fetch_linked_artifacts``) -> classification -> outcome -> evidence.

Linked screenshots: when an executed render or lookup output has no valid
base64 ``screenshot`` but carries an ``image`` (then ``image_jpeg``) link,
that literal link is fetched through ``deps.artifact_fetcher`` only
(``artifact_fetch``: https://sfs.monid.ai only, no credentials, no redirects,
bounded). The fetch never uses the Monid transport, never touches the
ledger, is not a paid request or a metadata read, and leaves the record's
runId, cost and quote unchanged. Without a fetcher nothing is fetched and the
reason is "artifact fetcher not configured". A mock run never uses the real
fetcher. Only sanitized links are printed or stored.

Everything external is injected through ``Deps``. ``main(argv)`` without
deps has no live transport and no credential loader, so ``run``, ``reconcile``,
``diagnose-quote``, ``diagnose-artifacts`` and ``recover-artifacts`` refuse.
Only the ``__main__`` block passes ``live_deps()``.

Page content is only parsed (html.parser, json). Nothing here executes,
navigates to, or submits page content. The credential is never printed,
logged or returned.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import types
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, List, Optional, Sequence, TextIO

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from spike.byt_spike import artifact_fetch as F  # noqa: E402
from spike.byt_spike import artifact_diagnostic as AD  # noqa: E402
from spike.byt_spike import capture, evidence, forms, location, outcome, states  # noqa: E402
from spike.byt_spike import manifest as M  # noqa: E402
from spike.byt_spike import monid_adapter as A  # noqa: E402
from spike.byt_spike import recovery as R  # noqa: E402
from spike.byt_spike.credentials import CredentialUnavailable  # noqa: E402
from spike.byt_spike.ledger import (BATCH_ID, LEDGER_PATH, LOCK_PATH, Ledger,  # noqa: E402
                                    LedgerUnavailable, NotSent, Unreported, init_ledger)
from spike.byt_spike.mock_provider import MockTransport  # noqa: E402
from spike.byt_spike.sanitize import DEFAULT_SANITIZER, Sanitizer  # noqa: E402
from spike.byt_spike.transport import RUN_ID_RE, TransportError  # noqa: E402

EXPECTED_TOTAL_USD = Decimal("0.009")
EVIDENCE_ROOT = "artifacts/validation"
CASES = ("C1-telstra", "C2-ledger", "C3-facebook")

_STATUS_RE = re.compile(r"^[A-Z_]{1,32}$")
EXIT_OK = 0
EXIT_REFUSED = 2


@dataclass
class Deps:
    """Injectable dependencies. Defaults are network-free and credential-free."""

    manifest_path: str = field(default_factory=M.default_manifest_path)
    expected_manifest_sha256: Optional[str] = M.EXPECTED_MANIFEST_SHA256
    auth_path: str = field(default_factory=M.default_auth_path)
    ledger_path: str = field(default_factory=lambda: os.path.join(_ROOT, LEDGER_PATH))
    lock_path: str = field(default_factory=lambda: os.path.join(_ROOT, LOCK_PATH))
    evidence_root: str = field(default_factory=lambda: os.path.join(_ROOT, EVIDENCE_ROOT))
    # Either a ready transport (tests: MockTransport) or a factory that takes
    # the credential Secret (live: MonidTransport). None means no transport.
    transport: Any = None
    transport_factory: Optional[Callable[[Any], Any]] = None
    # Called only inside run/reconcile/diagnostics, after earlier gates pass.
    credential_loader: Optional[Callable[[], Any]] = None
    # Linked screenshot artifact fetcher (live: HttpsArtifactFetcher; tests:
    # MockArtifactFetcher). None means linked screenshots are not fetched.
    artifact_fetcher: Any = None
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    mock: bool = False
    sanitizer: Sanitizer = DEFAULT_SANITIZER
    stdout: TextIO = None  # type: ignore[assignment]
    stdin: TextIO = None  # type: ignore[assignment]
    input_fn: Callable[[str], str] = input


def live_deps() -> Deps:
    """Real MonidTransport and Keychain loader. Used only from ``__main__``."""
    from spike.byt_spike.credentials import load_monid_key
    from spike.byt_spike.transport import MonidTransport
    return Deps(transport_factory=MonidTransport, credential_loader=load_monid_key,
                artifact_fetcher=F.HttpsArtifactFetcher())


# ---------------------------------------------------------------------------
# Output helpers (everything printed passes through the Sanitizer)
# ---------------------------------------------------------------------------

class _Out:
    def __init__(self, deps: Deps) -> None:
        self._stream = deps.stdout if deps.stdout is not None else sys.stdout
        self._s = deps.sanitizer

    def __call__(self, text: str = "") -> None:
        self._stream.write(self._s.scrub_text(str(text)) + "\n")


def _load_manifest(deps: Deps) -> M.Manifest:
    return M.load_manifest(deps.manifest_path, expected_sha256=deps.expected_manifest_sha256)


def _is_mock(deps: Deps, transport: Any) -> bool:
    """Anything other than the real MonidTransport is stamped MOCK."""
    from spike.byt_spike.transport import MonidTransport
    if deps.mock or isinstance(transport, MockTransport):
        return True
    if transport is not None:
        return not isinstance(transport, MonidTransport)
    return deps.transport_factory is not MonidTransport


# ---------------------------------------------------------------------------
# dry-run
# ---------------------------------------------------------------------------

def cmd_dry_run(deps: Deps, out: _Out) -> int:
    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    status = M.effective_status(manifest, deps.auth_path)
    out("Batch: %s (dry-run: no network calls, no files written)" % manifest.batch_name)
    out("Manifest: %s" % os.path.relpath(manifest.path, _ROOT))
    out("Manifest SHA-256: %s" % manifest.sha256)
    out("Effective status: %s" % status)
    out("Wrapper: POST https://api.monid.ai/v1/run")
    out("Provider / endpoint: %s %s" % (manifest.provider, manifest.endpoint))
    out("Quote: $%s per call (PER_CALL, USD); re-checked with POST /v1/inspect before each "
        "request" % manifest.price_per_call_usd)
    out("Expected total: %d x $%s = $%s" % (len(manifest.requests),
                                            manifest.price_per_call_usd, EXPECTED_TOTAL_USD))
    out("Hard cap: $%s" % manifest.cap_usd)
    out("No automatic retry.")
    out("Requests (%d):" % len(manifest.requests))
    for r in manifest.requests:
        body = deps.sanitizer.sanitize(r.body)
        out("  %d. %s" % (r.seq, r.id))
        out("     role: %s" % r.role)
        out("     identity: %s" % A.identity_for(r))
        out("     body: %s" % json.dumps(body, sort_keys=True, separators=(", ", ": ")))
    return EXIT_OK


# ---------------------------------------------------------------------------
# init-ledger / authorize
# ---------------------------------------------------------------------------

def cmd_init_ledger(deps: Deps, out: _Out) -> int:
    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    try:
        init_ledger(deps.ledger_path, BATCH_ID, manifest.sha256, manifest.cap_usd)
    except FileExistsError:
        out("REFUSED: ledger already exists at %s" % deps.ledger_path)
        return EXIT_REFUSED
    except OSError as e:
        out("REFUSED: cannot create ledger (%s)" % type(e).__name__)
        return EXIT_REFUSED
    out("Ledger created: %s (batch %s, manifest %s, cap $%s)" % (
        deps.ledger_path, BATCH_ID, manifest.sha256[:12], manifest.cap_usd))
    return EXIT_OK


def cmd_authorize(deps: Deps, out: _Out) -> int:
    try:
        manifest = _load_manifest(deps)
        M.write_authorization_interactive(
            manifest, deps.auth_path,
            stdin=deps.stdin if deps.stdin is not None else sys.stdin,
            stdout=deps.stdout if deps.stdout is not None else sys.stdout,
            input_fn=deps.input_fn)
    except M.NotAuthorized as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    out("Authorization written: %s" % deps.auth_path)
    return EXIT_OK


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------

def _gated(manifest: M.Manifest, gate: str, detail: str) -> List[A.RunRecord]:
    runs = []
    for r in manifest.requests:
        rec = A.RunRecord(r.id, r.role, A.identity_for(r), r.body, gate=gate)
        rec.failure_detail = detail
        rec.cost = NotSent()
        runs.append(rec)
    return runs


def _prior_results(root: str, mock: bool) -> Dict[str, Any]:
    """Case results from the latest stored report with the same mock flag.

    Used only for ``duplicate_request``: the earlier stored result is
    reported alongside. Read-only; returns {} when nothing is stored.
    """
    if not os.path.isdir(root):
        return {}
    names = sorted(n for n in os.listdir(root)
                   if os.path.isfile(os.path.join(root, n, evidence.REPORT_JSON))
                   and n.startswith(evidence.MOCK_DIR_PREFIX) == mock)
    for name in reversed(names):
        try:
            with open(os.path.join(root, name, evidence.REPORT_JSON), encoding="utf-8") as f:
                report = json.load(f)
        except (OSError, ValueError):
            continue
        out = {}
        for c in report.get("cases") or []:
            if c.get("unavailable_reason") == states.DUPLICATE_REQUEST:
                continue
            out[c.get("case")] = types.SimpleNamespace(
                status=c.get("status"), unavailable_reason=c.get("unavailable_reason"),
                missing_components=list(c.get("missing_components") or []))
        if out:
            return out
    return {}


def classify(runs: Sequence[A.RunRecord], prior: Optional[Dict[str, Any]] = None
             ) -> List[states.CaseResult]:
    """Case results for the three cases from this run's records only."""
    prior = prior or {}
    by_id = {r.request_id: r for r in runs}
    cases = []
    for name in CASES:
        pre = by_id.get("B1/%s/lookup-pre" % name)
        ren = by_id.get("B1/%s/render" % name)
        post = by_id.get("B1/%s/lookup-post" % name)
        rev = capture.check_render(ren) if ren is not None and ren.output is not None else None
        fields = None
        if rev is not None and rev.parseable_html:
            fields = forms.extract_fields(ren.output["html"])  # parse only
        pre_le = location.parse_lookup(pre) if pre is not None else None
        post_le = location.parse_lookup(post) if post is not None else None
        # All three records come from this one invocation of `run`.
        order = (pre is not None and ren is not None and post is not None
                 and location.order_ok_from_runs(pre, ren, post, same_run=True))
        sx = location.evaluate_pair(pre_le, post_le,
                                    getattr(pre, "body", None), getattr(ren, "body", None),
                                    getattr(post, "body", None), order)
        gate = ren.gate if ren is not None else states.NOT_AUTHORIZED
        cases.append(states.map_case(
            gate, rev, fields, sx, case=name,
            failure=getattr(ren, "failure", None),
            failure_detail=getattr(ren, "failure_detail", None),
            prior_result=prior.get(name) if gate == states.DUPLICATE_REQUEST else None,
            provider_http_status=getattr(ren, "provider_http_status", None)))
    return cases


def _finish(deps: Deps, out: _Out, manifest: M.Manifest, runs: List[A.RunRecord],
            mock: bool) -> int:
    prior = {}
    if any(r.gate == states.DUPLICATE_REQUEST for r in runs):
        prior = _prior_results(deps.evidence_root, mock)
    cases = classify(runs, prior)
    decision = outcome.decide(cases, mock=mock)
    res = evidence.write_evidence(deps.evidence_root, runs, cases, decision, mock=mock,
                                  sanitizer=deps.sanitizer, now=deps.now(),
                                  manifest_sha256=manifest.sha256)
    if mock:
        out(evidence.MOCK_STAMP)
    for r in runs:
        out("%s: %s" % (r.request_id, r.gate or r.failure or "completed"))
    for c in cases:
        extra = c.unavailable_reason or ",".join(c.missing_components) or ""
        out("%s: %s %s" % (c.case, c.status, extra))
    out("Decision_Outcome: %s" % decision.display_outcome)
    out("Evidence_Directory: %s" % res.path)
    return EXIT_OK


def cmd_run(deps: Deps, out: _Out) -> int:
    # 1. Manifest hash.
    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s; no request sent" % e)
        return EXIT_REFUSED
    mock = _is_mock(deps, deps.transport)
    # 2. Authorization. Any failure: all nine not_authorized, no network, no ledger change.
    try:
        M.load_authorization(deps.auth_path, manifest)
    except M.NotAuthorized as e:
        out("REFUSED: %s; all nine requests not_authorized" % e)
        return _finish(deps, out, manifest,
                       _gated(manifest, states.NOT_AUTHORIZED, str(e)), mock) or EXIT_REFUSED
    if deps.transport is None and deps.transport_factory is None:
        out("REFUSED: no transport configured; no request sent")
        return EXIT_REFUSED
    # 3. Ledger lock. Failure: all nine ledger_unavailable, no network.
    try:
        ledger = Ledger.open_locked(deps.ledger_path, deps.lock_path, BATCH_ID,
                                    manifest.sha256)
    except LedgerUnavailable as e:
        out("REFUSED: %s; all nine requests ledger_unavailable" % e)
        return _finish(deps, out, manifest,
                       _gated(manifest, states.LEDGER_UNAVAILABLE, str(e)), mock) \
            or EXIT_REFUSED
    try:
        # 4. Credential, read in-process only now. Failure: abort before network.
        if deps.credential_loader is None:
            out("REFUSED: no credential loader configured; no request sent")
            return EXIT_REFUSED
        try:
            secret = deps.credential_loader()
        except CredentialUnavailable as e:
            out("ABORTED: credential unavailable (%s); no request sent" % e)
            return EXIT_REFUSED
        transport = deps.transport if deps.transport is not None \
            else deps.transport_factory(secret)
        del secret
        mock = _is_mock(deps, transport)
        # 5. Per-request checks, in manifest order. Nothing is re-run.
        runs = _execute_batch(deps, out, manifest, ledger, transport)
    finally:
        ledger.close()
    # 6. Linked screenshot artifacts (no ledger, no Monid transport).
    _fetch_linked_artifacts(deps, out, runs, mock)
    # 7. Classification, outcome, report.
    return _finish(deps, out, manifest, runs, mock)


def _fetch_facts(source: str, res: Any) -> dict:
    data = getattr(res, "data", None)
    return {"source": source, "url_sanitized": getattr(res, "url_sanitized", ""),
            "ok": bool(getattr(res, "ok", False)), "reason": getattr(res, "reason", None),
            "http_status": getattr(res, "http_status", None),
            "content_type": getattr(res, "content_type", None),
            "media_type": getattr(res, "media_type", None),
            "byte_size": len(data) if isinstance(data, bytes) else None,
            "sha256": hashlib.sha256(data).hexdigest() if isinstance(data, bytes) else None}


def _fetch_linked_artifacts(deps: Deps, out: _Out, runs: Sequence[A.RunRecord],
                            mock: bool, allow_fallback: bool = True) -> None:
    """Fetch ``image`` / ``image_jpeg`` links for executed records lacking base64.

    Only URLs that literally appear in the record's own output are fetched.
    Nothing here touches the ledger, the Monid transport, cost, quote or runId.
    Recovery passes ``allow_fallback=False`` to try only the first exact link.
    """
    fetcher = deps.artifact_fetcher
    not_configured = None
    if fetcher is None:
        not_configured = F.R_NOT_CONFIGURED
    elif mock and isinstance(fetcher, F.HttpsArtifactFetcher):
        not_configured = F.R_NOT_CONFIGURED + " (real fetcher refused in a mock run)"
    for rec in runs:
        if rec.gate is not None or not rec.sent or not isinstance(rec.output, dict):
            continue
        if rec.role not in (A.RENDER_ROLE,) + tuple(sorted(A.LOOKUP_ROLES)):
            continue
        if capture.base64_screenshot_ok(rec.output):
            continue
        links = capture.screenshot_links(rec.output)
        if not links:
            continue
        if rec.failure is not None:
            rec.screenshot_fetch = {"source": links[0][0], "ok": False,
                                    "url_sanitized": F.sanitize_url(links[0][1], deps.sanitizer),
                                    "reason": "not fetched: request failed (%s)" % rec.failure}
            continue
        if not_configured is not None:
            rec.screenshot_fetch = {"source": links[0][0], "ok": False,
                                    "url_sanitized": F.sanitize_url(links[0][1], deps.sanitizer),
                                    "reason": not_configured}
            out("%s: %s link not fetched (%s)" % (rec.request_id, links[0][0], not_configured))
            continue
        attempts: List[dict] = []
        kept: Optional[bytes] = None
        chosen: Optional[dict] = None
        for source, url in links:
            try:
                res = fetcher.fetch(url)
            except Exception as e:  # fail closed; the type name only
                res = F.FetchResult(False, None, "fetch error: %s" % type(e).__name__,
                                    url_sanitized=F.sanitize_url(url, deps.sanitizer))
            facts = _fetch_facts(source, res)
            attempts.append(facts)
            data = getattr(res, "data", None)
            if facts["ok"] and isinstance(data, bytes):
                kept, chosen = data, facts
                break
            if isinstance(data, bytes) and kept is None:
                kept, chosen = data, facts
            if not allow_fallback:
                break
        if chosen is None or not chosen["ok"]:
            chosen = dict(chosen or attempts[-1])
            chosen["reason"] = "; ".join("%s: %s" % (a["source"], a["reason"])
                                         for a in attempts)
        chosen = dict(chosen)
        chosen["attempts"] = attempts
        rec.fetched_screenshot = kept
        rec.screenshot_fetch = chosen
        out("%s: %s link %s" % (rec.request_id, chosen["source"],
                                "fetched (%s)" % chosen["media_type"] if chosen["ok"]
                                else "not captured (%s)" % chosen["reason"]))


def _execute_batch(deps: Deps, out: _Out, manifest: M.Manifest, ledger: Ledger,
                   transport: Any) -> List[A.RunRecord]:
    runs: List[A.RunRecord] = []
    aborted: Optional[str] = None
    for r in manifest.requests:
        if aborted is not None:
            rec = A.RunRecord(r.id, r.role, A.identity_for(r), r.body)
            rec.failure, rec.failure_detail = A.FAIL_PROVIDER_ERROR, aborted
            rec.cost = NotSent()
            runs.append(rec)
            continue
        try:
            rec = A.run_one(transport, ledger, manifest, r.id, A.build_run_body(r),
                            sleep=deps.sleep, clock=deps.clock)
        except Exception as e:  # unexpected client error: stop, never retry
            detail = "unexpected client error: %s" % type(e).__name__
            rec = A.RunRecord(r.id, r.role, A.identity_for(r), r.body)
            rec.failure, rec.failure_detail = A.FAIL_PROVIDER_ERROR, detail
            rec.cost = (Unreported("unexpected client error; counted at quote if reserved")
                        if ledger.has(rec.identity) else NotSent())
            aborted = "not attempted: batch stopped after %s on %s" % (detail, r.id)
            out("STOPPED: %s" % aborted)
        runs.append(rec)
    return runs


# ---------------------------------------------------------------------------
# diagnose-quote
# ---------------------------------------------------------------------------

def cmd_diagnose_quote(deps: Deps, out: _Out) -> int:
    out("Monid quote diagnostic: metadata only, not a paid render.")
    out("Safety: at most one POST /v1/inspect; no retry, /v1/run, ledger access, "
        "or target URL reads.")
    if deps.transport is None and deps.transport_factory is None:
        out("REFUSED: no transport configured; no inspect request sent")
        return EXIT_REFUSED
    if deps.credential_loader is None:
        out("REFUSED: no credential loader configured; no inspect request sent")
        return EXIT_REFUSED
    try:
        secret = deps.credential_loader()
    except CredentialUnavailable:
        out("ABORTED: credential unavailable; no inspect request sent")
        return EXIT_REFUSED
    except Exception as e:
        out("ABORTED: credential loader failed (%s); no inspect request sent"
            % type(e).__name__)
        return EXIT_REFUSED
    try:
        transport = deps.transport if deps.transport is not None \
            else deps.transport_factory(secret)
    except Exception as e:
        out("ABORTED: transport initialization failed (%s); no inspect request sent"
            % type(e).__name__)
        return EXIT_REFUSED
    del secret
    facts = A.diagnose_quote(transport, deps.sanitizer)
    out(json.dumps(facts, sort_keys=True, separators=(",", ": ")))
    return EXIT_OK


# ---------------------------------------------------------------------------
# diagnose-artifacts
# ---------------------------------------------------------------------------

def cmd_diagnose_artifacts(deps: Deps, out: _Out) -> int:
    out("Monid artifact diagnostic: metadata only, not a paid render.")
    out("Safety: one GET per existing render run ID; no retry, /v1/inspect, "
        "/v1/run, ledger writes, evidence writes, or artifact downloads.")

    def emit(facts):
        safe = deps.sanitizer.sanitize(facts)
        out(json.dumps(safe, sort_keys=True, separators=(",", ": ")))

    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s; no metadata requests sent" % e)
        return EXIT_REFUSED
    if deps.transport is None and deps.transport_factory is None:
        out("REFUSED: no transport configured; no metadata requests sent")
        return EXIT_REFUSED
    try:
        ledger = Ledger.open_locked(deps.ledger_path, deps.lock_path, BATCH_ID,
                                    manifest.sha256)
    except LedgerUnavailable as e:
        out("REFUSED: %s; no metadata requests sent" % e)
        return EXIT_REFUSED
    pending = []
    try:
        entries = ledger.entries()
        for req in manifest.requests:
            if req.role != A.RENDER_ROLE:
                continue
            entry = entries.get(A.identity_for(req))
            run_id = getattr(entry, "monid_run_id", None)
            if entry is None or entry.request_id != req.id \
                    or not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
                emit(AD.artifact_skip(req.id, None, "render_run_id_missing_or_invalid"))
                continue
            pending.append((req.id, run_id))
    finally:
        ledger.close()
    if not pending:
        out("REFUSED: no existing render run IDs; no metadata requests sent")
        return EXIT_REFUSED
    if deps.credential_loader is None:
        out("REFUSED: no credential loader configured; no metadata requests sent")
        return EXIT_REFUSED
    try:
        secret = deps.credential_loader()
    except CredentialUnavailable:
        out("ABORTED: credential unavailable; no metadata requests sent")
        return EXIT_REFUSED
    except Exception as e:
        out("ABORTED: credential loader failed (%s); no metadata requests sent"
            % type(e).__name__)
        return EXIT_REFUSED
    try:
        transport = deps.transport if deps.transport is not None \
            else deps.transport_factory(secret)
    except Exception as e:
        out("ABORTED: transport initialization failed (%s); no metadata requests sent"
            % type(e).__name__)
        return EXIT_REFUSED
    del secret
    for request_id, run_id in pending:
        emit(AD.read_artifact_metadata(transport, request_id, run_id, deps.sanitizer))
    return EXIT_OK


# ---------------------------------------------------------------------------
# reconcile
# ---------------------------------------------------------------------------

def cmd_reconcile(deps: Deps, out: _Out) -> int:
    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    if deps.transport is None and deps.transport_factory is None:
        out("REFUSED: no transport configured")
        return EXIT_REFUSED
    try:
        ledger = Ledger.open_locked(deps.ledger_path, deps.lock_path, BATCH_ID,
                                    manifest.sha256)
    except LedgerUnavailable as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    try:
        pending = [(ident, e) for ident, e in ledger.entries().items()
                   if isinstance(e.cost, Unreported) and isinstance(e.monid_run_id, str)
                   and RUN_ID_RE.match(e.monid_run_id)]
        if not pending:
            out("Nothing to reconcile.")
            return EXIT_OK
        if deps.credential_loader is None:
            out("REFUSED: no credential loader configured")
            return EXIT_REFUSED
        try:
            secret = deps.credential_loader()
        except CredentialUnavailable as e:
            out("ABORTED: credential unavailable (%s); no request sent" % e)
            return EXIT_REFUSED
        transport = deps.transport if deps.transport is not None \
            else deps.transport_factory(secret)
        del secret
        for ident, entry in pending:
            # Metadata read only. Never /v1/run, never reserve.
            try:
                res = transport.get_json(A.RUNS_PREFIX + entry.monid_run_id,
                                         A.POLL_REQUEST_TIMEOUT_S)
            except TransportError as e:
                out("%s: metadata read failed (%s)" % (entry.request_id, type(e).__name__))
                continue
            data = res.json if isinstance(res.json, dict) else None
            if not 200 <= res.status < 300 or data is None:
                out("%s: metadata read returned HTTP %d" % (entry.request_id, res.status))
                continue
            pr = data.get("providerResponse")
            hs = pr.get("httpStatus") if isinstance(pr, dict) else None
            hs = hs if type(hs) is int else None
            non_2xx = hs is not None and not 200 <= hs < 300
            cost = A.cost_fact(data, non_2xx=non_2xx)
            # A metadata read never clears a recorded failure and is never
            # proof of capture; a FAILED/non-COMPLETED or non-2xx record adds one.
            failure = entry.failure
            if failure is None:
                status = data.get("status")
                if status != "COMPLETED":
                    tag = status if isinstance(status, str) and _STATUS_RE.match(status) \
                        else "unrecognized"
                    failure = "monid_status_%s" % tag
                elif non_2xx:
                    failure = "provider_http_%d" % hs
            ledger.settle(ident, cost, hs, failure)
            out("%s: cost %s; failure %s" % (entry.request_id, evidence.charge_display(
                evidence.cost_json(cost)), failure or "none"))
    finally:
        ledger.close()
    return EXIT_OK


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def _latest_evidence_dir(root: str) -> Optional[str]:
    if not os.path.isdir(root):
        return None
    names = sorted(n for n in os.listdir(root)
                   if os.path.isfile(os.path.join(root, n, evidence.REPORT_JSON)))
    live = [n for n in names if not n.startswith(evidence.MOCK_DIR_PREFIX)]
    pick = (live or names)
    return os.path.join(root, pick[-1]) if pick else None


def cmd_report(deps: Deps, out: _Out, evidence_dir: Optional[str]) -> int:
    try:
        manifest = _load_manifest(deps)
    except M.NotAuthorized as e:
        out("REFUSED: %s" % e)
        return EXIT_REFUSED
    evdir = evidence_dir or _latest_evidence_dir(deps.evidence_root)
    if not evdir or not os.path.isfile(os.path.join(evdir, evidence.REPORT_JSON)):
        out("REFUSED: no stored evidence found")
        return EXIT_REFUSED
    entries: Dict[str, Any] = {}
    try:
        ledger = Ledger.open_locked(deps.ledger_path, deps.lock_path, BATCH_ID,
                                    manifest.sha256)
    except LedgerUnavailable as e:
        out("Note: ledger unavailable (%s); charges taken from stored evidence" % e)
    else:
        try:
            entries = ledger.entries()
        finally:
            ledger.close()
    md, js = evidence.rebuild_report(evdir, entries, sanitizer=deps.sanitizer, now=deps.now())
    out("Report rebuilt: %s" % md)
    out("Report rebuilt: %s" % js)
    return EXIT_OK


# ---------------------------------------------------------------------------
# recover-artifacts
# ---------------------------------------------------------------------------

def cmd_recover_artifacts(deps: Deps, out: _Out, source_evidence_dir: str) -> int:
    out("Monid artifact recovery: existing records and metadata only; no paid run.")
    out("Safety: nine existing-run metadata GETs maximum, first exact artifact URL only; "
        "no retry, fallback, /v1/inspect, /v1/run, ledger changes, or source overwrites.")
    source_path = os.path.realpath(source_evidence_dir)
    evidence_root = os.path.realpath(deps.evidence_root)
    if os.path.dirname(source_path) != evidence_root:
        out("REFUSED: source must be a direct child of the evidence root")
        return EXIT_REFUSED
    try:
        manifest = _load_manifest(deps)
        source = R.load_source(source_path, manifest)
    except (M.NotAuthorized, R.RecoveryError) as e:
        out("REFUSED: %s; no metadata requests sent" % e)
        return EXIT_REFUSED
    if deps.transport is None and deps.transport_factory is None:
        out("REFUSED: no transport configured; no metadata requests sent")
        return EXIT_REFUSED
    if deps.artifact_fetcher is None:
        out("REFUSED: no artifact fetcher configured; no metadata requests sent")
        return EXIT_REFUSED
    try:
        ledger = Ledger.open_locked(deps.ledger_path, deps.lock_path, BATCH_ID,
                                    manifest.sha256)
    except LedgerUnavailable as e:
        out("REFUSED: %s; no metadata requests sent" % e)
        return EXIT_REFUSED
    try:
        run_ids = R.stored_run_ids(manifest, ledger.entries())
        runs = R.restore_records(manifest, source, run_ids)
    except R.RecoveryError as e:
        out("REFUSED: %s; no metadata requests sent" % e)
        return EXIT_REFUSED
    finally:
        ledger.close()
    if deps.credential_loader is None:
        out("REFUSED: no credential loader configured; no metadata requests sent")
        return EXIT_REFUSED
    try:
        secret = deps.credential_loader()
    except CredentialUnavailable:
        out("ABORTED: credential unavailable; no metadata requests sent")
        return EXIT_REFUSED
    except Exception as e:
        out("ABORTED: credential loader failed (%s); no metadata requests sent"
            % type(e).__name__)
        return EXIT_REFUSED
    try:
        transport = deps.transport if deps.transport is not None \
            else deps.transport_factory(secret)
    except Exception as e:
        out("ABORTED: transport initialization failed (%s); no metadata requests sent"
            % type(e).__name__)
        return EXIT_REFUSED
    del secret

    metadata = R.read_existing_metadata(transport, runs, source)
    provenance = R.provenance(source, metadata)
    _fetch_linked_artifacts(deps, out, runs, False, allow_fallback=False)
    cases = classify(runs)
    decision = outcome.decide(cases, mock=False)
    try:
        result = evidence.write_evidence(
            deps.evidence_root, runs, cases, decision, mock=False,
            sanitizer=deps.sanitizer, now=deps.now(), manifest_sha256=manifest.sha256,
            recovery=provenance)
    except (OSError, ValueError) as e:
        out("REFUSED: recovery evidence write failed (%s)" % type(e).__name__)
        return EXIT_REFUSED
    out("Recovery source: %s" % source["path"])
    out("Existing-run metadata reads: %d; new paid runs: 0; quote inspections: 0"
        % len(metadata))
    out("Ledger, manifest and authorization records unchanged.")
    for case in cases:
        out("%s: %s %s" % (case.case, case.status,
                           case.unavailable_reason or ",".join(case.missing_components)))
    out("Decision_Outcome: %s" % decision.display_outcome)
    out("Recovery_Evidence_Directory: %s" % result.path)
    return EXIT_REFUSED if decision.outcome == outcome.FAIL else EXIT_OK


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="validate.py", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("dry-run", "diagnose-quote", "diagnose-artifacts",
                 "init-ledger", "authorize", "run", "reconcile"):
        sub.add_parser(name)
    rp = sub.add_parser("report")
    rp.add_argument("--evidence-dir", default=None)
    recover = sub.add_parser("recover-artifacts")
    recover.add_argument("--source-evidence-dir", required=True)
    return p


def main(argv: Optional[Sequence[str]] = None, *, deps: Optional[Deps] = None) -> int:
    args = _parser().parse_args(list(argv) if argv is not None else None)
    deps = deps if deps is not None else Deps()
    out = _Out(deps)
    if args.command == "dry-run":
        return cmd_dry_run(deps, out)
    if args.command == "diagnose-quote":
        return cmd_diagnose_quote(deps, out)
    if args.command == "diagnose-artifacts":
        return cmd_diagnose_artifacts(deps, out)
    if args.command == "init-ledger":
        return cmd_init_ledger(deps, out)
    if args.command == "authorize":
        return cmd_authorize(deps, out)
    if args.command == "run":
        return cmd_run(deps, out)
    if args.command == "reconcile":
        return cmd_reconcile(deps, out)
    if args.command == "recover-artifacts":
        return cmd_recover_artifacts(deps, out, args.source_evidence_dir)
    return cmd_report(deps, out, args.evidence_dir)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], deps=live_deps()))
