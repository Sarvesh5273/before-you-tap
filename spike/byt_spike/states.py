"""Case_Status mapping for BYT-SPIKE-00-B1 (D3, task 3.3).

Requirements 4.2, 4.3, 6.1, 6.2, 6.3, 6.8, 6.9, 6.10, 6.11.

``map_case`` gives every case exactly one Case_Status: ``evidence_captured``,
``partial_evidence`` or ``unavailable``. Rules are applied in this order and
the first match wins:

1. Gate refusal on the render request (``ledger_unavailable``,
   ``not_authorized``, ``no_current_quote``, ``cap_exceeded``,
   ``duplicate_request``) -> ``unavailable`` with that reason. For
   ``duplicate_request`` the earlier stored result is carried alongside in
   ``prior_result``.
2. Client timeout -> ``timeout``. HTTP 4xx/5xx page load (provider
   ``httpStatus``), a network block or a provider block response
   (``failure == "blocked"``) -> ``blocked``. Any other provider error ->
   ``provider_error``.
3. Explicit cache indicator -> ``cached``.
4. Bot-check signature match (even on HTTP 200) -> ``bot_check``.
5. Empty body -> ``empty``. HTML absent or not Parseable_HTML ->
   ``unparseable``, even when a screenshot exists. The screenshot hash is
   recorded, but no capture is credited.
6. Parseable_HTML with any failed component -> ``partial_evidence``. The
   observed fields are kept and the Missing_Component_List names each
   failure, in the fixed order ``screenshot``, ``location_pre``,
   ``location_post``, ``location_agreement``, ``form_extraction``.
7. Otherwise -> ``evidence_captured``.

Every ``unavailable`` result has ``fields is None`` and
``form_extraction == "not performed"``; a zero count is never reported.
``capture_success`` on a result is true only for a non-unavailable case
whose render passes ``capture_success(render)``.

Location input (duck-typed, see ``LocationLike``): D4's
``location.SampledExit`` must expose ``adequate: bool`` plus ``pre`` and
``post`` objects that each expose ``adequate: bool``. ``None`` means no
location evidence was obtained, so all three location components fail.

Wording: no reason, detail or message produced here says a page is safe,
clean or verified. Free-form provider detail passes through
``_neutral`` which removes those words.
"""
import re
from dataclasses import dataclass, field
from typing import Any, List, Optional

try:  # Python 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

from .capture import HTML_EMPTY, HTML_OK, RenderEvidence

# Case_Status values
EVIDENCE_CAPTURED = "evidence_captured"
PARTIAL_EVIDENCE = "partial_evidence"
UNAVAILABLE = "unavailable"
CASE_STATUSES = (EVIDENCE_CAPTURED, PARTIAL_EVIDENCE, UNAVAILABLE)

# Unavailable_Reason values
LEDGER_UNAVAILABLE = "ledger_unavailable"
NOT_AUTHORIZED = "not_authorized"
NO_CURRENT_QUOTE = "no_current_quote"
CAP_EXCEEDED = "cap_exceeded"
DUPLICATE_REQUEST = "duplicate_request"
TIMEOUT = "timeout"
BLOCKED = "blocked"
PROVIDER_ERROR = "provider_error"
CACHED = "cached"
BOT_CHECK = "bot_check"
EMPTY = "empty"
UNPARSEABLE = "unparseable"

GATE_REASONS = frozenset({LEDGER_UNAVAILABLE, NOT_AUTHORIZED, NO_CURRENT_QUOTE,
                          CAP_EXCEEDED, DUPLICATE_REQUEST})
UNAVAILABLE_REASONS = GATE_REASONS | {TIMEOUT, BLOCKED, PROVIDER_ERROR, CACHED, BOT_CHECK,
                                      EMPTY, UNPARSEABLE}

# Missing_Component_List names, in report order
MISSING_SCREENSHOT = "screenshot"
MISSING_LOCATION_PRE = "location_pre"
MISSING_LOCATION_POST = "location_post"
MISSING_LOCATION_AGREEMENT = "location_agreement"
MISSING_FORM_EXTRACTION = "form_extraction"
MISSING_COMPONENTS = (MISSING_SCREENSHOT, MISSING_LOCATION_PRE, MISSING_LOCATION_POST,
                      MISSING_LOCATION_AGREEMENT, MISSING_FORM_EXTRACTION)

FORM_PERFORMED = "performed"
FORM_NOT_PERFORMED = "not performed"

FORBIDDEN_WORDS = ("safe", "clean", "verified")
_FORBIDDEN_RE = re.compile(r"\b(%s)\b" % "|".join(FORBIDDEN_WORDS), re.I)


class _Adequate(Protocol):
    adequate: bool


class LocationLike(Protocol):
    """What ``map_case`` reads from a Sampled_Exit (D4 ``location.SampledExit``)."""
    adequate: bool
    pre: _Adequate
    post: _Adequate


@dataclass
class CaseResult:
    case: str
    status: str                                   # one of CASE_STATUSES
    unavailable_reason: Optional[str]             # set only when status is unavailable
    missing_components: List[str]                 # non-empty only for partial_evidence
    fields: Optional[list]                        # None when unavailable or not extracted
    form_extraction: str                          # "performed" | "not performed"
    capture_success: bool
    location: Any                                 # LocationLike or None
    detail: Optional[str] = None                  # neutral explanation of the reason
    screenshot_sha256: Optional[str] = None       # recorded even when no capture credited
    prior_result: Optional["CaseResult"] = None   # duplicate_request: earlier stored result
    notes: List[str] = field(default_factory=list)


def capture_success(render: Optional[RenderEvidence]) -> bool:
    """Capture_Success = screenshot_ok and parseable_html and not bot_check."""
    return bool(render is not None and render.screenshot_ok and render.parseable_html
                and not render.bot_check)


def _neutral(text: Optional[str]) -> Optional[str]:
    """Remove the words safe/clean/verified from free-form detail text."""
    if text is None:
        return None
    return _FORBIDDEN_RE.sub("[term removed]", str(text))


def _shot_hash(render: Optional[RenderEvidence]) -> Optional[str]:
    shot = getattr(render, "screenshot", None) if render is not None else None
    return getattr(shot, "sha256", None)


def _is_http_error(status: Any) -> bool:
    return type(status) is int and 400 <= status <= 599


def _location_missing(location: Any) -> List[str]:
    if location is None:
        return [MISSING_LOCATION_PRE, MISSING_LOCATION_POST, MISSING_LOCATION_AGREEMENT]
    missing = []
    if not getattr(getattr(location, "pre", None), "adequate", False):
        missing.append(MISSING_LOCATION_PRE)
    if not getattr(getattr(location, "post", None), "adequate", False):
        missing.append(MISSING_LOCATION_POST)
    if getattr(location, "adequate", False) is not True:
        missing.append(MISSING_LOCATION_AGREEMENT)
    return missing


def map_case(gate: Optional[str], render: Optional[RenderEvidence], fields: Optional[list],
             location: Optional[LocationLike], *, case: str = "",
             failure: Optional[str] = None, failure_detail: Optional[str] = None,
             prior_result: Optional[CaseResult] = None,
             provider_http_status: Optional[int] = None) -> CaseResult:
    """Return exactly one CaseResult for a case (rule order in module docstring).

    ``gate`` is the render request's refusal reason (``RunRecord.gate``).
    ``failure`` is the attempt failure after a send (``RunRecord.failure``:
    ``timeout``, ``provider_error``, or ``blocked`` for a network/provider
    block). ``provider_http_status`` is ``RunRecord.provider_http_status``;
    it lets a provider 4xx/5xx map to ``blocked`` even when the run returned
    no output (so ``render`` is ``None``). No output fields are invented.
    ``fields`` is the Form_Inspector output for the render HTML, or
    ``None`` when extraction was not completed.
    """

    def unavailable(reason: str, detail: Optional[str] = None,
                    prior: Optional[CaseResult] = None) -> CaseResult:
        return CaseResult(case=case, status=UNAVAILABLE, unavailable_reason=reason,
                          missing_components=[], fields=None,
                          form_extraction=FORM_NOT_PERFORMED, capture_success=False,
                          location=location, detail=_neutral(detail),
                          screenshot_sha256=_shot_hash(render), prior_result=prior)

    # Rule 1: gate refusal
    if gate is not None:
        if gate not in GATE_REASONS:
            return unavailable(PROVIDER_ERROR, "unrecognized gate value")
        if gate == DUPLICATE_REQUEST:
            return unavailable(gate, "request identity already in the ledger; "
                                     "earlier stored result reported alongside",
                               prior=prior_result)
        return unavailable(gate)

    # Rule 2: timeout, blocked, provider error
    if failure == TIMEOUT:
        return unavailable(TIMEOUT, failure_detail)
    http_status = getattr(render, "http_status", None)
    if http_status is None and type(provider_http_status) is int:
        http_status = provider_http_status
    if failure == BLOCKED or _is_http_error(http_status):
        detail = failure_detail
        if _is_http_error(http_status):
            detail = "page load returned HTTP %d" % http_status
        return unavailable(BLOCKED, detail)
    if failure is not None:
        return unavailable(PROVIDER_ERROR, failure_detail)
    if render is None:
        return unavailable(PROVIDER_ERROR, "no render evidence returned")

    # Rule 3: explicit cache indicator
    if render.cached:
        return unavailable(CACHED, "freshness: %s" % render.freshness)

    # Rule 4: bot check (HTTP 200 does not override)
    if render.bot_check:
        return unavailable(BOT_CHECK, "matched signature: %s" % render.bot_check)

    # Rule 5: empty / unparseable (screenshot alone credits nothing)
    if render.html_state == HTML_EMPTY:
        return unavailable(EMPTY, render.html_detail)
    if render.html_state != HTML_OK or not render.parseable_html:
        return unavailable(UNPARSEABLE, render.html_detail or "html is not parseable")

    # Rules 6 and 7: parseable HTML
    missing: List[str] = []
    if not render.screenshot_ok:
        missing.append(MISSING_SCREENSHOT)
    missing.extend(_location_missing(location))
    if fields is None:
        missing.append(MISSING_FORM_EXTRACTION)
    notes = []
    if not render.screenshot_ok and render.screenshot_reason:
        notes.append(_neutral("screenshot: %s" % render.screenshot_reason))
    return CaseResult(
        case=case,
        status=PARTIAL_EVIDENCE if missing else EVIDENCE_CAPTURED,
        unavailable_reason=None,
        missing_components=missing,
        fields=list(fields) if fields is not None else None,
        form_extraction=FORM_PERFORMED if fields is not None else FORM_NOT_PERFORMED,
        capture_success=capture_success(render),
        location=location,
        screenshot_sha256=_shot_hash(render),
        notes=notes,
    )
