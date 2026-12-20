"""Strictly validated Monid request adapter for BYT-SPIKE-00-B1.

Requirements 2.5, 2.7, 3.3, 3.4, 3.10, 3.11, 3.12.

* ``validate_request`` refuses any outgoing ``/v1/run`` body that is not
  exactly the manifest entry for its request ID. It raises ``NotAuthorized``
  before any transport call.
* ``current_quote`` sends ``POST /v1/inspect`` and accepts only a PER_CALL,
  USD price <= $0.001 in the supported flat numeric or nested numeric/
  decimal-string representation. Anything else returns ``None``
  (``no_current_quote``).
  The inspect call is not ledgered.
* ``diagnose_quote`` separately performs one inspect for an explicit operator
  diagnostic and returns bounded metadata instead of raw responses or errors.
* ``execute`` reserves in the ledger, sends exactly one ``POST /v1/run`` (no
  retry, ever), polls ``GET /v1/runs/:runId`` on 202 as bounded metadata
  reads, and settles the existing reservation with the facts Monid returned.
  A null or absent cost is ``Unreported``, never zero.
* ``run_one`` applies the per-request checks in design order: body, identity,
  quote, cap, then ``execute``.
"""
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, List, Optional

from .ledger import (CapExceeded, DuplicateIdentity, Ledger, NotSent, Quote, Reported,
                     Unreported, canonical_json, request_identity)
from .manifest import ENDPOINT, PRICE_PER_CALL_USD, PROVIDER, Manifest, ManifestRequest, \
    NotAuthorized
from .transport import HttpResult, RUN_ID_RE, TransportError, TransportTimeout

ALLOWED_BODY_KEYS = frozenset({"url", "screenshot", "geoCode", "proxyCountry", "timeout"})
TOP_LEVEL_KEYS = frozenset({"provider", "endpoint", "input"})
LOOKUP_ROLES = frozenset({"lookup-pre", "lookup-post"})
RENDER_ROLE = "render"
LOOKUP_URL = "https://ipinfo.io/json"

INSPECT_PATH = "/v1/inspect"
RUN_PATH = "/v1/run"
RUNS_PREFIX = "/v1/runs/"

MAX_QUOTE_USD = PRICE_PER_CALL_USD           # 0.001
RUN_CLIENT_TIMEOUT_S = 90.0                  # provider 60 s + margin
INSPECT_TIMEOUT_S = 30.0
POLL_INTERVAL_S = 5.0
POLL_MAX_S = 120.0
POLL_REQUEST_TIMEOUT_S = 30.0
TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED"})

BILLING_NOTE = "Operator-reported: non-2xx failed requests are not billed"

# Gate reasons (Unavailable_Reason values) produced here.
NOT_AUTHORIZED = "not_authorized"
DUPLICATE_REQUEST = "duplicate_request"
NO_CURRENT_QUOTE = "no_current_quote"
CAP_EXCEEDED = "cap_exceeded"
# Attempt failures recorded after a send.
FAIL_TIMEOUT = "timeout"
FAIL_PROVIDER_ERROR = "provider_error"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------

def build_run_body(manifest_req: ManifestRequest) -> dict:
    """The only body shape the adapter ever sends to ``/v1/run``."""
    return {"provider": PROVIDER, "endpoint": ENDPOINT, "input": {"body": manifest_req.body}}


def validate_request(manifest: Manifest, request_id: str, outgoing: Any) -> ManifestRequest:
    """Return the manifest request if ``outgoing`` is exactly its body; else raise."""
    manifest_req = manifest.request(request_id) if isinstance(request_id, str) else None
    if manifest_req is None:
        raise NotAuthorized("request ID is not in the manifest")
    if not isinstance(outgoing, dict) or set(outgoing) != TOP_LEVEL_KEYS:
        raise NotAuthorized("top-level keys must be exactly provider, endpoint, input")
    if outgoing["provider"] != PROVIDER or outgoing["endpoint"] != ENDPOINT:
        raise NotAuthorized("provider/endpoint not allowed")
    inp = outgoing["input"]
    if not isinstance(inp, dict) or set(inp) != {"body"}:
        raise NotAuthorized("input must have exactly the key body")
    body = inp["body"]
    if not isinstance(body, dict) or set(body) != ALLOWED_BODY_KEYS:
        extra = sorted(set(body) - ALLOWED_BODY_KEYS) if isinstance(body, dict) else []
        raise NotAuthorized("body keys must be exactly %s; unexpected %s"
                            % (sorted(ALLOWED_BODY_KEYS), extra))
    shot = body["screenshot"]
    if not isinstance(shot, str) or shot not in ("full", "top"):
        raise NotAuthorized("screenshot must be 'full' or 'top'")
    if body["geoCode"] != "in" or body["proxyCountry"] != "in" \
            or not isinstance(body["geoCode"], str) or not isinstance(body["proxyCountry"], str):
        raise NotAuthorized("geoCode and proxyCountry must both be 'in'")
    if type(body["timeout"]) is not int or body["timeout"] != 60:
        raise NotAuthorized("timeout must be the integer 60")
    if not isinstance(body["url"], str):
        raise NotAuthorized("url must be a string")
    role = manifest_req.role
    if role in LOOKUP_ROLES:
        if body["url"] != LOOKUP_URL or shot != "top":
            raise NotAuthorized("lookup requests must be ipinfo.io/json with screenshot top")
    elif role == RENDER_ROLE:
        if shot != "full":
            raise NotAuthorized("render requests must use screenshot full")
    else:
        raise NotAuthorized("unknown role")
    if canonical_json(outgoing) != canonical_json(build_run_body(manifest_req)):
        raise NotAuthorized("outgoing body differs from the manifest entry")
    return manifest_req


def identity_for(manifest_req: ManifestRequest) -> str:
    return request_identity(manifest_req.id, manifest_req.role, PROVIDER, ENDPOINT,
                            manifest_req.body)


# ---------------------------------------------------------------------------
# Quote
# ---------------------------------------------------------------------------

def _numeric(value) -> Optional[Decimal]:
    """Decimal from str(value) for real numbers only; None otherwise."""
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return None
    try:
        d = Decimal(str(value))
    except InvalidOperation:
        return None
    if not d.is_finite() or d < 0:
        return None
    return d


def current_quote(transport, now: Callable[[], str] = _utc_now) -> Optional[Quote]:
    """POST /v1/inspect; return a Quote only for a supported PER_CALL USD price."""
    try:
        res = transport.post_json(INSPECT_PATH, {"provider": PROVIDER, "endpoint": ENDPOINT},
                                  INSPECT_TIMEOUT_S)
    except TransportError:
        return None
    if not isinstance(res, HttpResult) or not 200 <= res.status < 300:
        return None
    data = res.json
    price = data.get("price") if isinstance(data, dict) else None
    if not isinstance(price, dict):
        return None
    amount, parsed = _parse_quote_price(price)
    if amount is None or parsed["issues"]:
        return None
    return Quote(amount_usd=amount, price_type="PER_CALL", currency="USD",
                 source="POST /v1/inspect", read_at=res.received_at or now())


_QUOTE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _quote_diagnostic_base() -> dict:
    return {
        "diagnostic": "monid_current_quote",
        "metadata_only": True,
        "paid_render": False,
        "inspect_attempts": 1,
        "http_status": None,
        "quote_usable": False,
    }


def _json_shape(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float, Decimal)):
        return "number"
    return "unrecognized"


def _quote_token(value):
    if value is None:
        return None
    if isinstance(value, str):
        return value if _QUOTE_TOKEN_RE.match(value) else "<withheld>"
    return _json_shape(value)


def _diagnostic_amount(value) -> Optional[Decimal]:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return None
    try:
        amount = Decimal(str(value))
    except InvalidOperation:
        return None
    return amount if amount.is_finite() else None


def _parse_quote_price(price: dict):
    """Return the parsed amount and typed facts for exactly one price representation."""
    issues = []
    facts = {"price_type": _quote_token(price.get("type")),
             "price_currency": None, "price_representation": "flat", "issues": issues}
    price_type = price.get("type")
    if "type" not in price:
        issues.append("price_type_missing")
    elif price_type != "PER_CALL":
        issues.append("price_type_not_PER_CALL")

    raw_amount = price.get("amount")
    nested = isinstance(raw_amount, dict)
    if nested:
        facts["price_representation"] = "nested"
        if "currency" in price:
            facts["flat_price_currency"] = _quote_token(price.get("currency"))
            issues.append("price_flat_and_nested_values")
        currency_source = raw_amount
    else:
        currency_source = price

    currency = currency_source.get("currency")
    facts["price_currency"] = _quote_token(currency)
    if "currency" not in currency_source:
        issues.append("price_currency_missing")
    elif currency != "USD":
        issues.append("price_currency_not_USD")

    amount = None
    if nested:
        if set(raw_amount) != {"currency", "value"}:
            issues.append("price_amount_object_not_exact")
        if "value" not in raw_amount:
            issues.append("price_amount_value_missing")
        else:
            raw_value = raw_amount["value"]
            facts["price_value_json_type"] = _json_shape(raw_value)
            if isinstance(raw_value, str):
                try:
                    parsed_amount = Decimal(raw_value)
                except InvalidOperation:
                    issues.append("price_amount_not_numeric")
                else:
                    if parsed_amount.is_finite():
                        amount = parsed_amount
                    else:
                        issues.append("price_amount_not_finite")
            elif not isinstance(raw_value, bool) \
                    and isinstance(raw_value, (int, float, Decimal)):
                amount = _diagnostic_amount(raw_value)
                if amount is None:
                    issues.append("price_amount_not_finite")
            else:
                issues.append("price_amount_value_not_number_or_decimal_string")
    elif "amount" not in price:
        issues.append("price_amount_missing")
    else:
        amount = _diagnostic_amount(raw_amount)
        if amount is None:
            if isinstance(raw_amount, (int, float, Decimal)) \
                    and not isinstance(raw_amount, bool):
                issues.append("price_amount_not_finite")
            else:
                issues.append("price_amount_not_numeric")

    if amount is not None:
        facts["price_amount"] = str(amount)
        if amount < 0:
            issues.append("price_amount_negative")
        elif amount > MAX_QUOTE_USD:
            issues.append("price_amount_above_0.001_USD")
    return amount, facts


def diagnose_quote(transport, sanitizer) -> dict:
    """Inspect the current quote once and return only bounded diagnostic facts."""
    facts = _quote_diagnostic_base()
    try:
        res = transport.post_json(INSPECT_PATH, {"provider": PROVIDER, "endpoint": ENDPOINT},
                                  INSPECT_TIMEOUT_S)
    except TransportTimeout:
        facts.update(outcome="no_current_quote", issues=["transport_error"],
                     transport_error_type="TransportTimeout")
        return facts
    except TransportError:
        facts.update(outcome="no_current_quote", issues=["transport_error"],
                     transport_error_type="TransportError")
        return facts
    except Exception as e:
        facts.update(outcome="no_current_quote", issues=["unexpected_client_error"],
                     client_error_type=type(e).__name__)
        return facts

    if not isinstance(res, HttpResult):
        facts.update(outcome="no_current_quote", issues=["unexpected_transport_result"])
        return facts
    if type(res.status) is int:
        facts["http_status"] = res.status
    else:
        facts.update(outcome="no_current_quote", issues=["invalid_http_status"])
        return facts

    facts["response_body"] = "non_json" if res.text is not None else "json"
    if not 200 <= res.status < 300:
        facts.update(outcome="no_current_quote", issues=["http_status_not_2xx"])
        if res.text is None:
            facts["response_json_shape"] = _json_shape(res.json)
        return facts
    if res.text is not None:
        facts.update(outcome="no_current_quote", issues=["non_json_response"])
        return facts

    data = res.json
    facts["response_json_shape"] = _json_shape(data)
    if not isinstance(data, dict):
        facts.update(outcome="no_current_quote", issues=["json_response_not_object"])
        return facts

    if "price" not in data:
        facts.update(outcome="no_current_quote", issues=["price_missing"], price_shape="missing")
        return facts
    price = data["price"]
    facts["price_shape"] = _json_shape(price)
    if not isinstance(price, dict):
        facts.update(outcome="no_current_quote", issues=["price_not_object"])
        return facts
    amount, parsed = _parse_quote_price(price)
    facts.update(parsed)
    facts["price"] = sanitizer.sanitize(price)
    facts["outcome"] = "current_quote_available" if amount is not None and not facts["issues"] \
        else "no_current_quote"
    facts["quote_usable"] = facts["outcome"] == "current_quote_available"
    return facts


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

@dataclass
class RunRecord:
    request_id: str
    role: str
    identity: str
    body: dict
    quote: Optional[Quote] = None
    gate: Optional[str] = None                 # refusal reason before any /v1/run
    failure: Optional[str] = None              # attempt failure after a send
    failure_detail: Optional[str] = None
    cost: Any = field(default_factory=NotSent)
    run_http_status: Optional[int] = None      # Monid wrapper HTTP status of /v1/run
    monid_run_id: Optional[str] = None
    monid_status: Optional[str] = None
    provider_http_status: Optional[int] = None
    price: Optional[dict] = None
    monid_created_at: Optional[str] = None
    monid_started_at: Optional[str] = None
    monid_completed_at: Optional[str] = None
    request_sent_at: Optional[str] = None
    response_received_at: Optional[str] = None
    duration_ms: Optional[int] = None
    metadata_reads: int = 0
    output: Any = None                         # raw provider output; quarantine only
    notes: List[str] = field(default_factory=list)
    # Linked screenshot artifact (validate.py fills these after the batch).
    # Never serialized: evidence.py quarantines the bytes and reports only
    # the sanitized facts. Not a Monid call, not ledgered, not billed.
    fetched_screenshot: Optional[bytes] = field(default=None, repr=False)
    screenshot_fetch: Optional[dict] = None

    @property
    def sent(self) -> bool:
        return self.request_sent_at is not None


def cost_fact(record: Any, non_2xx: bool = False):
    """Reported only for a numeric ``cost.value`` (including 0); else Unreported."""
    cost = record.get("cost") if isinstance(record, dict) else None
    value = cost.get("value") if isinstance(cost, dict) else None
    d = _numeric(value)
    if d is not None:
        return Reported(d)
    note = "cost not reported by Monid"
    if non_2xx:
        note += "; " + BILLING_NOTE
    return Unreported(note)


def _apply_run_facts(rec: RunRecord, data: Any) -> None:
    if not isinstance(data, dict):
        return
    run_id = data.get("runId")
    if isinstance(run_id, str):
        rec.monid_run_id = run_id
    if isinstance(data.get("status"), str):
        rec.monid_status = data["status"]
    pr = data.get("providerResponse")
    if isinstance(pr, dict):
        hs = pr.get("httpStatus")
        if type(hs) is int:
            rec.provider_http_status = hs
    if isinstance(data.get("price"), dict):
        rec.price = data["price"]
    for key, attr in (("createdAt", "monid_created_at"), ("startedAt", "monid_started_at"),
                      ("completedAt", "monid_completed_at")):
        if isinstance(data.get(key), str):
            setattr(rec, attr, data[key])
    if "output" in data:
        rec.output = data["output"]


def _classify(rec: RunRecord) -> Optional[str]:
    """Failure label for a received run record, or None when it completed 2xx."""
    if rec.monid_status == "FAILED":
        return FAIL_PROVIDER_ERROR
    if rec.monid_status != "COMPLETED":
        return FAIL_PROVIDER_ERROR
    if rec.provider_http_status is not None and not 200 <= rec.provider_http_status < 300:
        return FAIL_PROVIDER_ERROR
    return None


def execute(transport, ledger: Ledger, manifest_req: ManifestRequest, quote: Quote,
            sleep: Callable[[float], None] = time.sleep,
            clock: Callable[[], float] = time.monotonic) -> RunRecord:
    """Reserve, send one /v1/run (no retry), poll on 202, settle with Monid's facts."""
    identity = identity_for(manifest_req)
    body = build_run_body(manifest_req)
    rec = RunRecord(manifest_req.id, manifest_req.role, identity, manifest_req.body, quote=quote)
    try:
        ledger.reserve(identity, manifest_req.id, quote)
    except DuplicateIdentity:
        rec.gate = DUPLICATE_REQUEST
        return rec
    except CapExceeded:
        rec.gate = CAP_EXCEEDED
        return rec

    rec.cost = Unreported("no settlement yet")
    rec.request_sent_at = _utc_now()
    started = clock()
    try:
        res = transport.post_json(RUN_PATH, body, RUN_CLIENT_TIMEOUT_S)
    except TransportTimeout as e:
        return _settle_unanswered(ledger, rec, FAIL_TIMEOUT, str(e), started, clock)
    except TransportError as e:
        return _settle_unanswered(ledger, rec, FAIL_PROVIDER_ERROR, str(e), started, clock)

    rec.run_http_status = res.status
    rec.response_received_at = res.received_at or _utc_now()
    data = res.json
    _apply_run_facts(rec, data)
    ledger.mark_sent(identity, rec.monid_run_id)

    if res.status == 202:
        if rec.monid_run_id is None or not RUN_ID_RE.match(rec.monid_run_id):
            rec.failure, rec.failure_detail = FAIL_PROVIDER_ERROR, "202 without a valid runId"
            data = None
        else:
            data = _poll(transport, rec, sleep, clock)
            if data is None:
                rec.failure, rec.failure_detail = FAIL_TIMEOUT, "poll deadline reached"
    elif not 200 <= res.status < 300:
        rec.failure = FAIL_PROVIDER_ERROR
        rec.failure_detail = "monid /v1/run returned HTTP %d" % res.status
    elif not isinstance(data, dict):
        rec.failure, rec.failure_detail = FAIL_PROVIDER_ERROR, "unrecognized response shape"

    if rec.failure is None:
        rec.failure = _classify(rec)
        if rec.failure is not None:
            rec.failure_detail = "monid status %s, provider HTTP %s" % (
                rec.monid_status, rec.provider_http_status)
    non_2xx = not 200 <= res.status < 300 or (
        rec.provider_http_status is not None and not 200 <= rec.provider_http_status < 300)
    rec.cost = cost_fact(data, non_2xx=non_2xx)
    if isinstance(rec.cost, Unreported):
        rec.notes.append(rec.cost.note)
    rec.duration_ms = int((clock() - started) * 1000)
    ledger.settle(identity, rec.cost, rec.provider_http_status, rec.failure)
    return rec


def _settle_unanswered(ledger, rec, failure, detail, started, clock) -> RunRecord:
    """No response: entry stays counted at its quote, cost Unreported, no retry."""
    rec.failure, rec.failure_detail = failure, detail
    rec.cost = Unreported("no response received; counted at quote")
    rec.duration_ms = int((clock() - started) * 1000)
    ledger.mark_sent(rec.identity, None)
    ledger.settle(rec.identity, rec.cost, None, failure)
    return rec


def _poll(transport, rec: RunRecord, sleep, clock) -> Optional[dict]:
    """Bounded metadata reads of GET /v1/runs/:runId. Never ledgered as paid."""
    deadline = clock() + POLL_MAX_S
    path = RUNS_PREFIX + rec.monid_run_id
    while clock() < deadline:
        sleep(POLL_INTERVAL_S)
        rec.metadata_reads += 1
        try:
            res = transport.get_json(path, POLL_REQUEST_TIMEOUT_S)
        except TransportError:
            continue
        if not 200 <= res.status < 300 or not isinstance(res.json, dict):
            continue
        _apply_run_facts(rec, res.json)
        rec.response_received_at = res.received_at or _utc_now()
        if rec.monid_status in TERMINAL_STATUSES:
            return res.json
    return None


# ---------------------------------------------------------------------------
# Per-request gate sequence
# ---------------------------------------------------------------------------

def run_one(transport, ledger: Ledger, manifest: Manifest, request_id: str, outgoing: Any,
            sleep: Callable[[float], None] = time.sleep,
            clock: Callable[[], float] = time.monotonic) -> RunRecord:
    """Body check, identity check, quote, cap, then ``execute``."""
    try:
        manifest_req = validate_request(manifest, request_id, outgoing)
    except NotAuthorized as e:
        rec = RunRecord(str(request_id), "", "", {}, gate=NOT_AUTHORIZED)
        rec.failure_detail = str(e)
        return rec
    identity = identity_for(manifest_req)
    rec = RunRecord(manifest_req.id, manifest_req.role, identity, manifest_req.body)
    if ledger.has(identity):
        rec.gate = DUPLICATE_REQUEST
        return rec
    quote = current_quote(transport)
    if quote is None:
        rec.gate = NO_CURRENT_QUOTE
        return rec
    rec.quote = quote
    if not ledger.allows(quote):
        rec.gate = CAP_EXCEEDED
        return rec
    return execute(transport, ledger, manifest_req, quote, sleep=sleep, clock=clock)
