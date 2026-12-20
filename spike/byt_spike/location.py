"""Location evidence for BYT-SPIKE-00-B1 (D4, task 4.1).

Requirements 1.1-1.10.

Monid's ``/v1/run`` wrapper is a One_Shot_Provider: each call returns one
result and no session proof. B1 therefore records location only as a
Sampled_Exit: an ipinfo lookup sent immediately before the render request
and one sent immediately after it, through the same provider with identical
proxy parameters. Every Sampled_Exit carries ``SAMPLED_LABEL``.

There is deliberately no Same_Session_Evidence type, no code path that
produces one, and no session identifier anywhere in this module (Req 1.1,
1.4, 1.5, 1.6).

* ``parse_lookup`` reads the ipinfo JSON from ``output.html`` only. The
  Normalized_Country comes only from ipinfo's documented ``country`` field
  (Req 1.7). The requested ``geoCode``/``proxyCountry`` and the payload's
  ``region``, ``city``, ``org`` and ``timezone`` are never used to derive
  it (Req 1.5). The lookup screenshot (base64, or a fetched ``image`` /
  ``image_jpeg`` link, see ``capture.resolve_screenshot``) is kept as an
  ArtifactRef and never read for a country.
* ``evaluate_pair`` judges agreement only on both countries being ``IN``
  (Req 1.8). IP, city, region and ASN differences are kept as metadata and
  never count as disagreement (Req 1.9). Any inadequate lookup leaves the
  case's location unconfirmed (Req 1.10).
* ``order_ok_from_runs`` derives the ordering check from client-side
  ``RunRecord`` timestamps. A missing or unparseable timestamp gives False.

Payload text is untrusted data. It is only decoded, tokenized by
``html.parser`` and parsed by ``json``. It is never executed or followed.
"""
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from typing import Any, List, Optional, Tuple

from .capture import ArtifactRef, artifact_ref, cache_indicator, resolve_run_screenshot

SAMPLED_LABEL = "sampled exit\u2014not same-session confirmation"
LEVEL_SAMPLED = "sampled"
REQUIRED_COUNTRY = "IN"
COUNTRY_FIELD = "country"            # ipinfo's documented ISO 3166 alpha-2 field
OBSERVED_KEYS = ("city", "region", "org", "timezone")
CONFIG_KEYS = ("geoCode", "proxyCountry", "timeout")
ROLE_PRE = "lookup-pre"
ROLE_POST = "lookup-post"
ROLE_RENDER = "render"

_ALPHA2_RE = re.compile(r"^[A-Z]{2}$")

# Inadequate_Location_Evidence reasons
R_NOT_SENT = "lookup not sent"
R_FAILED = "lookup failed"
R_NOT_COMPLETED = "monid run not completed"
R_NON_2XX = "lookup run not 2xx"
R_CACHED = "explicit cache indicator set"
R_NO_PAYLOAD = "payload absent"
R_UNPARSEABLE = "payload not parseable as JSON"
R_NOT_OBJECT = "payload is not a JSON object"
R_DUPLICATE_KEYS = "payload has duplicate keys"
R_ERROR = "payload has error key"
R_BOGON = "payload has bogon key"
R_COUNTRY_MISSING = "country field missing or empty"
R_COUNTRY_INVALID = "country field is not ISO 3166 alpha-2"
R_NOT_IN = "normalized country is not IN"


@dataclass
class LocationEvidence:
    request_id: str
    role: str                                   # lookup-pre | lookup-post
    payload: Optional[ArtifactRef]              # raw payload, quarantine path only
    country_field: Optional[str]                # raw value of ipinfo "country"
    normalized_country: Optional[str]           # "IN", other alpha-2, or None
    observed: dict                              # masked ip, city, region, org, timezone
    adequate: bool
    inadequate_reason: Optional[str]
    observed_at: Optional[str]
    screenshot: Optional[ArtifactRef] = None    # preserved only; never read for country
    freshness: str = "not reported"
    screenshot_source: str = "absent"           # "base64" | "image" | "image_jpeg" | "absent"
    screenshot_link: Optional[str] = None       # sanitized link only
    screenshot_reason: Optional[str] = None


@dataclass(frozen=True)
class SampledExit:
    pre: LocationEvidence
    post: LocationEvidence
    config_identical: bool
    order_ok: bool
    adequate: bool
    reasons: Tuple[str, ...] = ()
    level: str = field(default=LEVEL_SAMPLED, init=False)
    label: str = field(default=SAMPLED_LABEL, init=False)


# ---------------------------------------------------------------------------
# Payload extraction
# ---------------------------------------------------------------------------

class _TextGrabber(HTMLParser):
    """Collect text of the first <pre> and of <body>. Charrefs are unescaped once."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pre_depth = 0
        self.pre_done = False
        self.pre_seen = False
        self.in_body = False
        self.body_seen = False
        self.pre_text: List[str] = []
        self.body_text: List[str] = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == "pre" and not self.pre_done:
            self.pre_seen = True
            self.pre_depth += 1
        elif tag == "body":
            self.in_body = True
            self.body_seen = True

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "pre" and self.pre_depth:
            self.pre_depth -= 1
            if self.pre_depth == 0:
                self.pre_done = True
        elif tag == "body":
            self.in_body = False

    def handle_data(self, data):
        if self.pre_depth and not self.pre_done:
            self.pre_text.append(data)
        if self.in_body:
            self.body_text.append(data)


def _reject_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _loads(text: str) -> Tuple[Any, Optional[str]]:
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicates), None
    except ValueError as e:
        if str(e) == "duplicate key":
            return None, R_DUPLICATE_KEYS
        return None, R_UNPARSEABLE


def extract_payload(html: Any) -> Tuple[Any, Optional[str]]:
    """Return ``(parsed_json, None)`` or ``(None, reason)``.

    Tries the whole string as JSON, then the text of the first ``<pre>``,
    then the text of ``<body>`` when no ``<pre>`` exists.
    """
    if not isinstance(html, str) or not html.strip():
        return None, R_NO_PAYLOAD
    data, err = _loads(html.strip())
    if err is None or err == R_DUPLICATE_KEYS:
        return data, err
    grabber = _TextGrabber()
    try:
        grabber.feed(html)
        grabber.close()
    except Exception:
        return None, R_UNPARSEABLE
    if grabber.pre_seen:
        text = "".join(grabber.pre_text)
    elif grabber.body_seen:
        text = "".join(grabber.body_text)
    else:
        return None, R_UNPARSEABLE
    if not text.strip():
        return None, R_UNPARSEABLE
    return _loads(text.strip())


# ---------------------------------------------------------------------------
# Normalization and metadata
# ---------------------------------------------------------------------------

def normalize_country(value: Any) -> Optional[str]:
    """``value.strip().upper()`` when it is a str matching ``^[A-Z]{2}$``, else None."""
    if not isinstance(value, str):
        return None
    n = value.strip().upper()
    return n if _ALPHA2_RE.match(n) else None


def mask_ip(value: Any) -> Optional[str]:
    """IPv4 keeps two octets (``103.21.x.x``); IPv6 keeps two groups."""
    if value is None:
        return None
    if not isinstance(value, str):
        return "<unparseable ip>"
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return "<unparseable ip>"
    if ip.version == 4:
        a, b, _, _ = str(ip).split(".")
        return "%s.%s.x.x" % (a, b)
    groups = [g.lstrip("0") or "0" for g in ip.exploded.split(":")]
    return "%s:%s:x:x:x:x:x:x" % (groups[0], groups[1])


def _observed(payload: Any) -> dict:
    obs = {"ip": None}
    for k in OBSERVED_KEYS:
        obs[k] = None
    if isinstance(payload, dict):
        obs["ip"] = mask_ip(payload.get("ip"))
        for k in OBSERVED_KEYS:
            v = payload.get(k)
            obs[k] = v if isinstance(v, str) else None
    return obs


def _run_2xx(run: Any) -> Optional[str]:
    """None when the lookup run completed 2xx, else the inadequate reason."""
    if getattr(run, "gate", None) is not None:
        return "%s: %s" % (R_NOT_SENT, run.gate)
    if getattr(run, "failure", None) is not None:
        return "%s: %s" % (R_FAILED, run.failure)
    if getattr(run, "monid_status", None) != "COMPLETED":
        return R_NOT_COMPLETED
    status = getattr(run, "run_http_status", None)
    if type(status) is not int or not 200 <= status < 300:
        return R_NON_2XX
    pstatus = getattr(run, "provider_http_status", None)
    if pstatus is not None and (type(pstatus) is not int or not 200 <= pstatus < 300):
        return R_NON_2XX
    return None


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def parse_lookup(run: Any) -> LocationEvidence:
    """Build LocationEvidence from a lookup ``RunRecord`` (duck-typed)."""
    request_id = getattr(run, "request_id", "") or ""
    role = getattr(run, "role", "") or ""
    output = getattr(run, "output", None)
    out = output if isinstance(output, dict) else {}
    html = out.get("html")

    payload_ref = None
    if isinstance(html, str):
        payload_ref = artifact_ref("location_payload", "application/json",
                                   html.encode("utf-8", "surrogatepass"), request_id)

    shot_ref = None
    shot = resolve_run_screenshot(run)
    if shot.data is not None:
        shot_ref = artifact_ref("screenshot", shot.media_type or "application/octet-stream",
                                shot.data, request_id)

    cached, freshness = cache_indicator(out)
    data, parse_err = extract_payload(html)
    payload = data if isinstance(data, dict) else None

    raw_country = payload.get(COUNTRY_FIELD) if payload is not None else None
    country_field = raw_country if isinstance(raw_country, str) else (
        None if raw_country is None else json.dumps(raw_country))
    normalized = normalize_country(raw_country)

    reason = _run_2xx(run)
    if reason is None and cached:
        reason = R_CACHED
    if reason is None and parse_err is not None:
        reason = parse_err
    if reason is None and payload is None:
        reason = R_NOT_OBJECT
    if reason is None and "error" in payload:
        reason = R_ERROR
    if reason is None and "bogon" in payload:
        reason = R_BOGON
    if reason is None and (not isinstance(raw_country, str) or not raw_country.strip()):
        reason = R_COUNTRY_MISSING
    if reason is None and normalized is None:
        reason = R_COUNTRY_INVALID
    if reason is None and normalized != REQUIRED_COUNTRY:
        reason = "%s (observed %s)" % (R_NOT_IN, normalized)

    return LocationEvidence(
        request_id=request_id,
        role=role,
        payload=payload_ref,
        country_field=country_field,
        normalized_country=normalized,
        observed=_observed(payload),
        adequate=reason is None,
        inadequate_reason=reason,
        observed_at=getattr(run, "monid_completed_at", None)
        or getattr(run, "response_received_at", None),
        screenshot=shot_ref,
        freshness=freshness,
        screenshot_source=shot.source,
        screenshot_link=shot.link,
        screenshot_reason=shot.reason,
    )


def configs_identical(pre_cfg: Any, render_cfg: Any, post_cfg: Any) -> bool:
    """Equal ``geoCode``, ``proxyCountry`` and ``timeout`` (type-strict) in all three."""
    cfgs = (pre_cfg, render_cfg, post_cfg)
    if not all(isinstance(c, dict) for c in cfgs):
        return False
    for key in CONFIG_KEYS:
        if not all(key in c for c in cfgs):
            return False
        vals = [c[key] for c in cfgs]
        if len({(type(v).__name__, json.dumps(v, sort_keys=True)) for v in vals}) != 1:
            return False
    return True


def evaluate_pair(pre: LocationEvidence, post: LocationEvidence, pre_cfg: Any,
                  render_cfg: Any, post_cfg: Any, order_ok: bool) -> SampledExit:
    """Sampled_Exit for one case. Adequate only when both lookups are adequate IN,
    the three configs match, and ``order_ok`` is True. Always labeled sampled."""
    reasons: List[str] = []
    pre_in = bool(pre is not None and pre.adequate and pre.normalized_country == REQUIRED_COUNTRY)
    post_in = bool(post is not None and post.adequate
                   and post.normalized_country == REQUIRED_COUNTRY)
    if not pre_in:
        reasons.append("pre lookup: %s" % (getattr(pre, "inadequate_reason", None)
                                           or "not adequate IN"))
    if not post_in:
        reasons.append("post lookup: %s" % (getattr(post, "inadequate_reason", None)
                                            or "not adequate IN"))
    cfg_ok = configs_identical(pre_cfg, render_cfg, post_cfg)
    if not cfg_ok:
        reasons.append("geoCode/proxyCountry/timeout differ across pre, render, post")
    order = order_ok is True
    if not order:
        reasons.append("pre/render/post order not confirmed")
    return SampledExit(pre=pre, post=post, config_identical=cfg_ok, order_ok=order,
                       adequate=pre_in and post_in and cfg_ok and order,
                       reasons=tuple(reasons))


_FRAC_RE = re.compile(r"\.(\d+)")


def parse_utc(ts: Any) -> Optional[datetime]:
    """Parse an ISO 8601 timestamp with an explicit offset or ``Z``; else None."""
    if not isinstance(ts, str) or not ts.strip():
        return None
    s = ts.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    s = _FRAC_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], s, count=1)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else None


def order_ok_from_runs(pre_run: Any, render_run: Any, post_run: Any, *,
                       same_run: bool) -> bool:
    """True only when the pre lookup's response arrived before the render was
    sent, the post lookup was sent after the render's final response, the
    roles are pre/render/post, and ``same_run`` (all three records come from
    this one batch invocation) is True. Uses client-side timestamps
    (``request_sent_at``, ``response_received_at``) so all comparisons share
    one clock. Any missing or unparseable timestamp gives False."""
    if same_run is not True:
        return False
    if (getattr(pre_run, "role", None), getattr(render_run, "role", None),
            getattr(post_run, "role", None)) != (ROLE_PRE, ROLE_RENDER, ROLE_POST):
        return False
    pre_done = parse_utc(getattr(pre_run, "response_received_at", None))
    render_sent = parse_utc(getattr(render_run, "request_sent_at", None))
    render_done = parse_utc(getattr(render_run, "response_received_at", None))
    post_sent = parse_utc(getattr(post_run, "request_sent_at", None))
    if None in (pre_done, render_sent, render_done, post_sent):
        return False
    return pre_done < render_sent and render_sent <= render_done and render_done < post_sent
