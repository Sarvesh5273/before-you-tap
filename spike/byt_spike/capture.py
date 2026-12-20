"""Render evidence checks for BYT-SPIKE-00-B1 (D3, task 3.1).

Requirements 4.1, 4.4, 6.4, 6.5, 6.6, 6.7.

``check_render`` reads only ``output.html`` (must be a ``str``) and the
screenshot from a run record. Every other top-level output key is listed in
``response_types`` and otherwise ignored.

Screenshot source precedence (``resolve_screenshot``, pure):

1. ``output.screenshot``: base64, optionally with a ``data:image/...;base64,``
   prefix, accepted only if the decoded bytes pass ``image_type``.
2. Otherwise ``output.image``, then ``output.image_jpeg``: a direct HTTPS file
   link or an object containing ``download_link`` on sfs.monid.ai. This module
   never fetches. ``validate.py`` fetches the link through ``artifact_fetch``
   and attaches the bytes and the fetch facts to the RunRecord (``fetched_screenshot``, ``screenshot_fetch``). Those
   bytes go through the same ``image_type`` checks here.
3. Otherwise the screenshot is ``absent``.

``RenderEvidence.screenshot_source`` records ``base64``, ``image``,
``image_jpeg`` or ``absent``, with the sanitized link and the fetch reason.
An invalid base64 string with a link present keeps both reasons.

All functions here are pure. Nothing is written to disk (evidence.py writes
files in D4). Page content is treated as untrusted data: it is only hashed,
decoded, and tokenized by ``html.parser``. It is never executed, rendered,
navigated, or submitted.
"""
import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, List, Optional, Tuple

NOT_REPORTED = "not reported"
QUARANTINE_DIR = "quarantine"

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_MAGIC = b"\xff\xd8\xff"

HTML_OK = "ok"
HTML_EMPTY = "empty"
HTML_UNPARSEABLE = "unparseable"
HTML_ABSENT_DETAIL = "html absent"

# ---------------------------------------------------------------------------
# Documented bot-check signature table (design.md, capture.py). Fixed list.
# A page is a bot check only if it matches an interstitial signature, or a
# CAPTCHA widget is its only interactive control. HTTP status is never read.
# ---------------------------------------------------------------------------
BOT_CLOUDFLARE_CHALLENGE = "cloudflare_challenge"
BOT_CLOUDFLARE_BLOCK = "cloudflare_block"
BOT_DATADOME = "datadome"
BOT_PERIMETERX = "perimeterx_human"
BOT_CAPTCHA_ONLY = "captcha_only"

BOT_SIGNATURES: Tuple[Tuple[str, Tuple[Any, ...]], ...] = (
    (BOT_CLOUDFLARE_CHALLENGE, (
        re.compile(r"<title>\s*Just a moment\.\.\.\s*</title>", re.I),
        "/cdn-cgi/challenge-platform/",
        "cf-chl-",
    )),
    (BOT_CLOUDFLARE_BLOCK, (
        re.compile(r"<title>\s*Attention Required!\s*\|\s*Cloudflare\s*</title>", re.I),
    )),
    (BOT_DATADOME, ("captcha-delivery.com",)),
    (BOT_PERIMETERX, ("px-captcha",)),
)
CAPTCHA_WIDGET_CLASSES = frozenset({"g-recaptcha", "h-captcha", "cf-turnstile"})
INTERACTIVE_TAGS = frozenset({"input", "select", "textarea"})

# Explicit cache indicators. Only these output / run-record keys are read.
# Absent means "not reported"; nothing is assumed.
CACHE_BOOL_KEYS = ("cached", "fromCache", "isCached", "cacheHit")
CACHE_STATUS_KEYS = ("cacheStatus", "cache_status", "cache")
CACHE_HIT_VALUES = frozenset({"hit", "cached", "stale"})
CACHE_MISS_VALUES = frozenset({"miss", "fresh", "bypass", "none"})

FINAL_URL_KEYS = ("finalUrl", "final_url")

# Tags that stay in the head when no explicit <body> exists; any other start
# tag opens the parser-implied body.
_HEAD_ONLY_TAGS = frozenset({"html", "head", "title", "meta", "link", "base", "style",
                             "script", "noscript", "template"})
_VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
                        "meta", "param", "source", "track", "wbr"})

_DATA_URL_RE = re.compile(r"^data:([^;,]*)((?:;[^;,]*)*);base64,", re.I)
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass
class ArtifactRef:
    kind: str              # "html" | "screenshot" | "location_payload"
    media_type: str        # "text/html" | "image/png" | "image/jpeg" | "application/json"
    byte_size: int
    sha256: str
    stored_at: str         # relative quarantine path; never a public URL
    shareable: bool = False


@dataclass
class RenderEvidence:
    request_id: str
    html: Optional[ArtifactRef]
    screenshot: Optional[ArtifactRef]
    parseable_html: bool
    screenshot_ok: bool
    screenshot_reason: Optional[str]
    bot_check: Optional[str]
    cached: bool
    final_url: str
    captured_at: Optional[str]
    html_state: str = HTML_UNPARSEABLE      # "ok" | "empty" | "unparseable"
    html_detail: Optional[str] = None
    freshness: str = NOT_REPORTED
    http_status: Optional[int] = None
    response_types: List[str] = field(default_factory=list)
    screenshot_source: str = "absent"         # "base64" | "image" | "image_jpeg" | "absent"
    screenshot_link: Optional[str] = None     # sanitized link only; never the signed URL
    screenshot_fetch_reason: Optional[str] = None
    screenshot_base64_reason: Optional[str] = None
    screenshot_fetch: Optional[dict] = None   # sanitized fetch facts (no bytes)


# ---------------------------------------------------------------------------
# Artifact references
# ---------------------------------------------------------------------------

def slug(request_id: str) -> str:
    """Filesystem-safe slug, e.g. ``B1/C1-telstra/render`` -> ``B1__C1-telstra__render``."""
    s = _SLUG_RE.sub("_", str(request_id).replace("/", "__")).strip("._")
    return s or "request"


_EXT = {"text/html": "html", "image/png": "png", "image/jpeg": "jpg",
        "application/json": "json"}


def artifact_ref(kind: str, media_type: str, data: bytes, request_id: str) -> ArtifactRef:
    ext = _EXT.get(media_type, "bin")
    return ArtifactRef(kind=kind, media_type=media_type, byte_size=len(data),
                       sha256=hashlib.sha256(data).hexdigest(),
                       stored_at="%s/%s.%s.%s" % (QUARANTINE_DIR, slug(request_id), kind, ext),
                       shareable=False)


# ---------------------------------------------------------------------------
# Screenshot
# ---------------------------------------------------------------------------

def decode_screenshot(value: Any) -> Tuple[Optional[bytes], Optional[str]]:
    """Return ``(bytes, None)`` or ``(None, reason)``. Strict base64 only."""
    if value is None:
        return None, "screenshot absent"
    if not isinstance(value, str):
        return None, "screenshot is not a base64 string"
    text = value.strip()
    m = _DATA_URL_RE.match(text)
    if m:
        if not m.group(1).lower().startswith("image/"):
            return None, "data URL is not an image type"
        text = text[m.end():]
    text = re.sub(r"\s+", "", text)
    if not text:
        return None, "screenshot is empty"
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None, "screenshot is not valid base64"
    if not data:
        return None, "screenshot is empty"
    return data, None


def image_type(data: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(media_type, None)`` for an accepted image, else ``(None, reason)``."""
    if data.startswith(PNG_MAGIC):
        if len(data) < 24 or data[12:16] != b"IHDR":
            return None, "PNG missing IHDR header"
        width, height = struct.unpack(">II", data[16:24])
        if width <= 1 or height <= 1:
            return None, "PNG dimensions %dx%d too small" % (width, height)
        return "image/png", None
    if data.startswith(JPEG_MAGIC):
        return "image/jpeg", None
    return None, "not PNG or JPEG magic bytes"


# ---------------------------------------------------------------------------
# Screenshot source resolution (pure; fetching happens in validate.py)
# ---------------------------------------------------------------------------

SOURCE_BASE64 = "base64"
SOURCE_IMAGE = "image"
SOURCE_IMAGE_JPEG = "image_jpeg"
SOURCE_ABSENT = "absent"
LINK_KEYS = (SOURCE_IMAGE, SOURCE_IMAGE_JPEG)
LINK_NOT_FETCHED = "linked screenshot not fetched"


@dataclass
class ScreenshotResolution:
    source: str
    data: Optional[bytes]          # bytes to hash/quarantine (may be a non-image)
    media_type: Optional[str]      # accepted image type, else None
    ok: bool
    reason: Optional[str]
    link: Optional[str] = None     # sanitized link (from fetch facts) when a link was used
    fetch_reason: Optional[str] = None
    base64_reason: Optional[str] = None
    fetch: Optional[dict] = None


def screenshot_links(output: Any) -> List[Tuple[str, str]]:
    """Return direct strings or nested ``download_link`` URLs in precedence order."""
    out = output if isinstance(output, dict) else {}
    links = []
    for key in LINK_KEYS:
        value = out.get(key)
        url = value.get("download_link") if isinstance(value, dict) else value
        if isinstance(url, str) and url.strip():
            links.append((key, url))
    return links


def base64_screenshot_ok(output: Any) -> bool:
    """True when ``output.screenshot`` decodes to an accepted image."""
    out = output if isinstance(output, dict) else {}
    data, _ = decode_screenshot(out.get("screenshot"))
    return data is not None and image_type(data)[0] is not None


def resolve_screenshot(output: Any, fetched: Optional[bytes] = None,
                       fetch: Optional[dict] = None) -> ScreenshotResolution:
    """Apply the screenshot precedence to one output and its attached fetch facts."""
    out = output if isinstance(output, dict) else {}
    b64_bytes, b64_reason = decode_screenshot(out.get("screenshot"))
    if b64_bytes is not None:
        media, why = image_type(b64_bytes)
        if media is not None:
            return ScreenshotResolution(SOURCE_BASE64, b64_bytes, media, True, None)
        b64_reason = why
    links = screenshot_links(out)
    has_b64_field = out.get("screenshot") is not None
    if links:
        facts = fetch if isinstance(fetch, dict) else None
        source = facts.get("source") if facts and facts.get("source") in LINK_KEYS \
            else links[0][0]
        link = facts.get("url_sanitized") if facts else None
        data = fetched if isinstance(fetched, (bytes, bytearray)) else None
        if data is not None:
            data = bytes(data)
            media, why = image_type(data)
            fetch_ok = bool(facts.get("ok")) if facts else False
            if media is not None and fetch_ok:
                return ScreenshotResolution(source, data, media, True, None, link=link,
                                            base64_reason=b64_reason if has_b64_field else None,
                                            fetch=facts)
            fetch_reason = (facts.get("reason") if facts else None) or why
        else:
            fetch_reason = (facts.get("reason") if facts else None) or LINK_NOT_FETCHED
        reason = "%s link: %s" % (source, fetch_reason)
        if has_b64_field:
            reason = "%s; %s" % (b64_reason, reason)
        if data is None and b64_bytes is not None:
            data = b64_bytes
        return ScreenshotResolution(source, data, None, False, reason, link=link,
                                    fetch_reason=fetch_reason,
                                    base64_reason=b64_reason if has_b64_field else None,
                                    fetch=facts)
    if b64_bytes is not None:
        return ScreenshotResolution(SOURCE_BASE64, b64_bytes, None, False, b64_reason,
                                    base64_reason=b64_reason)
    return ScreenshotResolution(SOURCE_BASE64 if has_b64_field else SOURCE_ABSENT, None,
                                None, False, b64_reason,
                                base64_reason=b64_reason if has_b64_field else None)


def resolve_run_screenshot(run: Any) -> ScreenshotResolution:
    return resolve_screenshot(getattr(run, "output", None),
                              getattr(run, "fetched_screenshot", None),
                              getattr(run, "screenshot_fetch", None))


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

class _Scanner(HTMLParser):
    """One tokenizing pass: body-element count and CAPTCHA-widget structure."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.explicit_body = False
        self.in_body = False
        self.body_closed = False
        self.in_head = False
        self.explicit_body_elements = 0
        self.implied_body_elements = 0
        self.widgets = 0
        self.interactive_outside_widget = 0
        self._stack: List[Tuple[str, bool]] = []   # (tag, opens a widget)

    def _inside_widget(self) -> bool:
        return any(w for _, w in self._stack)

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, self_closing=False)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, self_closing=True)

    def _start(self, tag, attrs, self_closing):
        tag = tag.lower()
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "body":
            self.explicit_body = True
            self.in_body = True
        elif tag == "head":
            self.in_head = True
        elif self.in_body and not self.body_closed:
            self.explicit_body_elements += 1
        elif not self.in_head and tag not in _HEAD_ONLY_TAGS:
            self.implied_body_elements += 1

        classes = set(a.get("class", "").lower().split())
        is_widget = bool(classes & CAPTCHA_WIDGET_CLASSES)
        if is_widget:
            self.widgets += 1
        if tag in INTERACTIVE_TAGS and not self._inside_widget() and not is_widget:
            hidden = "hidden" in a or (tag == "input" and a.get("type", "").lower() == "hidden")
            if not hidden:
                self.interactive_outside_widget += 1
        if not self_closing and tag not in _VOID_TAGS:
            self._stack.append((tag, is_widget))

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "body":
            self.body_closed = True
        elif tag == "head":
            self.in_head = False
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    @property
    def body_elements(self) -> int:
        return self.explicit_body_elements if self.explicit_body else self.implied_body_elements


def _scan(html: str) -> Optional[_Scanner]:
    scanner = _Scanner()
    try:
        scanner.feed(html)
        scanner.close()
    except Exception:  # html.parser rarely raises; any error means not parseable
        return None
    return scanner


def html_state(html: Any) -> Tuple[str, Optional[str]]:
    """Classify ``output.html``: ``ok``, ``empty``, or ``unparseable`` with a detail."""
    if not isinstance(html, str):
        return HTML_UNPARSEABLE, HTML_ABSENT_DETAIL
    if not html.strip():
        return HTML_EMPTY, "html is empty or whitespace"
    scanner = _scan(html)
    if scanner is None:
        return HTML_UNPARSEABLE, "html parser error"
    if scanner.body_elements < 1:
        return HTML_UNPARSEABLE, "no element inside body"
    return HTML_OK, None


def is_parseable_html(html: Any) -> bool:
    return html_state(html)[0] == HTML_OK


def detect_bot_check(html: Any) -> Optional[str]:
    """Return the matched signature name from the fixed table, or ``None``."""
    if not isinstance(html, str) or not html.strip():
        return None
    for name, patterns in BOT_SIGNATURES:
        for p in patterns:
            if (p.search(html) if hasattr(p, "search") else p in html):
                return name
    scanner = _scan(html)
    if scanner is not None and scanner.widgets > 0 and scanner.interactive_outside_widget == 0:
        return BOT_CAPTCHA_ONLY
    return None


# ---------------------------------------------------------------------------
# Cache and final URL (explicit indicators only)
# ---------------------------------------------------------------------------

def cache_indicator(*sources: Any) -> Tuple[bool, str]:
    """Return ``(cached, freshness)`` from explicit keys only; else ``(False, "not reported")``."""
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in CACHE_BOOL_KEYS:
            if isinstance(src.get(key), bool):
                return src[key], "%s=%s" % (key, str(src[key]).lower())
        for key in CACHE_STATUS_KEYS:
            v = src.get(key)
            if isinstance(v, str) and v.strip().lower() in CACHE_HIT_VALUES | CACHE_MISS_VALUES:
                return v.strip().lower() in CACHE_HIT_VALUES, "%s=%s" % (key, v.strip())
    return False, NOT_REPORTED


def final_url_of(output: Any) -> str:
    if isinstance(output, dict):
        for key in FINAL_URL_KEYS:
            v = output.get(key)
            if isinstance(v, str) and v.strip():
                return v
    return NOT_REPORTED


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def check_render(run: Any) -> RenderEvidence:
    """Build RenderEvidence from a monid_adapter.RunRecord (duck-typed)."""
    request_id = getattr(run, "request_id", "") or ""
    output = getattr(run, "output", None)
    out = output if isinstance(output, dict) else {}

    html = out.get("html")
    state, detail = html_state(html)
    html_ref = None
    if isinstance(html, str):
        html_ref = artifact_ref("html", "text/html", html.encode("utf-8", "surrogatepass"),
                                request_id)

    res = resolve_run_screenshot(run)
    shot_ok, shot_reason, shot_ref = res.ok, res.reason, None
    if res.data is not None:
        shot_ref = artifact_ref("screenshot", res.media_type or "application/octet-stream",
                                res.data, request_id)
    response_types = []
    if isinstance(output, dict):
        for key in sorted(output):
            if key == "html":
                response_types.append("html:" + ("text/html" if isinstance(html, str)
                                                  else type(html).__name__))
            elif key == "screenshot":
                b64_bytes, _ = decode_screenshot(output.get("screenshot"))
                b64_media = image_type(b64_bytes)[0] if b64_bytes is not None else None
                response_types.append("screenshot:" + (
                    (b64_media or "application/octet-stream") if b64_bytes is not None
                    else "undecodable"))
            elif key in LINK_KEYS:
                v = output.get(key)
                response_types.append("%s:%s" % (key, "link" if isinstance(v, str)
                                                 else type(v).__name__))
                if key == res.source and res.source in LINK_KEYS:
                    if res.data is not None:
                        response_types.append("%s:fetched:%s" % (
                            key, res.media_type or "not an image"))
                    else:
                        response_types.append("%s:not fetched" % key)
            else:
                response_types.append(str(key))
    elif output is not None:
        response_types.append("output:" + type(output).__name__)
    cached, freshness = cache_indicator(out)
    return RenderEvidence(
        request_id=request_id,
        html=html_ref,
        screenshot=shot_ref,
        parseable_html=state == HTML_OK,
        screenshot_ok=shot_ok,
        screenshot_reason=None if shot_ok else shot_reason,
        bot_check=detect_bot_check(html),
        cached=cached,
        final_url=final_url_of(out),
        captured_at=getattr(run, "monid_completed_at", None)
        or getattr(run, "response_received_at", None),
        html_state=state,
        html_detail=detail,
        freshness=freshness,
        http_status=getattr(run, "provider_http_status", None),
        response_types=response_types,
        screenshot_source=res.source,
        screenshot_link=res.link,
        screenshot_fetch_reason=res.fetch_reason,
        screenshot_base64_reason=res.base64_reason,
        screenshot_fetch=res.fetch,
    )
