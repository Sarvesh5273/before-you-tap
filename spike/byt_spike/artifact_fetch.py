"""Linked screenshot artifact retrieval for BYT-SPIKE-00-B1.

Monid's documented ``/scrape/screenshot`` output may carry the screenshot as
a base64 ``screenshot`` string, or as a direct/nested ``download_link`` file
link in ``image`` (optionally also ``image_jpeg``) on ``sfs.monid.ai``. This
module fetches such a link,
under these rules:

* Only ``https://sfs.monid.ai/...`` is allowed: exact host match
  (case-insensitive), no subdomain, no userinfo, no port other than 443.
  Anything else is refused before any socket is opened, with the reason
  ``artifact URL not https`` or ``artifact host not allowlisted``.
* No credential is ever sent. The request carries only a fixed ``Accept``
  and a fixed ``User-Agent`` header. No Authorization, no cookies.
* No proxy from the environment (empty ``ProxyHandler``) and no redirect
  following. Any 3xx is a failure, ``redirect not followed``.
* TLS uses ``ssl.create_default_context()``: certificate and hostname
  verification stay on. Verification is never disabled.
* Bounded: ``FETCH_TIMEOUT_S`` for connect/read, and ``MAX_ARTIFACT_BYTES``
  enforced both on an announced ``Content-Length`` and while reading.
* Accepted only when the bytes pass ``capture.image_type`` (PNG with IHDR
  larger than 1x1, or JPEG). HTML, text, empty, oversized or other bytes are
  not a captured image. Bytes that were received are kept for hashing only.
* Failure reasons name the condition or the exception type only. They never
  include the URL query or response text. Only ``url_sanitized`` (Sanitizer
  output, signed query values become ``<redacted>``, userinfo removed) is
  ever logged, stored or put in a result.

Artifact fetches are not Monid API calls. They never go through the Monid
transport, never touch the Spend_Ledger, and are not paid requests or
metadata reads. ``MockArtifactFetcher`` is the test double; it applies the
same URL check and the same response evaluation, and never opens a socket.
"""
import re
import socket
import ssl
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Union
from urllib.parse import urlsplit

from .capture import image_type
from .sanitize import DEFAULT_SANITIZER, Sanitizer

try:  # Python 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

ALLOWED_ARTIFACT_HOST = "sfs.monid.ai"
FETCH_TIMEOUT_S = 20.0
MAX_ARTIFACT_BYTES = 15 * 1024 * 1024
MAX_URL_LENGTH = 4096
READ_CHUNK = 64 * 1024
ACCEPT_HEADER = "image/png, image/jpeg"
USER_AGENT = "before-you-tap-spike/B1 artifact-fetch"

# Content types that may carry image bytes. Anything else (text/*, html,
# json, ...) is refused even if the bytes look like an image.
ACCEPTED_CONTENT_TYPES = frozenset({"image/png", "image/jpeg", "image/jpg",
                                    "application/octet-stream", "binary/octet-stream"})

R_NOT_HTTPS = "artifact URL not https"
R_HOST = "artifact host not allowlisted"
R_BAD_URL = "artifact URL malformed"
R_REDIRECT = "redirect not followed"
R_TOO_LARGE_HEADER = "artifact too large (Content-Length over limit)"
R_TOO_LARGE = "artifact too large (body over limit)"
R_EMPTY = "artifact body empty"
R_NOT_CONFIGURED = "artifact fetcher not configured"

_CTRL_RE = re.compile(r"[\x00-\x20\x7f\\]")
_CT_RE = re.compile(r"^[A-Za-z0-9.+\-]+/[A-Za-z0-9.+\-]+$")


class ArtifactUrlRefused(Exception):
    """The URL failed the allowlist. Nothing was sent."""


@dataclass(frozen=True)
class FetchResult:
    ok: bool
    data: Optional[bytes] = field(default=None, repr=False)
    reason: Optional[str] = None
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    url_sanitized: str = ""
    media_type: Optional[str] = None     # accepted image type when ok


@dataclass(frozen=True)
class RawResponse:
    """Scripted response for MockArtifactFetcher (status, headers, body)."""
    status: int = 200
    body: bytes = b""
    content_type: Optional[str] = "image/png"
    content_length: Optional[int] = None


class ArtifactFetcher(Protocol):
    def fetch(self, url: str) -> FetchResult:
        ...


# ---------------------------------------------------------------------------
# URL checks and sanitizing
# ---------------------------------------------------------------------------

_REDACTED = "<redacted>"
_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-%]{1,64}$")


def _redact_pairs(text: str) -> str:
    """``k=v&k2=v2`` -> ``k=<redacted>&k2=<redacted>``. Keys kept only when
    they look like plain parameter names; bare values become ``<redacted>``."""
    out = []
    for part in text.split("&"):
        if not part:
            continue
        key, sep, _ = part.partition("=")
        if sep and _KEY_RE.match(key):
            out.append("%s=%s" % (key, _REDACTED))
        else:
            out.append(_REDACTED)
    return "&".join(out) if out else _REDACTED


def sanitize_url(url: Any, sanitizer: Optional[Sanitizer] = None) -> str:
    """Loggable form of ``url``: userinfo dropped, query/fragment values redacted."""
    sanitizer = sanitizer or DEFAULT_SANITIZER
    if not isinstance(url, str):
        return "<non-string url>"
    text = url[:MAX_URL_LENGTH]
    try:
        parts = urlsplit(text)
        netloc = parts.netloc
        if "@" in netloc:
            netloc = "<redacted>@" + netloc.rsplit("@", 1)[1]
        rebuilt = "%s://%s%s" % (parts.scheme, netloc, parts.path) if parts.scheme \
            else text.split("?", 1)[0].split("#", 1)[0]
        # Layer 1 (source-side) redaction: every query and fragment value is
        # replaced here, structurally, without relying on the injected
        # Sanitizer. Layer 2 (the Sanitizer applied on every write and print)
        # is independent defence in depth. Each layer has its own test in
        # test_redaction_layers.py that runs with the other layer disabled.
        if parts.query:
            rebuilt += "?" + _redact_pairs(parts.query)
        if parts.fragment:
            rebuilt += "#" + _redact_pairs(parts.fragment)
    except ValueError:
        return "<unparseable url>"
    clean = sanitizer.scrub_text(rebuilt)
    if not clean.lower().startswith(("http://", "https://")) and ("?" in clean or "#" in clean):
        clean = clean.split("?", 1)[0].split("#", 1)[0] + "?<redacted>"
    return clean[:512]


def check_artifact_url(url: Any) -> None:
    """Raise ``ArtifactUrlRefused`` unless ``url`` is https://sfs.monid.ai/..."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ArtifactUrlRefused(R_BAD_URL)
    if _CTRL_RE.search(url):
        raise ArtifactUrlRefused(R_BAD_URL)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ArtifactUrlRefused(R_HOST) from None
    if parts.scheme.lower() != "https":
        raise ArtifactUrlRefused(R_NOT_HTTPS)
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ArtifactUrlRefused(R_HOST)
    if port is not None and port != 443:
        raise ArtifactUrlRefused(R_HOST)
    if (parts.hostname or "").lower() != ALLOWED_ARTIFACT_HOST:
        raise ArtifactUrlRefused(R_HOST)


# ---------------------------------------------------------------------------
# Shared response evaluation (used by the real and the mock fetcher)
# ---------------------------------------------------------------------------

def _clean_content_type(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    main = value.split(";", 1)[0].strip().lower()
    return main if _CT_RE.match(main) and len(main) <= 100 else "unrecognized"


def evaluate_response(status: int, content_type: Any, data: Optional[bytes],
                      url_sanitized: str) -> FetchResult:
    """Decide whether a received body is a captured PNG/JPEG image."""
    ct = _clean_content_type(content_type)
    base = dict(http_status=status, content_type=ct, url_sanitized=url_sanitized)
    if 300 <= status < 400:
        return FetchResult(False, None, R_REDIRECT, **base)
    if not 200 <= status < 300:
        return FetchResult(False, None, "artifact HTTP status %d" % status, **base)
    if data is None or len(data) == 0:
        return FetchResult(False, None, R_EMPTY, **base)
    if len(data) > MAX_ARTIFACT_BYTES:
        return FetchResult(False, None, R_TOO_LARGE, **base)
    if ct is not None and ct not in ACCEPTED_CONTENT_TYPES:
        return FetchResult(False, data, "content type %s is not an image" % ct, **base)
    media, reason = image_type(data)
    if media is None:
        return FetchResult(False, data, "not an image: %s" % reason, **base)
    return FetchResult(True, data, None, media_type=media, **base)


def error_result(exc: BaseException, url_sanitized: str) -> FetchResult:
    """Failure for an exception: type name only, never its message."""
    if isinstance(exc, ArtifactUrlRefused):
        return FetchResult(False, None, str(exc), url_sanitized=url_sanitized)
    inner = getattr(exc, "reason", None)
    if isinstance(exc, (socket.timeout,)) or isinstance(inner, socket.timeout):
        return FetchResult(False, None, "artifact fetch timeout", url_sanitized=url_sanitized)
    if isinstance(exc, ssl.SSLError) or isinstance(inner, ssl.SSLError):
        name = type(inner if isinstance(inner, ssl.SSLError) else exc).__name__
        return FetchResult(False, None, "TLS error: %s" % name, url_sanitized=url_sanitized)
    if isinstance(exc, urllib.error.URLError) and isinstance(inner, BaseException):
        return FetchResult(False, None, "connection error: %s" % type(inner).__name__,
                           url_sanitized=url_sanitized)
    return FetchResult(False, None, "fetch error: %s" % type(exc).__name__,
                       url_sanitized=url_sanitized)


# ---------------------------------------------------------------------------
# Real fetcher
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects (same rule as transport._NoRedirect)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpsArtifactFetcher:
    """GET one allowlisted artifact link. No credentials, no redirects, bounded."""

    def __init__(self, sanitizer: Optional[Sanitizer] = None,
                 timeout_s: float = FETCH_TIMEOUT_S,
                 max_bytes: int = MAX_ARTIFACT_BYTES) -> None:
        self._sanitizer = sanitizer or DEFAULT_SANITIZER
        self._timeout_s = timeout_s
        self._max = max_bytes
        context = ssl.create_default_context()   # verification on; never relaxed
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(),
            urllib.request.HTTPSHandler(context=context))

    def __repr__(self) -> str:
        return "HttpsArtifactFetcher(host=%s)" % ALLOWED_ARTIFACT_HOST

    def build_request(self, url: str) -> urllib.request.Request:
        return urllib.request.Request(url, headers={"Accept": ACCEPT_HEADER,
                                                    "User-Agent": USER_AGENT},
                                      method="GET")

    def fetch(self, url: str) -> FetchResult:
        safe = sanitize_url(url, self._sanitizer)
        try:
            check_artifact_url(url)
        except ArtifactUrlRefused as e:
            return FetchResult(False, None, str(e), url_sanitized=safe)
        req = self.build_request(url)
        try:
            resp = self._opener.open(req, timeout=self._timeout_s)
        except urllib.error.HTTPError as e:      # non-2xx or unfollowed 3xx
            code = e.code
            ct = e.headers.get("Content-Type") if e.headers else None
            try:
                e.close()
            except Exception:
                pass
            return evaluate_response(code, ct, None, safe)
        except Exception as e:  # TLS, timeout, connection, blocked socket: fail closed
            return error_result(e, safe)
        try:
            status = int(getattr(resp, "status", None) or resp.getcode())
            headers = resp.headers
            ct = headers.get("Content-Type") if headers else None
            length = headers.get("Content-Length") if headers else None
            if length is not None:
                try:
                    announced = int(length)
                except ValueError:
                    announced = None
                if announced is not None and announced > self._max:
                    return FetchResult(False, None, R_TOO_LARGE_HEADER, http_status=status,
                                       content_type=_clean_content_type(ct),
                                       url_sanitized=safe)
            chunks: List[bytes] = []
            total = 0
            while total <= self._max:
                chunk = resp.read(min(READ_CHUNK, self._max + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > self._max:
                return FetchResult(False, None, R_TOO_LARGE, http_status=status,
                                   content_type=_clean_content_type(ct), url_sanitized=safe)
            return evaluate_response(status, ct, b"".join(chunks), safe)
        except Exception as e:
            return error_result(e, safe)
        finally:
            try:
                resp.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Mock fetcher (tests)
# ---------------------------------------------------------------------------

ScriptItem = Union[RawResponse, FetchResult, BaseException]


@dataclass(frozen=True)
class FetchCall:
    url_sanitized: str


class MockArtifactFetcher:
    """Scripted results keyed by URL. Never opens a socket.

    ``calls`` holds every fetch that passed the URL allowlist (the calls a
    real fetcher would send). ``refused`` holds allowlist refusals.
    """

    def __init__(self, sanitizer: Optional[Sanitizer] = None) -> None:
        self._sanitizer = sanitizer or DEFAULT_SANITIZER
        self._script: Dict[str, Deque[ScriptItem]] = {}
        self.calls: List[FetchCall] = []
        self.refused: List[FetchCall] = []

    def script(self, url: str, *items: ScriptItem) -> "MockArtifactFetcher":
        self._script.setdefault(url, deque()).extend(items)
        return self

    def fetch(self, url: str) -> FetchResult:
        safe = sanitize_url(url, self._sanitizer)
        try:
            check_artifact_url(url)
        except ArtifactUrlRefused as e:
            self.refused.append(FetchCall(safe))
            return FetchResult(False, None, str(e), url_sanitized=safe)
        self.calls.append(FetchCall(safe))
        queue = self._script.get(url)
        if not queue:
            return FetchResult(False, None, "fetch error: UnscriptedFetch", url_sanitized=safe)
        item = queue.popleft()
        if isinstance(item, BaseException):
            return error_result(item, safe)
        if isinstance(item, FetchResult):
            return item
        if item.content_length is not None and item.content_length > MAX_ARTIFACT_BYTES:
            return FetchResult(False, None, R_TOO_LARGE_HEADER, http_status=item.status,
                               content_type=_clean_content_type(item.content_type),
                               url_sanitized=safe)
        return evaluate_response(item.status, item.content_type, item.body, safe)
