"""Sanitizer and escaping helpers for BYT-SPIKE-00-B1 (Requirement 9.11, 10.5).

The Sanitizer runs on every object before it is written to a file or a log.
It returns a scrubbed deep copy and never mutates its input. It scrubs:

- registered secret literals (for example the Keychain value), plus their
  URL-encoded forms
- anything matching ``monid_live_[A-Za-z0-9_\\-]+``
- ``Bearer <value>`` credentials
- values of ``Authorization``, ``Cookie`` and ``Set-Cookie`` headers
- values under keys named token, apiKey, api_key, secret, password, cookie,
  session (case-insensitive)
- query-string (and fragment) values in any http(s) URL, which become
  ``key=<redacted>``
"""
import html
import re
import threading
from typing import Any, List
from urllib.parse import quote, quote_plus

REDACTED = "<redacted>"

MONID_TOKEN_RE = re.compile(r"monid_live_[A-Za-z0-9_\-]+")
BEARER_RE = re.compile(r"Bearer\s+\S+", re.IGNORECASE)
# Header-style text such as "Authorization: xyz" or "Set-Cookie: a=b; Path=/".
HEADER_LINE_RE = re.compile(
    r"(?im)\b(authorization|set-cookie|cookie)(\s*[:=]\s*)([^\r\n]+)")
# A URL runs until whitespace, a quote or an angle bracket, except that the
# literal marker "<redacted>" is part of the URL. That keeps the URL pass
# going past a secret literal already replaced inside a query value (so later
# query values are still redacted), and makes the pass idempotent: an
# already-redacted value "<redacted>" is replaced by the same marker.
URL_RE = re.compile(r"https?://(?:[^\s\"'<>]|<redacted>)+", re.IGNORECASE)

SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie"})
SENSITIVE_KEYS = frozenset(
    {"token", "apikey", "api_key", "secret", "password", "cookie", "session"})
REDACT_KEYS = SENSITIVE_HEADERS | SENSITIVE_KEYS


def _redact_params(part: str) -> str:
    """Rewrite ``a=1&b=2`` as ``a=<redacted>&b=<redacted>``."""
    if part == "":
        return part
    out = []
    for item in re.split(r"([&;])", part):
        if item in ("&", ";") or item == "":
            out.append(item)
        elif "=" in item:
            out.append(item.split("=", 1)[0] + "=" + REDACTED)
        else:
            out.append(REDACTED)
    return "".join(out)


def _redact_url(match: "re.Match") -> str:
    url = match.group(0)
    fragment = None
    if "#" in url:
        url, fragment = url.split("#", 1)
    if "?" in url:
        base, query = url.split("?", 1)
        url = base + "?" + _redact_params(query)
    if fragment is not None:
        url = url + "#" + _redact_params(fragment)
    return url


class Sanitizer:
    """Recursive scrubber for dicts, lists, tuples and strings."""

    def __init__(self) -> None:
        self._literals: List[str] = []
        self._lock = threading.Lock()

    def register_secret(self, value: str) -> None:
        """Scrub ``value`` (and its URL-encoded forms) everywhere from now on."""
        if not isinstance(value, str) or value == "":
            return
        with self._lock:
            for variant in (value, quote(value, safe=""), quote_plus(value)):
                if variant and variant not in self._literals:
                    self._literals.append(variant)
            self._literals.sort(key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        for lit in list(self._literals):
            text = text.replace(lit, REDACTED)
        text = MONID_TOKEN_RE.sub(REDACTED, text)
        text = BEARER_RE.sub("Bearer " + REDACTED, text)
        text = HEADER_LINE_RE.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
        text = URL_RE.sub(_redact_url, text)
        return text

    def sanitize(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                key = self.scrub_text(k) if isinstance(k, str) else k
                if isinstance(k, str) and k.strip().lower() in REDACT_KEYS:
                    out[key] = REDACTED
                else:
                    out[key] = self.sanitize(v)
            return out
        if isinstance(obj, (list, tuple)):
            return [self.sanitize(v) for v in obj]
        if isinstance(obj, (bytes, bytearray)):
            # Raw bytes belong in quarantine, never in sanitized output.
            return REDACTED
        if obj is None or isinstance(obj, (bool, int, float)):
            return obj
        # Unknown objects: sanitize their string form rather than pass through.
        return self.scrub_text(str(obj))


# Process-wide Sanitizer. credentials.load_monid_key registers the key here.
DEFAULT_SANITIZER = Sanitizer()


def sanitize(obj: Any) -> Any:
    return DEFAULT_SANITIZER.sanitize(obj)


def escape_page_text(text: Any) -> str:
    """Escape page-derived text for report.md (``<``, ``>``, ``&``, quotes)."""
    if text is None:
        return ""
    return html.escape(str(text), quote=True)
