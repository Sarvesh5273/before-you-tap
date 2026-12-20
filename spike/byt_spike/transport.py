"""Transport protocol and HTTP result type for the BYT-SPIKE-00-B1 Validation_Script.

``MonidTransport`` is the single real transport. Its base URL is fixed to
``https://api.monid.ai`` and it refuses any method/path outside the allowlist
before a socket is opened. Tests use ``MockTransport`` from ``mock_provider``.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

try:  # Python 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore


class TransportError(Exception):
    """A connection-level failure: no HTTP response was received."""


class TransportTimeout(TransportError):
    """The client-side timeout elapsed before a response was received."""


@dataclass(frozen=True)
class HttpResult:
    """One HTTP response as seen by the client.

    ``json`` is the parsed response body when it was JSON, otherwise ``None``.
    ``text`` holds the raw body text when it was not JSON (or could not be parsed).
    """

    status: int
    json: Optional[Any] = None
    text: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    received_at: Optional[str] = None  # ISO 8601 UTC


class Transport(Protocol):
    """Minimal HTTP surface the adapter needs. Implementations must not retry."""

    def post_json(self, path: str, body: dict, timeout_s: float) -> HttpResult:
        ...

    def get_json(self, path: str, timeout_s: float) -> HttpResult:
        ...


# ---------------------------------------------------------------------------
# MonidTransport (Requirements 2.5, 3.10, 3.11)
# ---------------------------------------------------------------------------
import json as _json
import re as _re
import socket as _socket
import urllib.error as _urlerror
import urllib.request as _urlrequest
from datetime import datetime as _dt, timezone as _tz
from decimal import Decimal as _Decimal

MONID_BASE_URL = "https://api.monid.ai"
RUN_ID_RE = _re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
RUNS_PREFIX = "/v1/runs/"


class PathNotAllowed(Exception):
    """The method/path is outside the MonidTransport allowlist. Nothing was sent."""


class _NoRedirect(_urlrequest.HTTPRedirectHandler):
    """Never follow redirects; a redirect could leave api.monid.ai."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_allowed(method: str, path: str) -> None:
    """Raise ``PathNotAllowed`` unless (method, path) is allowlisted."""
    if not isinstance(path, str):
        raise PathNotAllowed("path must be a string")
    if method == "POST" and path in ("/v1/inspect", "/v1/run"):
        return
    if method == "GET" and path.startswith(RUNS_PREFIX):
        if RUN_ID_RE.match(path[len(RUNS_PREFIX):]):
            return
        raise PathNotAllowed("runId is not a ULID")
    raise PathNotAllowed("%s %s is not allowlisted" % (method, path[:64]))


class MonidTransport:
    """Real HTTPS transport to api.monid.ai only. Never retries. Never logs headers.

    ``secret`` must be a ``credentials.Secret``; its raw value is read only
    inside ``_send`` to build the Authorization header.
    """

    ALLOWED = {("POST", "/v1/inspect"), ("POST", "/v1/run"), ("GET", RUNS_PREFIX)}

    def __init__(self, secret) -> None:
        from .credentials import Secret  # local import avoids a cycle
        if not isinstance(secret, Secret):
            raise TypeError("MonidTransport requires a credentials.Secret")
        self._secret = secret
        # Empty ProxyHandler: environment proxies are ignored, so traffic goes
        # only to the fixed host. No redirect following.
        self._opener = _urlrequest.build_opener(_urlrequest.ProxyHandler({}), _NoRedirect())

    def __repr__(self) -> str:
        return "MonidTransport(base=%s)" % MONID_BASE_URL

    def post_json(self, path: str, body: dict, timeout_s: float) -> HttpResult:
        check_allowed("POST", path)
        if not isinstance(body, dict):
            raise PathNotAllowed("body must be an object")
        data = _json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self._send("POST", path, data, timeout_s)

    def get_json(self, path: str, timeout_s: float) -> HttpResult:
        check_allowed("GET", path)
        return self._send("GET", path, None, timeout_s)

    def _send(self, method, path, data, timeout_s) -> HttpResult:
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        headers["Authorization"] = "Bearer " + self._secret.reveal_for_auth_header()
        req = _urlrequest.Request(MONID_BASE_URL + path, data=data, headers=headers,
                                  method=method)
        try:
            resp = self._opener.open(req, timeout=timeout_s)
        except _urlerror.HTTPError as e:  # non-2xx (or unfollowed 3xx): a real response
            resp = e
        except _socket.timeout:
            raise TransportTimeout("client timeout after %ss" % timeout_s) from None
        except _urlerror.URLError as e:
            if isinstance(getattr(e, "reason", None), _socket.timeout):
                raise TransportTimeout("client timeout after %ss" % timeout_s) from None
            raise TransportError("connection error: %s" % type(e.reason).__name__) from None
        except OSError as e:
            raise TransportError("connection error: %s" % type(e).__name__) from None
        try:
            raw = resp.read()
        except _socket.timeout:
            raise TransportTimeout("client timeout reading body") from None
        except OSError as e:
            raise TransportError("read error: %s" % type(e).__name__) from None
        finally:
            try:
                resp.close()
            except Exception:
                pass
        status = int(getattr(resp, "status", None) or resp.getcode())
        # Response headers kept only by name/content-type; never request headers.
        resp_headers = {"Content-Type": resp.headers.get("Content-Type", "")} if resp.headers else {}
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = _json.loads(text, parse_float=_Decimal)
            return HttpResult(status, json=parsed, text=None, headers=resp_headers,
                              received_at=_utc_now_iso())
        except ValueError:
            return HttpResult(status, json=None, text=text, headers=resp_headers,
                              received_at=_utc_now_iso())


def _utc_now_iso() -> str:
    return _dt.now(_tz.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
