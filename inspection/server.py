"""Standard-library HTTP server for POST /api/inspect."""

import json
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .authorized import AuthorizedEvidenceProvider
from .core import InspectionService, UrlValidationError
from .providers import ControlledDemoProvider

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
MAX_BODY_BYTES = 16 * 1024
REQUEST_SOCKET_TIMEOUT_SECONDS = 5.0


def _duplicate_checked_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("non-finite JSON number: " + value)


def _local_origin(origin):
    if not origin:
        return False
    try:
        parts = urlsplit(origin)
        hostname = parts.hostname
        parts.port
    except (UnicodeError, ValueError):
        return False
    return (parts.scheme in ("http", "https")
            and hostname in ("localhost", "127.0.0.1", "::1")
            and parts.username is None and parts.password is None
            and not parts.path and not parts.query and not parts.fragment)


class InspectionHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, address, service):
        self.inspection_service = service
        super().__init__(address, InspectionRequestHandler)


class InspectionRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "BeforeYouTapInspection/1.0"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_SOCKET_TIMEOUT_SECONDS)

    def log_message(self, format_string, *args):
        # Do not log request bodies or URLs containing user-supplied values.
        return

    def _origin_allowed(self):
        origin = self.headers.get("Origin")
        return origin is None or _local_origin(origin)

    def _cors_headers(self):
        origin = self.headers.get("Origin")
        self.send_header("Vary", "Origin")
        if origin is not None and _local_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
        self.send_response(status)
        self._cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status, code, message, extra_headers=None):
        self._send_json(status, {"error": {"code": code, "message": message}}, extra_headers)

    def _path(self):
        try:
            return urlsplit(self.path).path
        except ValueError:
            return ""

    def do_OPTIONS(self):
        if self._path() != "/api/inspect":
            self._error(404, "not_found", "route not found")
            return
        if not self._origin_allowed():
            self._error(403, "cors_origin_denied", "only local application origins are allowed")
            return
        self.send_response(204)
        self._cors_headers()
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_GET(self):
        if not self._origin_allowed():
            self._error(403, "cors_origin_denied", "only local application origins are allowed")
            return
        if self._path() == "/health":
            provider = self.server.inspection_service.provider
            self._send_json(200, {
                "status": "ok",
                "isControlledDemo": bool(getattr(provider, "is_controlled_demo", False)),
                "evidenceMode": getattr(provider, "evidence_mode", "controlled_demo"),
            })
            return
        if self._path() == "/api/inspect":
            self._method_not_allowed("POST")
            return
        self._error(404, "not_found", "route not found")

    def _method_not_allowed(self, allowed):
        self._error(405, "method_not_allowed", "method not allowed", {"Allow": allowed})

    def do_HEAD(self):
        if self._path() == "/health":
            self._method_not_allowed("GET")
        else:
            self._error(404, "not_found", "route not found")

    def do_PUT(self):
        self._method_not_allowed("POST" if self._path() == "/api/inspect" else "GET")

    def do_PATCH(self):
        self._method_not_allowed("POST" if self._path() == "/api/inspect" else "GET")

    def do_DELETE(self):
        self._method_not_allowed("POST" if self._path() == "/api/inspect" else "GET")

    def do_POST(self):
        if not self._origin_allowed():
            self._error(403, "cors_origin_denied", "only local application origins are allowed")
            return
        if self._path() != "/api/inspect":
            self._error(404, "not_found", "route not found")
            return
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            self._error(400, "transfer_encoding_not_supported", "send a bounded Content-Length body")
            return
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.close_connection = True
            self._error(411, "content_length_required", "Content-Length is required")
            return
        try:
            length = int(length_header, 10)
        except ValueError:
            self.close_connection = True
            self._error(400, "invalid_content_length", "Content-Length is invalid")
            return
        if length < 0:
            self.close_connection = True
            self._error(400, "invalid_content_length", "Content-Length is invalid")
            return
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            self._error(413, "body_too_large", "JSON body exceeds the 16 KiB limit")
            return
        content_type = self.headers.get("Content-Type", "")
        media_type, *parameters = [part.strip() for part in content_type.split(";")]
        if media_type.lower() != "application/json" or any(
            parameter and parameter.lower() not in ("charset=utf-8", 'charset="utf-8"')
            for parameter in parameters
        ):
            self.close_connection = True
            self._error(415, "unsupported_media_type", "Content-Type must be application/json; charset=utf-8")
            return
        try:
            raw_body = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            self.close_connection = True
            self._error(408, "request_timeout", "request body was not received within the time limit")
            return
        if len(raw_body) != length:
            self.close_connection = True
            self._error(400, "incomplete_body", "request body is incomplete")
            return
        try:
            text = raw_body.decode("utf-8")
            payload = json.loads(text, object_pairs_hook=_duplicate_checked_object,
                                 parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError):
            self._error(400, "invalid_json", "body must be valid UTF-8 JSON without duplicate keys")
            return
        if not isinstance(payload, dict) or set(payload) != {"url"}:
            self._error(400, "invalid_request", "JSON object must contain exactly one key: url")
            return
        if not isinstance(payload["url"], str):
            self._error(400, "invalid_url", "url must be a string")
            return
        try:
            result = self.server.inspection_service.inspect(payload["url"])
        except UrlValidationError as exc:
            self._error(422, "invalid_url", str(exc))
            return
        except Exception:
            self._error(500, "inspection_failed", "inspection could not be completed")
            return
        self._send_json(200, result)


def provider_from_environment():
    bundle = os.environ.get("BYT_AUTHORIZED_EVIDENCE_BUNDLE")
    return AuthorizedEvidenceProvider(bundle) if bundle else ControlledDemoProvider()


def create_server(host=DEFAULT_HOST, port=DEFAULT_PORT, provider=None):
    if provider is None:
        provider = provider_from_environment()
    return InspectionHTTPServer((host, port), InspectionService(provider))


def main():
    server = create_server(port=int(os.environ.get("INSPECTION_PORT", DEFAULT_PORT)))
    try:
        mode = getattr(server.inspection_service.provider, "evidence_mode", "controlled_demo")
        print("Inspection service listening on http://%s:%d; evidence mode: %s" % (
            server.server_address[0], server.server_port, mode), flush=True)
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
