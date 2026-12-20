#!/usr/bin/env python3
"""Check only local controlled-demo routes; never call OpenUI or a provider."""

import argparse
import http.client
import json

TIMEOUT_SECONDS = 5
MAX_RESPONSE_BYTES = 2_000_000


def request(method, port, path, payload=None, accept="application/json"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT_SECONDS)
    body = None
    headers = {"Accept": accept}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        content = response.read(MAX_RESPONSE_BYTES + 1)
        if response.status != 200 or len(content) > MAX_RESPONSE_BYTES:
            raise RuntimeError("Unexpected response on local route " + path)
        return response.getheader("Content-Type", ""), content
    finally:
        connection.close()


def json_request(method, port, path, payload=None):
    content_type, content = request(method, port, path, payload)
    if not content_type.lower().startswith("application/json"):
        raise RuntimeError("Non-JSON response on local route " + path)
    return json.loads(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspection-port", type=int, default=8787)
    parser.add_argument("--app-port", type=int, default=3001)
    parser.add_argument("--web-port", type=int, default=5173)
    args = parser.parse_args()
    inspection_health = json_request("GET", args.inspection_port, "/health")
    assert inspection_health["status"] == "ok"
    assert inspection_health["isControlledDemo"] is True
    assert inspection_health.get("evidenceMode", "controlled_demo") == "controlled_demo"

    app_health = json_request("GET", args.app_port, "/api/health")
    assert isinstance(app_health["openUIConfigured"], bool)
    assert app_health["inspectionUrl"] == "http://127.0.0.1:%d" % args.inspection_port

    captured = json_request(
        "POST", args.app_port, "/api/inspect", {"url": "https://example.com/captured"}
    )
    assert captured["isControlledDemo"] is True
    assert captured["status"] == "evidence_captured"
    assert {field["category"] for field in captured["fields"]} == {"password", "otp", "payment"}
    assert "sampled exit—not same-session confirmation" in captured["location"]["label"]

    unavailable = json_request(
        "POST", args.app_port, "/api/inspect", {"url": "https://example.com/unavailable"}
    )
    assert unavailable["isControlledDemo"] is True
    assert unavailable["status"] == "unavailable"
    assert unavailable["fields"] == []
    assert unavailable["screenshotDataUrl"] is None

    content_type, page = request("GET", args.web_port, "/", accept="text/html")
    assert "text/html" in content_type.lower()
    assert b"Before You Tap" in page

    print("PASS: loopback web, safe API, controlled captured result, and unavailable result")
    print("PASS: no compose or provider endpoint was contacted by this check")


if __name__ == "__main__":
    raise SystemExit(main())
