import http.client
import json
import threading
import unittest

from inspection.server import create_server


class HTTPServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(port=0)
        cls.host, cls.port = cls.server.server_address
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            raw = response.read()
            response_headers = {name.lower(): value for name, value in response.getheaders()}
            payload = json.loads(raw.decode("utf-8")) if raw else None
            return response.status, response_headers, payload
        finally:
            connection.close()

    def post(self, payload, content_type="application/json"):
        return self.request("POST", "/api/inspect", json.dumps(payload).encode("utf-8"),
                            {"Content-Type": content_type})

    def test_health(self):
        status, headers, payload = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload, {"status": "ok", "isControlledDemo": True,
                                  "evidenceMode": "controlled_demo"})
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["x-content-type-options"], "nosniff")

    def test_local_cors_preflight_and_response(self):
        origin = "http://localhost:3000"
        status, headers, payload = self.request("OPTIONS", "/api/inspect", headers={"Origin": origin})
        self.assertEqual(status, 204)
        self.assertIsNone(payload)
        self.assertEqual(headers["access-control-allow-origin"], origin)
        self.assertEqual(headers["access-control-allow-methods"], "POST, OPTIONS")
        status, headers, payload = self.post({"url": "https://example.com/captured"})
        self.assertEqual(status, 200)
        self.assertNotIn("access-control-allow-origin", headers)
        status, headers, payload = self.request(
            "POST", "/api/inspect", b'{"url":"https://example.com/captured"}',
            {"Content-Type": "application/json", "Origin": origin})
        self.assertEqual(status, 200)
        self.assertEqual(headers["access-control-allow-origin"], origin)

    def test_non_local_cors_origin_is_explicitly_denied(self):
        status, headers, payload = self.request(
            "OPTIONS", "/api/inspect", headers={"Origin": "https://attacker.example"})
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "cors_origin_denied")
        self.assertNotIn("access-control-allow-origin", headers)

    def test_all_demo_outcomes_over_real_http(self):
        expectations = {
            "captured": ("evidence_captured", []),
            "partial": ("partial_evidence", ["location"]),
            "unavailable": ("unavailable", []),
        }
        for scenario, (expected_status, missing) in expectations.items():
            with self.subTest(scenario=scenario):
                status, headers, payload = self.post({"url": "https://example.com/" + scenario})
                self.assertEqual(status, 200)
                self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
                self.assertEqual(payload["status"], expected_status)
                self.assertEqual(payload["missingComponents"], missing)
                self.assertIs(payload["isControlledDemo"], True)

    def test_sensitive_values_are_redacted_over_http(self):
        status, _, payload = self.post({
            "url": "https://example.com/captured?access_token=very-secret&view=compact"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["requestedUrl"],
                         "https://example.com/captured?access_token=REDACTED&view=compact")
        self.assertNotIn("very-secret", json.dumps(payload))

    def test_json_and_shape_errors_are_explicit(self):
        cases = (
            (b'{"url":', "invalid_json"),
            (b'{"url":"https://example.com/captured","url":"https://example.com/partial"}',
             "invalid_json"),
            (b'[]', "invalid_request"),
            (b'{"url":42}', "invalid_url"),
            (b'{"url":"https://example.com/captured","extra":true}', "invalid_request"),
        )
        for body, code in cases:
            with self.subTest(code=code, body=body):
                status, _, payload = self.request("POST", "/api/inspect", body,
                                                  {"Content-Type": "application/json"})
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"]["code"], code)

    def test_unsafe_url_is_unprocessable_and_content_type_is_checked(self):
        status, _, payload = self.post({"url": "http://169.254.169.254/latest/meta-data"})
        self.assertEqual(status, 422)
        self.assertEqual(payload["error"]["code"], "invalid_url")
        status, _, payload = self.post({"url": "https://example.com/captured"}, "text/plain")
        self.assertEqual(status, 415)
        self.assertEqual(payload["error"]["code"], "unsupported_media_type")

    def test_get_inspection_is_method_not_allowed(self):
        status, headers, payload = self.request("GET", "/api/inspect")
        self.assertEqual(status, 405)
        self.assertEqual(headers["allow"], "POST")
        self.assertEqual(payload, {"error": {"code": "method_not_allowed",
                                              "message": "method not allowed"}})

    def test_body_limit_and_unknown_routes(self):
        oversized = json.dumps({"url": "https://example.com/" + "a" * (16 * 1024)}).encode("utf-8")
        status, _, payload = self.request("POST", "/api/inspect", oversized,
                                          {"Content-Type": "application/json"})
        self.assertEqual(status, 413)
        self.assertEqual(payload["error"]["code"], "body_too_large")
        status, _, payload = self.request("GET", "/not-found")
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"]["code"], "not_found")
        status, headers, payload = self.request("PUT", "/api/inspect", b"{}",
                                                {"Content-Type": "application/json"})
        self.assertEqual(status, 405)
        self.assertEqual(headers["allow"], "POST")
        self.assertEqual(payload["error"]["code"], "method_not_allowed")


if __name__ == "__main__":
    unittest.main()
