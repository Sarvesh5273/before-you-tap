"""Black-box contract tests for the separately started inspection HTTP API.

Only Python's standard library is used. No service is started by this module and
no provider credential is read. Set INSPECTION_API_URL to opt in to HTTP tests;
without it, only the validator's self-contained tests run.
"""

import base64
import binascii
import json
import os
import re
import socket
import struct
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta


API_BASE = os.environ.get("INSPECTION_API_URL", "").strip()
LIVE_URL = os.environ.get("INSPECTION_LIVE_URL", "").strip()
SCENARIO_ENV = {
    "success": "INSPECTION_SUCCESS_URL",
    "partial": "INSPECTION_PARTIAL_URL",
    "unavailable": "INSPECTION_UNAVAILABLE_URL",
    "controlled_demo": "INSPECTION_CONTROLLED_DEMO_URL",
}
SAMPLED_LABEL = "sampled exit—not same-session confirmation"
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
UNSET = object()

TOP_LEVEL_KEYS = {
    "schemaVersion",
    "id",
    "requestedUrl",
    "status",
    "isControlledDemo",
    "observedAt",
    "screenshotDataUrl",
    "fields",
    "location",
    "missingComponents",
    "unavailableReason",
    "notes",
    "nextActions",
}
STATUSES = {"evidence_captured", "partial_evidence", "unavailable"}
CATEGORIES = {"password", "otp", "payment"}
ACTION_IDS = {"copy_summary", "open_official_resource", "new_inspection"}
FIELD_KEYS = {"category", "rule", "formAction"}
LOCATION_KEYS = {"level", "adequate", "label", "normalizedCountry"}
ACTION_KEYS = {"id", "label", "url"}

SECRET_PATTERNS = (
    ("Monid credential", re.compile(r"monid_live_[A-Za-z0-9_-]+")),
    ("bearer credential", re.compile(r"(?i)\bBearer\s+(?!(?:<redacted>|\[redacted\]|redacted|%3Credacted%3E))[A-Za-z0-9._~+/=-]{8,}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "sensitive assignment",
        re.compile(
            r"(?i)(?:api[_-]?key|access[_-]?token|session[_-]?token|"
            r"client[_-]?secret|authorization|set-cookie)\s*[\"']?\s*[:=]\s*"
            r"[\"']?(?!(?:<redacted>|\[redacted\]|redacted|%3Credacted%3E))[^\s,\"'}]{6,}"
        ),
    ),
    (
        "sensitive URL parameter",
        re.compile(
            r"(?i)[?&](?:token|api[_-]?key|secret|password|cookie|session)="
            r"(?!(?:<redacted>|\[redacted\]|redacted|%3Credacted%3E))[^&#\s]{4,}"
        ),
    ),
    (
        "sensitive JSON value",
        re.compile(
            r"(?i)[\"'](?:token|api[_-]?key|secret|password|cookie|session)[\"']"
            r"\s*:\s*[\"'](?!(?:<redacted>|\[redacted\]|redacted|%3Credacted%3E))[^\"']{4,}"
        ),
    ),
)


class ContractError(ValueError):
    pass


def _is_nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def _valid_iso_utc(value):
    if not isinstance(value, str) or not value:
        return False
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
        offset = parsed.utcoffset()
    except ValueError:
        return False
    return offset == timedelta(0)


def _valid_screenshot_data_url(value):
    if not isinstance(value, str):
        return False
    match = re.fullmatch(r"data:image/(png|jpeg);base64,([A-Za-z0-9+/]+={0,2})", value)
    if not match:
        return False
    try:
        image = base64.b64decode(match.group(2), validate=True)
    except (binascii.Error, ValueError):
        return False
    media_type = match.group(1)
    if media_type == "jpeg":
        return image.startswith(b"\xff\xd8\xff")
    if not image.startswith(b"\x89PNG\r\n\x1a\n") or len(image) < 33:
        return False
    if image[12:16] != b"IHDR":
        return False
    width, height = struct.unpack(">II", image[16:24])
    return width > 1 and height > 1


def validate_inspection(document, expected_url=None):
    """Raise ContractError with every detected contract violation."""
    errors = []
    if type(document) is not dict:
        raise ContractError("response must be a JSON object")

    if set(document) != TOP_LEVEL_KEYS:
        missing = sorted(TOP_LEVEL_KEYS - set(document))
        extra = sorted(set(document) - TOP_LEVEL_KEYS)
        errors.append("top-level keys differ (missing=%r, extra=%r)" % (missing, extra))

    def value(key):
        return document.get(key, UNSET)

    if value("schemaVersion") != 1 or type(value("schemaVersion")) is not int:
        errors.append("schemaVersion must be integer 1")
    if not _is_nonempty_string(value("id")):
        errors.append("id must be a non-empty string")
    if not _is_nonempty_string(value("requestedUrl")):
        errors.append("requestedUrl must be a non-empty string")
    elif expected_url is not None and value("requestedUrl") != expected_url:
        errors.append("requestedUrl must preserve the submitted URL")

    status = value("status")
    if not isinstance(status, str) or status not in STATUSES:
        errors.append("status must be evidence_captured, partial_evidence, or unavailable")
    if type(value("isControlledDemo")) is not bool:
        errors.append("isControlledDemo must be a boolean")

    observed_at = value("observedAt")
    if observed_at is not None and not _valid_iso_utc(observed_at):
        errors.append("observedAt must be null or an ISO-8601 timestamp in UTC")

    screenshot = value("screenshotDataUrl")
    if screenshot is not None and not _valid_screenshot_data_url(screenshot):
        errors.append("screenshotDataUrl must be null or a base64 PNG/JPEG data URL with real image bytes")

    fields = value("fields")
    if not isinstance(fields, list):
        errors.append("fields must be an array")
        fields = []
    for index, field in enumerate(fields):
        path = "fields[%d]" % index
        if type(field) is not dict:
            errors.append(path + " must be an object")
            continue
        if set(field) != FIELD_KEYS:
            errors.append(path + " keys must be category, rule, and formAction")
        if not isinstance(field.get("category"), str) or field.get("category") not in CATEGORIES:
            errors.append(path + ".category is invalid")
        if not _is_nonempty_string(field.get("rule")):
            errors.append(path + ".rule must be a non-empty string")
        if field.get("formAction") is not None and not isinstance(field.get("formAction"), str):
            errors.append(path + ".formAction must be a string or null")

    location = value("location")
    if location is not None and type(location) is not dict:
        errors.append("location must be null or an object")
    elif isinstance(location, dict):
        if set(location) != LOCATION_KEYS:
            errors.append("location keys must be level, adequate, label, and normalizedCountry")
        level = location.get("level")
        adequate = location.get("adequate")
        normalized_country = location.get("normalizedCountry")
        if not isinstance(level, str) or level not in {"sampled", "unconfirmed"}:
            errors.append("location.level must be sampled or unconfirmed")
        if type(adequate) is not bool:
            errors.append("location.adequate must be a boolean")
        if not _is_nonempty_string(location.get("label")):
            errors.append("location.label must be a non-empty string")
        if normalized_country is not None and (
            not isinstance(normalized_country, str)
            or re.fullmatch(r"[A-Z]{2}", normalized_country) is None
        ):
            errors.append("location.normalizedCountry must be null or an uppercase ISO alpha-2 code")
        if level == "sampled" and (
            not isinstance(location.get("label"), str)
            or SAMPLED_LABEL not in location.get("label")
        ):
            errors.append("sampled location label must include an explicit same-session limitation")
        if level == "unconfirmed" and adequate is not False:
            errors.append("unconfirmed location cannot be adequate")
        if adequate is True and normalized_country != "IN":
            errors.append("adequate sampled location must have normalizedCountry IN")

    missing = value("missingComponents")
    if not isinstance(missing, list) or any(not _is_nonempty_string(item) for item in missing):
        errors.append("missingComponents must be an array of non-empty strings")
        missing = []
    notes = value("notes")
    if not isinstance(notes, list) or any(not isinstance(item, str) for item in notes):
        errors.append("notes must be an array of strings")

    reason = value("unavailableReason")
    if reason is not None and not _is_nonempty_string(reason):
        errors.append("unavailableReason must be null or a non-empty string")

    actions = value("nextActions")
    seen_action_ids = set()
    if not isinstance(actions, list):
        errors.append("nextActions must be an array")
        actions = []
    for index, action in enumerate(actions):
        path = "nextActions[%d]" % index
        if type(action) is not dict:
            errors.append(path + " must be an object")
            continue
        if set(action) != ACTION_KEYS:
            errors.append(path + " keys must be id, label, and url")
        action_id = action.get("id")
        if not isinstance(action_id, str) or action_id not in ACTION_IDS:
            errors.append(path + ".id is invalid")
        elif action_id in seen_action_ids:
            errors.append(path + ".id must be unique")
        else:
            seen_action_ids.add(action_id)
        if not _is_nonempty_string(action.get("label")):
            errors.append(path + ".label must be a non-empty string")
        action_url = action.get("url")
        if action_url is not None and not isinstance(action_url, str):
            errors.append(path + ".url must be a string or null")
        if action_id == "open_official_resource":
            parsed = urllib.parse.urlparse(action_url) if isinstance(action_url, str) else None
            if parsed is None or parsed.scheme != "https" or not parsed.hostname:
                errors.append(path + " must use a non-null HTTPS official-resource URL")

    if status == "evidence_captured":
        if screenshot is None:
            errors.append("evidence_captured requires screenshot evidence")
        if observed_at is None:
            errors.append("evidence_captured requires observedAt")
        if reason is not None:
            errors.append("evidence_captured requires unavailableReason null")
        if missing:
            errors.append("evidence_captured requires missingComponents empty")
        if not isinstance(location, dict) or location.get("adequate") is not True:
            errors.append("evidence_captured requires adequate location evidence")
        elif location.get("level") != "sampled" or location.get("normalizedCountry") != "IN":
            errors.append("evidence_captured requires adequate sampled IN location evidence")
    elif status == "partial_evidence":
        if reason is not None:
            errors.append("partial_evidence requires unavailableReason null")
        if not missing:
            errors.append("partial_evidence requires at least one missing component")
    elif status == "unavailable":
        if not _is_nonempty_string(reason):
            errors.append("unavailable requires a non-empty unavailableReason")
        if fields:
            errors.append("unavailable must not report form findings")
        if missing:
            errors.append("unavailable requires missingComponents empty")

    if errors:
        raise ContractError("\n".join(errors))


def secret_leaks(text):
    return [name for name, pattern in SECRET_PATTERNS if pattern.search(text)]


def _json_loads_strict(text):
    def reject_constant(value):
        raise ValueError("non-finite JSON number: " + value)

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key: " + key)
            result[key] = value
        return result

    return json.loads(
        text,
        parse_constant=reject_constant,
        object_pairs_hook=reject_duplicate_keys,
    )


def inspection_endpoint():
    base = API_BASE.rstrip("/")
    if base.endswith("/api/inspect"):
        return base
    return base + "/api/inspect"


class APIResponse:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    @property
    def text(self):
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        try:
            return _json_loads_strict(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ContractError("response body is not strict JSON: %s" % exc) from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirect(),
)


def request_api(method, payload=UNSET, raw_body=None, content_type="application/json"):
    if not API_BASE:
        raise AssertionError("INSPECTION_API_URL is not configured")
    parsed = urllib.parse.urlparse(inspection_endpoint())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AssertionError("INSPECTION_API_URL must be an absolute HTTP(S) base URL")
    if payload is not UNSET and raw_body is not None:
        raise AssertionError("specify payload or raw_body, not both")
    if payload is not UNSET:
        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {"Accept": "application/json"}
    if raw_body is not None:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(
        inspection_endpoint(),
        data=raw_body,
        headers=headers,
        method=method,
    )
    try:
        timeout = float(os.environ.get("INSPECTION_TEST_TIMEOUT_SECONDS", "120"))
        if timeout <= 0:
            raise AssertionError("INSPECTION_TEST_TIMEOUT_SECONDS must be positive")
        with _OPENER.open(request, timeout=timeout) as response:
            status = response.status
            response_headers = response.headers
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        response_headers = exc.headers
        try:
            body = exc.read(MAX_RESPONSE_BYTES + 1)
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
        raise AssertionError(
            "inspection service is unreachable; start it separately before running HTTP tests: %s"
            % exc.__class__.__name__
        ) from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise AssertionError("response exceeds the 32 MiB contract-test limit")
    return APIResponse(status, response_headers, body)


class APITestCase(unittest.TestCase):
    def assert_no_secret_leakage(self, response, extra_canaries=()):
        header_text = "\n".join("%s: %s" % item for item in response.headers.items())
        combined = header_text + "\n" + response.text
        leaks = secret_leaks(combined)
        self.assertEqual(leaks, [], "secret-like material in HTTP response")
        for canary in extra_canaries:
            self.assertNotIn(canary, combined, "sensitive request canary was reflected")
        self.assertNotIn("Traceback (most recent call last)", combined)
        for header in ("Authorization", "Proxy-Authorization", "X-Api-Key", "Set-Cookie"):
            self.assertIsNone(response.headers.get(header), "%s response header is forbidden" % header)

    def assert_client_error(self, response, allowed=(400, 422), canaries=()):
        self.assertIn(response.status, allowed, response.text[:1000])
        self.assert_no_secret_leakage(response, canaries)

    def assert_inspection_response(self, response, expected_url):
        self.assertEqual(response.status, 200, response.text[:1000])
        self.assertEqual(response.headers.get_content_type(), "application/json")
        try:
            document = response.json()
            validate_inspection(document, expected_url=expected_url)
        except ContractError as exc:
            self.fail("inspection response violates contract:\n%s" % exc)
        self.assert_no_secret_leakage(response)
        return document


@unittest.skipUnless(API_BASE, "INSPECTION_API_URL not set; service-dependent tests not run")
class InspectionScenarioTests(APITestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {}
        missing = []
        for name, variable in SCENARIO_ENV.items():
            cls.fixtures[name] = os.environ.get(variable, "").strip()
            if not cls.fixtures[name]:
                missing.append(variable)
        if missing:
            raise RuntimeError(
                "HTTP contract run requires deterministic fixture URLs; set: " + ", ".join(missing)
            )
        cls.responses = {}
        cls.documents = {}

    @classmethod
    def inspect(cls, scenario):
        if scenario not in cls.responses:
            response = request_api("POST", {"url": cls.fixtures[scenario]})
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise RuntimeError(
                    "%s fixture returned HTTP %s with non-JSON or invalid response"
                    % (scenario, response.status)
                )
            document = response.json()
            validate_inspection(document, expected_url=cls.fixtures[scenario])
            cls.responses[scenario] = response
            cls.documents[scenario] = document
        return cls.documents[scenario]

    def test_success_contract(self):
        document = self.inspect("success")
        self.assertEqual(document["status"], "evidence_captured")
        self.assertNoSecretLeakForScenario("success")

    def test_partial_contract(self):
        document = self.inspect("partial")
        self.assertEqual(document["status"], "partial_evidence")
        self.assertNoSecretLeakForScenario("partial")

    def test_unavailable_contract(self):
        document = self.inspect("unavailable")
        self.assertEqual(document["status"], "unavailable")
        self.assertNoSecretLeakForScenario("unavailable")

    def test_controlled_demo_label(self):
        self.assertIs(self.inspect("controlled_demo")["isControlledDemo"], True)

    def test_all_scenarios_preserve_requested_url(self):
        for scenario in SCENARIO_ENV:
            with self.subTest(scenario=scenario):
                self.assertEqual(self.inspect(scenario)["requestedUrl"], self.fixtures[scenario])

    def test_no_secret_like_leakage_in_any_scenario(self):
        for scenario in SCENARIO_ENV:
            with self.subTest(scenario=scenario):
                self.inspect(scenario)
                self.assertNoSecretLeakForScenario(scenario)

    def assertNoSecretLeakForScenario(self, scenario):
        self.inspect(scenario)
        self.assert_no_secret_leakage(self.responses[scenario])


@unittest.skipUnless(
    API_BASE and LIVE_URL,
    "INSPECTION_LIVE_URL not set; live-only non-demo labeling test not run",
)
class LiveOnlyInspectionTests(APITestCase):
    def test_non_demo_label(self):
        response = request_api("POST", {"url": LIVE_URL})
        document = self.assert_inspection_response(response, expected_url=LIVE_URL)
        self.assertIs(document["isControlledDemo"], False)


@unittest.skipUnless(API_BASE, "INSPECTION_API_URL not set; service-dependent tests not run")
class MalformedRequestTests(APITestCase):
    def test_malformed_bodies_and_url_types_are_rejected(self):
        cases = (
            ("invalid JSON", UNSET, b"{"),
            ("empty body", UNSET, b""),
            ("missing url", {}, None),
            ("null url", {"url": None}, None),
            ("numeric url", {"url": 42}, None),
            ("boolean url", {"url": True}, None),
            ("array url", {"url": []}, None),
            ("blank url", {"url": ""}, None),
            ("whitespace url", {"url": "  \t"}, None),
            ("top-level array", [], None),
            ("top-level null", None, None),
        )
        for name, payload, raw_body in cases:
            with self.subTest(name=name):
                response = request_api("POST", payload, raw_body=raw_body)
                self.assert_client_error(response)

    def test_non_http_urls_are_rejected_before_inspection(self):
        for url in (
            "not a URL",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "ftp://example.invalid/resource",
            "https://qa-user:BYT-QA-PASSWORD-CANARY@example.invalid/",
        ):
            with self.subTest(url=url):
                response = request_api("POST", {"url": url})
                self.assert_client_error(response, canaries=("BYT-QA-PASSWORD-CANARY",))

    def test_unknown_property_is_rejected_without_reflecting_secret(self):
        canary = "BYT-QA-API-KEY-CANARY-9f27c6"
        response = request_api("POST", {"url": "https://example.invalid/", "apiKey": canary})
        self.assert_client_error(response, canaries=(canary,))

    def test_wrong_content_type_is_rejected(self):
        response = request_api(
            "POST",
            raw_body=b'{"url":"https://example.invalid/"}',
            content_type="text/plain",
        )
        self.assert_client_error(response, allowed=(400, 415, 422))


@unittest.skipUnless(API_BASE, "INSPECTION_API_URL not set; service-dependent tests not run")
class WrongMethodTests(APITestCase):
    def test_wrong_methods_return_405_and_allow_post(self):
        for method in ("GET", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                response = request_api(method, {"url": "https://example.invalid/"})
                self.assertEqual(response.status, 405, response.text[:1000])
                allow = response.headers.get("Allow", "")
                allowed_methods = {item.strip().upper() for item in allow.split(",")}
                self.assertIn("POST", allowed_methods)
                self.assert_no_secret_leakage(response)


def sample_document(status="evidence_captured"):
    png = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", 13)
        + b"IHDR"
        + struct.pack(">II", 2, 2)
        + b"\x08\x06\x00\x00\x00"
        + b"\x00" * 9
    )
    screenshot = "data:image/png;base64," + base64.b64encode(png).decode("ascii")
    document = {
        "schemaVersion": 1,
        "id": "inspection-1",
        "requestedUrl": "https://demo.example.test/",
        "status": status,
        "isControlledDemo": True,
        "observedAt": "2026-12-20T10:00:00Z",
        "screenshotDataUrl": screenshot,
        "fields": [
            {"category": "password", "rule": "type=password", "formAction": None},
            {"category": "otp", "rule": "autocomplete=one-time-code", "formAction": "/verify"},
            {"category": "payment", "rule": "autocomplete=cc-number", "formAction": None},
        ],
        "location": {
            "level": "sampled",
            "adequate": True,
            "label": SAMPLED_LABEL,
            "normalizedCountry": "IN",
        },
        "missingComponents": [],
        "unavailableReason": None,
        "notes": ["Controlled demonstration; not a real scam."],
        "nextActions": [
            {"id": "copy_summary", "label": "Copy evidence summary", "url": None},
            {
                "id": "open_official_resource",
                "label": "Open official resource",
                "url": "https://www.india.gov.in/",
            },
            {"id": "new_inspection", "label": "Inspect another link", "url": None},
        ],
    }
    if status == "partial_evidence":
        document["screenshotDataUrl"] = None
        document["location"] = {
            "level": "unconfirmed",
            "adequate": False,
            "label": "Location unconfirmed",
            "normalizedCountry": None,
        }
        document["missingComponents"] = ["screenshot", "location_agreement"]
    elif status == "unavailable":
        document["observedAt"] = None
        document["screenshotDataUrl"] = None
        document["fields"] = []
        document["location"] = None
        document["unavailableReason"] = "blocked"
        document["notes"] = ["Form extraction was not performed."]
    return document


class SelfContainedContractTests(unittest.TestCase):
    def test_valid_examples_for_all_statuses(self):
        for status in STATUSES:
            with self.subTest(status=status):
                validate_inspection(sample_document(status))

    def assert_invalid(self, document, fragment=None):
        with self.assertRaises(ContractError) as caught:
            validate_inspection(document)
        if fragment:
            self.assertIn(fragment, str(caught.exception))

    def test_missing_and_extra_keys_are_rejected(self):
        missing = sample_document()
        del missing["notes"]
        self.assert_invalid(missing, "top-level keys")
        extra = sample_document()
        extra["debug"] = {}
        self.assert_invalid(extra, "top-level keys")

    def test_boolean_schema_version_is_rejected(self):
        document = sample_document()
        document["schemaVersion"] = True
        self.assert_invalid(document, "schemaVersion")

    def test_nested_key_sets_are_exact(self):
        document = sample_document()
        document["fields"][0]["attributes"] = {"type": "password"}
        self.assert_invalid(document, "fields[0] keys")

    def test_observed_at_must_be_iso_utc(self):
        for value in ("2026-12-20", "2026-12-20T10:00:00", "2026-12-20T10:00:00+05:30"):
            with self.subTest(value=value):
                document = sample_document()
                document["observedAt"] = value
                self.assert_invalid(document, "observedAt")

    def test_screenshot_must_contain_matching_image_bytes(self):
        for value in (
            "https://example.test/screenshot.png",
            "data:image/png;base64,not-base64",
            "data:image/jpeg;base64," + base64.b64encode(b"not an image").decode("ascii"),
        ):
            with self.subTest(value=value):
                document = sample_document()
                document["screenshotDataUrl"] = value
                self.assert_invalid(document, "screenshotDataUrl")

    def test_success_requires_adequate_sampled_indian_location(self):
        document = sample_document()
        document["location"]["adequate"] = False
        self.assert_invalid(document)

    def test_partial_requires_missing_component(self):
        document = sample_document("partial_evidence")
        document["missingComponents"] = []
        self.assert_invalid(document, "partial_evidence requires")

    def test_unavailable_requires_reason_and_no_fields(self):
        document = sample_document("unavailable")
        document["unavailableReason"] = None
        self.assert_invalid(document, "unavailableReason")
        document = sample_document("unavailable")
        document["fields"] = sample_document()["fields"]
        self.assert_invalid(document, "must not report form findings")

    def test_sampled_location_cannot_claim_same_session_confirmation(self):
        document = sample_document()
        document["location"]["label"] = "Same-session Indian exit verified"
        self.assert_invalid(document, "sampled location label")

    def test_unconfirmed_location_cannot_be_adequate(self):
        document = sample_document("partial_evidence")
        document["location"]["adequate"] = True
        self.assert_invalid(document, "unconfirmed location")

    def test_official_resource_must_be_https(self):
        document = sample_document()
        document["nextActions"][1]["url"] = "javascript:alert(1)"
        self.assert_invalid(document, "official-resource URL")

    def test_expected_requested_url_is_enforced(self):
        with self.assertRaises(ContractError):
            validate_inspection(sample_document(), expected_url="https://other.example.test/")

    def test_secret_detector_has_teeth_and_allows_ordinary_fields(self):
        canary = "monid_live_QA_FAKE_9f27c6"
        self.assertIn("Monid credential", secret_leaks("credential=" + canary))
        self.assertIn("bearer credential", secret_leaks("Authorization: Bearer abcdef123456"))
        self.assertIn("sensitive URL parameter", secret_leaks("https://example.test/?token=abcdef"))
        self.assertIn("sensitive JSON value", secret_leaks('{"password":"not-a-real-secret"}'))
        self.assertEqual(secret_leaks("https://example.test/?token=REDACTED"), [])
        self.assertEqual(secret_leaks("https://example.test/?token=%3Credacted%3E"), [])
        self.assertEqual(secret_leaks(json.dumps(sample_document())), [])

    def test_strict_json_rejects_duplicate_keys_and_non_finite_numbers(self):
        for text in ('{"id":1,"id":2}', '{"value":NaN}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                _json_loads_strict(text)


if __name__ == "__main__":
    unittest.main()
