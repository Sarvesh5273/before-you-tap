"""Deterministic evidence shaping for the local inspection service."""

import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit, urlunsplit

SCHEMA_VERSION = 1
MAX_URL_LENGTH = 2048
MAX_HTML_LENGTH = 262144
MAX_SCREENSHOT_DATA_URL_LENGTH = 2 * 1024 * 1024

STATUS_CAPTURED = "evidence_captured"
STATUS_PARTIAL = "partial_evidence"
STATUS_UNAVAILABLE = "unavailable"

_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".home")
_SENSITIVE_QUERY_KEYS = frozenset({
    "access_token", "api_key", "apikey", "auth", "authorization", "code", "credential",
    "credentials", "id_token", "key", "otp", "password", "passwd", "refresh_token",
    "secret", "session", "session_id", "sessionid", "signature", "sig", "token",
})
_CAMEL_1 = re.compile(r"([a-z])([A-Z])")
_CAMEL_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_ALPHA_DIGIT = re.compile(r"([A-Za-z])([0-9])|([0-9])([A-Za-z])")
_SEPARATOR = re.compile(r"[^a-z0-9]+")
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class UrlValidationError(ValueError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _redact_query(query: str) -> str:
    if not query:
        return query
    output = []
    for item in query.split("&"):
        key, separator, value = item.partition("=")
        try:
            decoded_key = unquote_plus(key, errors="replace")
        except (UnicodeError, ValueError):
            decoded_key = key
        normalized_key = decoded_key.strip().lower().replace("-", "_").replace(" ", "_")
        if normalized_key in _SENSITIVE_QUERY_KEYS or normalized_key.endswith("_token"):
            item = key + separator + ("REDACTED" if separator else "")
        output.append(item)
    return "&".join(output)


def redact_sensitive_query(value: str) -> str:
    """Redact sensitive values and discard fragments without resolving the URL."""
    parts = urlsplit(value)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, _redact_query(parts.query), ""))


def validate_and_redact_url(raw_url: str) -> str:
    if not isinstance(raw_url, str):
        raise UrlValidationError("url must be a string")
    if not raw_url or raw_url != raw_url.strip():
        raise UrlValidationError("url must be non-empty and have no surrounding whitespace")
    if len(raw_url) > MAX_URL_LENGTH:
        raise UrlValidationError("url exceeds the 2048-character limit")
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in raw_url):
        raise UrlValidationError("url contains whitespace or control characters")
    if "\\" in raw_url:
        raise UrlValidationError("url must not contain backslashes")
    try:
        parts = urlsplit(raw_url)
        hostname = parts.hostname
        port = parts.port
    except (UnicodeError, ValueError) as exc:
        raise UrlValidationError("url is malformed") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise UrlValidationError("only http and https URLs are accepted")
    if not parts.netloc or not hostname:
        raise UrlValidationError("url must include a hostname")
    if parts.username is not None or parts.password is not None:
        raise UrlValidationError("URL user information is not accepted")
    if port is not None and not 1 <= port <= 65535:
        raise UrlValidationError("url port is invalid")

    host = hostname.rstrip(".").lower()
    if not host or "%" in host:
        raise UrlValidationError("url hostname is invalid")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            raise UrlValidationError("local, private, and non-routable addresses are not accepted")
        normalized_host = address.compressed
    else:
        if host == "localhost" or host.endswith(_LOCAL_SUFFIXES) or "." not in host:
            raise UrlValidationError("local and single-label hostnames are not accepted")
        try:
            normalized_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise UrlValidationError("url hostname is invalid") from exc
        if len(normalized_host) > 253 or any(
            not _HOST_LABEL.fullmatch(label) for label in normalized_host.split(".")
        ):
            raise UrlValidationError("url hostname is invalid")

    if address is not None and address.version == 6:
        netloc = "[%s]" % normalized_host
    else:
        netloc = normalized_host
    if port is not None:
        netloc += ":%d" % port
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, _redact_query(parts.query), ""))


def safe_form_action(action: Optional[str]) -> Optional[str]:
    if action is None or not isinstance(action, str):
        return None
    action = action.strip()
    if not action:
        return None
    if len(action) > MAX_URL_LENGTH or any(ord(char) < 0x20 for char in action):
        return "[invalid form action]"
    try:
        parts = urlsplit(action)
    except (UnicodeError, ValueError):
        return "[invalid form action]"
    if parts.scheme and parts.scheme.lower() not in ("http", "https"):
        return None
    try:
        return redact_sensitive_query(action)
    except ValueError:
        return "[invalid form action]"


def _tokens(value: Optional[str]) -> Tuple[str, ...]:
    if not value:
        return ()
    value = _CAMEL_2.sub(r"\1 \2", value)
    value = _CAMEL_1.sub(r"\1 \2", value)
    value = _ALPHA_DIGIT.sub(lambda match: " ".join(g for g in match.groups() if g), value)
    return tuple(token for token in _SEPARATOR.split(value.lower()) if token)


def _contains(haystack: Tuple[str, ...], needle: Tuple[str, ...]) -> bool:
    if not haystack or not needle:
        return False
    size = len(needle)
    if any(haystack[index:index + size] == needle for index in range(len(haystack) - size + 1)):
        return True
    target = "".join(needle)
    for start in range(len(haystack)):
        combined = ""
        for token in haystack[start:]:
            combined += token
            if combined == target:
                return True
            if len(combined) >= len(target):
                break
    return False


_OTP_TERMS = ("otp", "one-time", "one time", "verification code", "security code",
              "passcode", "2fa", "mfa", "sms code", "auth code")
_PAYMENT_TERMS = ("card number", "cardnumber", "card_no", "ccnum", "pan", "expiry",
                  "expiration", "exp date", "mm/yy", "cvv", "cvc", "csc", "upi pin",
                  "upipin", "upi_pin", "account number", "acct", "account_no", "ifsc")


from html.parser import HTMLParser


class _Label:
    def __init__(self, for_id: Optional[str]):
        self.for_id = for_id
        self.parts = []  # type: List[str]

    def text(self) -> str:
        return " ".join("".join(self.parts).split()).lower()


class _Element:
    def __init__(self, tag: str, attributes: Dict[str, str], action: Optional[str], labels):
        self.tag = tag
        self.attributes = attributes
        self.action = action
        self.labels = list(labels)


class _FormParser(HTMLParser):
    _candidate_tags = frozenset({"input", "select", "textarea"})
    _non_label_text = frozenset({"select", "textarea", "script", "style"})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements = []  # type: List[_Element]
        self.labels = []  # type: List[_Label]
        self._forms = []  # type: List[Optional[str]]
        self._label_stack = []  # type: List[_Label]
        self._non_label_depth = 0

    @staticmethod
    def _attributes(attrs) -> Dict[str, str]:
        result = {}
        for name, value in attrs:
            key = name.lower()
            if key not in result:
                result[key] = value or ""
        return result

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attributes = self._attributes(attrs)
        if tag == "form":
            self._forms.append(attributes.get("action"))
        elif tag == "label":
            label = _Label(attributes.get("for"))
            self.labels.append(label)
            self._label_stack.append(label)
        elif tag in self._candidate_tags and len(self.elements) < 2000:
            action = self._forms[-1] if self._forms else None
            self.elements.append(_Element(tag, attributes, action, self._label_stack))
        if tag in self._non_label_text:
            self._non_label_depth += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() in ("form", "label") or tag.lower() in self._non_label_text:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "form" and self._forms:
            self._forms.pop()
        elif tag == "label" and self._label_stack:
            self._label_stack.pop()
        elif tag in self._non_label_text and self._non_label_depth:
            self._non_label_depth -= 1

    def handle_data(self, data):
        if self._non_label_depth:
            return
        for label in self._label_stack:
            label.parts.append(data)


def _associated_label(element: _Element, labels: List[_Label]) -> str:
    element_id = element.attributes.get("id")
    selected = [label for label in labels if element_id and label.for_id == element_id]
    for label in element.labels:
        if (label.for_id is None or label.for_id == element_id) and label not in selected:
            selected.append(label)
    selected.sort(key=labels.index)
    return " ".join(label.text() for label in selected if label.text())


def _term_rule(sources, terms) -> Optional[str]:
    for source_name, source_tokens in sources:
        for term in terms:
            if _contains(source_tokens, _tokens(term)):
                return "%s~%s" % (source_name, term)
    return None


def extract_fields(html: str) -> List[dict]:
    """Extract only actual form controls; page prose is never a finding."""
    if not isinstance(html, str):
        raise TypeError("html must be a string")
    if len(html) > MAX_HTML_LENGTH:
        raise ValueError("html exceeds the extraction limit")
    parser = _FormParser()
    parser.feed(html)
    parser.close()
    findings = []
    for element in parser.elements:
        attributes = element.attributes
        input_type = attributes.get("type", "").strip().lower()
        autocomplete = attributes.get("autocomplete", "").lower().split()
        label = _associated_label(element, parser.labels)
        sources = (
            ("name", _tokens(attributes.get("name"))),
            ("id", _tokens(attributes.get("id"))),
            ("placeholder", _tokens(attributes.get("placeholder"))),
            ("label", _tokens(label)),
        )
        password_rule = None
        if element.tag == "input" and input_type == "password":
            password_rule = "type=password"
        else:
            password_rule = next(
                ("autocomplete=%s" % value for value in ("current-password", "new-password")
                 if value in autocomplete), None)
        otp_rule = ("autocomplete=one-time-code" if "one-time-code" in autocomplete
                    else _term_rule(sources, _OTP_TERMS))
        cc_rule = next((value for value in autocomplete if value.startswith("cc-")), None)
        payment_rule = ("autocomplete=%s" % cc_rule if cc_rule
                        else _term_rule(sources, _PAYMENT_TERMS))
        for category, rule in (("password", password_rule), ("otp", otp_rule),
                               ("payment", payment_rule)):
            if rule:
                findings.append({"category": category, "rule": rule,
                                 "formAction": safe_form_action(element.action)})
    return findings


@dataclass(frozen=True)
class LocationEvidence:
    level: str
    adequate: bool
    label: str
    normalized_country: Optional[str]

    def as_json(self) -> dict:
        return {"level": self.level, "adequate": self.adequate, "label": self.label,
                "normalizedCountry": self.normalized_country}


@dataclass(frozen=True)
class ProviderObservation:
    html: Optional[str]
    observed_at: Optional[str]
    screenshot_data_url: Optional[str] = None
    location: Optional[LocationEvidence] = None
    unavailable_reason: Optional[str] = None
    missing_components: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()
    fields_override: Optional[Tuple[dict, ...]] = None


@dataclass
class InspectionService:
    provider: object

    def inspect(self, raw_url: str) -> dict:
        requested_url = validate_and_redact_url(raw_url)
        observation = self.provider.inspect(requested_url)
        controlled_demo = bool(getattr(self.provider, "is_controlled_demo", False))
        notes = list(observation.notes)
        if controlled_demo:
            notes[0:0] = [
                "CONTROLLED DEMO: no remote page was visited, no DNS lookup was made, and no provider was called.",
                "Synthetic evidence only; this is not a live inspection or a safety verdict.",
                "Anti-cloaking/geo-cloaking resistance is not demonstrated.",
            ]
        base = {
            "schemaVersion": SCHEMA_VERSION,
            "id": "inspection_" + uuid.uuid4().hex,
            "requestedUrl": requested_url,
            "isControlledDemo": controlled_demo,
            "observedAt": observation.observed_at,
            "fields": [],
            "missingComponents": [],
            "unavailableReason": None,
            "notes": notes,
            "nextActions": next_actions(controlled_demo),
        }
        if observation.unavailable_reason or not observation.html:
            base.update({
                "status": STATUS_UNAVAILABLE,
                "screenshotDataUrl": None,
                "location": observation.location.as_json() if observation.location else None,
                "unavailableReason": observation.unavailable_reason or "html_unavailable",
            })
            return base

        screenshot = observation.screenshot_data_url
        missing = list(observation.missing_components)
        if not isinstance(screenshot, str) or not screenshot.startswith("data:image/") \
                or len(screenshot) > MAX_SCREENSHOT_DATA_URL_LENGTH:
            screenshot = None
            missing.append("screenshot")
        if observation.fields_override is not None:
            fields = [dict(field) for field in observation.fields_override]
        else:
            try:
                fields = extract_fields(observation.html)
            except (TypeError, ValueError):
                fields = []
                missing.append("form_extraction")
        location = observation.location
        if location is None or not location.adequate:
            missing.append("location")
        missing = list(dict.fromkeys(missing))
        base.update({
            "status": STATUS_PARTIAL if missing else STATUS_CAPTURED,
            "screenshotDataUrl": screenshot,
            "fields": fields,
            "location": location.as_json() if location else None,
            "missingComponents": missing,
        })
        return base


def next_actions(controlled_demo: bool) -> List[dict]:
    official_label = "Open India cybercrime reporting portal"
    if controlled_demo:
        official_label += (
            " | Chakshu suspected-fraud reporting (within 30 days): "
            "https://sancharsaathi.gov.in/sfc/ | If money was lost, call 1930 and contact your bank"
        )
    return [
        {"id": "copy_summary", "label": "Copy inspection summary", "url": None},
        {"id": "open_official_resource", "label": official_label,
         "url": "https://cybercrime.gov.in/"},
        {"id": "new_inspection", "label": "Inspect another link", "url": None},
    ]
