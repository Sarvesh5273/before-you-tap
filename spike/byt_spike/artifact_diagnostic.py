"""Read-only structural metadata for an existing Monid run record."""

import re
from decimal import Decimal

from . import monid_adapter as A
from .transport import HttpResult, TransportError, TransportTimeout

_DIAGNOSTIC_NAME = "monid_artifact_metadata"
_STATUS_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MAX_METADATA_DEPTH = 8


def _json_type(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float, Decimal)):
        return "number"
    return "unrecognized"


def _base64_key(key) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", key.lower()) if isinstance(key, str) else ""
    return "base64" in normalized or "b64" in normalized


def _safe_key(key, sanitizer) -> str:
    if not isinstance(key, str):
        return "<non-string-key>"
    return sanitizer.scrub_text(key)


def artifact_value_metadata(value, sanitizer, field_name=None, depth=0) -> dict:
    """Return type/field structure, retaining only sanitized HTTP(S) string values."""
    node = {"json_type": _json_type(value)}
    base64_related = _base64_key(field_name)
    if base64_related:
        node["base64_related"] = True
        node["data_omitted"] = True
    if depth >= _MAX_METADATA_DEPTH:
        node["truncated"] = True
        return node

    if isinstance(value, dict):
        node["keys"] = sorted(_safe_key(k, sanitizer) for k in value)
        fields = {}
        for key, nested in value.items():
            safe_key = _safe_key(key, sanitizer)
            fields[safe_key] = artifact_value_metadata(
                nested, sanitizer, field_name=key, depth=depth + 1)
        node["fields"] = fields
    elif isinstance(value, list):
        node["items"] = [artifact_value_metadata(
            nested, sanitizer, field_name=field_name, depth=depth + 1) for nested in value]
    elif isinstance(value, str):
        if base64_related:
            node["string_kind"] = "omitted"
        elif value.lower().startswith(("https://", "http://")):
            node["string_kind"] = "url"
            node["url"] = sanitizer.scrub_text(value)
        elif value.lower().startswith("data:"):
            node["string_kind"] = "data_uri"
            node["data_omitted"] = True
        else:
            node["string_kind"] = "non_url"
    return node


def artifact_skip(request_id: str, run_id, reason: str) -> dict:
    return {"diagnostic": _DIAGNOSTIC_NAME, "metadata_only": True,
            "paid_render": False, "request_id": request_id, "run_id": run_id,
            "metadata_attempts": 0, "metadata_error": reason}


def read_artifact_metadata(transport, request_id: str, run_id: str, sanitizer) -> dict:
    """Read one existing run once and return whitelisted artifact-structure facts."""
    facts = artifact_skip(request_id, run_id, None)
    facts["metadata_attempts"] = 1
    del facts["metadata_error"]
    try:
        res = transport.get_json(A.RUNS_PREFIX + run_id, A.POLL_REQUEST_TIMEOUT_S)
    except TransportTimeout:
        facts["metadata_error"] = "TransportTimeout"
        return facts
    except TransportError:
        facts["metadata_error"] = "TransportError"
        return facts
    except Exception as e:
        facts["metadata_error"] = "unexpected_client_error"
        facts["client_error_type"] = type(e).__name__
        return facts

    if not isinstance(res, HttpResult):
        facts["metadata_error"] = "unexpected_transport_result"
        return facts
    if type(res.status) is int:
        facts["http_status"] = res.status
    else:
        facts["metadata_error"] = "invalid_http_status"
        return facts
    if not 200 <= res.status < 300:
        facts["metadata_error"] = "http_status_not_2xx"
        return facts
    if res.text is not None:
        facts["metadata_error"] = "non_json_response"
        return facts

    data = res.json
    if not isinstance(data, dict):
        facts["metadata_error"] = "json_response_not_object"
        facts["response_json_type"] = _json_type(data)
        return facts

    status = data.get("status")
    if isinstance(status, str) and _STATUS_RE.match(status):
        facts["run_status"] = sanitizer.scrub_text(status)
    else:
        facts["run_status_json_type"] = _json_type(status)
        facts["run_status"] = "unrecognized" if status is not None else None

    output = data.get("output")
    facts["output_json_type"] = _json_type(output)
    if not isinstance(output, dict):
        return facts
    facts["output_keys"] = sorted(_safe_key(k, sanitizer) for k in output)
    output_base64_keys = sorted(_safe_key(k, sanitizer) for k in output if _base64_key(k))
    if output_base64_keys:
        facts["output_base64_keys"] = output_base64_keys
        facts["output_base64_data_omitted"] = True
    for key in ("image", "image_jpeg"):
        if key not in output:
            facts[key] = {"present": False, "json_type": "missing"}
            continue
        metadata = artifact_value_metadata(output[key], sanitizer, field_name=key)
        metadata["present"] = True
        facts[key] = metadata
    return facts
