"""Read-only replay of reviewed, authorized Monid evidence bundles."""

import base64
import hashlib
import json
from pathlib import Path

from .core import LocationEvidence, ProviderObservation, validate_and_redact_url


class AuthorizedEvidenceProvider:
    is_controlled_demo = False
    evidence_mode = "authorized_monid_replay"

    def __init__(self, bundle_path):
        self._path = Path(bundle_path).resolve()
        with self._path.open(encoding="utf-8") as handle:
            document = json.load(handle)
        if not isinstance(document, dict) or document.get("schemaVersion") != 1:
            raise ValueError("unsupported authorized evidence schema")
        if document.get("mode") != "authorized_monid_replay":
            raise ValueError("not an authorized Monid replay bundle")
        if document.get("decisionOutcome") not in ("PASS", "PASS_LIMITED"):
            raise ValueError("authorized replay requires PASS or PASS_LIMITED")
        cases = document.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError("authorized replay bundle has no cases")
        self._cases = {}
        for case in cases:
            url = validate_and_redact_url(case["requestedUrl"])
            if url in self._cases:
                raise ValueError("duplicate authorized URL")
            screenshot = case.get("screenshot")
            if screenshot is not None:
                filename = screenshot.get("file")
                if not isinstance(filename, str) or Path(filename).name != filename:
                    raise ValueError("unsafe screenshot filename")
                data = (self._path.parent / filename).read_bytes()
                if hashlib.sha256(data).hexdigest() != screenshot.get("sha256"):
                    raise ValueError("screenshot integrity mismatch")
                media_type = screenshot.get("mediaType")
                if media_type not in ("image/png", "image/jpeg"):
                    raise ValueError("unsupported screenshot media type")
                case["_screenshotDataUrl"] = "data:%s;base64,%s" % (
                    media_type, base64.b64encode(data).decode("ascii"))
            self._cases[url] = case

    def inspect(self, redacted_url: str) -> ProviderObservation:
        case = self._cases.get(redacted_url)
        if case is None:
            return ProviderObservation(
                html=None,
                observed_at=None,
                unavailable_reason="no_authorized_capture",
                notes=(
                    "No reviewed authorized capture exists for this exact URL. No remote inspection or charge was created.",
                    "Controlled demo results were not substituted.",
                ),
            )
        raw_location = case.get("location")
        location = None
        if isinstance(raw_location, dict):
            location = LocationEvidence(
                level=raw_location.get("level", "unconfirmed"),
                adequate=raw_location.get("adequate") is True,
                label=raw_location.get("label", "sampled exit—not same-session confirmation"),
                normalized_country=raw_location.get("normalizedCountry"),
            )
        return ProviderObservation(
            html="authorized replay fields supplied by the reviewed bundle",
            observed_at=case.get("observedAt"),
            screenshot_data_url=case.get("_screenshotDataUrl"),
            location=location,
            unavailable_reason=case.get("unavailableReason"),
            missing_components=tuple(case.get("missingComponents") or ()),
            notes=tuple(case.get("notes") or ()),
            fields_override=tuple(case.get("fields") or ()),
        )
