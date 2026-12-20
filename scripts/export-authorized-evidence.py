#!/usr/bin/env python3
"""Export reviewed, sanitized authorized evidence for read-only application replay."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from inspection.core import safe_form_action
from spike.byt_spike.capture import image_type


def read_json(path):
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("expected JSON object: %s" % path)
    return value


def export(source, destination):
    source = source.resolve()
    destination = destination.resolve()
    report_path = source / "report.json"
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    if report.get("mock") is not False:
        raise ValueError("mock evidence cannot be exported as authorized evidence")
    decision = report.get("decision") or {}
    if decision.get("outcome") not in ("PASS", "PASS_LIMITED"):
        raise ValueError("only PASS or PASS_LIMITED evidence can be exported")

    destination.mkdir(parents=True, exist_ok=True)
    exported_cases = []
    for case in report.get("cases") or []:
        name = case["case"].replace("/", "")
        render_id = "B1/%s/render" % case["case"]
        captures = [entry for entry in report.get("captures") or [] if entry.get("request_id") == render_id]
        capture = captures[0] if captures else {}
        shot = capture.get("screenshot")
        screenshot = None
        if isinstance(shot, dict):
            stored_at = shot.get("stored_at", "")
            if not stored_at.startswith("quarantine/") or ".." in Path(stored_at).parts:
                raise ValueError("unsafe screenshot path for %s" % name)
            media_type = shot.get("media_type")
            extension = "png" if media_type == "image/png" else "jpg" if media_type == "image/jpeg" else None
            if extension is None:
                raise ValueError("unsupported screenshot media type for %s" % name)
            data = (source / stored_at).read_bytes()
            if hashlib.sha256(data).hexdigest() != shot.get("sha256") or len(data) != shot.get("byte_size"):
                raise ValueError("screenshot integrity mismatch for %s" % name)
            if image_type(data)[0] != media_type:
                raise ValueError("screenshot bytes mismatch for %s" % name)
            filename = "%s.%s" % (name, extension)
            (destination / filename).write_bytes(data)
            screenshot = {"file": filename, "mediaType": media_type, "sha256": shot["sha256"]}

        fields_document = read_json(source / case["fields_file"])
        raw_fields = fields_document.get("fields")
        fields = raw_fields if isinstance(raw_fields, list) else []
        clean_fields = []
        for field in fields:
            if field.get("category") not in ("password", "otp", "payment") or not isinstance(field.get("rule"), str):
                raise ValueError("invalid field finding in %s" % name)
            clean_fields.append({"category": field["category"], "rule": field["rule"],
                                 "formAction": safe_form_action(field.get("form_action"))})

        run = next(item for item in report["requests"] if item["request_id"] == render_id)
        location_records = [entry for entry in report.get("locations") or []
                            if entry.get("request_id", "").startswith("B1/%s/lookup-" % case["case"])]
        sampled = case.get("location") or {}
        countries = [entry.get("normalized_country") for entry in location_records]
        normalized_country = countries[0] if countries and all(value == countries[0] for value in countries) else None
        location = None
        if location_records:
            location = {
                "level": "sampled" if sampled.get("adequate") is True else "unconfirmed",
                "adequate": sampled.get("adequate") is True,
                "label": "sampled exit—not same-session confirmation",
                "normalizedCountry": normalized_country,
            }
        missing = []
        for component in case.get("missing_components") or []:
            mapped = "location" if component.startswith("location_") else component
            if mapped not in missing:
                missing.append(mapped)

        run_id = run.get("monid_run_id")
        charge = run.get("charge")
        notes = [
            "AUTHORIZED MONID REPLAY: existing capture loaded locally; no new remote inspection or charge was created.",
            "Monid mrscraper /scrape/screenshot run %s; reported render charge %s." % (run_id, charge),
            "%s source batch. Sampled exit is not same-session confirmation and does not establish anti-cloaking." % decision["outcome"],
            "Anti-cloaking/geo-cloaking resistance is not demonstrated.",
        ]
        exported_cases.append({
            "case": case["case"],
            "requestedUrl": run["body"]["url"],
            "observedAt": capture.get("captured_at"),
            "screenshot": screenshot,
            "fields": clean_fields,
            "location": location,
            "missingComponents": missing,
            "unavailableReason": case.get("unavailable_reason"),
            "notes": notes,
            "monidRunId": run_id,
            "reportedRenderCharge": charge,
        })

    document = {
        "schemaVersion": 1,
        "mode": "authorized_monid_replay",
        "decisionOutcome": decision["outcome"],
        "sourceReportSha256": hashlib.sha256(report_bytes).hexdigest(),
        "cases": exported_cases,
    }
    with (destination / "bundle.json").open("w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False, sort_keys=True)
        handle.write("\n")
    print("Authorized replay bundle exported: %s" % (destination / "bundle.json"))
    print("Reviewed cases: %s" % ", ".join(item["case"] for item in exported_cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?", default=Path("evidence/authorized"))
    args = parser.parse_args()
    export(args.source, args.destination)


if __name__ == "__main__":
    main()
