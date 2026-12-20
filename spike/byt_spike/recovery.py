"""Reconstruct existing RunRecords for explicit artifact recovery.

Source JSON supplies the original paid-run facts. Existing run metadata supplies
only the raw output needed to rebuild evidence; it never replaces client timing,
quote, cost, identity, gate, failure, or run ID facts from the source run.
"""
import copy
import hashlib
import json
import os
import re
from decimal import Decimal
from typing import Dict, List, Optional, Tuple

from . import evidence as E
from . import monid_adapter as A
from .ledger import Quote, cost_from_json
from .transport import HttpResult, RUN_ID_RE, TransportError, TransportTimeout


class RecoveryError(Exception):
    pass


_STATUS_RE = re.compile(r"^[A-Z_]{1,32}$")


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


def _html_sources(stored: dict) -> Dict[str, dict]:
    refs = {}
    for group, key in (("captures", "html"), ("locations", "payload")):
        for item in (stored.get(group) or {}).values():
            if not isinstance(item, dict) or not isinstance(item.get("request_id"), str):
                continue
            ref = item.get(key)
            if isinstance(ref, dict):
                refs[item["request_id"]] = {
                    "source_html_sha256": ref.get("sha256"),
                    "source_html_byte_size": ref.get("byte_size"),
                }
    return refs


def load_source(source_dir: str, manifest) -> dict:
    """Read sanitized source evidence only; never reads source quarantine."""
    try:
        stored = E.load_stored_evidence(source_dir)
        report = stored["report"]
        with open(os.path.join(source_dir, E.REPORT_JSON), "rb") as f:
            report_sha256 = hashlib.sha256(f.read()).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        raise RecoveryError("source evidence is unreadable or invalid") from None
    if not isinstance(report, dict) or report.get("schema") != E.SCHEMA \
            or report.get("batch_id") != E.BATCH_ID \
            or report.get("manifest_sha256") != manifest.sha256 or report.get("mock") is not False:
        raise RecoveryError("source evidence is not a matching live B1 report")
    source_runs = {}
    for entry in (stored.get("runs") or {}).values():
        if not isinstance(entry, dict) or not isinstance(entry.get("request_id"), str):
            raise RecoveryError("source run metadata is invalid")
        if entry["request_id"] in source_runs:
            raise RecoveryError("source contains duplicate request IDs")
        source_runs[entry["request_id"]] = entry
    expected = [r.id for r in manifest.requests]
    if set(source_runs) != set(expected):
        raise RecoveryError("source does not contain exactly the nine manifest runs")
    source_cases = report.get("cases")
    if not isinstance(source_cases, list):
        raise RecoveryError("source case facts are missing")
    return {"path": os.path.realpath(source_dir), "stored": stored,
            "source_runs": source_runs, "source_cases": copy.deepcopy(source_cases),
            "source_html": _html_sources(stored), "source_report_sha256": report_sha256}


def _quote(source) -> Optional[Quote]:
    if source is None:
        return None
    if not isinstance(source, dict):
        raise RecoveryError("source quote is invalid")
    try:
        return Quote(amount_usd=source["amountUsd"], price_type=source["type"],
                     currency=source["currency"], source=source["source"],
                     read_at=source["readAt"])
    except (KeyError, TypeError, ValueError):
        raise RecoveryError("source quote is invalid") from None


def stored_run_ids(manifest, entries) -> Dict[str, str]:
    run_ids = {}
    for req in manifest.requests:
        entry = entries.get(A.identity_for(req))
        run_id = getattr(entry, "monid_run_id", None)
        if entry is None or entry.request_id != req.id \
                or not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
            raise RecoveryError("ledger does not contain a valid stored ID for every manifest run")
        run_ids[req.id] = run_id
    return run_ids


def restore_records(manifest, source: dict, expected_run_ids: Dict[str, str]
                    ) -> List[A.RunRecord]:
    """Restore source-paid facts without creating output or new run identifiers."""
    records = []
    copy_fields = (
        "gate", "failure", "failure_detail", "run_http_status", "provider_http_status",
        "monid_status", "price", "monid_created_at", "monid_started_at",
        "monid_completed_at", "request_sent_at", "response_received_at", "duration_ms",
        "metadata_reads", "notes",
    )
    for req in manifest.requests:
        entry = source["source_runs"][req.id]
        identity = A.identity_for(req)
        run_id = expected_run_ids.get(req.id)
        if entry.get("role") != req.role or entry.get("identity") != identity \
                or entry.get("body") != req.body \
                or not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) \
                or entry.get("monid_run_id") != run_id:
            raise RecoveryError("source run identity or stored run ID does not match")
        try:
            cost = cost_from_json(entry.get("cost"))
        except (TypeError, ValueError):
            raise RecoveryError("source cost is invalid") from None
        if not isinstance(entry.get("notes"), list) \
                or any(not isinstance(note, str) for note in entry["notes"]):
            raise RecoveryError("source notes are invalid")
        rec = A.RunRecord(req.id, req.role, identity, req.body,
                          quote=_quote(entry.get("quote")), cost=cost)
        for attr in copy_fields:
            setattr(rec, attr, copy.deepcopy(entry.get(attr)))
        rec.monid_run_id = run_id
        rec.output = None
        records.append(rec)
    return records


def _metadata_error(observation: dict, reason: str) -> None:
    observation["metadata_error"] = reason


def read_existing_metadata(transport, records: List[A.RunRecord], source: dict) -> List[dict]:
    """Read each existing run once; metadata never overwrites paid-run facts."""
    observations = []
    for rec in records:
        observation = {"request_id": rec.request_id, "run_id": rec.monid_run_id,
                       "metadata_attempts": 1}
        observation.update(copy.deepcopy(source["source_html"].get(rec.request_id, {})))
        try:
            res = transport.get_json(A.RUNS_PREFIX + rec.monid_run_id,
                                     A.POLL_REQUEST_TIMEOUT_S)
        except TransportTimeout:
            _metadata_error(observation, "TransportTimeout")
            observations.append(observation)
            continue
        except TransportError:
            _metadata_error(observation, "TransportError")
            observations.append(observation)
            continue
        except Exception as e:
            _metadata_error(observation, "unexpected_client_error")
            observation["client_error_type"] = type(e).__name__
            observations.append(observation)
            continue

        if not isinstance(res, HttpResult):
            _metadata_error(observation, "unexpected_transport_result")
            observations.append(observation)
            continue
        if type(res.status) is int:
            observation["http_status"] = res.status
        else:
            _metadata_error(observation, "invalid_http_status")
            observations.append(observation)
            continue
        if not 200 <= res.status < 300:
            _metadata_error(observation, "http_status_not_2xx")
            observations.append(observation)
            continue
        if res.text is not None:
            _metadata_error(observation, "non_json_response")
            observations.append(observation)
            continue
        data = res.json
        if not isinstance(data, dict):
            _metadata_error(observation, "json_response_not_object")
            observation["response_json_type"] = _json_type(data)
            observations.append(observation)
            continue
        returned_id = data.get("runId")
        if returned_id is not None and returned_id != rec.monid_run_id:
            _metadata_error(observation, "run_id_mismatch")
            observations.append(observation)
            continue

        status = data.get("status")
        observation["monid_status"] = (status if isinstance(status, str) and _STATUS_RE.match(status)
                                       else "unrecognized" if status is not None else None)
        observation["monid_status_json_type"] = _json_type(status)
        observation["status_matches_source"] = (status == rec.monid_status
                                                if isinstance(status, str) else None)
        provider = data.get("providerResponse")
        provider_status = provider.get("httpStatus") if isinstance(provider, dict) else None
        if type(provider_status) is int:
            observation["provider_http_status"] = provider_status

        output = data.get("output")
        observation["output_json_type"] = _json_type(output)
        if not isinstance(output, dict):
            observation["output_error"] = "output_not_object"
            observations.append(observation)
            continue
        rec.output = output
        html = output.get("html")
        if isinstance(html, str):
            encoded = html.encode("utf-8", "surrogatepass")
            current_sha = hashlib.sha256(encoded).hexdigest()
            observation["metadata_html_sha256"] = current_sha
            observation["metadata_html_byte_size"] = len(encoded)
            source_sha = observation.get("source_html_sha256")
            if isinstance(source_sha, str):
                observation["html_matches_source"] = current_sha == source_sha
                if current_sha != source_sha:
                    rec.notes.append("artifact recovery: current metadata HTML differs from source")
        else:
            observation["metadata_html_json_type"] = _json_type(html)
        observations.append(observation)
    return observations


def provenance(source: dict, metadata_reads: List[dict]) -> dict:
    return {
        "kind": "artifact_recovery",
        "source_evidence_dir": source["path"],
        "source_report_sha256": source["source_report_sha256"],
        "metadata_read_count": len(metadata_reads),
        "metadata_reads": metadata_reads,
        "no_new_paid_runs": True,
        "paid_run_count": 0,
        "inspect_call_count": 0,
        "ledger_change_count": 0,
        "source_run_ids_unchanged": True,
        "source_client_timestamps_preserved": True,
        "authorization_record": "unchanged; not read or rewritten",
        "artifact_fetch_policy": "first exact allowlisted download_link per record; no retry/fallback",
        "source_cases": source["source_cases"],
    }
