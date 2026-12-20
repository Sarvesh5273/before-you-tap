"""Read-only batch manifest and Operator authorization for BYT-SPIKE-00-B1.

Rules enforced here (Requirements 3.1, 3.2):

* The manifest is input only. This module opens it read-only and never
  writes it. Its SHA-256 is computed over the raw file bytes.
* ``load_manifest`` refuses a manifest whose hash differs from the pinned
  hash, or whose structure is not the nine-request B1 batch.
* Authorization lives in a separate file bound to the manifest hash. It is
  valid only when every bound field matches (see ``load_authorization``).
  Any mismatch raises ``NotAuthorized``.
* Only ``write_authorization_interactive`` creates that file, and only when
  both stdin and stdout are TTYs and the Operator types the batch name, the
  first 12 characters of the manifest hash, and the cap. It never
  overwrites an existing file.
* While no valid authorization exists, the effective status is
  ``PENDING_OPERATOR_AUTHORIZATION``. The manifest's own ``status`` and
  ``authorization`` fields are never changed.
"""

import copy
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Callable, Dict, Optional, Tuple

BATCH_NAME = "BYT-SPIKE-00-B1"
EXPECTED_MANIFEST_SHA256 = "0eea25f60a1e18c6652b879fd0d93c78e21364e5c1bc4223636f61f55fd7c68e"
PRICE_PER_CALL_USD = Decimal("0.001")
CAP_USD = Decimal("0.02")
AUTHORIZED_BY = "Sarvesh"
PROVIDER = "mrscraper"
ENDPOINT = "/scrape/screenshot"
HASH_PREFIX_LEN = 12

STATUS_PENDING = "PENDING_OPERATOR_AUTHORIZATION"
STATUS_AUTHORIZED = "AUTHORIZED"

MANIFEST_PATH = "artifacts/validation/BYT-SPIKE-00-B1.batch.json"
AUTH_PATH = "artifacts/validation/BYT-SPIKE-00-B1.authorization.json"

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

EXPECTED_REQUEST_IDS = tuple(
    "B1/%s/%s" % (case, role)
    for case in ("C1-telstra", "C2-ledger", "C3-facebook")
    for role in ("lookup-pre", "render", "lookup-post")
)
ROLES = ("lookup-pre", "render", "lookup-post")

_UTC_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class NotAuthorized(Exception):
    """The manifest or authorization does not permit execution."""


class ManifestHashMismatch(NotAuthorized):
    """The manifest bytes differ from the pinned, reviewed manifest."""


def default_manifest_path() -> str:
    return os.path.join(PROJECT_ROOT, MANIFEST_PATH)


def default_auth_path() -> str:
    return os.path.join(PROJECT_ROOT, AUTH_PATH)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ManifestRequest:
    seq: int
    id: str
    role: str
    _body_json: str  # canonical JSON; callers get fresh copies via .body

    @property
    def body(self) -> dict:
        return json.loads(self._body_json)


@dataclass(frozen=True)
class Manifest:
    path: str
    sha256: str
    batch_name: str
    provider: str
    endpoint: str
    price_per_call_usd: Decimal
    cap_usd: Decimal
    requests: Tuple[ManifestRequest, ...]
    _data_json: str

    @property
    def request_ids(self) -> Tuple[str, ...]:
        return tuple(r.id for r in self.requests)

    @property
    def data(self) -> dict:
        """A fresh copy of the parsed manifest. Mutating it changes nothing."""
        return json.loads(self._data_json, parse_float=Decimal)

    def request(self, request_id: str) -> Optional[ManifestRequest]:
        for r in self.requests:
            if r.id == request_id:
                return r
        return None


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def _decimal_field(value, name: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (Decimal, int)):
        raise NotAuthorized("manifest %s is not numeric" % name)
    return Decimal(value)


def load_manifest(path: Optional[str] = None,
                  expected_sha256: Optional[str] = EXPECTED_MANIFEST_SHA256) -> Manifest:
    """Read the manifest read-only, hash its raw bytes, and validate its shape.

    ``expected_sha256=None`` skips the pinned-hash check. That is only for
    tests that bind authorizations to deliberately altered temp copies; the
    live run always uses the pinned hash.
    """
    path = path or default_manifest_path()
    try:
        with open(path, "rb") as f:  # read-only; this module never writes it
            raw = f.read()
    except OSError as e:
        raise NotAuthorized("manifest unreadable: %s" % type(e).__name__)
    sha = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and sha != expected_sha256:
        raise ManifestHashMismatch("manifest sha256 %s does not match pinned %s"
                                   % (sha[:HASH_PREFIX_LEN], expected_sha256[:HASH_PREFIX_LEN]))
    try:
        data = json.loads(raw.decode("utf-8"), parse_float=Decimal)
    except (UnicodeDecodeError, ValueError):
        raise NotAuthorized("manifest is not valid JSON")
    if not isinstance(data, dict):
        raise NotAuthorized("manifest is not an object")

    if data.get("batchName") != BATCH_NAME:
        raise NotAuthorized("manifest batchName mismatch")
    if data.get("provider") != PROVIDER or data.get("endpoint") != ENDPOINT:
        raise NotAuthorized("manifest provider/endpoint mismatch")
    quote = data.get("quote")
    if not isinstance(quote, dict) or quote.get("type") != "PER_CALL":
        raise NotAuthorized("manifest quote is not PER_CALL")
    price = _decimal_field(quote.get("amountUsd"), "quote.amountUsd")
    cap = _decimal_field(data.get("hardMaximumTotalUsd"), "hardMaximumTotalUsd")
    if price != PRICE_PER_CALL_USD or cap != CAP_USD:
        raise NotAuthorized("manifest price or cap mismatch")

    reqs = data.get("requests")
    if not isinstance(reqs, list):
        raise NotAuthorized("manifest requests missing")
    parsed = []
    for i, r in enumerate(reqs):
        if not isinstance(r, dict) or not isinstance(r.get("body"), dict):
            raise NotAuthorized("manifest request %d malformed" % i)
        rid, role, seq = r.get("id"), r.get("role"), r.get("seq")
        if not isinstance(rid, str) or role not in ROLES or seq != i + 1:
            raise NotAuthorized("manifest request %d malformed" % i)
        if not rid.endswith("/" + role):
            raise NotAuthorized("manifest request %s role mismatch" % rid)
        parsed.append(ManifestRequest(seq, rid, role, _canonical(r["body"])))
    ids = tuple(r.id for r in parsed)
    if ids != EXPECTED_REQUEST_IDS:
        raise NotAuthorized("manifest request IDs are not the nine B1 IDs in order")

    return Manifest(
        path=path, sha256=sha, batch_name=data["batchName"], provider=PROVIDER,
        endpoint=ENDPOINT, price_per_call_usd=price, cap_usd=cap,
        requests=tuple(parsed), _data_json=_canonical(data),
    )


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Authorization:
    batch_name: str
    manifest_sha256: str
    cap_usd: Decimal
    price_per_call_usd: Decimal
    request_ids: Tuple[str, ...]
    authorized_by: str
    authorized_at: str
    typed_confirmation: Dict[str, str]

    def covers(self, request_id: str) -> bool:
        return request_id in self.request_ids


def _money_str(value, name: str) -> Decimal:
    # Money is stored as decimal strings, never JSON floats.
    if not isinstance(value, str):
        raise NotAuthorized("authorization %s must be a decimal string" % name)
    try:
        d = Decimal(value)
    except Exception:
        raise NotAuthorized("authorization %s is not a decimal" % name)
    if not d.is_finite():
        raise NotAuthorized("authorization %s is not finite" % name)
    return d


def _expected_confirmation(manifest: Manifest) -> Dict[str, str]:
    return {
        "batchName": BATCH_NAME,
        "manifestSha256Prefix": manifest.sha256[:HASH_PREFIX_LEN],
        "capUsd": str(CAP_USD),
    }


def load_authorization(path: Optional[str], manifest: Manifest) -> Authorization:
    """Return the Authorization only if every bound field matches; else raise."""
    path = path or default_auth_path()
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        raise NotAuthorized("no authorization file; status %s" % STATUS_PENDING)
    except OSError as e:
        raise NotAuthorized("authorization unreadable: %s" % type(e).__name__)
    try:
        a = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise NotAuthorized("authorization is not valid JSON")
    if not isinstance(a, dict):
        raise NotAuthorized("authorization is not an object")

    if a.get("batchName") != BATCH_NAME or manifest.batch_name != BATCH_NAME:
        raise NotAuthorized("authorization batchName mismatch")
    sha = a.get("manifestSha256")
    if not isinstance(sha, str) or not _SHA256.match(sha) or sha != manifest.sha256:
        raise NotAuthorized("authorization is not bound to the live manifest hash")
    if _money_str(a.get("capUsd"), "capUsd") != CAP_USD:
        raise NotAuthorized("authorization capUsd mismatch")
    if _money_str(a.get("pricePerCallUsd"), "pricePerCallUsd") != PRICE_PER_CALL_USD:
        raise NotAuthorized("authorization pricePerCallUsd mismatch")
    ids = a.get("requestIds")
    if (not isinstance(ids, list) or tuple(ids) != manifest.request_ids
            or tuple(ids) != EXPECTED_REQUEST_IDS):
        raise NotAuthorized("authorization requestIds do not equal the nine manifest IDs in order")
    if a.get("authorizedBy") != AUTHORIZED_BY:
        raise NotAuthorized("authorization authorizedBy mismatch")
    at = a.get("authorizedAt")
    if not isinstance(at, str) or not _UTC_TS.match(at):
        raise NotAuthorized("authorization authorizedAt is not a UTC ISO 8601 timestamp")
    typed = a.get("typedConfirmation")
    if not isinstance(typed, dict) or typed != _expected_confirmation(manifest):
        raise NotAuthorized("authorization typedConfirmation mismatch")

    return Authorization(
        batch_name=BATCH_NAME, manifest_sha256=sha, cap_usd=CAP_USD,
        price_per_call_usd=PRICE_PER_CALL_USD, request_ids=tuple(ids),
        authorized_by=AUTHORIZED_BY, authorized_at=at, typed_confirmation=dict(typed),
    )


def effective_status(manifest: Manifest, auth_path: Optional[str] = None) -> str:
    """``AUTHORIZED`` only with a valid authorization file; otherwise pending."""
    try:
        load_authorization(auth_path, manifest)
    except NotAuthorized:
        return STATUS_PENDING
    return STATUS_AUTHORIZED


def write_authorization_interactive(
    manifest: Manifest,
    auth_path: Optional[str] = None,
    stdin=None,
    stdout=None,
    input_fn: Callable[[str], str] = input,
) -> Authorization:
    """TTY-only. Write the authorization after the Operator types the confirmations.

    Refuses (raising ``NotAuthorized``, writing nothing) when stdin or stdout is
    not a TTY, when any typed value differs, or when an authorization file
    already exists.
    """
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    if not (_isatty(stdin) and _isatty(stdout)):
        raise NotAuthorized("authorize requires an interactive terminal on stdin and stdout")
    path = auth_path or default_auth_path()
    if os.path.exists(path):
        raise NotAuthorized("authorization file already exists; refusing to overwrite")

    expected = _expected_confirmation(manifest)
    stdout.write(
        "Authorize batch %s: %d requests, %s at $%s per call, cap $%s.\n"
        % (BATCH_NAME, len(manifest.request_ids), PROVIDER + ENDPOINT,
           PRICE_PER_CALL_USD, CAP_USD)
    )
    for rid in manifest.request_ids:
        stdout.write("  %s\n" % rid)
    stdout.flush()
    prompts = (
        ("batchName", "Type the batch name: "),
        ("manifestSha256Prefix", "Type the first %d characters of the manifest SHA-256: "
         % HASH_PREFIX_LEN),
        ("capUsd", "Type the cap in USD: "),
    )
    typed = {}
    for key, prompt in prompts:
        value = input_fn(prompt)
        if not isinstance(value, str) or value.strip() != expected[key]:
            raise NotAuthorized("typed %s does not match; nothing written" % key)
        typed[key] = value.strip()

    record = {
        "batchName": BATCH_NAME,
        "manifestSha256": manifest.sha256,
        "capUsd": str(CAP_USD),
        "pricePerCallUsd": str(PRICE_PER_CALL_USD),
        "requestIds": list(manifest.request_ids),
        "authorizedBy": AUTHORIZED_BY,
        "authorizedAt": _utc_now(),
        "typedConfirmation": typed,
    }
    data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return load_authorization(path, manifest)


def _isatty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False
