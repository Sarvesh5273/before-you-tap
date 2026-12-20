"""Locked, append-only Spend_Ledger for BYT-SPIKE-00-B1.

The ledger is a JSON-lines file. The first line is a header that binds the
ledger to one batch, one manifest hash and the spend cap. Every later line is
one event: RESERVED, SENT, SETTLED or FAILED.

Rules enforced here (Requirements 3.5-3.9, 3.12, 9.3):

* The ledger opens only when the file already exists, the header matches,
  every line parses, and a non-blocking exclusive ``flock`` succeeds.
  Anything else raises ``LedgerUnavailable``. Only ``init_ledger`` creates it.
* A request is RESERVED, with its Current_Quote, and fsynced before it is
  sent. A reserved identity can never be reserved again.
* Money is ``Decimal`` built from strings. Floats are rejected.
* An unreported cost is stored as ``{"kind": "unreported"}``, never as zero,
  and is counted at its reserved quote.
* ``settle`` only updates an existing reservation. Metadata reads (polling,
  reconcile) must use ``settle`` and can never create a paid entry.
"""

import fcntl
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Dict, Optional, Union
from urllib.parse import urlsplit, urlunsplit

BATCH_ID = "BYT-SPIKE-00-B1"
CAP_USD = Decimal("0.02")

LEDGER_PATH = "artifacts/validation/spend-ledger.jsonl"
LOCK_PATH = "artifacts/validation/spend-ledger.lock"

EVENT_RESERVED = "RESERVED"
EVENT_SENT = "SENT"
EVENT_SETTLED = "SETTLED"
EVENT_FAILED = "FAILED"
KNOWN_EVENTS = {EVENT_RESERVED, EVENT_SENT, EVENT_SETTLED, EVENT_FAILED}

CONFIG_KEYS = ("screenshot", "geoCode", "proxyCountry", "timeout")


class LedgerUnavailable(Exception):
    """The ledger is missing, unreadable, corrupt, mismatched or locked."""


class LedgerError(Exception):
    """A ledger operation was refused (duplicate, unknown identity, cap, closed)."""


class DuplicateIdentity(LedgerError):
    pass


class CapExceeded(LedgerError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_decimal(value) -> Decimal:
    """Convert a string or int (never a float) to a finite Decimal."""
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError("money must not be a float or bool")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, (str, int)):
        try:
            d = Decimal(str(value))
        except InvalidOperation:
            raise ValueError("not a decimal: %r" % (value,))
    else:
        raise ValueError("unsupported money type: %r" % (type(value),))
    if not d.is_finite() or d < 0:
        raise ValueError("money must be finite and non-negative")
    return d


# ---------------------------------------------------------------------------
# Quote and CostFact
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Quote:
    amount_usd: Decimal
    price_type: str = "PER_CALL"
    currency: str = "USD"
    source: str = "POST /v1/inspect"
    read_at: str = ""

    def __post_init__(self):
        object.__setattr__(self, "amount_usd", to_decimal(self.amount_usd))


@dataclass(frozen=True)
class Reported:
    """Monid returned a numeric cost.value (including 0)."""

    value: Decimal

    def __post_init__(self):
        object.__setattr__(self, "value", to_decimal(self.value))

    def to_json(self) -> dict:
        return {"kind": "reported", "valueUsd": str(self.value)}


@dataclass(frozen=True)
class Unreported:
    """cost was null or absent. Never equal to zero."""

    note: str = ""

    def to_json(self) -> dict:
        return {"kind": "unreported", "note": self.note}


@dataclass(frozen=True)
class NotSent:
    """The request was refused before any HTTP call."""

    def to_json(self) -> dict:
        return {"kind": "not_sent"}


CostFact = Union[Reported, Unreported, NotSent]


def cost_from_json(obj) -> CostFact:
    if not isinstance(obj, dict):
        raise ValueError("cost must be an object")
    kind = obj.get("kind")
    if kind == "reported":
        v = obj.get("valueUsd")
        if not isinstance(v, str):
            raise ValueError("reported cost must be a decimal string")
        return Reported(to_decimal(v))
    if kind == "unreported":
        return Unreported(str(obj.get("note", "")))
    if kind == "not_sent":
        return NotSent()
    raise ValueError("unknown cost kind %r" % (kind,))


# ---------------------------------------------------------------------------
# Request identity
# ---------------------------------------------------------------------------


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_url(url: str) -> str:
    """Lower-case scheme and host, drop default ports. Path, query kept verbatim."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        host = "%s:%d" % (host, port)
    if parts.username or parts.password:
        raise ValueError("credentials in URL are not allowed")
    return urlunsplit((scheme, host, parts.path, parts.query, ""))


def request_identity(
    request_id: str,
    role: str,
    provider: str,
    endpoint: str,
    body: dict,
    batch: str = BATCH_ID,
) -> str:
    """SHA-256 of the canonical identity object from the design."""
    config = {k: body.get(k) for k in CONFIG_KEYS}
    ident = {
        "batch": batch,
        "requestId": request_id,
        "role": role,
        "provider": provider,
        "endpoint": endpoint,
        "url": normalize_url(body["url"]),
        "config": config,
    }
    return hashlib.sha256(canonical_json(ident).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


def _header(batch_id: str, manifest_sha: str, cap_usd: Decimal) -> dict:
    return {
        "batch_id": batch_id,
        "manifest_sha256": manifest_sha,
        "cap_usd": str(cap_usd),
    }


def init_ledger(path: str, batch_id: str, manifest_sha: str, cap_usd=CAP_USD) -> None:
    """Create an empty ledger. Refuses if any file already exists at path."""
    cap = to_decimal(cap_usd)
    line = canonical_json(dict(_header(batch_id, manifest_sha, cap), created_at=_now()))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (line + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass
class _Entry:
    request_id: str
    quote: Decimal
    reserved_at: str
    sent: bool = False
    monid_run_id: Optional[str] = None
    cost: CostFact = Unreported("no settlement recorded")
    http_status: Optional[int] = None
    failure: Optional[str] = None
    settled: bool = False


class Ledger:
    def __init__(self, path, lock_fd, batch_id, manifest_sha, cap, entries):
        self._path = path
        self._lock_fd = lock_fd
        self.batch_id = batch_id
        self.manifest_sha = manifest_sha
        self.cap = cap
        self._entries: Dict[str, _Entry] = entries

    # -- opening --------------------------------------------------------

    @classmethod
    def open_locked(cls, path, lock_path, batch_id, manifest_sha) -> "Ledger":
        try:
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as e:
            raise LedgerUnavailable("cannot open lock file: %s" % e.strerror)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(lock_fd)
            raise LedgerUnavailable("ledger lock is held")
        try:
            cap, entries = cls._load(path, batch_id, manifest_sha)
        except LedgerUnavailable:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
            raise
        return cls(path, lock_fd, batch_id, manifest_sha, cap, entries)

    @staticmethod
    def _load(path, batch_id, manifest_sha):
        if not os.path.isfile(path):
            raise LedgerUnavailable("ledger file missing")
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = f.read()
        except (OSError, UnicodeDecodeError) as e:
            raise LedgerUnavailable("ledger unreadable: %s" % type(e).__name__)
        if not raw.endswith("\n"):
            raise LedgerUnavailable("ledger corrupt: truncated last line")
        lines = raw.split("\n")[:-1]
        if not lines:
            raise LedgerUnavailable("ledger corrupt: no header")
        try:
            parsed = [json.loads(l) for l in lines]
        except ValueError:
            raise LedgerUnavailable("ledger corrupt: invalid JSON")
        if not all(isinstance(p, dict) for p in parsed):
            raise LedgerUnavailable("ledger corrupt: non-object line")

        header = parsed[0]
        try:
            cap = to_decimal(header.get("cap_usd")) if isinstance(header.get("cap_usd"), str) else None
        except ValueError:
            cap = None
        if (
            header.get("batch_id") != batch_id
            or header.get("manifest_sha256") != manifest_sha
            or cap != CAP_USD
            or "event" in header
        ):
            raise LedgerUnavailable("ledger header mismatch")

        entries: Dict[str, _Entry] = {}
        for ev in parsed[1:]:
            kind = ev.get("event")
            if kind not in KNOWN_EVENTS:
                raise LedgerUnavailable("ledger corrupt: unknown event %r" % (kind,))
            ident = ev.get("identity")
            if not isinstance(ident, str) or not ident:
                raise LedgerUnavailable("ledger corrupt: event without identity")
            try:
                if kind == EVENT_RESERVED:
                    if ident in entries:
                        raise LedgerUnavailable("ledger corrupt: identity reserved twice")
                    q = ev.get("quoteUsd")
                    if not isinstance(q, str) or not isinstance(ev.get("requestId"), str):
                        raise ValueError("bad reservation")
                    entries[ident] = _Entry(ev["requestId"], to_decimal(q), str(ev.get("at", "")))
                    continue
                if ident not in entries:
                    raise LedgerUnavailable("ledger corrupt: event for unreserved identity")
                entry = entries[ident]
                if kind == EVENT_SENT:
                    entry.sent = True
                    entry.monid_run_id = ev.get("monidRunId")
                else:
                    Ledger._apply_settlement(
                        entry, cost_from_json(ev.get("cost")), ev.get("httpStatus"), ev.get("failure")
                    )
            except ValueError:
                raise LedgerUnavailable("ledger corrupt: malformed %s event" % kind)
        return cap, entries

    @staticmethod
    def _apply_settlement(entry: _Entry, cost: CostFact, http_status, failure):
        # A reported cost is a fact; a later metadata read that lacks one
        # must not erase it.
        if not (isinstance(entry.cost, Reported) and not isinstance(cost, Reported)):
            entry.cost = cost
        if http_status is not None:
            entry.http_status = http_status
        if failure is not None:
            entry.failure = failure
        entry.settled = True

    # -- lifecycle --------------------------------------------------------

    def close(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _append(self, event: dict) -> None:
        if self._lock_fd is None:
            raise LedgerError("ledger is closed")
        line = canonical_json(event) + "\n"
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- queries ----------------------------------------------------------

    def has(self, identity: str) -> bool:
        return identity in self._entries

    def entry(self, identity: str) -> Optional[_Entry]:
        return self._entries.get(identity)

    def entries(self) -> Dict[str, _Entry]:
        """Shallow copy of identity -> entry, for reconcile and report rebuilds."""
        return dict(self._entries)

    def committed_spend(self) -> Decimal:
        """Σ reported costs + Σ reserved quotes where no cost was reported."""
        total = Decimal("0")
        for e in self._entries.values():
            total += e.cost.value if isinstance(e.cost, Reported) else e.quote
        return total

    def allows(self, quote: Quote) -> bool:
        return self.committed_spend() + quote.amount_usd <= self.cap

    # -- writes -----------------------------------------------------------

    def reserve(self, identity: str, request_id: str, quote: Quote) -> None:
        """Write RESERVED with the quote and fsync, before any send."""
        if not isinstance(quote, Quote):
            raise LedgerError("reserve requires a Quote")
        if identity in self._entries:
            raise DuplicateIdentity(identity)
        if not self.allows(quote):
            raise CapExceeded("committed + quote would exceed cap")
        at = _now()
        self._append(
            {
                "event": EVENT_RESERVED,
                "identity": identity,
                "requestId": request_id,
                "quoteUsd": str(quote.amount_usd),
                "quoteReadAt": quote.read_at,
                "at": at,
            }
        )
        self._entries[identity] = _Entry(request_id, quote.amount_usd, at)

    def mark_sent(self, identity: str, monid_run_id: Optional[str]) -> None:
        entry = self._require(identity)
        self._append(
            {"event": EVENT_SENT, "identity": identity, "monidRunId": monid_run_id, "at": _now()}
        )
        entry.sent = True
        entry.monid_run_id = monid_run_id

    def settle(self, identity: str, cost: CostFact, http_status: Optional[int],
               failure: Optional[str]) -> None:
        """Record settlement facts on an existing reservation only."""
        if not isinstance(cost, (Reported, Unreported, NotSent)):
            raise LedgerError("cost must be a CostFact")
        entry = self._require(identity)
        self._append(
            {
                "event": EVENT_FAILED if failure is not None else EVENT_SETTLED,
                "identity": identity,
                "cost": cost.to_json(),
                "httpStatus": http_status,
                "failure": failure,
                "at": _now(),
            }
        )
        self._apply_settlement(entry, cost, http_status, failure)

    def _require(self, identity: str) -> _Entry:
        entry = self._entries.get(identity)
        if entry is None:
            raise LedgerError("identity not reserved; metadata reads cannot create entries")
        return entry
