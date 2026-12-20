"""Local mock provider for tests. Makes no network calls.

``MockTransport`` returns scripted responses per ``(method, path)`` in FIFO
order and records every call, including calls that fail or are unscripted.
Mock results prove local behavior only; they are never evidence of live
rendering, a real Indian exit, or a successful phishing inspection.
"""

import copy
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Tuple, Union

from .transport import HttpResult

ScriptItem = Union[HttpResult, BaseException]


class UnscriptedCall(AssertionError):
    """Raised when a call arrives with no scripted response left for it."""


@dataclass(frozen=True)
class RecordedCall:
    method: str
    path: str
    body: Optional[dict]
    timeout_s: float
    at: str  # ISO 8601 UTC


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class MockTransport:
    """Scripted, call-logging implementation of the ``Transport`` protocol."""

    def __init__(self) -> None:
        self._script: Dict[Tuple[str, str], Deque[ScriptItem]] = {}
        self.calls: List[RecordedCall] = []

    def script(self, method: str, path: str, *items: ScriptItem) -> "MockTransport":
        """Queue responses (or exceptions to raise) for ``method path``."""
        key = (method.upper(), path)
        self._script.setdefault(key, deque()).extend(items)
        return self

    def pending(self) -> Dict[Tuple[str, str], int]:
        """Scripted items not yet consumed, by (method, path)."""
        return {k: len(v) for k, v in self._script.items() if v}

    def calls_to(self, method: str, path: str) -> List[RecordedCall]:
        return [c for c in self.calls if c.method == method.upper() and c.path == path]

    def post_json(self, path: str, body: dict, timeout_s: float) -> HttpResult:
        return self._handle("POST", path, copy.deepcopy(body), timeout_s)

    def get_json(self, path: str, timeout_s: float) -> HttpResult:
        return self._handle("GET", path, None, timeout_s)

    def _handle(self, method: str, path: str, body: Optional[dict], timeout_s: float) -> HttpResult:
        # Log first, so failed and unscripted calls are still counted.
        self.calls.append(RecordedCall(method, path, body, timeout_s, _utc_now()))
        queue = self._script.get((method, path))
        if not queue:
            raise UnscriptedCall("no scripted response for %s %s" % (method, path))
        item = queue.popleft()
        if isinstance(item, BaseException):
            raise item
        return item
