"""Socket guard for tests: any real network attempt raises ``NetworkBlocked``.

Usage in a test module::

    from spike.tests import net_guard

    def setUpModule():
        net_guard.install()

    def tearDownModule():
        net_guard.uninstall()

Every blocked attempt is appended to ``net_guard.attempts`` so tests and
smoke checks can show a log of zero network calls.
"""

import socket
from typing import List

_ORIGINALS = {}
attempts: List[str] = []


class NetworkBlocked(RuntimeError):
    """Raised when code under test tries to open a network connection."""


def _blocked(name: str):
    def _raise(*args, **kwargs):
        attempts.append("%s args=%r" % (name, args[:2]))
        raise NetworkBlocked("network access is blocked in tests (%s)" % name)

    return _raise


class _BlockedSocket:
    """Stand-in for ``socket.socket``; constructing it raises."""

    def __new__(cls, *args, **kwargs):
        attempts.append("socket.socket args=%r" % (args[:2],))
        raise NetworkBlocked("network access is blocked in tests (socket.socket)")


_REPLACEMENTS = {
    "socket": _BlockedSocket,
    "create_connection": _blocked("socket.create_connection"),
    "getaddrinfo": _blocked("socket.getaddrinfo"),
}


def is_installed() -> bool:
    return bool(_ORIGINALS)


def install() -> None:
    """Replace socket entry points with raising stand-ins. Idempotent."""
    if is_installed():
        return
    for name, replacement in _REPLACEMENTS.items():
        _ORIGINALS[name] = getattr(socket, name)
        setattr(socket, name, replacement)


def uninstall() -> None:
    """Restore the original socket entry points."""
    for name, original in _ORIGINALS.items():
        setattr(socket, name, original)
    _ORIGINALS.clear()


def reset_attempts() -> None:
    del attempts[:]
