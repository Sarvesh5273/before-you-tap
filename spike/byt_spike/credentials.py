"""Keychain retrieval of the Monid API key for BYT-SPIKE-00-B1.

``load_monid_key`` must be called only at live-run time. Nothing in this
module touches the Keychain at import time. The key is never expected in the
environment, and failures never include command output.
"""
import subprocess
from typing import Optional

from .sanitize import DEFAULT_SANITIZER, REDACTED, Sanitizer

KEYCHAIN_SERVICE = "burn-the-chat-monid-validation"
SECURITY_BIN = "/usr/bin/security"
KEYCHAIN_TIMEOUT_S = 15


class CredentialUnavailable(Exception):
    """The credential could not be read. The message never contains output."""


class Secret:
    """Opaque wrapper. ``repr``/``str`` are redacted; raw value only via
    ``reveal_for_auth_header`` (for MonidTransport's Authorization header)."""

    __slots__ = ("_Secret__value",)

    def __init__(self, value: str) -> None:
        object.__setattr__(self, "_Secret__value", value)

    def __setattr__(self, name, value):
        raise AttributeError("Secret is immutable")

    def __repr__(self) -> str:
        return REDACTED

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return REDACTED

    def __reduce__(self):
        raise TypeError("Secret cannot be pickled")

    def reveal_for_auth_header(self) -> str:
        """Return the raw value. Only MonidTransport should call this."""
        return self.__value


def keychain_argv() -> list:
    return [SECURITY_BIN, "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"]


def load_monid_key(sanitizer: Optional[Sanitizer] = None) -> Secret:
    """Read the key from the login Keychain and register it with the Sanitizer."""
    sanitizer = sanitizer or DEFAULT_SANITIZER
    try:
        proc = subprocess.run(
            keychain_argv(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=KEYCHAIN_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        # "from None" drops the exception chain, which can carry stdout.
        raise CredentialUnavailable("keychain lookup timed out") from None
    except OSError:
        raise CredentialUnavailable("keychain lookup could not be started") from None
    if proc.returncode != 0:
        raise CredentialUnavailable(
            "keychain lookup failed (exit status %d)" % proc.returncode)
    raw = proc.stdout
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CredentialUnavailable("keychain value is not valid UTF-8") from None
    value = (raw or "").rstrip("\r\n")
    if value.strip() == "":
        raise CredentialUnavailable("keychain value is empty")
    sanitizer.register_secret(value)
    return Secret(value)
