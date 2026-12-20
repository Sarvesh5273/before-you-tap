"""Provider boundary and the network-free controlled demonstration provider."""

import base64
import binascii
import hashlib
import struct
import zlib
from abc import ABC, abstractmethod

from .core import LocationEvidence, ProviderObservation, utc_now


class InspectionProvider(ABC):
    """A future live adapter must be separately authorized, egress-safe, and time-bounded.

    No Monid adapter is implemented here. Implementations must not turn provider HTML,
    screenshots, or location payloads into claims beyond the evidence actually returned.
    """

    is_controlled_demo = False

    @abstractmethod
    def inspect(self, redacted_url: str) -> ProviderObservation:
        """Inspect an already validated and redacted URL without retrying implicitly."""


_CAPTURED_HTML = """<!doctype html>
<html><body><main><h1>Account verification</h1>
<form action="https://collector.example.invalid/submit?session=fixture-secret">
<label for="password">Password</label><input id="password" type="password" name="password">
<label for="otp">One-time verification code</label><input id="otp" name="otp" autocomplete="one-time-code">
<label for="card">Card number</label><input id="card" name="cardNumber" autocomplete="cc-number">
</form></main></body></html>"""

_PARTIAL_HTML = """<!doctype html>
<html><body><form action="/verify?token=fixture-secret">
<label>Password <input type="password" name="password"></label>
<label>OTP <input name="otp" inputmode="numeric"></label>
</form></body></html>"""


def _png(width=640, height=360):
    """Create a deterministic synthetic preview, not a captured remote screenshot."""
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            if 24 <= y < 64:
                color = (30, 41, 59)
            elif 48 <= x < width - 48 and 104 <= y < 144:
                color = (71, 85, 105)
            elif 48 <= x < width - 48 and 168 <= y < 208:
                color = (100, 116, 139)
            elif 48 <= x < 208 and 240 <= y < 280:
                color = (15, 118, 110)
            else:
                color = (241, 245, 249)
            row.extend(color)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", binascii.crc32(kind + data) & 0xFFFFFFFF)

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


_SCREENSHOT_DATA_URL = _png()


def _scenario(redacted_url: str) -> str:
    lowered = redacted_url.lower()
    if "unavailable" in lowered:
        return "unavailable"
    if "partial" in lowered:
        return "partial"
    if "captured" in lowered or "complete" in lowered:
        return "captured"
    digest = hashlib.sha256(redacted_url.encode("utf-8")).digest()
    return ("captured", "partial", "unavailable")[digest[0] % 3]


class ControlledDemoProvider(InspectionProvider):
    """Stable local fixtures. This class never opens sockets or resolves hostnames."""

    is_controlled_demo = True

    def inspect(self, redacted_url: str) -> ProviderObservation:
        scenario = _scenario(redacted_url)
        observed_at = utc_now()
        if scenario == "unavailable":
            return ProviderObservation(
                html=None,
                observed_at=observed_at,
                unavailable_reason="controlled_demo_capture_unavailable",
                notes=("The selected controlled-demo fixture represents an unavailable capture.",),
            )
        if scenario == "partial":
            return ProviderObservation(
                html=_PARTIAL_HTML,
                observed_at=observed_at,
                screenshot_data_url=_SCREENSHOT_DATA_URL,
                location=LocationEvidence(
                    level="unconfirmed",
                    adequate=False,
                    label="Controlled demo location is unconfirmed",
                    normalized_country=None,
                ),
                missing_components=("location",),
                notes=("The controlled-demo fixture retains DOM findings while location evidence is missing.",),
            )
        return ProviderObservation(
            html=_CAPTURED_HTML,
            observed_at=observed_at,
            screenshot_data_url=_SCREENSHOT_DATA_URL,
            location=LocationEvidence(
                level="sampled",
                adequate=True,
                label="Controlled demo sampled exit—not same-session confirmation",
                normalized_country="IN",
            ),
            notes=("The controlled-demo fixture includes synthetic DOM, screenshot, and sampled-location evidence.",),
        )
