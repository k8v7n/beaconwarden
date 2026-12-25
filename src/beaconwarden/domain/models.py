"""Modelos compartidos por todos los módulos."""

from dataclasses import dataclass
from typing import Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
Certainty = Literal["confirmed", "weak", "suspicious", "insufficient"]


@dataclass(frozen=True)
class Observation:
    """Un punto de acceso visto en un momento, tal como lo anuncia por radio."""

    bssid: str
    ssid: bytes
    frequency_mhz: int
    rssi_dbm: int
    capabilities: int
    ies: bytes


def ssid_text(ssid: bytes) -> str:
    """SSID legible. Lo controla un tercero: los caracteres no imprimibles se escapan."""
    text = ssid.decode("utf-8", errors="backslashreplace")
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
