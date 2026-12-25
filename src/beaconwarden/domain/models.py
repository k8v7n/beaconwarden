"""Modelos compartidos por todos los módulos."""

from dataclasses import dataclass
from typing import Literal

from beaconwarden.i18n import _

Severity = Literal["info", "low", "medium", "high", "critical"]
Certainty = Literal["confirmed", "weak", "suspicious", "insufficient"]

SEVERITY: dict[Severity, str] = {
    "info": _("Informativo"),
    "low": _("Bajo"),
    "medium": _("Medio"),
    "high": _("Alto"),
    "critical": _("Crítico"),
}
CERTAINTY: dict[Certainty, str] = {
    "confirmed": _("vulnerabilidad confirmada"),
    "weak": _("configuración débil"),
    "suspicious": _("indicador sospechoso"),
    "insufficient": _("información insuficiente"),
}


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
    return printable(ssid.decode("utf-8", errors="backslashreplace"))


def printable(text: str) -> str:
    """Escapa los caracteres de control de un texto ajeno."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
