"""Adaptadores Wi-Fi y diagnóstico de lo que permiten hacer."""

from dataclasses import dataclass
from typing import Literal

from beaconwarden.i18n import _

Band = Literal["2,4 GHz", "5 GHz", "6 GHz"]
State = Literal["connected", "disconnected", "busy", "not_ready"]
ScanAccess = Literal["ok", "denied", "error"]
Status = Literal["yes", "limited", "no"]

RADIO_HINT = _("Actívalo en Configuración > Red e Internet.")
LOCATION_HINT = _(
    "En Configuración > Privacidad y seguridad > Ubicación, activa la ubicación y el acceso de "
    "las aplicaciones de escritorio."
)


@dataclass(frozen=True)
class Adapter:
    """Datos que ofrece el sistema. None significa que no los ha facilitado."""

    name: str
    model: str
    state: State
    scan_access: ScanAccess
    manufacturer: str | None = None
    mac: str | None = None
    driver: str | None = None
    driver_date: str | None = None
    standards: tuple[str, ...] = ()
    bands: tuple[Band, ...] | None = None
    wpa3: bool | None = None
    pmf: bool | None = None
    radio_on: bool | None = None


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    reason: str


def diagnose(adapter: Adapter) -> tuple[Check, ...]:
    """Explica qué funciones de BeaconWarden admite el adaptador y por qué."""
    status, reason = _scan(adapter)
    return (
        Check(_("Detectar redes"), status, reason),
        Check(
            _("Leer cifrado, WPS y PMF"),
            status,
            _("Windows entrega las balizas completas, sin ser administrador.")
            if status == "yes"
            else _("Depende de poder detectar redes."),
        ),
        *(_band(adapter, band) for band in ("2,4 GHz", "5 GHz", "6 GHz")),
        Check(
            _("Medir interferencias físicas"),
            "no",
            _("Requiere un analizador de espectro. Se contarán las redes de cada canal."),
        ),
        Check(
            _("Capturar tráfico (modo monitor)"),
            "no",
            _("No es fiable en Windows y no se usa. Se analizarán archivos PCAP ya existentes."),
        ),
    )


def _scan(adapter: Adapter) -> tuple[Status, str]:
    if adapter.radio_on is False:
        return "no", _("El Wi-Fi está apagado.") + " " + RADIO_HINT
    if adapter.state == "not_ready":
        return "no", _("El adaptador no está listo. Comprueba que esté activado.")
    if adapter.scan_access == "denied":
        return "no", _("Windows deniega el acceso.") + " " + LOCATION_HINT
    if adapter.scan_access == "error":
        return "no", _("El controlador no devuelve la lista de redes.")
    return "yes", _("El adaptador y los permisos lo permiten.")


def _band(adapter: Adapter, band: Band) -> Check:
    name = _("Banda de {band}").format(band=band)
    if adapter.bands is None:
        return Check(name, "limited", _("El sistema no indica las bandas del adaptador."))
    if band in adapter.bands:
        return Check(name, "yes", _("Admitida por el adaptador."))
    if band == "6 GHz":
        return Check(
            name,
            "no",
            _("Requiere un adaptador Wi-Fi 6E o Wi-Fi 7. Puedes practicar en el laboratorio."),
        )
    return Check(name, "no", _("El adaptador no la admite."))
