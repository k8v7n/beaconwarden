"""Fuentes de observaciones Wi-Fi."""

import sys

from beaconwarden.domain.adapters import Adapter
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import SourceError
from beaconwarden.i18n import _


def scan(active: bool) -> Scan:
    """Redes cercanas. Sin `active` solo se lee la lista que el sistema ya tiene."""
    if sys.platform == "win32":
        from beaconwarden.sources import windows

        return windows.scan(active)
    raise _unsupported()


def list_adapters() -> list[Adapter]:
    """Adaptadores Wi-Fi del equipo. Solo consulta información; no inicia escaneos."""
    if sys.platform == "win32":
        from beaconwarden.sources import windows

        return windows.list_adapters()
    raise _unsupported()


def _unsupported() -> SourceError:
    return SourceError(
        _("El acceso al Wi-Fi solo está disponible en Windows por ahora."),
        _("El laboratorio funciona en cualquier sistema."),
    )
