"""Fuentes de observaciones Wi-Fi."""

import sys

from beaconwarden.domain.adapters import Adapter
from beaconwarden.errors import SourceError
from beaconwarden.i18n import _


def list_adapters() -> list[Adapter]:
    """Adaptadores Wi-Fi del equipo. Solo consulta información; no inicia escaneos."""
    if sys.platform == "win32":
        from beaconwarden.sources import windows

        return windows.list_adapters()
    raise SourceError(
        _("La lectura de adaptadores solo está disponible en Windows por ahora."),
        _("El laboratorio funciona en cualquier sistema."),
    )
