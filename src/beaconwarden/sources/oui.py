"""Fabricante de un punto de acceso según el prefijo de su BSSID, sin conexión."""

import gzip
from functools import cache
from pathlib import Path

from beaconwarden.i18n import _

_DATA = Path(__file__).parents[1] / "data" / "oui.tsv.gz"


def vendor(bssid: str) -> str:
    if int(bssid[:2], 16) & 0b10:
        return _("dirección local")  # Generada por el equipo: no identifica al fabricante.
    return _prefixes().get(bssid[:8].replace(":", "").upper(), _("desconocido"))


@cache
def _prefixes() -> dict[str, str]:
    lines = gzip.decompress(_DATA.read_bytes()).decode().splitlines()
    return dict(line.split("\t", 1) for line in lines)
