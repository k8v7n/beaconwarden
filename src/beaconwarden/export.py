"""Exportación del inventario de redes."""

import csv
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from beaconwarden.domain.networks import Network
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _


def networks_csv(networks: Iterable[Network], folder: Path, simulated: bool) -> Path:
    """CSV con punto y coma y BOM: Excel en español lo abre directamente en columnas."""
    prefix = "simulado" if simulated else "redes"
    path = folder / f"{prefix}-{datetime.now():%Y%m%d-%H%M%S-%f}.csv"
    header = (
        "SSID", "BSSID", _("Fabricante"), _("Banda"), _("Canal"), "MHz", "dBm",
        _("Seguridad"), "PMF", "WPS", "Wi-Fi", _("Origen"),
    )  # fmt: skip
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8-sig", newline="") as file:
            writer = csv.writer(file, delimiter=";")
            writer.writerow(header)
            for n in networks:
                writer.writerow(
                    (
                        _safe(n.name), n.bssid, _safe(n.vendor), n.band, n.channel,
                        n.observation.frequency_mhz, n.rssi, n.security, n.pmf or "?",
                        "?" if n.wps is None else _("sí") if n.wps else _("no"), n.wifi or "",
                        _("SIMULADO") if simulated else _("real"),
                    )
                )  # fmt: skip
    except OSError as error:
        raise StorageError(_("No se puede exportar a {path}").format(path=path)) from error
    return path


def _safe(text: str) -> str:
    """Un SSID como «=1+1» no debe ejecutarse como fórmula al abrir el archivo."""
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text
