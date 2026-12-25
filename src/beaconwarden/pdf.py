"""Convierte un informe HTML en PDF con Microsoft Edge, incluido en Windows."""

import logging
import subprocess
import sys
import tempfile
from pathlib import Path

from beaconwarden.errors import StorageError
from beaconwarden.i18n import _

TIMEOUT = 60


def create(html: Path) -> Path:
    """Crea el PDF junto al HTML, con el mismo nombre. No sustituye uno existente."""
    edge = _edge()
    if edge is None:
        raise StorageError(
            _("No se ha encontrado Microsoft Edge, necesario para crear el PDF."),
            _("Abre el HTML en tu navegador e imprímelo como PDF."),
        )
    target = html.with_suffix(".pdf")
    try:
        with tempfile.TemporaryDirectory(
            prefix="beaconwarden-", ignore_cleanup_errors=True
        ) as name:
            draft = Path(name, "informe.pdf")
            _print(edge, html, draft, Path(name, "perfil"))
            data = draft.read_bytes()
            if not data.startswith(b"%PDF-") or b"%%EOF" not in data[-1024:]:
                raise OSError("PDF incompleto")
            with target.open("xb") as file:
                file.write(data)
    except (OSError, subprocess.SubprocessError) as error:
        logging.getLogger(__name__).exception("No se pudo crear el PDF")
        raise StorageError(
            _("No se pudo crear el PDF."), _("Abre el HTML en tu navegador e imprímelo como PDF.")
        ) from error
    return target


def _print(edge: Path, html: Path, draft: Path, profile: Path) -> None:
    subprocess.run(  # noqa: S603 - sin shell; Edge se localiza en el registro del sistema.
        [
            edge,
            "--headless",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--disable-component-update",
            "--no-first-run",
            # El informe no usa la red, y así Edge tampoco puede consultar servicios propios.
            "--host-resolver-rules=MAP * ~NOTFOUND",
            f"--user-data-dir={profile}",
            "--no-pdf-header-footer",  # Mostrarían la ruta del archivo.
            f"--print-to-pdf={draft}",
            html.resolve().as_uri(),
        ],
        check=True,
        timeout=TIMEOUT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _edge() -> Path | None:
    if sys.platform != "win32":
        return None
    import winreg

    key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"
    try:
        path = Path(winreg.QueryValue(winreg.HKEY_LOCAL_MACHINE, key))
    except OSError:
        return None
    return path if path.is_file() else None
