"""Registro y ejecución de plugins. Ver docs/PLUGINS.md."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from threading import Timer
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator

from beaconwarden.domain.models import printable
from beaconwarden.domain.networks import Network
from beaconwarden.errors import PluginError
from beaconwarden.i18n import _

API = 1
TIMEOUT = 15.0
MAX_FILES, MAX_BYTES, MAX_OUTPUT = 100, 5_000_000, 1_000_000
EXAMPLES = Path(__file__).parent / "examples"
_HOST = Path(__file__).parent / "host.py"

Permission = Literal["networks", "identifiers"]
PERMISSIONS: dict[Permission, str] = {
    "networks": _("Datos técnicos de las redes visibles, sin nombres ni BSSID"),
    "identifiers": _("Nombres y BSSID de esas redes"),
}
State = Literal["activo", "inactivo", "modificado", "no válido"]
Level = Literal["info", "low", "medium", "high"]


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")
    name: str = Field(min_length=1, max_length=60)
    version: str = Field(min_length=1, max_length=20)
    author: str = Field(min_length=1, max_length=60)
    description: str = Field(max_length=300)
    api: int
    permissions: tuple[Permission, ...] = ()
    requires: tuple[str, ...] = ()  # Paquetes de Python que deben estar instalados.

    @field_validator("name", "version", "author", "description")
    @classmethod
    def _printable(cls, value: str) -> str:
        return printable(value)


class PluginResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str = Field(max_length=200)
    text: str = Field(default="", max_length=2000)
    level: Level = "info"

    @field_validator("title", "text")
    @classmethod
    def _printable(cls, value: str) -> str:
        return "\n".join(map(printable, value.split("\n")))


_RESULTS = TypeAdapter(list[PluginResult])


@dataclass(frozen=True)
class Plugin:
    folder: Path
    manifest: Manifest | None
    fingerprint: str
    problem: str = ""

    def state(self, approved: Mapping[str, str]) -> State:
        """`approved`: huella aprobada de cada plugin. Si el contenido cambia, deja de valer."""
        if self.problem or not self.manifest:
            return "no válido"
        known = approved.get(self.manifest.id)
        if known is None:
            return "inactivo"
        return "activo" if known == self.fingerprint else "modificado"


def discover(root: Path) -> list[Plugin]:
    try:
        folders = sorted(p for p in root.iterdir() if p.is_dir())
    except FileNotFoundError:
        return []
    except OSError as error:
        raise PluginError(_("No se puede leer la carpeta de plugins.")) from error
    return [_inspect(folder)[0] for folder in folders]


def add_examples(root: Path) -> int:
    """Copia los ejemplos que falten. No sustituye ninguna carpeta ni los activa."""
    added = 0
    try:
        for source in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
            if not (root / source.name).exists():
                ignore = shutil.ignore_patterns("__pycache__")
                shutil.copytree(source, root / source.name, ignore=ignore)
                added += 1
    except OSError as error:
        raise PluginError(_("No se pueden copiar los ejemplos.")) from error
    return added


def request(manifest: Manifest, networks: list[Network]) -> dict[str, Any]:
    """Solo incluye lo que permite el manifiesto."""
    data: dict[str, Any] = {"api": API}
    if "networks" in manifest.permissions:
        data["networks"] = [
            {
                "id": f"red-{number}",
                "hidden": n.hidden,
                "vendor": n.vendor,
                "band": n.band,
                "channel": n.channel,
                "width": n.width,
                "signal": n.rssi,
                "security": n.security,
                "pmf": n.pmf,
                "wps": n.wps,
                "wifi": n.wifi,
            }
            | ({"name": n.name, "bssid": n.bssid} if "identifiers" in manifest.permissions else {})
            for number, n in enumerate(networks, start=1)
        ]
    return data


def run(
    folder: Path, approved: str, networks: list[Network], timeout: float = TIMEOUT
) -> list[PluginResult]:
    """Ejecuta una copia de los archivos comprobados: cambiarlos entretanto no tiene efecto."""
    plugin, files = _inspect(folder)
    if plugin.problem or not plugin.manifest:
        raise PluginError(plugin.problem)
    if plugin.fingerprint != approved:
        raise PluginError(
            _("El plugin ha cambiado desde que lo aprobaste."), _("Revísalo y actívalo de nuevo.")
        )
    data = json.dumps(request(plugin.manifest, networks)).encode()
    try:
        with tempfile.TemporaryDirectory(
            prefix="beaconwarden-", ignore_cleanup_errors=True
        ) as name:
            for relative, content in files.items():
                path = Path(name, relative)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            answer = _execute(name, data, timeout)
    except OSError as error:
        raise PluginError(_("No se pudo ejecutar el plugin.")) from error
    return _parse(answer)


def _execute(folder: str, data: bytes, timeout: float) -> bytes:
    # Sin las variables de entorno del usuario, que pueden contener claves.
    environment = {k: v for k, v in os.environ.items() if k.upper() == "SYSTEMROOT"}
    process = subprocess.Popen(  # noqa: S603 - sin shell y con argumentos fijos.
        [sys.executable, "-I", "-B", "-X", "utf8", str(_HOST), folder],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=folder,
        env=environment,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    expired = False

    def stop() -> None:
        nonlocal expired
        expired = True
        process.kill()

    timer = Timer(timeout, stop)
    timer.start()
    try:
        with process:
            assert process.stdin and process.stdout  # noqa: S101 - para Mypy.
            try:
                process.stdin.write(data)  # El anfitrión lo lee entero antes de responder.
                process.stdin.close()
            except OSError:
                pass  # Terminó antes de leer: se trata abajo como respuesta vacía.
            answer = process.stdout.read(MAX_OUTPUT + 1)
            process.kill()
    finally:
        timer.cancel()
    if expired:
        raise PluginError(_("El plugin tardó más de {n:g} s y se detuvo.").format(n=timeout))
    if len(answer) > MAX_OUTPUT:
        raise PluginError(_("El plugin devolvió demasiados datos."))
    return answer


def _parse(answer: bytes) -> list[PluginResult]:
    try:
        data = json.loads(answer)
        if "error" in data:
            lines = str(data["error"]).strip().splitlines() or [""]
            raise PluginError(
                _("El plugin falló: {e}").format(e=printable(lines[-1])[:300]),
                "\n".join(map(printable, lines)),
            )
        return _RESULTS.validate_python(data["results"])[:200]
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        # ValidationError y JSONDecodeError son ValueError.
        raise PluginError(
            _("El plugin no devolvió una respuesta válida."), _("Consulta docs/PLUGINS.md.")
        ) from error


def _inspect(folder: Path) -> tuple[Plugin, dict[str, bytes]]:
    try:
        files = _files(folder)
    except (OSError, PluginError) as error:
        text = str(error) if isinstance(error, PluginError) else _("No se puede leer.")
        return Plugin(folder, None, "", text), {}
    digest = hashlib.sha256()
    for name, content in files.items():
        encoded = name.encode("utf-8", errors="surrogatepass")
        digest.update(b"%d:%d:" % (len(encoded), len(content)) + encoded + content)
    fingerprint = digest.hexdigest()
    try:
        manifest = Manifest.model_validate_json(files.get("plugin.json", b""))
    except ValidationError as error:
        first = error.errors(include_url=False)[0]
        where = ".".join(map(str, first["loc"])) or "JSON"
        text = _("plugin.json falta o no es válido ({where}).").format(where=printable(where))
        return Plugin(folder, None, fingerprint, text), files
    return Plugin(folder, manifest, fingerprint, _problem(folder, manifest, files)), files


def _problem(folder: Path, manifest: Manifest, files: Mapping[str, bytes]) -> str:
    if manifest.id != folder.name:
        return _("La carpeta debe llamarse igual que el id: {id}.").format(id=manifest.id)
    if manifest.api != API:
        return _("Usa la versión {a} de la interfaz; esta es la {b}.").format(a=manifest.api, b=API)
    if "main.py" not in files:
        return _("Falta main.py.")
    if "identifiers" in manifest.permissions and "networks" not in manifest.permissions:
        return _("El permiso «identifiers» necesita también «networks».")
    missing = [name for name in manifest.requires if not _installed(name)]
    if missing:
        return _("Faltan paquetes: {list}.").format(list=printable(", ".join(missing))[:200])
    return ""


def _installed(name: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        return False
    try:
        distribution(name)
    except PackageNotFoundError:
        return False
    return True


def _files(folder: Path) -> dict[str, bytes]:
    """Contenido por ruta relativa. Rechaza los enlaces que salen de la carpeta."""
    root, total = folder.resolve(), 0
    found: dict[str, bytes] = {}
    for path in folder.rglob("*"):
        if not path.resolve().is_relative_to(root):
            raise PluginError(_("Contiene enlaces a otras carpetas."))
        if path.is_dir():
            continue
        if not path.is_file():  # En Linux, leer una tubería esperaría para siempre.
            raise PluginError(_("Contiene un archivo especial."))
        total += path.stat().st_size
        if len(found) >= MAX_FILES or total > MAX_BYTES:
            raise PluginError(_("Supera 100 archivos o 5 MB."))
        found[path.relative_to(folder).as_posix()] = path.read_bytes()
    return dict(sorted(found.items()))
