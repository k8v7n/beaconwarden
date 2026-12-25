"""Configuración del usuario y ubicación de los datos locales."""

import os
from pathlib import Path
from typing import Literal

from platformdirs import user_data_path
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from beaconwarden.errors import ConfigError, StorageError
from beaconwarden.i18n import _

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    animation: bool = True
    log_level: LogLevel = "INFO"
    plugins: dict[str, str] = {}  # Huella aprobada de cada plugin activo.
    reports_dir: str = ""  # Vacío: carpeta «reports» junto al resto de datos.

    @field_validator("reports_dir")
    @classmethod
    def _absolute(cls, value: str) -> str:
        value = value.strip().strip('"')
        if value and not Path(value).is_absolute():
            raise ValueError(_("la carpeta de informes debe ser una ruta completa"))
        return value


def data_dir() -> Path:
    """Devuelve la carpeta de datos y la crea si falta. BEACONWARDEN_HOME la sustituye."""
    override = os.environ.get("BEACONWARDEN_HOME")
    path = Path(override) if override else user_data_path("BeaconWarden", appauthor=False)
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise StorageError(
            _("No se puede crear la carpeta de datos: {path}").format(path=path),
            _("Comprueba los permisos o indica otra carpeta en BEACONWARDEN_HOME."),
        ) from error
    return path


def load(path: Path) -> Config:
    """Lee la configuración; la primera vez crea el archivo con los valores iniciales."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        config = Config()
        save(config, path)
        return config
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(
            _("No se puede leer la configuración: {path}").format(path=path)
        ) from error
    try:
        return Config.model_validate_json(raw)
    except ValidationError as error:
        details = "; ".join(
            f"{'.'.join(map(str, item['loc'])) or 'JSON'}: {item['msg']}"
            for item in error.errors(include_url=False)
        )
        raise ConfigError(
            _("La configuración no es válida ({details}).").format(details=details),
            _("Corrige {path} o bórralo para volver a los valores iniciales.").format(path=path),
        ) from error


def save(config: Config, path: Path) -> None:
    """Guarda en un temporal y lo reemplaza: un corte no deja el archivo a medias."""
    temporary = path.with_suffix(".tmp")
    try:
        temporary.write_text(config.model_dump_json(indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)
    except OSError as error:
        raise ConfigError(
            _("No se puede guardar la configuración: {path}").format(path=path)
        ) from error
