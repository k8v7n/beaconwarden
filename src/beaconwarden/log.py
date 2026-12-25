"""Logs estructurados: un objeto JSON por línea, solo en el equipo local."""

import json
import logging
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from beaconwarden.errors import StorageError
from beaconwarden.i18n import _

_STANDARD_FIELDS = set(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = {k: v for k, v in vars(record).items() if k not in _STANDARD_FIELDS}
        if extra:
            entry["extra"] = extra
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False, default=str)


def setup(level: str, path: Path) -> None:
    """Dirige los logs de BeaconWarden a un archivo rotativo."""
    # Un fallo al rotar (dos ventanas abiertas) no debe escribir encima de la interfaz.
    logging.raiseExceptions = False
    try:
        handler = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    except OSError as error:
        raise StorageError(
            _("No se puede escribir el archivo de logs: {path}").format(path=path)
        ) from error
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("beaconwarden")
    for old in logger.handlers[:]:
        logger.removeHandler(old)
        old.close()
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
