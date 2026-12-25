import json
import logging
from pathlib import Path

import pytest

from beaconwarden import log
from beaconwarden.errors import StorageError


def test_writes_one_json_object_per_line(home: Path) -> None:
    path = home / "app.log"
    log.setup("INFO", path)
    logger = logging.getLogger("beaconwarden.prueba")
    logger.debug("oculto")
    logger.info("línea\nfalsa", extra={"redes": 3})
    try:
        raise ValueError("fallo")
    except ValueError:
        logger.exception("error")

    first, second = map(json.loads, path.read_text(encoding="utf-8").splitlines())
    assert first["message"] == "línea\nfalsa"
    assert first["extra"] == {"redes": 3}
    assert "ValueError: fallo" in second["exception"]


def test_setup_twice_does_not_duplicate(home: Path) -> None:
    path = home / "app.log"
    log.setup("INFO", path)
    log.setup("INFO", path)
    logging.getLogger("beaconwarden").info("una vez")
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1


def test_unwritable_log(home: Path) -> None:
    with pytest.raises(StorageError):
        log.setup("INFO", home)
