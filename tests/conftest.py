import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from beaconwarden.storage.repository import Repository


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Ninguna prueba toca los datos reales del usuario ni deja abiertos sus logs."""
    monkeypatch.setenv("BEACONWARDEN_HOME", str(tmp_path))
    yield tmp_path
    logger = logging.getLogger("beaconwarden")
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()


@pytest.fixture
def repository(home: Path) -> Iterator[Repository]:
    repo = Repository(home / "test.db")
    yield repo
    repo.close()
