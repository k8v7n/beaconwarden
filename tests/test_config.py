from pathlib import Path

import pytest

from beaconwarden import config
from beaconwarden.errors import ConfigError, StorageError


def test_first_load_creates_file_and_changes_persist(home: Path) -> None:
    path = home / "config.json"
    assert config.load(path) == config.Config()
    assert path.exists()
    changed = config.Config(animation=False, log_level="DEBUG")
    config.save(changed, path)
    assert config.load(path) == changed
    assert not path.with_suffix(".tmp").exists()


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b'{"log_level": "RUIDOSO"}',
        b'{"animacion": true}',
        b'{"reports_dir": "x"}',
        b"\xff\xfe",
    ],
)
def test_invalid_file_is_reported_and_kept(home: Path, raw: bytes) -> None:
    path = home / "config.json"
    path.write_bytes(raw)
    with pytest.raises(ConfigError):
        config.load(path)
    assert path.read_bytes() == raw


def test_unusable_data_dir(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (home / "archivo").touch()
    monkeypatch.setenv("BEACONWARDEN_HOME", str(home / "archivo"))
    with pytest.raises(StorageError):
        config.data_dir()
