import csv
from pathlib import Path

import pytest

from beaconwarden.domain.networks import parse
from beaconwarden.errors import StorageError
from beaconwarden.export import networks_csv
from beaconwarden.sources.scenarios import SCENARIOS

HOSTILE = [parse(ap.observe(), "Fabricante; SA") for ap in SCENARIOS[6].rounds[0]]


def test_csv_neutralizes_formulas_and_keeps_columns(home: Path) -> None:
    path = networks_csv(HOSTILE, home / "exports", simulated=True)
    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file, delimiter=";"))
    assert len(rows) == 4 and rows[0]["Fabricante"] == "Fabricante; SA"
    assert rows[2]["SSID"] == "'=LAB+1"
    assert rows[1]["SSID"] == r"LAB-[red]\x1b[31m\xff"
    assert (rows[3]["Seguridad"], rows[3]["WPS"]) == ("Desconocida", "?")
    assert {row["Origen"] for row in rows} == {"SIMULADO"}


def test_unwritable_folder(home: Path) -> None:
    (home / "archivo").touch()
    with pytest.raises(StorageError):
        networks_csv(HOSTILE, home / "archivo", simulated=True)
