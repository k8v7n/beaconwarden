import csv
import json
import subprocess
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from beaconwarden import __version__, pdf, report
from beaconwarden.domain.audit import Audit, evaluate
from beaconwarden.domain.networks import Scan, parse
from beaconwarden.errors import StorageError
from beaconwarden.sources.scenarios import SCENARIOS

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def make(scenario: int, masked: bool = True, chosen: int | None = None, name: str = "A") -> Any:
    seen = tuple(ap.observe() for ap in SCENARIOS[scenario].rounds[-1])
    networks = [parse(o, "Fabricante") for o in seen]
    selected = networks[:chosen]
    audit = Audit(
        name,
        "Red propia",
        Scan("lab", "ficticio", True, NOW, seen),
        frozenset(n.bssid for n in selected),
    )
    return report.build(audit, evaluate(selected, networks), masked, NOW)


@pytest.mark.parametrize("scenario", range(len(SCENARIOS)))
def test_masked_report_leaks_no_identifier(home: Path, scenario: int) -> None:
    for path in report.write(make(scenario), home / "r"):
        text = path.read_text(encoding="utf-8")
        assert "LAB" not in text
        for ap in SCENARIOS[scenario].rounds[-1]:
            assert ap.bssid not in text and ap.bssid[9:] not in text


def test_masking_keeps_the_relation_between_networks() -> None:
    data = make(4, chosen=2)
    assert {n["name"] for n in data["networks"]} == {"Red 1"}
    (twin,) = [n for n in data["networks"] if not n["in_scope"]]
    assert twin["score"] is None and "(AP " in twin["findings"][0]["evidence"]
    assert data["summary"]["networks"] == 2


def test_report_has_everything_that_was_asked_for(home: Path) -> None:
    data = make(1, masked=False)
    html, raw, _csv = report.write(data, home / "r")
    assert json.loads(raw.read_text(encoding="utf-8")) == data
    assert data["tool"] == {
        "name": "BeaconWarden",
        "version": __version__,
        "author": "Kevin Alfredo",
    }
    assert data["summary"]["by_severity"] == {
        "critical": 1,
        "high": 2,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert data["summary"]["lowest_score"] == 25
    assert [r["severity"] for r in data["recommendations"]] == ["critical", "high", "high"]
    text = html.read_text(encoding="utf-8")
    for expected in (
        "Kevin Alfredo", "Red propia", "ficticio", data["system"], "LAB-Almacen",
        "02:00:00:02:00:01", "Crítico", "vulnerabilidad confirmada", "SIMULADO",
        "Limitaciones técnicas", "Fluhrer", *data["limitations"],
    ):  # fmt: skip
        assert expected in text


def test_hostile_names_cannot_become_html(home: Path) -> None:
    class Tags(HTMLParser):
        found: set[str] = set()
        attributes: set[str] = set()

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.found.add(tag)
            self.attributes |= {name for name, _value in attrs}

    data = make(6, masked=False, name='"><img src=x onerror=alert(1)>')
    html, _raw, _csv = report.write(data, home / "r")
    text = html.read_text(encoding="utf-8")
    Tags().feed(text)
    assert not Tags.found & {"script", "img", "iframe", "link", "a"}
    assert not {name for name in Tags.attributes if name.startswith("on") or name == "src"}
    assert "LAB-&lt;script&gt;" in text and "default-src 'none'" in text


def test_reports_are_never_overwritten(home: Path) -> None:
    first = report.write(make(0), home / "r")
    second = report.write(make(0), home / "r")
    assert len({*first, *second}) == 6 and second[0].stem == second[1].stem


def test_unwritable_folder(home: Path) -> None:
    (home / "archivo").touch()
    with pytest.raises(StorageError):
        report.write(make(0), home / "archivo")


def test_masking_also_covers_networks_that_were_not_chosen() -> None:
    seen = tuple(ap.observe() for ap in SCENARIOS[4].rounds[-1])
    networks = [parse(o) for o in seen]
    weak = [n for n in networks if n.security == "Abierta"]
    audit = Audit(
        "A", "Red propia", Scan("lab", "f", True, NOW, seen), frozenset(n.bssid for n in weak)
    )
    data = json.dumps(report.build(audit, evaluate(weak, networks), True, NOW), ensure_ascii=False)
    assert "same-name-weaker" in data and "02:00:00:••:••:••" in data
    assert not [n.bssid for n in networks if n.bssid in data]


def rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file, delimiter=";"))


def test_csv_has_one_row_per_finding_and_the_context(home: Path) -> None:
    data = make(1, masked=False)
    found = rows(report.write(data, home / "r")[2])
    assert len(found) == sum(max(1, len(n["findings"])) for n in data["networks"])
    first = found[0]
    assert (first["Hallazgo"], first["Gravedad"]) == ("Cifrado WEP", "Crítico")
    assert (first["Autor"], first["Alcance"]) == ("Kevin Alfredo", "Red propia")
    assert first["Origen"] == "SIMULADO" and first["Limitaciones"] and first["Recomendación"]
    clean = rows(report.write(make(0), home / "r")[2])
    assert "ninguno" in {row["Hallazgo"] for row in clean}
    assert None not in first and None not in first.values()


def test_csv_neutralizes_formulas(home: Path) -> None:
    found = rows(report.write(make(6, masked=False, name="=1+1"), home / "r")[2])
    assert {row["Auditoría"] for row in found} == {"'=1+1"}
    assert "'=LAB+1" in {row["Red"] for row in found}
    empty = report.build(
        Audit("A", "B", Scan("lab", "f", True, NOW, ()), frozenset()), (), True, NOW
    )
    assert rows(report.write(empty, home / "r")[2]) == []


@pytest.mark.skipif(pdf._edge() is None, reason="necesita Microsoft Edge")
def test_pdf_is_created_next_to_the_html_and_never_replaced(home: Path) -> None:
    html = report.write(make(6), home / "carpeta á #1")[0]
    created = pdf.create(html)
    assert created == html.with_suffix(".pdf") and created.read_bytes().startswith(b"%PDF-")
    with pytest.raises(StorageError):
        pdf.create(html)


def test_pdf_failures_keep_the_other_formats(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    html = report.write(make(0), home / "r")[0]
    html.with_suffix(".pdf").touch()
    # Un PDF suelto también cuenta: el siguiente informe usa otro nombre.
    html.with_suffix(".html").rename(home / "otro.html")
    html = report.write(make(0), home / "r")[0]
    assert not html.with_suffix(".pdf").exists()

    def incomplete(_edge: Path, _html: Path, draft: Path, _profile: Path) -> None:
        draft.write_bytes(b"%PDF-1.4 cortado")

    def slow(*_arguments: Path) -> None:
        raise subprocess.TimeoutExpired("msedge", 1)

    monkeypatch.setattr(pdf, "_edge", lambda: Path("msedge.exe"))
    for failure in (incomplete, slow):
        monkeypatch.setattr(pdf, "_print", failure)
        with pytest.raises(StorageError) as error:
            pdf.create(html)
        assert "imprímelo" in error.value.hint
    monkeypatch.setattr(pdf, "_edge", lambda: None)
    with pytest.raises(StorageError, match="Edge"):
        pdf.create(html)
    assert html.exists() and not html.with_suffix(".pdf").exists()
