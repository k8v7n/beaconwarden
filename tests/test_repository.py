import sqlite3
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from beaconwarden.domain.audit import Audit, evaluate
from beaconwarden.domain.models import Observation
from beaconwarden.domain.networks import Scan, parse
from beaconwarden.errors import StorageError
from beaconwarden.sources.scenarios import SCENARIOS
from beaconwarden.storage import repository as module
from beaconwarden.storage.repository import MIGRATIONS, Repository, Summary

SCANS = """
INSERT INTO audits VALUES (1, 'Casa', 'Red propia', '2026-01-01', '2026-01-01');
INSERT INTO scans VALUES (1, 1, 'lab', 'ficticio', 1, '2026-01-01T10:00:00+00:00');
INSERT INTO scans VALUES (2, 1, 'lab', 'ficticio', 1, '2026-01-02T10:00:00+00:00');
INSERT INTO observations VALUES (1, 1, 'aa', x'00', 2412, -40, 0, x'');
INSERT INTO observations VALUES (2, 2, 'aa', x'00', 2412, -40, 0, x'');
INSERT INTO observations VALUES (3, 2, 'aa', x'00', 2412, -41, 0, x'');
INSERT INTO observations VALUES (4, 2, 'bb', x'ff', 5180, -60, 0, x'');
INSERT INTO findings VALUES (1, 1, 'aa', 'wep', 'critical', 'confirmed', 'e', 'r');
INSERT INTO findings VALUES (2, 2, 'aa', 'wps', 'medium', 'weak', 'e', 'r');
INSERT INTO findings VALUES (3, 2, 'bb', 'ie', 'info', 'insufficient', 'e', 'r');
"""


def test_empty_summary(repository: Repository) -> None:
    assert repository.summary() == Summary()


def test_summary_only_covers_latest_scan(repository: Repository) -> None:
    repository._db.executescript(SCANS)
    summary = repository.summary()
    assert summary.last_scan is not None and summary.last_scan.day == 2
    assert summary.simulated
    assert summary.networks == 2
    assert summary.alerts == {"medium": 1}


def test_deleting_audit_removes_its_data(repository: Repository) -> None:
    repository._db.executescript(SCANS)
    repository._db.execute("DELETE FROM audits")
    for table in ("scans", "observations", "findings"):
        assert repository._db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)  # noqa: S608


def test_reopening_keeps_data(home: Path) -> None:
    first = Repository(home / "a.db")
    first._db.executescript(SCANS)
    first.close()
    second = Repository(home / "a.db")
    assert second.summary().networks == 2
    second.close()


def test_failed_migration_changes_nothing(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = home / "a.db"
    Repository(path).close()
    bad = home / "999_mala.sql"
    bad.write_text("CREATE TABLE nueva (id INTEGER); INSERT INTO inexistente VALUES (1);")
    monkeypatch.setattr(module, "MIGRATIONS", [*MIGRATIONS, bad])
    with pytest.raises(StorageError):
        Repository(path)
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone() == (len(MIGRATIONS),)
    assert db.execute("SELECT count(*) FROM sqlite_master WHERE name = 'nueva'").fetchone() == (0,)
    db.close()


def test_newer_and_corrupt_databases_are_rejected_untouched(home: Path) -> None:
    newer = home / "newer.db"
    db = sqlite3.connect(newer)
    db.execute("PRAGMA user_version = 999")
    db.close()
    corrupt = home / "corrupt.db"
    corrupt.write_bytes(b"esto no es SQLite" * 100)
    for path in (newer, corrupt):
        before = path.read_bytes()
        with pytest.raises(StorageError):
            Repository(path)
        assert path.read_bytes() == before


def test_save_scan_is_all_or_nothing(repository: Repository) -> None:
    good = Observation("aa", b"\xff\x00", 2412, -40, 17, b"\x00\x02\xff\x00")
    scan = Scan("lab", "ficticio", True, datetime(2026, 1, 1, tzinfo=UTC), (good,))
    repository.save_scan(scan)
    assert repository.load_scan(1) == scan
    assert repository.summary().simulated

    bad = replace(good, frequency_mhz="texto")  # type: ignore[arg-type]
    with pytest.raises(StorageError):
        repository.save_scan(replace(scan, observations=(good, bad)))
    assert repository._db.execute("SELECT count(*) FROM scans").fetchone() == (1,)


def test_history_is_listed_and_deleted_for_real(home: Path) -> None:
    repo = Repository(home / "a.db")
    secret = Observation("aa", b"NOMBRE-PRIVADO", 2412, -40, 17, b"")
    first = Scan("lab", "ficticio", True, datetime(2026, 1, 1, tzinfo=UTC), (secret,))
    repo.save_scan(first)
    repo.save_scan(replace(first, at=datetime(2026, 1, 2, tzinfo=UTC), observations=()))
    assert [(s.id, s.networks) for s in repo.scans()] == [(2, 0), (1, 1)]
    repo.delete_scan(1)
    assert [s.id for s in repo.scans()] == [2]
    with pytest.raises(StorageError):
        repo.load_scan(1)
    repo.close()
    assert b"NOMBRE-PRIVADO" not in (home / "a.db").read_bytes()


def test_audit_keeps_only_its_networks_and_can_be_deleted(home: Path) -> None:
    repo = Repository(home / "a.db")
    seen = tuple(ap.observe() for i in (1, 2) for ap in SCENARIOS[i].rounds[-1])
    networks = [parse(o) for o in seen]
    scan = Scan("lab", "ficticio", True, datetime(2026, 1, 1, tzinfo=UTC), seen)
    audit = Audit("Local", "Red propia", scan, frozenset({seen[0].bssid}))
    results = evaluate(networks[:1], networks)
    repo.save_audit(audit, results)

    ((id_, name, _at, simulated, count),) = repo.audits()
    assert (name, simulated, count) == ("Local", True, 1)
    assert repo.load_audit(id_) == replace(audit, scan=replace(scan, observations=seen[:1]))
    assert repo.scans() == []
    assert repo.summary().alerts == {"critical": 1}

    repo.delete_audit(id_)
    assert repo.audits() == [] and repo.summary() == Summary()
    with pytest.raises(StorageError):
        repo.load_audit(id_)
    repo.close()
    assert b"LAB-" not in (home / "a.db").read_bytes()


def test_reopened_audit_keeps_the_evidence_of_its_findings(repository: Repository) -> None:
    seen = tuple(ap.observe() for i in (1, 4) for ap in SCENARIOS[i].rounds[-1])
    networks = [parse(o) for o in seen]
    weak = networks[-1:]
    scan = Scan("lab", "ficticio", True, datetime(2026, 1, 1, tzinfo=UTC), seen)
    results = evaluate(weak, networks)
    assert "same-name-weaker" in {f.rule.id for f in results[0].findings}
    repository.save_audit(Audit("A", "Propia", scan, frozenset({weak[0].bssid})), results)
    stored = [parse(o) for o in repository.load_audit(1).scan.observations]
    assert evaluate(stored[-1:], stored) == results
    assert {n.name for n in stored} == {"LAB-Oficina"}


def test_upgrade_from_the_first_version_keeps_data(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as patch:
        patch.setattr(module, "MIGRATIONS", MIGRATIONS[:1])
        old = Repository(home / "a.db")
        old._db.executescript(SCANS)
        old.close()
    new = Repository(home / "a.db")
    assert new.summary().networks == 2 and new.inventory() == []
    new.close()


def test_inventory_is_replaced_and_removed(repository: Repository) -> None:
    first = Observation("aa", b"\xff\x00", 2412, -40, 17, b"\x00\x02\xff\x00")
    repository.add_to_inventory(first)
    changed = replace(first, frequency_mhz=2437)
    repository.add_to_inventory(changed)
    assert repository.inventory() == [changed]
    repository.remove_from_inventory("aa")
    assert repository.inventory() == []
    repository.close()
    for action in (
        repository.inventory,
        lambda: repository.add_to_inventory(first),
        lambda: repository.remove_from_inventory("aa"),
    ):
        with pytest.raises(StorageError):
            action()


def test_notes_belong_to_their_audit_and_are_deleted_for_real(home: Path) -> None:
    repo = Repository(home / "a.db")
    repo._db.executescript(SCANS)
    for text in ("NOTA-PRIVADA", "Cambié el router; 'comillas'"):
        repo.add_note(1, text)
    assert [text for _id, _at, text in repo.notes(1)] == [
        "NOTA-PRIVADA",
        "Cambié el router; 'comillas'",
    ]
    repo.delete_note(repo.notes(1)[0][0])
    assert len(repo.notes(1)) == 1 and repo.notes(2) == []
    with pytest.raises(StorageError):
        repo.add_note(99, "sin auditoría")
    repo.delete_audit(1)
    assert repo.notes(1) == []
    repo.close()
    assert b"NOTA-PRIVADA" not in (home / "a.db").read_bytes()
    for action in (lambda: repo.notes(1), lambda: repo.delete_note(1)):
        with pytest.raises(StorageError):
            action()
