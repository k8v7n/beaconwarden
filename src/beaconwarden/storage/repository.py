"""Repositorio SQLite: abre la base, la migra y responde a las consultas de la aplicación."""

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from beaconwarden.domain.audit import Audit, Result
from beaconwarden.domain.models import Observation
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _

# Cada archivo NNN_nombre.sql lleva la base a la versión NNN. Los publicados no se modifican.
MIGRATIONS = sorted(Path(__file__).parent.glob("[0-9][0-9][0-9]_*.sql"))


@dataclass(frozen=True)
class Summary:
    """Datos del último análisis para el dashboard."""

    last_scan: datetime | None = None
    simulated: bool = False
    networks: int = 0
    alerts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class StoredScan:
    id: int
    at: datetime
    adapter: str
    simulated: bool
    networks: int


class Repository:
    def __init__(self, path: Path) -> None:
        try:
            self._db = sqlite3.connect(path)
        except sqlite3.Error as error:
            raise _unavailable(path) from error
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            # Lo borrado se sobrescribe: el historial contiene datos de redes ajenas.
            self._db.execute("PRAGMA secure_delete = ON")
            self._migrate()
        except sqlite3.Error as error:
            self._db.close()
            raise _unavailable(path) from error
        except StorageError:
            self._db.close()
            raise

    def _migrate(self) -> None:
        current = self._version()
        if current > len(MIGRATIONS):
            raise StorageError(
                _("La base de datos es de una versión más reciente de BeaconWarden."),
                _("Actualiza BeaconWarden para abrirla."),
            )
        for number, migration in enumerate(MIGRATIONS[current:], start=current + 1):
            script = migration.read_text(encoding="utf-8")
            try:
                self._db.executescript(
                    f"BEGIN;\n{script}\nPRAGMA user_version = {number};\nCOMMIT;"
                )
            except sqlite3.Error:
                self._db.rollback()
                raise

    def _version(self) -> int:
        return int(self._db.execute("PRAGMA user_version").fetchone()[0])

    def save_scan(self, scan: Scan) -> None:
        """Guarda un análisis completo o, si algo falla, nada."""
        try:
            with self._db:
                self._insert_scan(scan, None)
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar el análisis.")) from error

    def _insert_scan(self, scan: Scan, audit_id: int | None) -> int | None:
        scan_id = self._db.execute(
            "INSERT INTO scans (audit_id, source, adapter, simulated, started_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                audit_id,
                scan.source,
                scan.adapter,
                int(scan.simulated),
                scan.at.astimezone(UTC).isoformat(),
            ),
        ).lastrowid
        self._db.executemany(
            "INSERT INTO observations"
            " (scan_id, bssid, ssid, frequency_mhz, rssi_dbm, capabilities, ies)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    scan_id,
                    o.bssid,
                    o.ssid,
                    o.frequency_mhz,
                    o.rssi_dbm,
                    o.capabilities,
                    o.ies,
                )
                for o in scan.observations
            ),
        )
        return scan_id

    def save_audit(self, audit: Audit, results: Iterable[Result]) -> int:
        """Guarda las redes auditadas, las que comparten nombre con ellas y los hallazgos.

        Las de igual nombre son la evidencia de algunos hallazgos. El resto se descarta.
        """
        results = tuple(results)
        names = {r.network.observation.ssid for r in results if not r.network.hidden}
        scan = replace(
            audit.scan,
            observations=tuple(
                o for o in audit.scan.observations if o.bssid in audit.authorized or o.ssid in names
            ),
        )
        now = datetime.now(UTC).isoformat()
        try:
            with self._db:
                audit_id = self._db.execute(
                    "INSERT INTO audits (name, scope, authorized_at, created_at)"
                    " VALUES (?, ?, ?, ?)",
                    (audit.name, audit.scope, now, now),
                ).lastrowid
                self._db.executemany(
                    "INSERT INTO authorized_aps (audit_id, bssid, ssid) VALUES (?, ?, ?)",
                    (
                        (audit_id, r.network.bssid, r.network.observation.ssid)
                        for r in results
                        if r.network.bssid in audit.authorized
                    ),
                )
                scan_id = self._insert_scan(scan, audit_id)
                self._db.executemany(
                    "INSERT INTO findings"
                    " (scan_id, bssid, rule_id, severity, certainty, evidence, recommendation)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        (
                            scan_id,
                            f.bssid,
                            f.rule.id,
                            f.rule.severity,
                            f.rule.certainty,
                            f.evidence,
                            f.rule.recommendation,
                        )
                        for r in results
                        for f in r.findings
                    ),
                )
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar la auditoría.")) from error
        return int(audit_id or 0)

    def audits(self) -> list[tuple[int, str, datetime, bool, int]]:
        """Identificador, nombre, fecha, si es simulada y número de redes autorizadas."""
        try:
            rows = self._db.execute(
                "SELECT audits.id, name, started_at, simulated,"
                " (SELECT count(*) FROM authorized_aps WHERE audit_id = audits.id)"
                " FROM audits JOIN scans ON scans.audit_id = audits.id"
                " ORDER BY audits.id DESC"
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        return [
            (id_, name, datetime.fromisoformat(at), bool(simulated), networks)
            for id_, name, at, simulated, networks in rows
        ]

    def load_audit(self, audit_id: int) -> Audit:
        try:
            row = self._db.execute(
                "SELECT name, scope, scans.id FROM audits"
                " JOIN scans ON scans.audit_id = audits.id WHERE audits.id = ?",
                (audit_id,),
            ).fetchone()
            authorized = self._db.execute(
                "SELECT bssid FROM authorized_aps WHERE audit_id = ?", (audit_id,)
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        if row is None:
            raise StorageError(_("Esa auditoría ya no existe."))
        name, scope, scan_id = row
        return Audit(name, scope, self.load_scan(scan_id), frozenset(b for (b,) in authorized))

    def delete_audit(self, audit_id: int) -> None:
        try:
            with self._db:
                self._db.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
        except sqlite3.Error as error:
            raise StorageError(_("No se puede borrar la auditoría.")) from error

    def notes(self, audit_id: int) -> list[tuple[int, datetime, str]]:
        """Observaciones del usuario sobre una auditoría, de la más antigua a la más reciente."""
        try:
            rows = self._db.execute(
                "SELECT id, created_at, text FROM notes WHERE audit_id = ? ORDER BY id", (audit_id,)
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se pueden leer las notas.")) from error
        return [(id_, datetime.fromisoformat(at), text) for id_, at, text in rows]

    def add_note(self, audit_id: int, text: str) -> None:
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO notes (audit_id, text, created_at) VALUES (?, ?, ?)",
                    (audit_id, text, datetime.now(UTC).isoformat()),
                )
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar la nota.")) from error

    def delete_note(self, note_id: int) -> None:
        try:
            with self._db:
                self._db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        except sqlite3.Error as error:
            raise StorageError(_("No se puede borrar la nota.")) from error

    def scans(self) -> list[StoredScan]:
        """Análisis guardados fuera de una auditoría, del más reciente al más antiguo."""
        try:
            rows = self._db.execute(
                "SELECT id, started_at, adapter, simulated,"
                " (SELECT count(*) FROM observations WHERE scan_id = scans.id)"
                " FROM scans WHERE audit_id IS NULL ORDER BY started_at DESC, id DESC"
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        return [
            StoredScan(id_, datetime.fromisoformat(at), adapter, bool(simulated), networks)
            for id_, at, adapter, simulated, networks in rows
        ]

    def observations(self) -> list[tuple[datetime, bool, Observation]]:
        """Todo lo observado, también en auditorías, de lo más antiguo a lo más reciente."""
        try:
            rows = self._db.execute(
                "SELECT started_at, simulated, bssid, ssid, frequency_mhz, rssi_dbm,"
                " capabilities, ies FROM observations"
                " JOIN scans ON scans.id = scan_id ORDER BY started_at, observations.id"
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        return [
            (datetime.fromisoformat(at), bool(simulated), Observation(*row))
            for at, simulated, *row in rows
        ]

    def inventory(self) -> list[Observation]:
        """Puntos de acceso autorizados, tal como se anunciaban al añadirlos."""
        try:
            rows = self._db.execute(
                "SELECT bssid, ssid, frequency_mhz, rssi_dbm, capabilities, ies"
                " FROM inventory ORDER BY ssid, bssid"
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el inventario.")) from error
        return [Observation(*row) for row in rows]

    def add_to_inventory(self, o: Observation) -> None:
        try:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO inventory"
                    " (bssid, ssid, frequency_mhz, rssi_dbm, capabilities, ies)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (o.bssid, o.ssid, o.frequency_mhz, o.rssi_dbm, o.capabilities, o.ies),
                )
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar el inventario.")) from error

    def remove_from_inventory(self, bssid: str) -> None:
        try:
            with self._db:
                self._db.execute("DELETE FROM inventory WHERE bssid = ?", (bssid,))
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar el inventario.")) from error

    def load_scan(self, scan_id: int) -> Scan:
        try:
            scan = self._db.execute(
                "SELECT source, adapter, simulated, started_at FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            rows = self._db.execute(
                "SELECT bssid, ssid, frequency_mhz, rssi_dbm, capabilities, ies"
                " FROM observations WHERE scan_id = ? ORDER BY id",
                (scan_id,),
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        if scan is None:
            raise StorageError(_("Ese análisis ya no existe."))
        source, adapter, simulated, at = scan
        return Scan(
            source,
            adapter,
            bool(simulated),
            datetime.fromisoformat(at),
            tuple(Observation(*row) for row in rows),
        )

    def delete_scan(self, scan_id: int) -> None:
        try:
            with self._db:
                self._db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        except sqlite3.Error as error:
            raise StorageError(_("No se puede borrar el análisis.")) from error

    def summary(self) -> Summary:
        try:
            scan = self._db.execute(
                "SELECT id, started_at, simulated FROM scans ORDER BY started_at DESC, id DESC"
            ).fetchone()
            if scan is None:
                return Summary()
            scan_id, started_at, simulated = scan
            networks = self._db.execute(
                "SELECT count(DISTINCT bssid) FROM observations WHERE scan_id = ?", (scan_id,)
            ).fetchone()[0]
            alerts = self._db.execute(
                "SELECT severity, count(*) FROM findings"
                " WHERE scan_id = ? AND severity != 'info' GROUP BY severity",
                (scan_id,),
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        return Summary(datetime.fromisoformat(started_at), bool(simulated), networks, dict(alerts))

    def close(self) -> None:
        self._db.close()


def _unavailable(path: Path) -> StorageError:
    return StorageError(
        _("No se puede abrir la base de datos: {path}").format(path=path),
        _("Puede estar dañada o en uso. Haz una copia antes de moverla o borrarla."),
    )
