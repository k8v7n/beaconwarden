"""Repositorio SQLite: abre la base, la migra y responde a las consultas de la aplicación."""

import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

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
                scan_id = self._db.execute(
                    "INSERT INTO scans (source, adapter, simulated, started_at)"
                    " VALUES (?, ?, ?, ?)",
                    (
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
        except sqlite3.Error as error:
            raise StorageError(_("No se puede guardar el análisis.")) from error

    def scans(self) -> list[StoredScan]:
        """Análisis guardados, del más reciente al más antiguo."""
        try:
            rows = self._db.execute(
                "SELECT id, started_at, adapter, simulated,"
                " (SELECT count(*) FROM observations WHERE scan_id = scans.id)"
                " FROM scans ORDER BY started_at DESC, id DESC"
            ).fetchall()
        except sqlite3.Error as error:
            raise StorageError(_("No se puede leer el historial.")) from error
        return [
            StoredScan(id_, datetime.fromisoformat(at), adapter, bool(simulated), networks)
            for id_, at, adapter, simulated, networks in rows
        ]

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
