import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from textual.pilot import Pilot
from textual.widgets import Button, DataTable, Input, OptionList, Static, Switch, TabbedContent

from beaconwarden import config, log, sources
from beaconwarden.domain.adapters import Adapter
from beaconwarden.domain.audit import Audit
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import SourceError, StorageError
from beaconwarden.sources.sample_capture import sample
from beaconwarden.sources.scenarios import SCENARIOS
from beaconwarden.storage.repository import Repository
from beaconwarden.tui.adapters import AdaptersScreen
from beaconwarden.tui.anomalies import AnomaliesScreen
from beaconwarden.tui.app import BeaconWardenApp, Dashboard
from beaconwarden.tui.audit import (
    AuditScreen,
    AuthorizationScreen,
    ResultsScreen,
    evaluate_audit,
)
from beaconwarden.tui.discovery import DiscoveryScreen
from beaconwarden.tui.history import ConfirmScreen, HistoryScreen
from beaconwarden.tui.intelligence import IntelligenceScreen
from beaconwarden.tui.laboratory import LaboratoryScreen
from beaconwarden.tui.modules import MODULES
from beaconwarden.tui.notes import NotesScreen
from beaconwarden.tui.packets import PacketsScreen
from beaconwarden.tui.passwords import PasswordsScreen
from beaconwarden.tui.plugins import ApproveScreen, PluginsScreen
from beaconwarden.tui.reports import ReportScreen, ReportsScreen
from beaconwarden.tui.screens import SettingsScreen
from beaconwarden.tui.spectrum import SpectrumScreen
from tests.test_adapters import ADAPTER
from tests.test_repository import SCANS

Check = Callable[[BeaconWardenApp, Pilot[Any]], Awaitable[None]]


def lab_scan(scenario: int, number: int) -> Scan:
    observations = tuple(ap.observe() for ap in SCENARIOS[scenario].rounds[number])
    return Scan("lab", "ficticio", True, datetime.now(UTC), observations)


def drive(
    home: Path,
    repository: Repository,
    check: Check,
    size: tuple[int, int],
    adapters: Callable[[], list[Adapter]] = lambda: [ADAPTER],
    scan: Callable[[bool], Scan] = lambda active: lab_scan(4, 0),
) -> None:
    async def main() -> None:
        app = BeaconWardenApp(
            config.Config(animation=False), home / "config.json", repository, adapters, scan
        )
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await check(app, pilot)

    asyncio.run(main())


async def notified(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
    """Espera el primer aviso: en una máquina lenta tarda más que una pausa."""
    for _attempt in range(100):
        if app._notifications:
            return
        await pilot.pause(0.05)


def text(app: BeaconWardenApp, selector: str) -> str:
    return str(app.screen.query_one(selector, Static).render())


@pytest.mark.parametrize("size", [(120, 40), (80, 24), (50, 20)])
def test_every_module_opens_or_says_it_is_pending(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        assert len(MODULES) == 14
        for index, module in enumerate(MODULES):
            app.screen.query_one("#menu", OptionList).highlighted = index
            await pilot.press("enter")
            await pilot.pause()
            if module.screen:
                assert isinstance(app.screen, module.screen)
                await pilot.press("escape")
                await pilot.pause()
            assert isinstance(app.screen, Dashboard)

    drive(home, repository, check, size)


def test_every_module_opens_without_wifi_access(home: Path, repository: Repository) -> None:
    """Lo que ocurre en Linux, donde no hay lectura de redes."""

    def unsupported(*_active: bool) -> Any:
        raise sources._unsupported()

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        explained = 0
        for module in MODULES:
            assert module.screen
            app.push_screen(module.screen())
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            shown = "\n".join(str(w.render()) for w in app.screen.query(Static))
            explained += "solo está disponible en Windows" in shown
            app.pop_screen()
            await pilot.pause()
        assert explained == 5

    drive(home, repository, check, (100, 30), unsupported, unsupported)


def test_dashboard_shows_latest_scan(home: Path, repository: Repository) -> None:
    repository._db.executescript(SCANS)

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        activity = text(app, "#activity")
        assert "SIMULADO" in activity and "medias: 1" in activity

    drive(home, repository, check, (120, 40))


def test_dashboard_survives_database_failure(home: Path, repository: Repository) -> None:
    repository.close()

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        assert "No se puede leer el historial" in text(app, "#components")

    drive(home, repository, check, (120, 40))


def test_settings_are_saved_and_applied(home: Path, repository: Repository) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(SettingsScreen())
        await pilot.pause()
        app.screen.query_one("#animation", Switch).value = True
        folder = app.screen.query_one("#reports-dir", Input)
        folder.value = "relativa"
        app.screen.query_one("#save", Button).press()
        await pilot.pause()
        assert not app.config.animation
        folder.value = str(home / "mis informes")
        app.screen.query_one("#save", Button).press()
        await pilot.pause()
        assert app.config.animation and app.animation_level == "full"
        assert config.load(home / "config.json").animation
        assert app.reports_folder() == home / "mis informes"

    drive(home, repository, check, (120, 40))


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_laboratory_exercises_and_saving(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(LaboratoryScreen())
        await pilot.pause()
        scenarios = app.screen.query_one("#scenarios", OptionList)
        answers = app.screen.query_one("#answers", OptionList)
        for index, scenario in enumerate(SCENARIOS):
            scenarios.highlighted = index
            await pilot.pause()
            table = app.screen.query_one("#networks", DataTable)
            assert table.row_count == sum(map(len, scenario.rounds))
            assert text(app, "#feedback") == ""
            answers.focus()
            for answer in range(len(scenario.answers)):
                answers.highlighted = answer
                await pilot.press("enter")
                await pilot.pause()
                assert ("✔" in text(app, "#feedback")) == (answer == scenario.correct)

        # En una terminal pequeña, la respuesta se desplaza hasta quedar a la vista.
        detail = app.screen.query_one("#scenario")
        assert detail.region.contains_point(app.screen.query_one("#feedback").region.offset)

        cells = [str(cell) for row in table.rows for cell in table.get_row(row)]
        assert r"LAB-[red]\x1b[31m\xff" in cells and "?" in cells

        scenarios.highlighted = 4
        await pilot.pause()
        app.screen.query_one("#run", Button).press()
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        activity = text(app, "#activity")
        assert "SIMULADO" in activity and "3" in activity
        assert repository._db.execute("SELECT count(*) FROM scans").fetchone() == (2,)

    drive(home, repository, check, size)


def test_laboratory_reports_storage_failure(home: Path, repository: Repository) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(LaboratoryScreen())
        await pilot.pause()
        repository.close()
        app.screen.query_one("#run", Button).press()
        await pilot.pause()
        await notified(app, pilot)
        assert [n.severity for n in app._notifications] == ["error"]

    drive(home, repository, check, (120, 40))


def no_wifi() -> list[Adapter]:
    raise SourceError("Servicio detenido.", "Inícialo.")


@pytest.mark.parametrize(
    ("adapters", "dashboard", "module"),
    [
        (lambda: [ADAPTER], "Adaptador de prueba (conectado)", "✖ no disponible  Banda de 6 GHz"),
        (lambda: [], "ninguno", "No se ha encontrado"),
        (no_wifi, "Servicio detenido.", "Inícialo."),
    ],
)
def test_adapter_information(
    home: Path,
    repository: Repository,
    adapters: Callable[[], list[Adapter]],
    dashboard: str,
    module: str,
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert dashboard in text(app, "#system")
        app.push_screen(AdaptersScreen())
        await pilot.pause()
        await pilot.press("r")
        await app.workers.wait_for_complete()
        await pilot.pause()
        cards = "\n".join(str(card.render()) for card in app.screen.query(".card").results(Static))
        assert module in cards and "Leyendo" not in cards

    drive(home, repository, check, (100, 40), adapters)


async def settle(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
    await app.workers.wait_for_complete()
    await pilot.pause()


@pytest.mark.parametrize("size", [(130, 40), (80, 24)])
def test_discovery_scan_filter_save_and_history(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(DiscoveryScreen())
        await pilot.pause()
        await settle(app, pilot)
        table = app.screen.query_one("#found", DataTable)
        assert table.row_count == 2 and "SIMULADO" in text(app, "#scan-status")
        assert "WPA2-Enterprise" in text(app, "#detail")

        await pilot.press("s")
        await settle(app, pilot)
        assert table.row_count == 3
        assert "Nueva: LAB-Oficina (06:00:00:99:00:01)" in text(app, "#changes")

        await pilot.press("f", *"canal:6")
        await pilot.pause()
        assert table.row_count == 1 and "Abierta" in text(app, "#detail")
        await pilot.press("x")
        await pilot.pause()
        assert "necesitan un número" in text(app, "#scan-status")
        app.screen.query_one("#filter", Input).value = "nada"
        await pilot.pause()
        assert table.row_count == 0 and "Ninguna red" in text(app, "#detail")
        app.screen.query_one("#filter", Input).value = ""
        await pilot.press("enter", "g", "e")
        await pilot.pause()
        assert len(list((home / "exports").glob("simulado-*.csv"))) == 1
        assert [s.networks for s in repository.scans()] == [3]

        await pilot.press("h")
        await pilot.pause()
        assert isinstance(app.screen, HistoryScreen)
        await pilot.press("enter")
        await pilot.pause()
        assert "HISTORIAL" in text(app, "#scan-status")
        await pilot.press("g")
        assert len(repository.scans()) == 1

        for button, left in (("#no", 1), ("#yes", 0)):
            await pilot.press("h")
            await pilot.pause()
            await pilot.press("b")
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            await pilot.click(button)
            await pilot.pause()
            assert len(repository.scans()) == left
            await pilot.press("escape")
            await pilot.pause()

    drive(home, repository, check, size, scan=lambda active: lab_scan(4, int(active)))


def test_discovery_explains_errors_and_stops_observing(home: Path, repository: Repository) -> None:
    def scan(active: bool) -> Scan:
        if active:
            raise SourceError("El Wi-Fi está apagado.", "Actívalo.")
        return lab_scan(6, 0)

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        screen = DiscoveryScreen()
        app.push_screen(screen)
        await pilot.pause()
        await settle(app, pilot)
        assert app.screen.query_one("#found", DataTable).row_count == 4
        await pilot.press("o")
        await settle(app, pilot)
        assert "Actívalo." in text(app, "#scan-status") and not screen._observing

    drive(home, repository, check, (130, 40), scan=scan)


def test_audit_needs_authorization_and_is_saved(home: Path, repository: Repository) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(AuditScreen())
        await pilot.pause()
        await settle(app, pilot)
        await pilot.press("a")
        await pilot.pause()
        assert isinstance(app.screen, AuditScreen)  # Sin redes elegidas no se avanza.

        # La más intensa es la imitación: se elige la segunda, que es la legítima.
        await pilot.press("down", "space", "a")
        await pilot.pause()
        assert isinstance(app.screen, AuthorizationScreen)
        app.screen.query_one("#audit-name", Input).value = "Oficina"
        app.screen.query_one("#audit-scope", Input).value = "  "
        app.screen.query_one("#start", Button).press()
        await pilot.pause()
        assert "alcance" in text(app, "#form-error")
        app.screen.query_one("#audit-scope", Input).value = "Mi red"
        app.screen.query_one("#start", Button).press()
        await pilot.pause()
        assert "autorización" in text(app, "#form-error") and not repository.audits()
        app.screen.query_one("#authorized", Switch).value = True
        app.screen.query_one("#start", Button).press()
        await pilot.pause()

        await results_ready(app, pilot)
        assert "100/100" in text(app, "#result")
        await pilot.press("down")
        await pilot.pause()
        assert "Fuera del alcance" in text(app, "#result")
        assert "indicador sospechoso" in text(app, "#result")

        # Se guardan también las de igual nombre: son la evidencia de los hallazgos.
        audit = repository.load_audit(repository.audits()[0][0])
        assert (audit.name, audit.scope) == ("Oficina", "Mi red")
        assert len(audit.scan.observations) == 3 and len(audit.authorized) == 1

        await pilot.press("escape")
        await pilot.pause()
        await pilot.press("h")
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        await results_ready(app, pilot)

    async def results_ready(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        """Con el equipo cargado, la pantalla puede tardar varias vueltas en montarse."""
        for _turn in range(100):
            if isinstance(app.screen, ResultsScreen) and app.screen.query("#results"):
                if app.screen.query_one("#results", DataTable).row_count == 2:
                    await pilot.pause()
                    return
            await pilot.pause(0.05)
        raise AssertionError("los resultados no llegaron a mostrarse")

    drive(home, repository, check, (80, 24), scan=lambda active: lab_scan(4, 1))


def test_every_laboratory_scenario_can_be_audited(home: Path, repository: Repository) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(LaboratoryScreen())
        await pilot.pause()
        for index, scenario in enumerate(SCENARIOS):
            app.screen.query_one("#scenarios", OptionList).highlighted = index
            await pilot.pause()
            await pilot.press("a")
            await pilot.pause()
            assert app.screen.query_one("#results", DataTable).row_count == len(scenario.rounds[-1])
            assert "SIMULADO" in text(app, "#audit-status")
            await pilot.press("escape")
            await pilot.pause()
        assert repository.audits() == []

    drive(home, repository, check, (130, 40))


def test_report_from_a_saved_audit(
    home: Path, repository: Repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []

    def fake_open(url: str) -> bool:
        opened.append(url)
        return True

    def fake_pdf(html: Path) -> Path:
        if "Red propia" not in html.read_text(encoding="utf-8") or opened:
            raise StorageError("No se pudo crear el PDF.", "Imprímelo.")
        return html.with_suffix(".pdf")

    monkeypatch.setattr("webbrowser.open", fake_open)
    monkeypatch.setattr("beaconwarden.pdf.create", fake_pdf)
    scan = lab_scan(1, 0)
    authorized = frozenset(o.bssid for o in scan.observations)
    audit = Audit("Local [b]", "Red propia", scan, authorized)
    repository.save_audit(audit, evaluate_audit(audit))

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(ReportsScreen())
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen)

        async def create() -> None:
            app.screen.query_one("#create", Button).press()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

        await create()
        assert "HTML, JSON, CSV y PDF" in text(app, "#report-result")
        app.screen.query_one("#open-pdf", Button).press()
        await pilot.pause()
        app.screen.query_one("#masked", Switch).value = False
        await create()  # Falla el PDF, pero los demás formatos se conservan.
        result = text(app, "#report-result")
        assert "HTML, JSON y CSV" in result and "Imprímelo" in result
        assert app.screen.query_one("#open-pdf", Button).disabled
        app.screen.query_one("#open", Button).press()
        await pilot.pause()
        masked, full = sorted((home / "reports").glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
        for suffix in (".json", ".csv", ".html"):
            assert "LAB-Caja" not in masked.with_suffix(suffix).read_text(encoding="utf-8")
            assert "LAB-Caja" in full.with_suffix(suffix).read_text(encoding="utf-8")
        assert opened == [masked.with_suffix(".pdf").as_uri(), full.with_suffix(".html").as_uri()]
        app.screen.query_one("#pdf", Switch).value = False
        await create()
        assert "Imprímelo" not in text(app, "#report-result")

    drive(home, repository, check, (80, 24))


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_intelligence_history_and_comparison(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    first, second, wep = lab_scan(4, 0), lab_scan(4, 1), lab_scan(1, 0)
    real = replace(first, simulated=False, adapter="[b]otro")
    for scan in (first, second, real):
        repository.save_scan(scan)
    audit = Audit("Local [b]", "Propia", wep, frozenset({wep.observations[0].bssid}))
    repository.save_audit(audit, evaluate_audit(audit))

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(IntelligenceScreen())
        await pilot.pause()
        table = app.screen.query_one("#found", DataTable)
        # Tres de la oficina simulada, dos «reales» y la única red auditada del otro escenario.
        assert table.row_count == 6
        assert "Cifrado WEP" in text(app, "#summary")
        times = {(str(r[6]), str(r[5])): r[3] for r in map(table.get_row_at, range(6))}
        assert times[("02:00:00:05:00:01", "SIMULADO")] == "2"
        assert times[("02:00:00:05:00:01", "real")] == "1"
        assert "Vista 1 veces" in text(app, "#evolution")

        await pilot.press("c")
        await pilot.pause()
        saved = app.screen.query_one("#saved-items", DataTable)

        async def choose(*keys: str) -> str:
            for key in keys:
                saved.move_cursor(row=saved.get_row_index(key))
                await pilot.press("space")
                await pilot.pause()
            return text(app, "#comparison")

        # Da igual el orden en que se elijan: siempre va del más antiguo al más reciente.
        assert "Nueva: LAB-Oficina (06:00:00:99:00:01)" in await choose("scan-2", "scan-1")
        assert "real con uno simulado" in await choose("scan-3")
        assert "mismo tipo" in await choose("audit-1")
        assert "Elige otro" in await choose("audit-1")

    drive(home, repository, check, size)


def test_intelligence_without_history_or_database(home: Path, repository: Repository) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(IntelligenceScreen())
        await pilot.pause()
        assert "vacío" in text(app, "#scan-status")
        await pilot.press("c")
        await pilot.pause()
        await pilot.press("space")
        assert "al menos dos" in text(app, "#comparison")
        repository.close()
        app.push_screen(IntelligenceScreen())
        await pilot.pause()
        await notified(app, pilot)
        assert [n.severity for n in app._notifications] == ["error"]

    drive(home, repository, check, (80, 24))


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_spectrum_recommends_and_leaves_out_own_networks(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        async def open_screen() -> None:
            app.push_screen(SpectrumScreen())
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

        await open_screen()
        assert "no mide interferencias" in text(app, "#channels").lower()
        assert "Canal más usado: 6, con 3 redes" in text(app, "#channels")
        advice = text(app, "#advice")
        assert "Menos ocupado: 11" in advice and "Marca tus redes" in advice
        assert "Menos ocupado: 52-64" in advice and "radares" in advice
        assert "Sin datos suficientes" in advice  # 6 GHz.
        assert "Guarda análisis" in text(app, "#trend")

        # La única red de 5 GHz es propia: sin contarla, su canal queda libre.
        table = app.screen.query_one("#heard", DataTable)
        rows = [str(table.get_row_at(i)[1]) for i in range(table.row_count)]
        table.move_cursor(row=rows.index("LAB-Piso-6"))
        await pilot.press("space")
        await pilot.pause()
        advice = text(app, "#advice")
        assert "Tu canal ya está" in advice and "Marca tus redes" not in advice
        assert "-59 dBm, buena" in advice

        repository.save_scan(lab_scan(3, 0))
        repository.save_scan(replace(lab_scan(3, 0), simulated=False))
        await open_screen()
        trend = text(app, "#trend")
        assert trend.count("→") == 6 and "5 → 11" in trend

    drive(home, repository, check, size, scan=lambda active: lab_scan(3, 0))


def test_spectrum_explains_errors(home: Path, repository: Repository) -> None:
    def fail(active: bool) -> Scan:
        raise SourceError("Sin permiso.", "Activa la ubicación.")

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(SpectrumScreen())
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.press("space")
        assert "Activa la ubicación" in text(app, "#scan-status")

    drive(home, repository, check, (80, 24), scan=fail)


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_anomalies_inventory_and_watch(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    rounds = [lab_scan(4, 0)]

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        async def settle() -> None:
            await app.workers.wait_for_complete()
            await pilot.pause()

        app.push_screen(AnomaliesScreen())
        await pilot.pause()
        await settle()
        assert "Añade tus puntos" in text(app, "#alerts")
        await pilot.press("space", "down", "space")
        await pilot.pause()
        assert len(repository.inventory()) == 2
        assert "Nada fuera de lo esperado" in text(app, "#alerts")

        # Al vigilar, el punto nuevo se avisa una sola vez.
        await pilot.press("o")
        await settle()
        assert not app._notifications
        rounds.append(lab_scan(4, 1))
        for _reading in range(2):
            app.screen.action_scan(True)  # type: ignore[attr-defined]
            await settle()
        await notified(app, pilot)
        assert [n.title for n in app._notifications] == ["Indicios nuevos: 1"]
        assert "Confianza alta" in text(app, "#alerts") and "vigilando" in text(app, "#scan-status")
        await pilot.press("o")
        assert "vigilando" not in text(app, "#scan-status")

        # Un punto autorizado que deja de verse sigue en la lista y se puede quitar.
        rounds.append(replace(lab_scan(4, 0), observations=lab_scan(4, 0).observations[:1]))
        await pilot.press("s")
        await settle()
        table = app.screen.query_one("#heard", DataTable)
        assert [str(table.get_row_at(i)[0]) for i in range(2)] == ["✔ autorizada", "✔ no visible"]
        table.move_cursor(row=1)
        await pilot.press("space")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmScreen)
        app.screen.query_one("#yes", Button).press()
        await pilot.pause()
        assert len(repository.inventory()) == 1

    drive(home, repository, check, size, scan=lambda active: rounds[-1])


def test_anomalies_exercise_never_touches_the_real_inventory(
    home: Path, repository: Repository
) -> None:
    def fail(active: bool) -> Scan:
        raise AssertionError("El laboratorio no debe escanear")

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(LaboratoryScreen())
        await pilot.pause()
        app.screen.query_one("#scenarios", OptionList).highlighted = 4
        await pilot.pause()
        await pilot.press("d")
        await pilot.pause()
        assert "SIMULADO" in text(app, "#scan-status") and "Evil Twin" in text(app, "#alerts")
        await pilot.press("space", "enter", "s", "o")
        await app.workers.wait_for_complete()
        assert isinstance(app.screen, AnomaliesScreen) and repository.inventory() == []

    drive(home, repository, check, (120, 40), scan=fail)


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_passwords_are_never_stored_logged_or_shown(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    secret = "Zq7#Qwerty-1987"  # noqa: S105 - es de ejemplo.
    log.setup("DEBUG", home / "beaconwarden.log")

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(PasswordsScreen())
        await pilot.pause()
        await pilot.press(
            *("number_sign" if c == "#" else "minus" if c == "-" else c for c in secret)
        )
        await pilot.pause()
        assert app.screen.query_one("#secret", Input).value == secret
        assert "teclado" in text(app, "#assessment") and "Resistencia" in text(app, "#assessment")
        assert secret not in app.export_screenshot() and "Qwerty" not in app.export_screenshot()
        app.screen.query_one("#reveal", Switch).value = True
        await pilot.pause()
        assert "Qwerty" in app.export_screenshot()

        app.screen.query_one("#passwords", TabbedContent).active = "tab-generate"
        await pilot.pause()
        app.screen.query_one("#make-password", Button).press()
        await pilot.pause()
        first = text(app, "#generated")
        assert len(first) == 20 and not set(first) & set("Il1O0")
        app.screen.query_one("#length", Input).value = "5"
        app.screen.query_one("#make-password", Button).press()
        await pilot.pause()
        await notified(app, pilot)
        assert text(app, "#generated") == first and len(app._notifications) == 1
        app.screen.query_one("#make-phrase", Button).press()
        await pilot.pause()
        phrase = text(app, "#generated")
        assert phrase.count("-") == 6
        app.screen.query_one("#copy", Button).press()
        await pilot.pause()
        assert app.clipboard == phrase
        await pilot.press("escape")
        await pilot.pause()
        for file in home.iterdir():
            data = file.read_bytes()
            assert not any(s.encode() in data for s in (secret, first, phrase)), file

    drive(home, repository, check, size)


def test_a_crash_does_not_print_variables(
    home: Path, repository: Repository, capsys: pytest.CaptureFixture[str]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        def fail(secret: str) -> None:
            raise RuntimeError("fallo de prueba")

        app.call_later(fail, "NO-DEBE-" + "VERSE")
        await pilot.pause()

    with pytest.raises(RuntimeError):
        drive(home, repository, check, (80, 24))
    output = "".join(capsys.readouterr())
    assert "fallo de prueba" in output and "NO-DEBE-VERSE" not in output


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_packets_opens_captures_and_hides_addresses(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    capture = home / "mi captura.pcapng"
    capture.write_bytes(sample())
    log.setup("DEBUG", home / "beaconwarden.log")

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        async def loaded() -> None:
            await app.workers.wait_for_complete()
            await pilot.pause()

        app.push_screen(PacketsScreen())
        await pilot.pause()
        path = app.screen.query_one("#capture-path", Input)
        path.value = str(home / "no existe.pcap")
        await pilot.press("enter")
        await loaded()
        assert "No existe" in text(app, "#scan-status")
        path.value = str(home / "beaconwarden.log")
        await pilot.press("enter")
        await loaded()
        assert "no es una captura" in text(app, "#scan-status")

        path.value = f'"{capture}"'
        await pilot.press("enter")
        await loaded()
        assert "real · mi captura.pcapng · 203 paquetes" in text(app, "#scan-status")
        assert "PCAPNG" in text(app, "#capture-summary")
        assert "desconexiones" in text(app, "#capture-alerts")
        assert "192.0.2" not in text(app, "#capture-alerts")
        tabs = app.screen.query_one("#capture", TabbedContent)
        tabs.active = "tab-packets"
        await pilot.pause()
        table = app.screen.query_one("#packets", DataTable)
        assert table.row_count == 203 and table.size.height >= 4
        assert "192.0.2" not in app.export_screenshot()
        query = app.screen.query_one("#filter", Input)
        query.focus()
        query.value = "protocolo:arp"
        await pilot.press("enter")
        assert table.row_count == 3
        query.value = "puerto:x"
        await pilot.press("enter")
        assert query.has_class("invalid")
        query.value = ""
        app.screen.query_one("#addresses", Switch).value = True
        await pilot.pause()
        assert table.get_row_at(0)[3] == "192.0.2.20" and not query.has_class("invalid")

        app.screen.query_one("#open-sample", Button).press()
        await pilot.pause()
        await loaded()
        assert "SIMULADO" in text(app, "#scan-status")
        app.screen.query_one("#save-summary", Button).press()
        await pilot.pause()
        (saved,) = (home / "reports").iterdir()
        content = saved.read_text(encoding="utf-8")
        assert saved.name.startswith("captura-simulada-") and "192.0.2" not in content

    drive(home, repository, check, size)


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_plugins_need_approval_and_run(
    home: Path, repository: Repository, size: tuple[int, int]
) -> None:
    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(PluginsScreen())
        await pilot.pause()
        assert "No hay plugins" in text(app, "#plugin-detail")
        await pilot.press("space", "x", "e")
        await pilot.pause()
        table = app.screen.query_one("#plugins", DataTable)
        assert table.row_count == 2 and table.get_row_at(1)[0] == "inactivo"
        await pilot.press("down", "p")
        assert not app.config.plugins and "Inactivo" in text(app, "#plugin-detail")

        await pilot.press("space")
        await pilot.pause()
        assert isinstance(app.screen, ApproveScreen)
        await pilot.press("enter")  # El foco empieza en Cancelar.
        await pilot.pause()
        assert not app.config.plugins
        await pilot.press("space")
        await pilot.pause()
        app.screen.query_one("#yes", Button).press()
        await pilot.pause()
        assert table.get_row_at(1)[0] == "activo"
        assert list(config.load(home / "config.json").plugins) == ["resumen-seguridad"]

        for key, origin in (("p", "SIMULADO"), ("x", "real")):
            await pilot.press(key)
            await app.workers.wait_for_complete()
            await pilot.pause()
            await pilot.pause()
            assert origin in text(app, "#plugin-detail") and "redes" in text(app, "#plugin-detail")

        # Guardar la configuración no debe perder lo aprobado.
        app.push_screen(SettingsScreen())
        await pilot.pause()
        app.screen.query_one("#save", Button).press()
        await pilot.pause()
        await pilot.press("escape")
        assert "resumen-seguridad" in app.config.plugins

        with (home / "plugins/resumen-seguridad/main.py").open("a", encoding="utf-8") as file:
            file.write("\n# cambio\n")
        await pilot.press("x")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.pause()
        assert table.get_row_at(1)[0] == "modificado"
        assert "ha cambiado" in text(app, "#plugin-detail")

    drive(home, repository, check, size)


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_audit_notes_go_to_the_report_only_if_chosen(
    home: Path, repository: Repository, monkeypatch: pytest.MonkeyPatch, size: tuple[int, int]
) -> None:
    monkeypatch.setenv("BEACONWARDEN_HOME", str(home))
    scan = lab_scan(1, 0)
    audit = Audit("Local [b]", "Propia", scan, frozenset({scan.observations[0].bssid}))
    id_ = repository.save_audit(audit, evaluate_audit(audit))

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(ResultsScreen(audit))
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.screen, ResultsScreen)  # Sin guardar no admite notas.
        app.push_screen(ResultsScreen(audit, id_))
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        assert isinstance(app.screen, NotesScreen)
        await pilot.press("enter")
        for note in ("cambié [b]el router", "borrador"):
            app.screen.query_one("#note", Input).value = note
            await pilot.press("enter")
            await pilot.pause()
        assert [text for _id, _at, text in repository.notes(id_)] == [
            "cambié [b]el router",
            "borrador",
        ]
        table = app.screen.query_one("#notes", DataTable)
        assert table.region.height >= 3 and app.screen.region.contains_region(table.region)
        table.focus()
        table.move_cursor(row=1)
        await pilot.pause()
        assert text(app, "#note-text") == "borrador"
        await pilot.press("b")
        await pilot.pause()
        app.screen.query_one("#yes", Button).press()
        await pilot.pause()
        assert table.row_count == 1 and len(repository.notes(id_)) == 1
        await pilot.press("escape", "i")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen)
        app.screen.query_one("#pdf", Switch).value = False
        for chosen in (False, True):
            app.screen.query_one("#with-notes", Switch).value = chosen
            app.screen.query_one("#create", Button).press()
            await pilot.pause()
        found = sorted((home / "reports").glob("*.json"), key=lambda p: p.stat().st_mtime_ns)
        notes = [json.loads(p.read_text(encoding="utf-8"))["audit"]["notes"] for p in found]
        assert notes[0] == [] and [n["text"] for n in notes[1]] == ["cambié [b]el router"]

    drive(home, repository, check, size)


@pytest.mark.parametrize("size", [(120, 40), (80, 24)])
def test_intelligence_comparison_report_and_score_evolution(
    home: Path, repository: Repository, monkeypatch: pytest.MonkeyPatch, size: tuple[int, int]
) -> None:
    monkeypatch.setenv("BEACONWARDEN_HOME", str(home))
    for name in ("Antes", "Después"):
        scan = lab_scan(1, 0)
        audit = Audit(name, "Propia", scan, frozenset({scan.observations[0].bssid}))
        repository.save_audit(audit, evaluate_audit(audit))

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(IntelligenceScreen())
        await pilot.pause()
        evolution = text(app, "#evolution")
        assert "Nota en tus auditorías" in evolution
        assert evolution.index("Antes") < evolution.index("Después")
        await pilot.press("c")
        await pilot.pause()
        await pilot.press("i")
        await pilot.pause()
        assert not isinstance(app.screen, ReportScreen)  # Todavía no hay nada comparado.
        saved = app.screen.query_one("#saved-items", DataTable)
        for key in ("audit-1", "audit-2"):
            saved.move_cursor(row=saved.get_row_index(key))
            await pilot.press("space")
            await pilot.pause()
        assert "Pulsa i" in text(app, "#comparison")
        await pilot.press("i")
        await pilot.pause()
        assert isinstance(app.screen, ReportScreen) and not app.screen.query("#with-notes")
        app.screen.query_one("#pdf", Switch).value = False
        app.screen.query_one("#create", Button).press()
        await pilot.pause()
        assert len(list((home / "reports").glob("comparacion-simulada-*"))) == 3
        await pilot.press("escape", "space", "i")
        await pilot.pause()
        assert not isinstance(app.screen, ReportScreen)  # Al quitar una, deja de haber pareja.

    drive(home, repository, check, size)


def test_packets_with_many_signs_shows_only_the_first(
    home: Path, repository: Repository, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("beaconwarden.tui.packets.MAX_ALERTS", 1)

    async def check(app: BeaconWardenApp, pilot: Pilot[Any]) -> None:
        app.push_screen(PacketsScreen())
        await pilot.pause()
        app.screen.query_one("#open-sample", Button).press()
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert "Se muestran 1 de " in text(app, "#capture-alerts")

    drive(home, repository, check, (100, 30))
