import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from textual.pilot import Pilot
from textual.widgets import Button, DataTable, OptionList, Static, Switch

from beaconwarden import config
from beaconwarden.domain.adapters import Adapter
from beaconwarden.errors import SourceError
from beaconwarden.sources.scenarios import SCENARIOS
from beaconwarden.storage.repository import Repository
from beaconwarden.tui.adapters import AdaptersScreen
from beaconwarden.tui.app import BeaconWardenApp, Dashboard
from beaconwarden.tui.laboratory import LaboratoryScreen
from beaconwarden.tui.modules import MODULES
from beaconwarden.tui.screens import SettingsScreen
from tests.test_adapters import ADAPTER
from tests.test_repository import SCANS

Check = Callable[[BeaconWardenApp, Pilot[Any]], Awaitable[None]]


def drive(
    home: Path,
    repository: Repository,
    check: Check,
    size: tuple[int, int],
    adapters: Callable[[], list[Adapter]] = lambda: [ADAPTER],
) -> None:
    async def main() -> None:
        app = BeaconWardenApp(
            config.Config(animation=False), home / "config.json", repository, adapters
        )
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await check(app, pilot)

    asyncio.run(main())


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
        await pilot.click("#save")
        await pilot.pause()
        assert app.config.animation and app.animation_level == "full"
        assert config.load(home / "config.json").animation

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
