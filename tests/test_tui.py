import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from textual.pilot import Pilot
from textual.widgets import OptionList, Static, Switch

from beaconwarden import config
from beaconwarden.storage.repository import Repository
from beaconwarden.tui.app import BeaconWardenApp, Dashboard
from beaconwarden.tui.modules import MODULES
from beaconwarden.tui.screens import SettingsScreen
from tests.test_repository import SCANS

Check = Callable[[BeaconWardenApp, Pilot[Any]], Awaitable[None]]


def drive(home: Path, repository: Repository, check: Check, size: tuple[int, int]) -> None:
    async def main() -> None:
        app = BeaconWardenApp(config.Config(animation=False), home / "config.json", repository)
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
