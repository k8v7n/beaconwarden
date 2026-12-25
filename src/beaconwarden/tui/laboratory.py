"""Laboratorio: escenarios simulados con un ejercicio cada uno."""

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.widgets import Button, DataTable, Footer, OptionList, Static

from beaconwarden.domain.audit import Audit
from beaconwarden.domain.models import CERTAINTY, SEVERITY, ssid_text
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.sources.lab import LabAp
from beaconwarden.sources.scenarios import SCENARIOS, Expected, Scenario
from beaconwarden.tui.anomalies import AnomaliesScreen
from beaconwarden.tui.audit import ResultsScreen
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp


class LaboratoryScreen(ModuleScreen):
    BINDINGS = [
        ("a", "audit", _("Auditar escenario")),
        ("d", "detect", _("Detectar anomalías")),
    ]

    def compose(self) -> ComposeResult:
        with Horizontal(classes="split"):
            menu = OptionList(*(scenario.name for scenario in SCENARIOS), id="scenarios")
            menu.border_title = _("ESCENARIOS")
            yield menu
            with VerticalScroll(id="scenario") as detail:
                detail.border_title = _("LABORATORIO · SIMULADO")
                yield Static(id="description", markup=False)
                yield DataTable(id="networks", cursor_type="none")
                yield Button(_("Guardar como análisis simulado"), id="run")
                yield Static(id="question", markup=False)
                yield OptionList(id="answers")
                yield Static(id="feedback")
        yield Footer()

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_list.id == "scenarios":
            self._show(SCENARIOS[event.option_index])

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id == "scenarios":
            self.query_one("#answers").focus()
        else:
            feedback = self.query_one("#feedback", Static)
            feedback.update(_feedback(self._scenario, event.option_index))
            self.call_after_refresh(feedback.scroll_visible, animate=False, top=True)

    def _show(self, scenario: Scenario) -> None:
        self._scenario = scenario
        self.query_one("#description", Static).update(scenario.description)
        self.query_one("#question", Static).update(_("Ejercicio: ") + scenario.question)
        self.query_one("#feedback", Static).update("")
        answers = self.query_one("#answers", OptionList)
        answers.clear_options()
        answers.add_options(Content(answer) for answer in scenario.answers)
        table = self.query_one("#networks", DataTable)
        table.clear(columns=True)
        table.add_columns(
            _("Ronda"), "SSID", "BSSID", _("Banda"), _("Canal"), "dBm", _("Seguridad"), "WPS", "PMF"
        )
        for number, aps in enumerate(scenario.rounds, start=1):
            for ap in aps:
                table.add_row(*map(Text, _cells(number, ap)))

    def action_audit(self) -> None:
        """Audita la última ronda. No se guarda: es un ejercicio."""
        aps = self._scenario.rounds[-1]
        audit = Audit(
            _("Laboratorio: {name}").format(name=self._scenario.name),
            _("Redes ficticias"),
            _scan(aps),
            frozenset(ap.bssid for ap in aps),
        )
        self.app.push_screen(ResultsScreen(audit))

    def action_detect(self) -> None:
        """Toma la primera ronda como inventario autorizado y la última como lectura."""
        rounds = self._scenario.rounds
        self.app.push_screen(AnomaliesScreen((_scan(rounds[0]), _scan(rounds[-1]))))

    def on_button_pressed(self) -> None:
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            for aps in self._scenario.rounds:
                repository.save_scan(_scan(aps))
        except StorageError as error:
            logging.getLogger(__name__).exception("No se pudo guardar el escenario")
            self.notify(str(error), title="Error", severity="error", markup=False)
            return
        self.notify(_("Guardado en el historial como SIMULADO."))


def _scan(aps: tuple[LabAp, ...]) -> Scan:
    observations = tuple(ap.observe() for ap in aps)
    return Scan("lab", _("Laboratorio (ficticio)"), True, datetime.now(UTC), observations)


def _cells(number: int, ap: LabAp) -> tuple[str, ...]:
    unknown = "?"
    return (
        str(number),
        _("(oculto)") if ap.hidden else ssid_text(ap.ssid),
        ap.bssid,
        ap.band,
        str(ap.channel),
        str(ap.rssi_dbm),
        unknown if ap.damaged else ap.security,
        unknown if ap.damaged else _("sí") if ap.wps else _("no"),
        unknown if ap.damaged else ap.pmf,
    )


def _feedback(scenario: Scenario, answer: int) -> Content:
    if answer != scenario.correct:
        return Content.from_markup(
            f"[$text-error]✖ {_('No es correcto.')}[/] {_('Inténtalo de nuevo.')}"
        )
    lines = [
        Content.from_markup(f"[$text-success]✔ {_('Correcto.')}[/]"),
        Content(scenario.explanation),
        Content(""),
        Content(_("Hallazgos que debe producir una auditoría:")),
        *(map(_expected, scenario.expected) if scenario.expected else [Content(_("  ninguno"))]),
    ]
    return Content("\n").join(lines)


def _expected(item: Expected) -> Content:
    return Content(f"  • {SEVERITY[item.severity]}, {CERTAINTY[item.certainty]}: {item.text}")
