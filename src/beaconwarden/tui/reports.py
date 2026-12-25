"""Security Reports: crear el informe de una auditoría guardada."""

import logging
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Label, Static, Switch

from beaconwarden import report
from beaconwarden.domain.audit import Audit, Result
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.tui.history import notify_error
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp


class ReportsScreen(ModuleScreen):
    def compose(self) -> ComposeResult:
        yield Static(_("Elige una auditoría y pulsa Intro para crear su informe."), classes="hint")
        yield DataTable(id="audits", cursor_type="row")
        yield Static(id="reports-empty", classes="hint")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns(_("Nombre"), _("Fecha"), _("Origen"), _("Redes"))
        try:
            audits = cast("BeaconWardenApp", self.app).repository.audits()
        except StorageError as error:
            notify_error(self, error)
            return
        for id_, name, at, simulated, networks in audits:
            table.add_row(
                Text(name),
                at.astimezone().strftime("%d/%m/%Y %H:%M"),
                _("SIMULADO") if simulated else _("real"),
                str(networks),
                key=str(id_),
            )
        if not audits:
            self.query_one("#reports-empty", Static).update(
                _("Todavía no hay auditorías guardadas. Crea una en Security Audit.")
            )

    @on(DataTable.RowSelected)
    def _open(self, event: DataTable.RowSelected) -> None:
        from beaconwarden.tui.audit import evaluate_audit

        try:
            audit = cast("BeaconWardenApp", self.app).repository.load_audit(
                int(event.row_key.value or 0)
            )
        except StorageError as error:
            notify_error(self, error)
            return
        self.app.push_screen(ReportScreen(audit, evaluate_audit(audit)))


class ReportScreen(ModalScreen[None]):
    BINDINGS = [("escape", "dismiss(None)", _("Volver"))]

    def __init__(self, audit: Audit, results: tuple[Result, ...]) -> None:
        super().__init__()
        self._audit, self._results = audit, results
        self._html: Path | None = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog small") as dialog:
            dialog.border_title = _("INFORME HTML Y JSON")
            yield Static(self._audit.name, markup=False)
            with Horizontal(classes="consent"):
                yield Switch(True, id="masked")
                yield Label(_("Ocultar nombres de red y BSSID\n(recomendado para compartir)"))
            yield Static(
                _("El nombre y el alcance que escribiste aparecerán siempre."), classes="hint"
            )
            yield Static(id="report-result", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(_("Crear"), variant="primary", id="create")
                yield Button(_("Abrir HTML"), id="open", disabled=True)
                yield Button(_("Cerrar"), id="close")

    @on(Button.Pressed, "#close")
    def _close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#create")
    def _create(self) -> None:
        masked = self.query_one("#masked", Switch).value
        data = report.build(self._audit, self._results, masked, datetime.now().astimezone())
        result = self.query_one("#report-result", Static)
        try:
            self._html, _json = report.write(
                data, cast("BeaconWardenApp", self.app).reports_folder()
            )
        except StorageError as error:
            logging.getLogger(__name__).exception("No se pudo guardar el informe")
            result.update(f"{error}\n{error.hint}")
            return
        result.update(_("Creado, junto con su JSON:\n{path}").format(path=self._html))
        self.query_one("#open", Button).disabled = False

    @on(Button.Pressed, "#open")
    def _open(self) -> None:
        if self._html and not webbrowser.open(self._html.as_uri()):
            self.notify(_("No se pudo abrir el navegador."), severity="warning")
