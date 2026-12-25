"""Security Reports: crear el informe de una auditoría guardada."""

import logging
import webbrowser
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Footer, Label, Static, Switch
from textual.worker import get_current_worker

from beaconwarden import pdf, report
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

        audit_id = int(event.row_key.value or 0)
        try:
            audit = cast("BeaconWardenApp", self.app).repository.load_audit(audit_id)
        except StorageError as error:
            notify_error(self, error)
            return
        open_report(self, audit, evaluate_audit(audit), audit_id)


def open_report(
    screen: Screen[Any], audit: Audit, results: tuple[Result, ...], audit_id: int | None
) -> None:
    """Abre la ventana del informe de una auditoría, con sus notas si está guardada."""
    notes: list[tuple[datetime, str]] = []
    if audit_id is not None:
        try:
            saved = cast("BeaconWardenApp", screen.app).repository.notes(audit_id)
            notes = [(at, text) for _id, at, text in saved]
        except StorageError as error:
            notify_error(screen, error)  # El informe se puede crear sin ellas.

    def write(masked: bool, with_notes: bool, folder: Path) -> Path:
        now = datetime.now().astimezone()
        data = report.build(audit, results, masked, now, notes if with_notes else ())
        return report.write(data, folder)[0]

    screen.app.push_screen(ReportScreen(audit.name, write, len(notes)))


class ReportScreen(ModalScreen[None]):
    """`write` recibe si se ocultan identificadores, si van las notas y la carpeta."""

    BINDINGS = [("escape", "dismiss(None)", _("Volver"))]

    def __init__(
        self, name: str, write: Callable[[bool, bool, Path], Path], notes: int = 0
    ) -> None:
        super().__init__()
        self._audit_name, self._write, self._notes = name, write, notes
        self._html: Path | None = None
        self._pdf: Path | None = None

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog small") as dialog:
            dialog.border_title = _("CREAR INFORME")
            yield Static(self._audit_name, markup=False)
            with Horizontal(classes="consent"):
                yield Switch(True, id="masked")
                yield Label(_("Ocultar nombres de red y BSSID\n(recomendado para compartir)"))
            with Horizontal(classes="consent"):
                yield Switch(True, id="pdf")
                yield Label(_("Crear también el PDF\n(usa Microsoft Edge)"))
            if self._notes:
                with Horizontal(classes="consent"):
                    yield Switch(False, id="with-notes")
                    yield Label(
                        _("Incluir tus notas ({n})\n(se copian tal cual)").format(n=self._notes)
                    )
            yield Static(
                _("El nombre y el alcance que escribiste aparecerán siempre."), classes="hint"
            )
            yield Static(id="report-result", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(_("Crear"), variant="primary", id="create")
                yield Button(_("Abrir HTML"), id="open", disabled=True)
                yield Button(_("Abrir PDF"), id="open-pdf", disabled=True)
                yield Button(_("Cerrar"), id="close")

    @on(Button.Pressed, "#close")
    def _close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#create")
    def _create(self) -> None:
        masked = self.query_one("#masked", Switch).value
        with_notes = bool(self._notes) and self.query_one("#with-notes", Switch).value
        self._html = self._pdf = None
        for id_ in ("#open", "#open-pdf"):
            self.query_one(id_, Button).disabled = True
        try:
            self._html = self._write(
                masked, with_notes, cast("BeaconWardenApp", self.app).reports_folder()
            )
        except StorageError as error:
            logging.getLogger(__name__).exception("No se pudo guardar el informe")
            self._show(f"{error}\n{error.hint}")
            return
        self.query_one("#open", Button).disabled = False
        if self.query_one("#pdf", Switch).value:
            self.query_one("#create", Button).disabled = True
            self._show(_("Creando el PDF…"))
            self._create_pdf(self._html)
        else:
            self._done("HTML, JSON y CSV")

    @work(thread=True)
    def _create_pdf(self, html: Path) -> None:
        worker = get_current_worker()
        try:
            result: Path | StorageError = pdf.create(html)
        except StorageError as error:
            result = error
        if not worker.is_cancelled:
            self.app.call_from_thread(self._pdf_finished, result)

    def _pdf_finished(self, result: Path | StorageError) -> None:
        self.query_one("#create", Button).disabled = False
        if isinstance(result, StorageError):
            self._done("HTML, JSON y CSV", f"\n\n{result} {result.hint}")
            return
        self._pdf = result
        self.query_one("#open-pdf", Button).disabled = False
        self._done("HTML, JSON, CSV y PDF")

    def _done(self, formats: str, note: str = "") -> None:
        if self._html:
            self._show(
                _("Creado en {formats}:\n{path}").format(
                    formats=formats, path=self._html.with_suffix("")
                )
                + note
            )

    def _show(self, message: str) -> None:
        self.query_one("#report-result", Static).update(message)

    @on(Button.Pressed, "#open")
    @on(Button.Pressed, "#open-pdf")
    def _open(self, event: Button.Pressed) -> None:
        path = self._html if event.button.id == "open" else self._pdf
        if path and not webbrowser.open(path.as_uri()):
            self.notify(_("No se pudo abrir el archivo."), severity="warning")
