"""Observaciones del usuario sobre una auditoría guardada."""

from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Static

from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.tui.history import ConfirmScreen, notify_error

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp


class NotesScreen(ModalScreen[None]):
    BINDINGS = [("escape", "dismiss(None)", _("Volver")), ("b", "delete", _("Borrar"))]

    def __init__(self, audit_id: int, name: str) -> None:
        super().__init__()
        self._audit_id, self._audit_name = audit_id, name
        self._notes: list[tuple[int, str]] = []

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog") as dialog:
            dialog.border_title = _("NOTAS")
            yield Static(self._audit_name, markup=False)
            yield Input(id="note", max_length=500, placeholder=_("Escribe una nota y pulsa Intro"))
            yield DataTable(id="notes", cursor_type="row")
            with VerticalScroll(id="note-box"):
                yield Static(id="note-text", markup=False)
            yield Static(
                _("Tab: ir a la lista · b: borrar · Esc: volver\nNo escribas contraseñas aquí."),
                classes="hint",
            )

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns(_("Fecha"), _("Nota"))
        self._reload()

    def _reload(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        self.query_one("#note-text", Static).update("")
        try:
            notes = cast("BeaconWardenApp", self.app).repository.notes(self._audit_id)
        except StorageError as error:
            notify_error(self, error)
            return
        self._notes = [(id_, text) for id_, _at, text in notes]
        for _id, at, text in notes:
            table.add_row(at.astimezone().strftime("%d/%m/%Y %H:%M"), Text(text))

    @on(DataTable.RowHighlighted)
    def _show(self, event: DataTable.RowHighlighted) -> None:
        if event.cursor_row < len(self._notes):
            self.query_one("#note-text", Static).update(self._notes[event.cursor_row][1])

    @on(Input.Submitted)
    def _add(self, event: Input.Submitted) -> None:
        if not (text := event.value.strip()):
            return
        try:
            cast("BeaconWardenApp", self.app).repository.add_note(self._audit_id, text)
        except StorageError as error:
            notify_error(self, error)  # Lo escrito se queda en el campo.
            return
        event.input.clear()
        self._reload()

    def action_delete(self) -> None:
        if not self._notes:
            return
        note_id = self._notes[self.query_one(DataTable).cursor_row][0]

        def delete(confirmed: bool | None) -> None:
            if not confirmed:
                return
            try:
                cast("BeaconWardenApp", self.app).repository.delete_note(note_id)
            except StorageError as error:
                notify_error(self, error)
            self._reload()

        self.app.push_screen(ConfirmScreen(_("¿Borrar esta nota?")), delete)
