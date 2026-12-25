"""Ventanas compartidas: lista de elementos guardados y confirmación de borrado."""

import logging
from collections.abc import Callable, Iterable
from typing import Any, Generic, TypeVar

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Static

from beaconwarden.errors import StorageError
from beaconwarden.i18n import _

T = TypeVar("T")


class HistoryScreen(ModalScreen[T | None], Generic[T]):
    """Devuelve el elemento que se abre. La primera columna lo identifica al borrarlo."""

    BINDINGS = [
        ("escape", "dismiss(None)", _("Volver")),
        ("b", "delete", _("Borrar")),
    ]

    def __init__(
        self,
        title: str,
        columns: tuple[str, ...],
        rows: Callable[[], Iterable[tuple[int, tuple[str, ...]]]],
        load: Callable[[int], T],
        delete: Callable[[int], None],
    ) -> None:
        super().__init__()
        self._title, self._columns = title, columns
        self._rows, self._load, self._delete = rows, load, delete

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog") as dialog:
            dialog.border_title = self._title
            yield DataTable(id="saved", cursor_type="row")
            yield Static(_("Intro: abrir · b: borrar · Esc: volver"), classes="hint")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns(*self._columns)
        self._reload()

    def _reload(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        try:
            for id_, cells in self._rows():
                table.add_row(*map(Text, cells), key=str(id_))
        except StorageError as error:
            notify_error(self, error)

    @on(DataTable.RowSelected)
    def _open(self, event: DataTable.RowSelected) -> None:
        try:
            item = self._load(int(event.row_key.value or 0))
        except StorageError as error:
            notify_error(self, error)
            return
        self.dismiss(item)

    def action_delete(self) -> None:
        table = self.query_one(DataTable)
        if not table.row_count:
            return
        id_ = int(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value or 0)
        name = str(table.get_row_at(table.cursor_row)[0])

        def delete(confirmed: bool | None) -> None:
            if not confirmed:
                return
            try:
                self._delete(id_)
            except StorageError as error:
                notify_error(self, error)
            self._reload()

        self.app.push_screen(ConfirmScreen(_("¿Borrar «{name}»?").format(name=name)), delete)


class ConfirmScreen(ModalScreen[bool]):
    BINDINGS = [("escape", "dismiss(False)", _("Cancelar"))]

    def __init__(self, question: str) -> None:
        super().__init__()
        self._question = question

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog small"):
            yield Static(f"{self._question}\n{_('No se puede deshacer.')}", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(_("Cancelar"), id="no")
                yield Button(_("Borrar"), variant="error", id="yes")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")


def notify_error(screen: Screen[Any], error: StorageError) -> None:
    logging.getLogger(__name__).error(str(error), exc_info=error)
    screen.notify(str(error), title="Error", severity="error", markup=False)
