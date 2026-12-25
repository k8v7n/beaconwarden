"""Device & Adapter Information: datos del adaptador y diagnóstico."""

import logging
from typing import TYPE_CHECKING, cast

from textual import work
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widgets import Footer, Static
from textual.worker import get_current_worker

from beaconwarden.domain.adapters import Adapter, Check, diagnose
from beaconwarden.errors import SourceError
from beaconwarden.i18n import _
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

STATE = {
    "connected": _("conectado"),
    "disconnected": _("sin conexión"),
    "busy": _("conectando"),
    "not_ready": _("no disponible"),
}
STATUS = {
    "yes": f"[$text-success]✔ {_('disponible')}[/]",
    "limited": f"[$text-warning]▲ {_('sin confirmar')}[/]",
    "no": f"[$text-error]✖ {_('no disponible')}[/]",
}


class AdaptersScreen(ModuleScreen):
    BINDINGS = [("r", "refresh_adapters", _("Actualizar"))]

    def compose(self) -> ComposeResult:
        yield VerticalScroll(id="adapters")
        yield Footer()

    def on_mount(self) -> None:
        self.action_refresh_adapters()

    def action_refresh_adapters(self) -> None:
        self._show(_card(_("CONSULTANDO"), Content(_("Leyendo los adaptadores…"))))
        self._load()

    @work(thread=True, exclusive=True)
    def _load(self) -> None:
        try:
            adapters = cast("BeaconWardenApp", self.app).adapters()
        except SourceError as error:
            logging.getLogger(__name__).exception("No se pudieron leer los adaptadores")
            cards = [_card("ERROR", Content(f"{error}\n{error.hint}".strip()))]
        else:
            cards = [
                card
                for adapter in adapters
                for card in (
                    _card(adapter.name, _details(adapter)),
                    _card(_("DIAGNÓSTICO"), Content("\n").join(map(_check, diagnose(adapter)))),
                )
            ] or [
                _card(
                    _("SIN ADAPTADOR"),
                    Content(
                        _(
                            "No se ha encontrado ningún adaptador Wi-Fi. Comprueba que esté "
                            "conectado y activado.\nEl laboratorio funciona sin adaptador."
                        )
                    ),
                )
            ]
        if not get_current_worker().is_cancelled:
            self.app.call_from_thread(self._show, *cards)

    def _show(self, *cards: Static) -> None:
        container = self.query_one("#adapters")
        container.remove_children()
        container.mount(*cards)


def _card(title: str, body: Content) -> Static:
    card = Static(body, classes="card")
    card.border_title = Content(title)
    return card


def _details(adapter: Adapter) -> Content:
    unknown = _("no indicado por el sistema")
    yes_no = {True: _("sí"), False: _("no"), None: unknown}
    driver = " · ".join(filter(None, (adapter.driver, adapter.driver_date)))
    rows = (
        (_("Modelo"), adapter.model),
        (_("Fabricante"), adapter.manufacturer or unknown),
        (_("Dirección MAC"), adapter.mac or unknown),
        (_("Controlador"), driver or unknown),
        (_("Estado"), STATE[adapter.state]),
        (_("Radio encendida"), yes_no[adapter.radio_on]),
        (_("Bandas"), ", ".join(adapter.bands or ()) or unknown),
        (
            _("Estándares"),
            "802.11 " + "/".join(adapter.standards) if adapter.standards else unknown,
        ),
        (_("Admite WPA3"), yes_no[adapter.wpa3]),
        (_("Admite PMF"), yes_no[adapter.pmf]),
    )
    return Content("\n").join(
        Content.assemble((f"{label:<17}", "$text-muted"), value) for label, value in rows
    )


def _check(check: Check) -> Content:
    return Content.from_markup(
        f"{STATUS[check.status]}  [b]$name[/]\n   [$text-muted]$reason[/]",
        name=check.name,
        reason=check.reason,
    )
