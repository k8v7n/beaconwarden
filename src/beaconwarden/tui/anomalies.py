"""Network Anomaly Detection: inventario autorizado, indicios y vigilancia."""

from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widgets import DataTable, Footer, Static

from beaconwarden.domain.anomalies import Anomaly, detect
from beaconwarden.domain.networks import Network, Scan, parse
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.sources.oui import vendor
from beaconwarden.tui.history import ConfirmScreen, notify_error
from beaconwarden.tui.live import OBSERVE_SECONDS, LiveScreen, read_networks

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

COLORS = {"alta": "$text-error", "media": "$text-warning", "baja": "$text-primary"}


class AnomaliesScreen(LiveScreen):
    BINDINGS = [
        ("space", "toggle_own", _("Añadir o quitar")),
        ("s", "scan(True)", _("Escanear")),
        ("o", "observe", _("Vigilar")),
    ]

    def __init__(self, exercise: tuple[Scan, Scan] | None = None) -> None:
        """`exercise`: inventario y lectura del laboratorio. No se guarda nada."""
        super().__init__()
        self._exercise = exercise
        self._simulated = exercise is not None
        self._networks: list[Network] = []
        self._rows: list[Network] = []
        self._inventory: dict[str, Network] = {}
        self._history: dict[str, list[int]] = {}
        self._alerts: tuple[Anomaly, ...] = ()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        # En el laboratorio, estas teclas actuarían sobre las redes y el inventario reales.
        return not self._exercise or action not in ("toggle_own", "scan", "observe")

    def compose(self) -> ComposeResult:
        yield Static(id="scan-status", markup=False)
        yield DataTable(id="heard", cursor_type="row")
        with VerticalScroll(id="alert-box") as box:
            box.border_title = _("INDICIOS")
            yield Static(id="alerts")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns(
            _("Estado"), "SSID", "dBm", _("Canal"), _("Seguridad"), _("Fabricante"), "BSSID"
        )
        table.focus()
        if self._exercise:
            inventory, scan = self._exercise
            self._inventory = {n.bssid: n for n in read_networks(inventory)}
            self._received(scan, sorted(read_networks(scan), key=lambda n: -n.rssi))
            return
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            self._inventory = {o.bssid: parse(o, vendor(o.bssid)) for o in repository.inventory()}
            for _at, simulated, observation in repository.observations():
                if not simulated:
                    self._history.setdefault(observation.bssid, []).append(observation.rssi_dbm)
        except StorageError as error:
            notify_error(self, error)
        self.action_scan(False)

    def _status(self, message: str) -> None:
        self.query_one("#scan-status", Static).update(message)

    def _received(self, scan: Scan, networks: list[Network]) -> None:
        self._simulated, self._networks = scan.simulated, networks
        previous = {a.key for a in self._alerts}
        self._refresh()
        new = [a for a in self._alerts if a.key not in previous]
        if self._observing and new:
            self.app.bell()
            self.notify(
                "\n".join(f"{a.title} ({_('confianza')} {a.confidence})" for a in new[:3]),
                title=_("Indicios nuevos: {n}").format(n=len(new)),
                severity="warning",
                markup=False,
            )

    def action_observe(self) -> None:
        super().action_observe()
        if not self._observing and not self._busy:
            self._show_summary()

    def _refresh(self) -> None:
        visible = {n.bssid for n in self._networks}
        absent = [n for b, n in self._inventory.items() if b not in visible]
        self._rows = [*self._networks, *absent]
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        for n in self._rows:
            table.add_row(
                self._state(n, n.bssid in visible),
                Text(n.name),
                str(n.rssi) if n.bssid in visible else "—",
                str(n.channel),
                n.security,
                Text(n.vendor),
                n.bssid,
            )
        table.move_cursor(row=row)
        self._alerts = detect(self._networks, list(self._inventory.values()), self._history)
        self.query_one("#alerts", Static).update(self._report())
        self._show_summary()

    def _state(self, network: Network, visible: bool) -> str:
        if network.bssid in self._inventory:
            return _("✔ autorizada") if visible else _("✔ no visible")
        if self._history and network.bssid not in self._history:
            return _("nueva")
        return "·"

    def _show_summary(self) -> None:
        parts = [
            _("SIMULADO") if self._simulated else _("real"),
            _("{n} redes").format(n=len(self._networks)),
            _("{n} en el inventario").format(n=len(self._inventory)),
            _("indicios: {n}").format(n=len(self._alerts)),
        ]
        if self._observing:
            parts.append(_("vigilando cada {n} s").format(n=OBSERVE_SECONDS))
        self._status(" · ".join(parts))

    def _report(self) -> Content:
        if not self._inventory:
            return Content(
                _(
                    "Añade tus puntos de acceso al inventario con la barra espaciadora. Hazlo "
                    "cuando sepas que son los tuyos: todo se compara con ellos."
                )
            )
        lines = [
            Content.styled(
                _(
                    "La confianza indica cuánto conviene investigarlo. Ningún indicio demuestra un "
                    "ataque."
                ),
                "$text-muted",
            )
        ]
        for alert in self._alerts:
            lines += [
                Content(""),
                Content.styled(alert.title, "b"),
                Content.styled(
                    _("Confianza {n}").format(n=alert.confidence), COLORS[alert.confidence]
                ),
                *(Content(f"  • {text}") for text in alert.evidence),
                Content.assemble((_("Explicación: "), "$text-muted"), alert.explanation),
                Content.assemble((_("Qué hacer: "), "$text-muted"), alert.advice),
            ]
        if not self._alerts:
            lines += [Content(""), Content(_("Nada fuera de lo esperado en esta lectura."))]
        if not self._history and not self._exercise:
            lines += [
                Content(""),
                Content.styled(
                    _("Guarda análisis con g en Wireless Discovery para detectar redes nuevas."),
                    "$text-muted",
                ),
            ]
        return Content("\n").join(lines)

    @on(DataTable.RowSelected)
    def action_toggle_own(self) -> None:
        if not self._rows or self._exercise:
            return
        network = self._rows[self.query_one(DataTable).cursor_row]
        if network.bssid not in self._inventory:
            self._save(network, add=True)
            return

        def remove(confirmed: bool | None) -> None:
            if confirmed:
                self._save(network, add=False)

        question = _("¿Quitar «{name}» del inventario?").format(name=network.name)
        self.app.push_screen(ConfirmScreen(question), remove)

    def _save(self, network: Network, add: bool) -> None:
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            if add:
                repository.add_to_inventory(network.observation)
                self._inventory[network.bssid] = network
            else:
                repository.remove_from_inventory(network.bssid)
                self._inventory.pop(network.bssid, None)
        except StorageError as error:
            notify_error(self, error)
            return
        self._refresh()
