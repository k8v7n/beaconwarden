"""Wireless Discovery: redes cercanas, filtros, cambios e historial."""

import logging
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widgets import DataTable, Footer, Input, Static, TabbedContent, TabPane
from textual.worker import get_current_worker

from beaconwarden.domain.networks import Network, Scan, changes, filter_networks, parse
from beaconwarden.errors import BeaconWardenError, StorageError
from beaconwarden.export import networks_csv
from beaconwarden.i18n import _
from beaconwarden.sources.oui import vendor
from beaconwarden.tui.history import HistoryScreen, notify_error
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

logger = logging.getLogger(__name__)
OBSERVE_SECONDS = 15


class DiscoveryScreen(ModuleScreen):
    BINDINGS = [
        ("s", "scan(True)", _("Escanear")),
        ("o", "observe", _("Observar")),
        ("g", "save", _("Guardar")),
        ("h", "history", _("Historial")),
        ("e", "export", "CSV"),
        ("f", "focus_filter", _("Filtrar")),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._scan: Scan | None = None
        self._networks: list[Network] = []
        self._visible: list[Network] = []
        self._stored = False
        self._busy = False
        self._log: list[str] = []

    def compose(self) -> ComposeResult:
        yield Static(id="scan-status", markup=False)
        yield Input(
            placeholder=_("Filtrar: texto, canal:6, seguridad:wpa2, señal:-65…"), id="filter"
        )
        yield DataTable(id="found", cursor_type="row")
        with TabbedContent(id="more"):
            with TabPane(_("Detalle"), id="tab-detail"), VerticalScroll():
                yield Static(id="detail")
            with TabPane(_("Cambios"), id="tab-changes"), VerticalScroll():
                yield Static(_("Todavía no hay cambios."), id="changes", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#found", DataTable)
        table.add_columns(
            "SSID", "dBm", _("Canal"), _("Banda"), _("Seguridad"), "WPS", "PMF", _("Fabricante"),
            "BSSID",
        )  # fmt: skip
        table.focus()
        self._observer = self.set_interval(OBSERVE_SECONDS, self._observe, pause=True)
        self._observing = False
        self.action_scan(False)

    def _observe(self) -> None:
        self.action_scan(True)

    def action_scan(self, active: bool) -> None:
        if self._busy:
            return
        self._busy = True
        self._status(_("Buscando redes…") if active else _("Leyendo las redes conocidas…"))
        self._read(active)

    @work(thread=True)
    def _read(self, active: bool) -> None:
        worker = get_current_worker()
        try:
            scan = cast("BeaconWardenApp", self.app).scan(active)
        except BeaconWardenError as error:
            logger.exception("No se pudieron leer las redes")
            if not worker.is_cancelled:
                self.app.call_from_thread(self._failed, error)
            return
        networks = read_networks(scan)
        if not worker.is_cancelled:
            self.app.call_from_thread(self._received, scan, networks)

    def _failed(self, error: BeaconWardenError) -> None:
        self._busy = False
        self._set_observing(False)
        self._status(f"{error} {error.hint}".strip())

    def _received(self, scan: Scan, networks: list[Network]) -> None:
        self._busy = False
        # Solo se comparan lecturas en directo consecutivas, no con un análisis del historial.
        if self._scan and not self._stored:
            time = scan.at.astimezone().strftime("%H:%M:%S")
            new = [f"{time}  {line}" for line in changes(self._networks, networks)]
            if new:
                self._log = [*new, *self._log][:200]
                self.query_one("#changes", Static).update("\n".join(self._log))
        self._show_scan(scan, networks, stored=False)

    def _show_scan(self, scan: Scan, networks: list[Network], stored: bool) -> None:
        self._scan, self._stored = scan, stored
        self._networks = sorted(networks, key=lambda n: -n.rssi)
        self._refresh()

    @on(Input.Changed, "#filter")
    def _refresh(self) -> None:
        if self._scan is None:
            return
        box = self.query_one("#filter", Input)
        try:
            self._visible = filter_networks(self._networks, box.value)
        except ValueError:
            box.add_class("invalid")
            self._status(_("Canal, frecuencia y señal necesitan un número. Ejemplo: canal:6"))
            return
        box.remove_class("invalid")
        table = self.query_one("#found", DataTable)
        selected = self._selected()
        table.clear()
        for network in self._visible:
            table.add_row(*map(Text, _cells(network)), key=network.bssid)
        if selected and any(n.bssid == selected for n in self._visible):
            table.move_cursor(row=table.get_row_index(selected))
        self._show_detail()
        self._status(self._summary())

    def _selected(self) -> str | None:
        table = self.query_one("#found", DataTable)
        if not table.row_count:
            return None
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value

    @on(DataTable.RowHighlighted, "#found")
    def _show_detail(self) -> None:
        selected = self._selected()
        network = next((n for n in self._visible if n.bssid == selected), None)
        self.query_one("#detail", Static).update(
            network_detail(network) if network else Content(_("Ninguna red que mostrar."))
        )

    def _status(self, message: str) -> None:
        self.query_one("#scan-status", Static).update(message)

    def _summary(self) -> str:
        assert self._scan is not None  # noqa: S101 - lo garantizan quienes llaman.
        parts = [
            _("SIMULADO") if self._scan.simulated else _("real"),
            self._scan.at.astimezone().strftime("%d/%m/%Y %H:%M:%S"),
            _("{shown} de {total} redes").format(
                shown=len(self._visible), total=len(self._networks)
            ),
        ]
        if self._stored:
            parts.insert(0, _("HISTORIAL"))
        elif self._observing:
            parts.append(_("observando cada {n} s").format(n=OBSERVE_SECONDS))
        elif len(self._networks) < 2:
            parts.append(_("pulsa s para buscar más"))
        return " · ".join(parts)

    def _set_observing(self, observing: bool) -> None:
        self._observing = observing
        if observing:
            self._observer.reset()
            self._observer.resume()
        else:
            self._observer.pause()

    def action_observe(self) -> None:
        self._set_observing(not self._observing)
        if self._observing:
            self.action_scan(True)
        elif self._scan and not self._busy:
            self._status(self._summary())

    def action_focus_filter(self) -> None:
        self.query_one("#filter").focus()

    @on(Input.Submitted, "#filter")
    def _leave_filter(self) -> None:
        self.query_one("#found").focus()

    def action_save(self) -> None:
        if self._scan is None or not self._networks:
            self.notify(_("No hay redes que guardar."), severity="warning")
            return
        if self._stored:
            self.notify(_("Este análisis ya está en el historial."), severity="warning")
            return
        try:
            cast("BeaconWardenApp", self.app).repository.save_scan(self._scan)
        except StorageError as error:
            notify_error(self, error)
            return
        self.notify(_("Análisis guardado en este equipo."))

    def action_export(self) -> None:
        if self._scan is None or not self._visible:
            self.notify(_("No hay redes que exportar."), severity="warning")
            return
        folder = cast("BeaconWardenApp", self.app).config_path.parent / "exports"
        try:
            path = networks_csv(self._visible, folder, self._scan.simulated)
        except StorageError as error:
            notify_error(self, error)
            return
        self.notify(
            _("{path}\nContiene nombres y BSSID: revísalo antes de compartirlo.").format(path=path),
            title=_("Exportado"),
            markup=False,
        )

    def action_history(self) -> None:
        self._set_observing(False)
        repository = cast("BeaconWardenApp", self.app).repository

        def rows() -> list[tuple[int, tuple[str, ...]]]:
            return [
                (
                    scan.id,
                    (
                        scan.at.astimezone().strftime("%d/%m/%Y %H:%M:%S"),
                        _("SIMULADO") if scan.simulated else _("real"),
                        str(scan.networks),
                        scan.adapter,
                    ),
                )
                for scan in repository.scans()
            ]

        self.app.push_screen(
            HistoryScreen(
                _("HISTORIAL"),
                (_("Fecha"), _("Origen"), _("Redes"), _("Adaptador")),
                rows,
                repository.load_scan,
                repository.delete_scan,
            ),
            self._open_stored,
        )

    def _open_stored(self, scan: Scan | None) -> None:
        if scan:
            self._show_scan(scan, read_networks(scan), stored=True)
        elif self._scan and not self._busy:
            self._status(self._summary())


def read_networks(scan: Scan) -> list[Network]:
    return [parse(o, vendor(o.bssid)) for o in scan.observations]


def _bars(rssi: int) -> str:
    return "▂▄▆█"[: sum(rssi >= limit for limit in (-85, -75, -65, -55))]


def _wps(network: Network) -> str:
    return "?" if network.wps is None else _("sí") if network.wps else _("no")


def _cells(n: Network) -> tuple[str, ...]:
    return (
        n.name, f"{n.rssi} {_bars(n.rssi)}", str(n.channel), n.band, n.security, _wps(n),
        n.pmf or "?", n.vendor, n.bssid,
    )  # fmt: skip


def network_detail(n: Network) -> Content:
    not_announced = _("no lo anuncia")
    rows = (
        ("SSID", n.name),
        ("BSSID", n.bssid),
        (_("Fabricante"), n.vendor),
        (_("Señal"), f"{n.rssi} dBm {_bars(n.rssi)}"),
        (_("Canal"), f"{n.channel} · {n.observation.frequency_mhz} MHz · {n.band}"),
        (_("Seguridad"), n.security),
        (_("Cifrado"), ", ".join(n.ciphers) or not_announced),
        ("PMF (802.11w)", n.pmf or "?"),
        (_("WPS anunciado"), _wps(n)),
        (_("Generación"), f"Wi-Fi {n.wifi}" if n.wifi else not_announced),
        (_("Tipo"), _("entre equipos (ad hoc)") if n.ad_hoc else _("punto de acceso")),
        (_("Dispositivos"), not_announced if n.stations is None else str(n.stations)),
        (_("Uso del canal"), not_announced if n.load_percent is None else f"{n.load_percent} %"),
        (_("País"), n.country or not_announced),
    )
    lines = [Content.assemble((f"{label:<15}", "$text-muted"), value) for label, value in rows]
    if n.incomplete:
        lines.append(
            Content.styled(_("Trama incompleta: los datos con «?» no se conocen."), "$text-warning")
        )
    return Content("\n").join(lines)
