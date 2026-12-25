"""Radio Frequency Analysis: ocupación de canales, cobertura y recomendación."""

from collections import Counter
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widgets import DataTable, Footer, Static, TabbedContent, TabPane

from beaconwarden.domain.adapters import Band
from beaconwarden.domain.channels import (
    BANDS,
    MIN_NETWORKS,
    OPTIONS,
    RELEVANT_DBM,
    Usage,
    current,
    enough_data,
    on_channel,
    rank,
)
from beaconwarden.domain.networks import Network, Scan
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.tui.history import notify_error
from beaconwarden.tui.live import LiveScreen, read_networks

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

STORED_SCANS = 20
LIMITS = _(
    "Cuenta las redes Wi-Fi que ve tu adaptador desde aquí. No mide interferencias físicas, como "
    "las de Bluetooth o un microondas."
)


class SpectrumScreen(LiveScreen):
    BINDINGS = [
        ("space", "choose", _("Es mía")),
        ("s", "scan(True)", _("Escanear")),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._scan: Scan | None = None
        self._networks: list[Network] = []
        self._own: set[str] = set()

    def compose(self) -> ComposeResult:
        yield Static(id="scan-status", markup=False)
        yield DataTable(id="heard", cursor_type="row")
        with TabbedContent(id="spectrum"):
            with TabPane(_("Canales"), id="tab-channels"), VerticalScroll():
                yield Static(id="channels")
            with TabPane(_("Recomendación"), id="tab-advice"), VerticalScroll():
                yield Static(id="advice")
            with TabPane(_("Evolución"), id="tab-trend"), VerticalScroll():
                yield Static(id="trend", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns(
            _("Mía"), "SSID", "dBm", _("Canal"), _("Ancho"), _("Banda"), _("Uso"), "BSSID"
        )
        table.focus()
        self.action_scan(False)

    def _status(self, message: str) -> None:
        self.query_one("#scan-status", Static).update(message)

    def _received(self, scan: Scan, networks: list[Network]) -> None:
        self._scan, self._networks = scan, networks
        self._refresh()

    def _refresh(self) -> None:
        assert self._scan is not None  # noqa: S101 - lo garantizan quienes llaman.
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        for n in self._networks:
            table.add_row(
                "✔" if n.bssid in self._own else "·",
                Text(n.name),
                str(n.rssi),
                str(n.channel),
                "?" if n.width is None else f"{n.width} MHz",
                n.band,
                "—" if n.load_percent is None else f"{n.load_percent} %",
                n.bssid,
            )
        table.move_cursor(row=row)
        self._status(
            _("{origin} · {n} redes · marca las tuyas con la barra espaciadora").format(
                origin=_("SIMULADO") if self._scan.simulated else _("real"), n=len(self._networks)
            )
        )
        self.query_one("#channels", Static).update(_channels(self._networks))
        self.query_one("#advice", Static).update(_advice(self._networks, self._own))
        self._show_trend(self._scan)

    def _show_trend(self, scan: Scan) -> None:
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            stored = [
                repository.load_scan(s.id)
                for s in [s for s in repository.scans() if s.simulated == scan.simulated][
                    :STORED_SCANS
                ]
            ]
        except StorageError as error:
            notify_error(self, error)
            return
        self.query_one("#trend", Static).update(
            _trend([scan, *stored], self._own)
            if stored
            else _("Guarda análisis con g en Wireless Discovery para ver la evolución.")
        )

    @on(DataTable.RowSelected)
    def action_choose(self) -> None:
        if self._networks:
            self._own ^= {self._networks[self.query_one(DataTable).cursor_row].bssid}
            self._refresh()


def _channels(networks: list[Network]) -> Content:
    lines = [Content.styled(LIMITS, "$text-muted")]
    for band in BANDS:
        here = [n for n in networks if n.band == band]
        lines += [Content(""), Content.styled(f"{band} · {_count(len(here))}", "b $primary")]
        if not here:
            lines.append(Content(_("Ninguna red visible. Puede que tu adaptador no la admita.")))
            continue
        primary = Counter(n.channel for n in here)
        shown = (
            range(1, 14)
            if band == "2,4 GHz"
            else sorted(primary.keys() | {o.first for o in OPTIONS[band]})
        )
        for channel in shown:
            total = len(on_channel(here, band, channel))
            own = primary[channel]
            lines.append(
                Content.assemble(
                    (f"{channel:>4} ", "$text-muted"),
                    ("█" * min(own, 30), "$primary"),
                    ("░" * min(total - own, 30), "$secondary"),
                    f" {total}" if total else "·",
                )
            )
        busiest, count = primary.most_common(1)[0]
        lines.append(
            Content(
                _("Canal más usado: {c}, con {n}. Señal más intensa: {dbm} dBm.").format(
                    c=busiest, n=_count(count), dbm=max(n.rssi for n in here)
                )
            )
        )
    lines += [
        Content(""),
        Content.assemble(
            ("█", "$primary"), _(" emite en ese canal   "), ("░", "$secondary"), _(" lo solapa")
        ),
    ]
    return Content("\n").join(lines)


def _advice(networks: list[Network], own: set[str]) -> Content:
    others = [n for n in networks if n.bssid not in own]
    mine = [n for n in networks if n.bssid in own]
    lines = [Content.styled(LIMITS, "$text-muted")]
    if not mine:
        lines.append(
            Content.styled(
                _("Marca tus redes: si no, tu propio router cuenta como ocupación."),
                "$text-warning",
            )
        )
    for band in BANDS:
        lines += [Content(""), Content.styled(band, "b $primary")]
        if not enough_data(networks, band):
            lines.append(
                Content(
                    _(
                        "Sin datos suficientes para recomendar: hacen falta {n} redes visibles y "
                        "alguna en esta banda. Prueba con s."
                    ).format(n=MIN_NETWORKS)
                )
            )
            continue
        ranking = rank(others, band)
        lines.append(Content(_verdict(ranking, [n for n in mine if n.band == band])))
        lines += [Content(f"  {_usage(usage)}") for usage in ranking]
        if ranking[0].option.radar:
            lines.append(
                Content(
                    _("  Comparte banda con radares: el router puede tardar o cambiar de canal.")
                )
            )
    if mine:
        lines += [Content(""), Content.styled(_("Cobertura en este punto"), "b $primary")]
        lines += [_coverage(n) for n in mine]
    lines += [
        Content(""),
        Content.styled(
            _(
                "Orden: menos redes con señal de {dbm} dBm o más, menos redes en total y menor "
                "señal. Comprueba qué canales permite tu país."
            ).format(dbm=RELEVANT_DBM),
            "$text-muted",
        ),
    ]
    return Content("\n").join(lines)


def _verdict(ranking: list[Usage], mine: list[Network]) -> str:
    best = ranking[0]
    options = [current(n) for n in mine]
    if options and all(
        any(u.option == option and u.order <= best.order for u in ranking) for option in options
    ):
        return _("Tu canal ya está entre los menos ocupados: no hace falta cambiarlo.")
    return _("Menos ocupado: {name}").format(name=best.option.name)


def _usage(usage: Usage) -> str:
    text = f"{usage.option.name:<8} {_count(len(usage.networks))}"
    if usage.networks:
        text += _(", {n} con señal relevante, máxima {dbm} dBm").format(
            n=usage.relevant, dbm=usage.strongest
        )
    if usage.load_percent is not None:
        text += _(", uso anunciado {n} %").format(n=usage.load_percent)
    return text


def _coverage(network: Network) -> Content:
    levels = (
        (-60, "$text-success", _("buena")),
        (-70, "$text-success", _("suficiente")),
        (-80, "$text-warning", _("débil: puede ir lenta; acerca el router o añade otro punto")),
    )
    worst = ("$text-error", _("muy débil: es probable que falle en este punto"))
    color, text = next((level[1:] for level in levels if network.rssi >= level[0]), worst)
    return Content.assemble(
        f"  {network.name} ({network.band}): {network.rssi} dBm, ", (text, color)
    )


def _trend(scans: list[Scan], own: set[str]) -> str:
    lines = [
        _("Redes por banda y canal menos ocupado, del más reciente al más antiguo."),
        "",
        " " * 18 + "".join(f"{band:<16}" for band in BANDS),
    ]
    for scan in scans:
        networks = read_networks(scan)
        others = [n for n in networks if n.bssid not in own]
        cells = "".join(f"{_trend_cell(networks, others, band):<16}" for band in BANDS)
        lines.append(f"{scan.at.astimezone():%d/%m/%Y %H:%M}  {cells}")
    return "\n".join(lines)


def _trend_cell(networks: list[Network], others: list[Network], band: Band) -> str:
    best = rank(others, band)[0].option.name if enough_data(networks, band) else "—"
    return f"{sum(n.band == band for n in networks)} → {best}"


def _count(number: int) -> str:
    return _("1 red") if number == 1 else _("{n} redes").format(n=number)
