"""Packet Analysis: resumen de capturas PCAP y PCAPNG ya existentes, sin leer su contenido."""

import io
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, cast

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Label,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)
from textual.worker import get_current_worker

from beaconwarden import report
from beaconwarden.domain.anomalies import Anomaly
from beaconwarden.domain.packets import LINKS, Packet, dissect
from beaconwarden.domain.traffic import (
    Aliases,
    Show,
    Traffic,
    detect,
    find,
    is_group,
    is_mac,
    moment,
    summarize,
)
from beaconwarden.errors import BeaconWardenError, SourceError, StorageError
from beaconwarden.i18n import _
from beaconwarden.sources.capture import Metadata, read
from beaconwarden.sources.oui import vendor
from beaconwarden.sources.sample_capture import sample
from beaconwarden.tui.anomalies import describe
from beaconwarden.tui.history import notify_error
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

# shortcut: los paquetes se guardan en memoria; para capturas mayores habría que indexar en disco.
MAX_PACKETS = 200_000
MAX_ROWS = 1000
MAX_ALERTS = 100  # Dibujar miles bloquearía la interfaz.


@dataclass(frozen=True)
class Capture:
    name: str
    simulated: bool
    metadata: Metadata
    packets: list[Packet]
    traffic: Traffic
    cut: bool  # Había más paquetes que MAX_PACKETS.
    aliases: Aliases
    hidden_alerts: tuple[Anomaly, ...]
    full_alerts: tuple[Anomaly, ...]


def analyze(
    name: str, simulated: bool, stream: BinaryIO, cancelled: Callable[[], bool] = lambda: False
) -> Capture:
    metadata = Metadata()
    packets: list[Packet] = []
    frames = read(stream, metadata)
    for number, frame in enumerate(islice(frames, MAX_PACKETS), start=1):
        if cancelled():
            break
        packets.append(dissect(number, frame.link, frame.at, frame.length, frame.data))
    cut = next(frames, None) is not None
    aliases = Aliases()
    return Capture(
        name,
        simulated,
        metadata,
        packets,
        summarize(packets),
        cut,
        aliases,
        detect(packets, metadata.secrets, aliases),
        detect(packets, metadata.secrets, str),
    )


class PacketsScreen(ModuleScreen):
    def __init__(self) -> None:
        super().__init__()
        self._capture: Capture | None = None

    def compose(self) -> ComposeResult:
        yield Input(placeholder=_("Ruta de un archivo .pcap o .pcapng, e Intro"), id="capture-path")
        with Horizontal(classes="buttons", id="capture-buttons"):
            yield Button(_("Abrir"), variant="primary", id="open-capture")
            yield Button(_("Ejemplo"), id="open-sample")
            yield Button(_("Guardar resumen"), id="save-summary", disabled=True)
            yield Label(_("Direcciones"))
            yield Switch(id="addresses")
        yield Static(
            _("Usa solo capturas propias o autorizadas. Se leen las cabeceras, no el contenido."),
            id="scan-status",
            markup=False,
        )
        with TabbedContent(id="capture"):
            with TabPane(_("Resumen"), id="tab-summary"), VerticalScroll():
                yield Static(id="capture-summary")
            with TabPane(_("Indicios"), id="tab-alerts"), VerticalScroll():
                yield Static(id="capture-alerts")
            with TabPane(_("Protocolos"), id="tab-protocols"):
                yield DataTable(id="protocols", cursor_type="row")
            with TabPane(_("Equipos"), id="tab-devices"):
                yield DataTable(id="devices", cursor_type="row")
            with TabPane(_("Paquetes"), id="tab-packets"):
                yield Input(
                    placeholder=_(
                        "Filtro e Intro: protocolo:dns puerto:443 origen:ip-1 tamaño:500"
                    ),
                    id="filter",
                )
                yield Static(id="matches", classes="hint", markup=False)
                yield DataTable(id="packets", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#protocols", DataTable).add_columns(
            _("Protocolo"), _("Paquetes"), "%", _("Tamaño")
        )
        self.query_one("#devices", DataTable).add_columns(
            _("Dirección"), _("Fabricante"), _("Paquetes"), _("Enviado"), _("Recibido")
        )
        self.query_one("#packets", DataTable).add_columns(
            "N.º", _("Segundo"), _("Protocolo"), _("Origen"), _("Destino"), "Bytes", _("Detalle")
        )
        self.query_one("#capture-path").focus()

    @on(Button.Pressed, "#open-capture")
    @on(Input.Submitted, "#capture-path")
    def _open(self) -> None:
        # «Copiar como ruta de acceso», en Windows, añade comillas.
        text = self.query_one("#capture-path", Input).value.strip().strip('"')
        if text:
            self._load(Path(text).expanduser())

    @on(Button.Pressed, "#open-sample")
    def _open_sample(self) -> None:
        self._load(None)

    @work(thread=True, exclusive=True)
    def _load(self, path: Path | None) -> None:
        """Sin ruta, analiza la captura simulada."""
        worker = get_current_worker()

        def show(function: Callable[..., None], *arguments: object) -> None:
            if not worker.is_cancelled:
                self.app.call_from_thread(function, *arguments)

        show(self._status, _("Leyendo la captura…"))
        try:
            if path is None:
                stream: BinaryIO = io.BytesIO(sample())
                name = _("Captura simulada")
            else:
                if not path.is_file():
                    raise SourceError(_("No existe ese archivo."), _("Comprueba la ruta."))
                stream, name = path.open("rb"), path.name
            with stream:
                capture = analyze(name, path is None, stream, lambda: worker.is_cancelled)
        except OSError:
            logging.getLogger(__name__).exception("No se pudo leer la captura")
            show(self._status, _("No se puede leer el archivo. Comprueba sus permisos."))
        except BeaconWardenError as error:
            show(self._status, f"{error} {error.hint}")
        else:
            show(self._received, capture)

    def _status(self, message: str) -> None:
        self.query_one("#scan-status", Static).update(message)

    def _received(self, capture: Capture) -> None:
        self._capture = capture
        self.query_one("#save-summary", Button).disabled = False
        self._refresh()

    @property
    def _show(self) -> Show:
        visible = self.query_one("#addresses", Switch).value
        return str if visible or not self._capture else self._capture.aliases

    @on(Switch.Changed, "#addresses")
    def _refresh(self) -> None:
        if not (c := self._capture):
            return
        t, visible = c.traffic, self.query_one("#addresses", Switch).value
        alerts = c.full_alerts if visible else c.hidden_alerts
        self._status(
            " · ".join(
                (
                    _("SIMULADO") if c.simulated else _("real"),
                    c.name,
                    _("{n} paquetes").format(n=number(t.packets)),
                    _("indicios: {n}").format(n=len(alerts)),
                )
            )
        )
        self.query_one("#capture-summary", Static).update(
            Content("\n").join(
                Content.assemble((f"{name:<15}", "$text-muted"), value)
                for name, value in overview(c)
            )
        )
        lines = [
            Content.styled(
                _("Ningún indicio demuestra un ataque: indica qué conviene revisar."),
                "$text-muted",
            )
        ]
        for alert in alerts[:MAX_ALERTS]:
            lines += describe(alert)
        if len(alerts) > MAX_ALERTS:
            lines += [
                Content(""),
                Content(
                    _("Se muestran {n} de {total}. El resumen guardado los incluye todos.").format(
                        n=MAX_ALERTS, total=number(len(alerts))
                    )
                ),
            ]
        if not alerts:
            lines += [Content(""), Content(_("No se ha observado nada fuera de lo habitual."))]
        self.query_one("#capture-alerts", Static).update(Content("\n").join(lines))

        table = self.query_one("#protocols", DataTable)
        table.clear()
        for name, count in t.protocols.most_common():
            table.add_row(
                name,
                number(count),
                f"{100 * count / t.packets:.1f}".replace(".", ","),
                size(t.protocol_bytes[name]),
            )
        table = self.query_one("#devices", DataTable)
        table.clear()
        for address, count in t.device_packets.most_common(MAX_ROWS):
            table.add_row(
                self._show(address),
                _("grupo")
                if is_group(address)
                else Text(vendor(address) if is_mac(address) else "—"),
                number(count),
                size(t.sent[address]),
                size(t.received[address]),
            )
        self._filter()

    @on(Input.Submitted, "#filter")
    def _filter(self) -> None:
        if not (c := self._capture):
            return
        field = self.query_one("#filter", Input)
        try:
            found = find(c.packets, field.value, self._show)
        except ValueError:
            field.add_class("invalid")
            self.query_one("#matches", Static).update(_("puerto y tamaño necesitan un número."))
            return
        field.remove_class("invalid")
        message = _("Coinciden {n} de {total}.").format(
            n=number(len(found)), total=number(len(c.packets))
        )
        if len(found) > MAX_ROWS:
            message += " " + _("Se muestran los primeros {n}.").format(n=number(MAX_ROWS))
        self.query_one("#matches", Static).update(message)
        table = self.query_one("#packets", DataTable)
        table.clear()
        for p in found[:MAX_ROWS]:
            table.add_row(
                str(p.number),
                "—" if p.at is None else f"{p.at - (c.traffic.start or 0):.3f}".replace(".", ","),
                p.protocol,
                self._show(p.source) or "—",
                self._show(p.target) or "—",
                str(p.size),
                _detail(p),
            )

    @on(Button.Pressed, "#save-summary")
    def _save(self) -> None:
        if not (c := self._capture):
            return
        try:
            path = report.write_text(
                summary_text(c),
                _("captura-simulada") if c.simulated else _("captura"),
                datetime.now().astimezone(),
                cast("BeaconWardenApp", self.app).reports_folder(),
            )
        except StorageError as error:
            notify_error(self, error)
            return
        self.notify(
            _("Guardado sin direcciones en {path}").format(path=path), timeout=10, markup=False
        )


def overview(c: Capture) -> list[tuple[str, str]]:
    t, m = c.traffic, c.metadata
    links = ", ".join(LINKS.get(n, _("tipo {n}, no compatible").format(n=n)) for n in m.links)
    rows = [
        (_("Archivo"), c.name),
        (_("Formato"), m.format),
        (_("Enlace"), links or "—"),
        (_("Creada con"), " · ".join(filter(None, (m.application, m.system))) or "—"),
        (_("Inicio"), moment(t.start)),
        (_("Fin"), moment(t.end)),
        (_("Duración"), f"{t.seconds:.1f} s".replace(".", ",")),
        (_("Paquetes"), number(t.packets)),
        (_("Tamaño"), size(t.size)),
        (
            _("Equipos"),
            _("{n} direcciones").format(n=number(sum(not is_group(a) for a in t.device_packets))),
        ),
        (_("Protocolos"), ", ".join(name for name, _n in t.protocols.most_common(8)) or "—"),
    ]
    if t.seconds:
        rows.append((_("Media"), _("{n} por segundo").format(n=size(t.size / t.seconds))))
    if t.frames:
        kinds = ", ".join(f"{name} {number(n)}" for name, n in t.frames.most_common(8))
        rows.append((_("Tramas Wi-Fi"), kinds))
    if signals := [p.signal for p in c.packets if p.signal is not None]:
        rows.append((_("Señal"), f"{min(signals)} … {max(signals)} dBm"))
    if channels := sorted({p.frequency for p in c.packets if p.frequency}):
        rows.append((_("Frecuencias"), ", ".join(f"{f} MHz" for f in channels[:8])))
    if m.damaged:
        rows.append((_("Aviso"), _("El archivo está dañado o incompleto: se ha leído una parte.")))
    if c.cut:
        rows.append(
            (_("Aviso"), _("Solo se analizan los primeros {n}.").format(n=number(MAX_PACKETS)))
        )
    return rows


def summary_text(c: Capture) -> str:
    """Resumen para compartir: las direcciones siempre van con alias."""
    title = _("RESUMEN DE CAPTURA · BeaconWarden")
    lines = [title, "=" * len(title), ""]
    if c.simulated:
        lines += [_("DATOS SIMULADOS"), ""]
    lines += [f"{name}: {value}" for name, value in overview(c)]
    lines += ["", _("PROTOCOLOS")]
    lines += [
        f"- {name}: {number(n)} · {size(c.traffic.protocol_bytes[name])}"
        for name, n in c.traffic.protocols.most_common()
    ]
    lines += ["", _("INDICIOS (ninguno demuestra un ataque)")]
    for a in c.hidden_alerts:
        lines.append(f"- {a.title} ({_('confianza')} {a.confidence})")
        lines += [f"    {text}" for text in (*a.evidence, a.explanation, a.advice)]
    if not c.hidden_alerts:
        lines.append(_("- Nada fuera de lo habitual."))
    lines += [
        "",
        _("Solo se han leído las cabeceras. Los protocolos de TCP y UDP se deducen del puerto."),
    ]
    return "\n".join(lines) + "\n"


def _detail(p: Packet) -> str:
    parts = [p.info]
    if p.retry:
        parts.append(_("repetida"))
    if p.signal is not None:
        parts.append(f"{p.signal} dBm")
    return " · ".join(filter(None, parts))


def number(value: int) -> str:
    return f"{value:,}".replace(",", ".")


def size(value: float) -> str:
    if value < 1000:
        return f"{value:.0f} B"
    scale, unit = next(
        ((scale, unit) for scale, unit in ((1e3, "KB"), (1e6, "MB")) if value < scale * 1000),
        (1e9, "GB"),
    )
    return f"{value / scale:.1f} {unit}".replace(".", ",")
