"""Network Intelligence: historial de cada red y comparación de análisis guardados."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.content import Content
from textual.widgets import DataTable, Footer, Static, TabbedContent, TabPane

from beaconwarden import report
from beaconwarden.domain.audit import Audit, Finding, Result, evaluate
from beaconwarden.domain.history import Point, compare_audits, evolution, timeline
from beaconwarden.domain.models import SEVERITY, Observation
from beaconwarden.domain.networks import Network, Scan, changes, parse
from beaconwarden.errors import StorageError
from beaconwarden.i18n import _
from beaconwarden.sources.oui import vendor
from beaconwarden.tui.audit import COLORS, evaluate_audit, finding_lines
from beaconwarden.tui.discovery import network_detail
from beaconwarden.tui.history import notify_error
from beaconwarden.tui.live import read_networks
from beaconwarden.tui.reports import ReportScreen
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

_ORDER = list(SEVERITY)


@dataclass(frozen=True)
class _Known:
    """Una red y todas sus observaciones guardadas, de la más antigua a la más reciente."""

    simulated: bool
    seen: list[tuple[datetime, Observation]]
    latest: Network
    findings: tuple[Finding, ...]

    @property
    def risk(self) -> int:
        return max((_ORDER.index(f.rule.severity) for f in self.findings), default=-1)


class IntelligenceScreen(ModuleScreen):
    BINDINGS = [("c", "compare", _("Comparar análisis"))]

    def __init__(self) -> None:
        super().__init__()
        self._known: list[_Known] = []
        self._points: dict[tuple[bool, str], list[Point]] = {}

    def compose(self) -> ComposeResult:
        yield Static(id="scan-status", markup=False)
        yield DataTable(id="found", cursor_type="row")
        with TabbedContent(id="more"):
            with TabPane(_("Resumen"), id="tab-summary"), VerticalScroll():
                yield Static(id="summary")
            with TabPane(_("Evolución"), id="tab-evolution"), VerticalScroll():
                yield Static(id="evolution", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#found", DataTable)
        table.add_column(_("Riesgo"), width=11)
        table.add_columns("SSID", _("Seguridad"), _("Veces"), _("Última vez"), _("Origen"), "BSSID")
        table.focus()
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            rows = repository.observations()
            audits = [repository.load_audit(id_) for id_, *_rest in repository.audits()]
        except StorageError as error:
            notify_error(self, error)
            return
        self._known = _group(rows)
        self._points = evolution((audit, evaluate_audit(audit)) for audit in audits)
        for item in self._known:
            severity = _ORDER[item.risk] if item.risk >= 0 else None
            table.add_row(
                Content.styled(SEVERITY[severity], COLORS[severity]) if severity else "—",
                Text(item.latest.name),
                item.latest.security,
                str(len(item.seen)),
                _date(item.seen[-1][0]),
                _origin(item.simulated),
                item.latest.bssid,
            )
        self.query_one("#scan-status", Static).update(
            _("{n} redes en el historial · primero, las de mayor riesgo").format(n=len(self._known))
            if self._known
            else _("El historial está vacío. Guarda un análisis con g en Wireless Discovery.")
        )

    @on(DataTable.RowHighlighted, "#found")
    def _show(self, event: DataTable.RowHighlighted) -> None:
        if event.cursor_row >= len(self._known):
            return
        item = self._known[event.cursor_row]
        self.query_one("#summary", Static).update(_summary(item))
        self.query_one("#evolution", Static).update(
            _evolution(item, self._points.get((item.simulated, item.latest.bssid), []))
        )

    def action_compare(self) -> None:
        self.app.push_screen(CompareScreen())


class CompareScreen(ModuleScreen):
    BINDINGS = [("space", "choose", _("Elegir")), ("i", "report", _("Informe"))]

    def __init__(self) -> None:
        super().__init__()
        self._chosen: list[str] = []
        self._pair: list[tuple[Audit, tuple[Result, ...]]] = []  # Auditorías comparadas.

    def compose(self) -> ComposeResult:
        yield Static(
            _("Elige dos análisis o dos auditorías con la barra espaciadora."), classes="hint"
        )
        yield DataTable(id="saved-items", cursor_type="row")
        with VerticalScroll(id="comparison-box"):
            yield Static(id="comparison", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_column("", key="mark")
        table.add_columns(_("Fecha"), _("Tipo"), _("Nombre"), _("Redes"), _("Origen"))
        repository = cast("BeaconWardenApp", self.app).repository
        try:
            items = [
                (s.at, f"scan-{s.id}", _("análisis"), s.adapter, s.networks, s.simulated)
                for s in repository.scans()
            ] + [
                (at, f"audit-{id_}", _("auditoría"), name, networks, simulated)
                for id_, name, at, simulated, networks in repository.audits()
            ]
        except StorageError as error:
            notify_error(self, error)
            return
        for at, key, kind, name, networks, simulated in sorted(items, reverse=True):
            table.add_row(
                "·", _date(at), kind, Text(name), str(networks), _origin(simulated), key=key
            )
        if len(items) < 2:
            self._result(_("Hacen falta al menos dos análisis guardados."))

    def _result(self, message: str) -> None:
        self.query_one("#comparison", Static).update(message)
        self.query_one("#comparison-box").scroll_home(animate=False)

    @on(DataTable.RowSelected)
    def action_choose(self) -> None:
        table = self.query_one(DataTable)
        if not table.row_count:
            return
        key = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        if key in self._chosen:
            self._chosen.remove(key)
        else:
            self._chosen = [*self._chosen[-1:], key]
        for row in table.rows:
            table.update_cell(row, "mark", "✔" if row.value in self._chosen else "·")
        self._pair = []
        if len(self._chosen) < 2:
            self._result(_("Elige otro para comparar."))
            return
        try:
            self._result(self._compare())
        except StorageError as error:
            notify_error(self, error)

    def action_report(self) -> None:
        if not self._pair:
            self.notify(_("Elige antes dos auditorías para comparar."), severity="warning")
            return
        before, after = self._pair

        def write(masked: bool, _with_notes: bool, folder: Path) -> Path:
            now = datetime.now().astimezone()
            return report.write_comparison(
                report.build_comparison(before, after, masked, now), folder
            )[0]

        self.app.push_screen(ReportScreen(f"{before[0].name} → {after[0].name}", write))

    def _compare(self) -> str:
        repository = cast("BeaconWardenApp", self.app).repository
        scans: list[Scan] = []
        audits: list[Audit] = []
        # Por orden de guardado: decide si dos tienen la misma hora.
        for key in sorted(self._chosen, key=lambda key: int(key.partition("-")[2])):
            kind, _separator, id_ = key.partition("-")
            if kind == "scan":
                scans.append(repository.load_scan(int(id_)))
            else:
                audits.append(repository.load_audit(int(id_)))
        if scans and audits:
            return _(
                "Elige dos del mismo tipo: una auditoría solo guarda las redes que elegiste,\n"
                "así que las demás parecerían haber desaparecido."
            )
        audits.sort(key=lambda a: a.scan.at)
        before, after = [a.scan for a in audits] or sorted(scans, key=lambda s: s.at)
        if before.simulated != after.simulated:
            return _("No se puede comparar un análisis real con uno simulado.")
        lines = [f"{_date(before.at)} → {_date(after.at)}"]
        if before.adapter != after.adapter:
            lines.append(_("Aviso: son adaptadores distintos y pueden no ver las mismas redes."))
        if audits:
            first, second = audits
            lines.append(_("Ambas se evalúan con las reglas actuales."))
            self._pair = [(first, evaluate_audit(first)), (second, evaluate_audit(second))]
            lines.append(_("Pulsa i para crear el informe comparativo."))
            found = compare_audits(self._pair[0][1], self._pair[1][1])
        else:
            lines.append(_("«Ya no aparece» no significa apagada: pudo no captarse esa vez."))
            found = changes(read_networks(before), read_networks(after))
        return "\n".join([*lines, "", *(found or [_("Sin diferencias.")])])


def _group(rows: list[tuple[datetime, bool, Observation]]) -> list[_Known]:
    """Reúne las observaciones por red, sin mezclar las reales con las simuladas."""
    groups: dict[tuple[bool, str], list[tuple[datetime, Observation]]] = {}
    for at, simulated, observation in rows:
        groups.setdefault((simulated, observation.bssid), []).append((at, observation))
    known = []
    for (simulated, bssid), seen in groups.items():
        latest = parse(seen[-1][1], vendor(bssid))
        (result,) = evaluate([latest], [latest])
        known.append(_Known(simulated, seen, latest, result.findings))
    # Dos ordenaciones: a igual riesgo, primero la vista hace menos tiempo.
    known.sort(key=lambda k: k.seen[-1][0], reverse=True)
    return sorted(known, key=lambda k: -k.risk)


def _summary(item: _Known) -> Content:
    if item.findings:
        lines = [Content.styled(_("Qué conviene revisar"), "b $primary")]
        for number, finding in enumerate(item.findings, start=1):
            lines += finding_lines(number, finding)
    else:
        lines = [Content(_("Nada que corregir en lo que anuncia la red."))]
    lines += [
        Content(""),
        Content.styled(_("Ficha técnica, según la última observación"), "b $primary"),
        network_detail(item.latest),
    ]
    return Content("\n").join(lines)


def _evolution(item: _Known, points: list[Point]) -> str:
    signal = [o.rssi_dbm for _at, o in item.seen]
    lines = [
        _("Vista {n} veces, del {a} al {b}").format(
            n=len(item.seen), a=_date(item.seen[0][0]), b=_date(item.seen[-1][0])
        ),
        _("Señal: de {a} a {b} dBm  {graph}").format(
            a=min(signal), b=max(signal), graph=_graph(signal[-40:])
        ),
        "",
    ]
    if points:
        lines += [_("Nota en tus auditorías, con las reglas actuales"), *map(_point, points), ""]
    changed = timeline((at, parse(o)) for at, o in item.seen)
    lines += [f"{_date(at)}  {line}" for at, line in reversed(changed)]
    if not changed:
        lines.append(_("Sin cambios de nombre, canal ni seguridad entre observaciones."))
    return "\n".join(lines)


def _point(point: Point) -> str:
    score = _("sin nota") if point.score is None else str(point.score)
    filled = round((point.score or 0) / 10)
    count = Counter(rule.severity for rule in point.findings)
    found = ", ".join(f"{SEVERITY[key]}: {count[key]}" for key in reversed(_ORDER) if count[key])
    return (
        f"{_date(point.at)}  {'█' * filled}{'░' * (10 - filled)} {score:>8}"
        f"  {found or _('sin hallazgos')} · {point.audit}"
    )


def _graph(signal: list[int]) -> str:
    """Escala fija, de -90 a -30 dBm, para poder comparar unas redes con otras."""
    return "".join("▁▂▃▄▅▆▇█"[min(7, max(0, (dbm + 90) * 8 // 60))] for dbm in signal)


def _date(at: datetime) -> str:
    return at.astimezone().strftime("%d/%m/%Y %H:%M")


def _origin(simulated: bool) -> str:
    return _("SIMULADO") if simulated else _("real")
