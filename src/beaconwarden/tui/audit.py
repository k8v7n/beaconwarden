"""Security Audit: elegir redes, confirmar la autorización y ver los resultados."""

import logging
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Input, Label, Static, Switch
from textual.worker import get_current_worker

from beaconwarden.domain.audit import Audit, Finding, Result, evaluate
from beaconwarden.domain.models import CERTAINTY, SEVERITY
from beaconwarden.domain.networks import Network, Scan
from beaconwarden.errors import BeaconWardenError, StorageError
from beaconwarden.i18n import _
from beaconwarden.tui.discovery import read_networks
from beaconwarden.tui.history import HistoryScreen, notify_error
from beaconwarden.tui.reports import ReportScreen
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

COLORS = {
    "critical": "$text-error",
    "high": "$text-error",
    "medium": "$text-warning",
    "low": "$text-primary",
    "info": "$text-muted",
}


class AuditScreen(ModuleScreen):
    BINDINGS = [
        ("space", "choose", _("Elegir")),
        ("a", "audit", _("Auditar")),
        ("s", "scan(True)", _("Escanear")),
        ("h", "history", _("Historial")),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._scan: Scan | None = None
        self._networks: list[Network] = []
        self._chosen: set[str] = set()
        self._busy = False

    def compose(self) -> ComposeResult:
        yield Static(id="audit-status", markup=False)
        yield Static(_("Elige solo redes tuyas o que tengas permiso para auditar."), classes="hint")
        yield DataTable(id="candidates", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("  ", "SSID", "dBm", _("Seguridad"), "BSSID")
        self.action_scan(False)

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
            logging.getLogger(__name__).exception("No se pudieron leer las redes")
            if not worker.is_cancelled:
                self.app.call_from_thread(self._failed, error)
            return
        networks = sorted(read_networks(scan), key=lambda n: -n.rssi)
        if not worker.is_cancelled:
            self.app.call_from_thread(self._received, scan, networks)

    def _failed(self, error: BeaconWardenError) -> None:
        self._busy = False
        self._status(f"{error} {error.hint}".strip())

    def _received(self, scan: Scan, networks: list[Network]) -> None:
        self._busy = False
        self._scan, self._networks = scan, networks
        self._chosen &= {n.bssid for n in networks}
        self._refresh()

    def _refresh(self) -> None:
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        for n in self._networks:
            mark = "✔" if n.bssid in self._chosen else "·"
            table.add_row(*map(Text, (mark, n.name, str(n.rssi), n.security, n.bssid)))
        table.move_cursor(row=row)
        origin = _("SIMULADO") if self._scan and self._scan.simulated else _("real")
        self._status(
            _("{origin} · {chosen} elegidas de {total} redes").format(
                origin=origin, chosen=len(self._chosen), total=len(self._networks)
            )
        )

    def _status(self, message: str) -> None:
        self.query_one("#audit-status", Static).update(message)

    @on(DataTable.RowSelected)
    def action_choose(self) -> None:
        if self._networks:
            self._chosen ^= {self._networks[self.query_one(DataTable).cursor_row].bssid}
            self._refresh()

    def action_audit(self) -> None:
        if not self._chosen:
            self.notify(_("Elige al menos una red con la barra espaciadora."), severity="warning")
        elif not self._busy:
            self.app.push_screen(AuthorizationScreen(len(self._chosen)), self._start)

    def _start(self, form: tuple[str, str] | None) -> None:
        if form is None or self._scan is None:
            return
        audit = Audit(*form, self._scan, frozenset(self._chosen))
        screen = ResultsScreen(audit)
        try:
            cast("BeaconWardenApp", self.app).repository.save_audit(audit, screen.results)
        except StorageError as error:
            notify_error(self, error)  # Los resultados se muestran aunque no se guarden.
        self.app.push_screen(screen)

    def action_history(self) -> None:
        repository = cast("BeaconWardenApp", self.app).repository

        def rows() -> list[tuple[int, tuple[str, ...]]]:
            return [
                (
                    id_,
                    (
                        name,
                        at.astimezone().strftime("%d/%m/%Y %H:%M"),
                        _("SIMULADO") if simulated else _("real"),
                        str(networks),
                    ),
                )
                for id_, name, at, simulated, networks in repository.audits()
            ]

        def show(audit: Audit | None) -> None:
            if audit:
                self.app.push_screen(ResultsScreen(audit))

        self.app.push_screen(
            HistoryScreen(
                _("AUDITORÍAS"),
                (_("Nombre"), _("Fecha"), _("Origen"), _("Redes")),
                rows,
                repository.load_audit,
                repository.delete_audit,
            ),
            show,
        )


class AuthorizationScreen(ModalScreen[tuple[str, str] | None]):
    """Pide nombre, alcance y confirmación. Devuelve los dos primeros."""

    BINDINGS = [("escape", "dismiss(None)", _("Cancelar"))]

    def __init__(self, networks: int) -> None:
        super().__init__()
        self._networks = networks

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog small") as dialog:
            dialog.border_title = _("NUEVA AUDITORÍA · {n} redes").format(n=self._networks)
            yield Label(_("Nombre"))
            yield Input(id="audit-name", max_length=80)
            yield Label(_("Alcance autorizado"))
            yield Input(
                id="audit-scope", max_length=300, placeholder=_("Por ejemplo: red de mi casa")
            )
            with Horizontal(classes="consent"):
                yield Switch(id="authorized")
                yield Label(_("Son mías o tengo autorización expresa\ndel propietario."))
            yield Static(id="form-error", markup=False)
            with Horizontal(classes="buttons"):
                yield Button(_("Auditar"), variant="primary", id="start")
                yield Button(_("Cancelar"), id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        name = self.query_one("#audit-name", Input).value.strip()
        scope = self.query_one("#audit-scope", Input).value.strip()
        error = ""
        if not name:
            error = _("Escribe un nombre.")
        elif not scope:
            error = _("Indica el alcance autorizado.")
        elif not self.query_one("#authorized", Switch).value:
            error = _("Confirma que tienes autorización para continuar.")
        self.query_one("#form-error", Static).update(error)
        if not error:
            self.dismiss((name, scope))


def evaluate_audit(audit: Audit) -> tuple[Result, ...]:
    networks = read_networks(audit.scan)
    return evaluate([n for n in networks if n.bssid in audit.authorized], networks)


class ResultsScreen(ModuleScreen):
    BINDINGS = [("i", "report", _("Informe"))]

    def __init__(self, audit: Audit) -> None:
        super().__init__()
        self._audit = audit
        self.results = evaluate_audit(audit)

    def compose(self) -> ComposeResult:
        audit = self._audit
        origin = _("SIMULADO") if audit.scan.simulated else _("real")
        date = audit.scan.at.astimezone().strftime("%d/%m/%Y %H:%M")
        yield Static(f"{audit.name} · {origin} · {date}", id="audit-status", markup=False)
        yield Static(
            _("Alcance: {scope}. Puntuación orientativa: no es una certificación.").format(
                scope=audit.scope
            ),
            classes="hint",
            markup=False,
        )
        with Horizontal(classes="split"):
            yield DataTable(id="results", cursor_type="row")
            with VerticalScroll(id="result-box"):
                yield Static(id="result")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns(_("Nota"), "SSID", _("Hallazgos"))
        for result in self.results:
            value = result.score.value if result.score else None
            table.add_row(
                "—" if value is None else str(value),
                Text(result.network.name),
                str(len(result.findings)),
            )

    def action_report(self) -> None:
        self.app.push_screen(ReportScreen(self._audit, self.results))

    @on(DataTable.RowHighlighted)
    def _show(self, event: DataTable.RowHighlighted) -> None:
        self.query_one("#result", Static).update(_result(self.results[event.cursor_row]))
        self.query_one("#result-box").scroll_home(animate=False)


def _result(result: Result) -> Content:
    network = result.network
    lines = [
        Content.styled(network.name, "b $primary"),
        Content.styled(f"{network.bssid} · {network.security} · {network.vendor}", "$text-muted"),
        Content(""),
    ]
    score = result.score
    if score is None:
        lines.append(
            Content.styled(
                _("Fuera del alcance: no se audita, pero comparte nombre con una red elegida."),
                "$text-warning",
            )
        )
    else:
        if score.value is None:
            lines.append(Content.styled(_("Sin puntuación"), "b $text-warning"))
        else:
            filled = round(score.value / 5)
            color = (
                "$text-error"
                if score.value <= 25
                else "$text-warning"
                if score.value < 80
                else "$text-success"
            )
            lines.append(
                Content.styled(f"{'█' * filled}{'░' * (20 - filled)}  {score.value}/100", color)
            )
        lines += [Content(f"  {step}") for step in score.steps]
        lines.append(Content(_("  Evidencia disponible: {n} %").format(n=score.coverage)))
    lines.append(Content(""))
    if result.findings:
        lines.append(Content.styled(_("Hallazgos, por prioridad"), "b $primary"))
        for number, finding in enumerate(result.findings, start=1):
            lines += finding_lines(number, finding)
    else:
        lines.append(Content(_("Sin hallazgos en lo que anuncia la red.")))
    return Content("\n").join(lines)


def finding_lines(number: int, finding: Finding) -> list[Content]:
    rule = finding.rule
    kind = f"{SEVERITY[rule.severity]} · {CERTAINTY[rule.certainty]}"
    rows = (
        (_("Evidencia"), finding.evidence),
        (_("Impacto"), rule.impact),
        (_("Qué hacer"), rule.recommendation),
        (_("Referencia"), rule.reference),
    )
    return [
        Content(""),
        Content.assemble((f"{number}. {rule.title}", "b"), "\n", (kind, COLORS[rule.severity])),
        Content(rule.description),
        *(Content.assemble((f"{label}: ", "$text-muted"), value) for label, value in rows if value),
    ]
