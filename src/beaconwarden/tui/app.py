"""Aplicación principal y dashboard."""

import logging
from collections.abc import Callable
from pathlib import Path
from typing import cast

from rich.segment import Segments
from rich.traceback import Traceback
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import Footer, OptionList, Static
from textual.widgets.option_list import Option
from textual.worker import get_current_worker

from beaconwarden import __author__, __version__, system
from beaconwarden.config import Config
from beaconwarden.domain.adapters import Adapter
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import SourceError, StorageError
from beaconwarden.i18n import _
from beaconwarden.storage.repository import Repository, Summary
from beaconwarden.tui.adapters import STATE
from beaconwarden.tui.modules import MODULES

LOGO = r"""
   .  · ─ ─ ·  .
 (   (   ◉   )   )
   '  · ─┬─ ·  '
         │
""".strip("\n")

THEME = Theme(
    name="beaconwarden",
    primary="#22d3ee",
    secondary="#3b82f6",
    accent="#3b82f6",
    success="#34d399",
    warning="#fbbf24",
    error="#f87171",
    foreground="#d5e3ea",
    background="#070b10",
    surface="#0c131b",
    panel="#13202c",
    dark=True,
    variables={"text-muted": "#8aa1b0"},
)

SEVERITIES = (
    ("critical", _("críticas"), "$text-error"),
    ("high", _("altas"), "$text-error"),
    ("medium", _("medias"), "$text-warning"),
    ("low", _("bajas"), "$text-primary"),
)


class Dashboard(Screen[None]):
    BINDINGS = [("q", "app.quit", _("Salir"))]

    def compose(self) -> ComposeResult:
        with Horizontal(id="banner"):
            yield Static(LOGO, id="logo", markup=False)
            yield Static(
                f"[b $primary]B E A C O N W A R D E N[/]  [$text-muted]v{__version__}[/]\n"
                f"[$text-success]{_('Escucha. Analiza. Protege.')}[/]\n"
                f"[$text-muted]{_('por')} {__author__}[/]",
                id="title",
            )
        with Horizontal(id="body"):
            menu = OptionList(*map(_menu_option, range(len(MODULES))), id="menu")
            menu.border_title = _("MÓDULOS")
            yield menu
            with VerticalScroll(id="status"):
                for panel_id, title in (
                    ("system", _("SISTEMA")),
                    ("components", _("COMPONENTES")),
                    ("activity", _("ACTIVIDAD")),
                ):
                    panel = Static(id=panel_id, classes="card")
                    panel.border_title = title
                    yield panel
        yield Footer()

    def _show_system(self, adapter: str) -> None:
        self.query_one("#system", Static).update(
            _rows(
                (_("Sistema"), system.os_name()),
                (_("Permisos"), _("administrador") if system.is_admin() else _("usuario estándar")),
                (_("Adaptador"), adapter),
            )
        )

    @work(thread=True, exclusive=True)
    def _load_adapters(self) -> None:
        try:
            adapters = self._app.adapters()
        except SourceError as error:
            logging.getLogger(__name__).exception("No se pudieron leer los adaptadores")
            text = str(error)
        else:
            text = ", ".join(f"{a.model} ({STATE[a.state]})" for a in adapters) or _("ninguno")
        if not get_current_worker().is_cancelled:
            self.app.call_from_thread(self._show_system, text)

    def on_mount(self) -> None:
        self._show_system(_("consultando…"))
        banner = self.query_one("#banner")
        banner.styles.opacity = 0.0
        banner.styles.animate("opacity", 1.0, duration=0.6)

    def on_screen_resume(self) -> None:
        """Al volver de un módulo puede haber datos nuevos."""
        self._load_adapters()
        try:
            summary = self._app.repository.summary()
        except StorageError as error:
            logging.getLogger(__name__).exception("No se pudo leer el historial")
            database, activity = (
                Content.from_markup("[$text-error]✖ $error[/]", error=error),
                Content(_("Sin datos disponibles.")),
            )
        else:
            database = Content.from_markup(f"[$text-success]● {_('correcta')}[/]")
            activity = _activity(summary)
        ok = Content.from_markup(f"[$text-success]● {_('correcto')}[/]")
        self.query_one("#components", Static).update(
            _rows(
                (_("Configuración"), Content.from_markup(f"[$text-success]● {_('correcta')}[/]")),
                (_("Base de datos"), database),
                (_("Logs"), Content.assemble(ok, f" ({self._app.config.log_level})")),
            )
        )
        self.query_one("#activity", Static).update(activity)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        module = MODULES[event.option_index]
        if module.screen is None:
            self.notify(
                _("{name} todavía no está implementado.").format(name=module.name),
                title=_("No disponible todavía"),
                severity="warning",
            )
        else:
            self.app.push_screen(module.screen())

    @property
    def _app(self) -> "BeaconWardenApp":
        return cast("BeaconWardenApp", self.app)


class BeaconWardenApp(App[None]):
    TITLE = "BeaconWarden"
    CSS_PATH = "app.tcss"
    ENABLE_COMMAND_PALETTE = False
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (90, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (28, "-tall")]

    def __init__(
        self,
        config: Config,
        config_path: Path,
        repository: Repository,
        adapters: Callable[[], list[Adapter]],
        scan: Callable[[bool], Scan],
    ) -> None:
        super().__init__()
        self.adapters = adapters
        self.scan = scan
        self.config_path = config_path
        self.repository = repository
        self.register_theme(THEME)
        self.theme = THEME.name
        self.apply_config(config)

    def apply_config(self, config: Config) -> None:
        self.config = config
        self.animation_level = "full" if config.animation else "none"
        logging.getLogger("beaconwarden").setLevel(config.log_level)

    def _fatal_error(self) -> None:
        """Como el de Textual, pero sin imprimir variables: podrían contener una contraseña."""
        self.bell()
        traceback = Traceback(show_locals=False, width=None)
        self._exit_renderables.append(
            Segments(self.console.render(traceback, self.console.options))
        )
        self._close_messages_no_wait()

    def reports_folder(self) -> Path:
        custom = self.config.reports_dir
        return Path(custom) if custom else self.config_path.parent / "reports"

    def on_mount(self) -> None:
        self.push_screen(Dashboard())


def _menu_option(index: int) -> Option:
    module = MODULES[index]
    pending = "" if module.screen else f" [$text-warning]· {_('pendiente')}[/]"
    return Option(
        Content.from_markup(
            f"[$text-muted]{index + 1:>2}[/]  [b]$name[/]{pending}\n"
            "    [$text-muted]$description[/]",
            name=module.name,
            description=module.description,
        )
    )


def _rows(*rows: tuple[str, str | Content]) -> Content:
    return Content("\n").join(
        Content.assemble((f"{label:<15}", "$text-muted"), value) for label, value in rows
    )


def _activity(summary: Summary) -> Content:
    if summary.last_scan is None:
        return Content(_("Todavía no se ha realizado ningún análisis."))
    alerts = [
        Content.from_markup(f"[{color}]{name}: {summary.alerts[key]}[/]")
        for key, name, color in SEVERITIES
        if key in summary.alerts
    ]
    return _rows(
        (_("Último análisis"), " " + summary.last_scan.astimezone().strftime("%d/%m/%Y %H:%M")),
        (_("Origen"), " " + (_("SIMULADO") if summary.simulated else _("real"))),
        (_("Redes"), f" {summary.networks}"),
        (_("Alertas"), Content(" ") + (Content(", ").join(alerts) if alerts else _("ninguna"))),
    )
