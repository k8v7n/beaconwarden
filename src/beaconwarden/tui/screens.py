"""Pantallas de los módulos propios del núcleo."""

import logging
from datetime import datetime
from typing import TYPE_CHECKING, cast

from pydantic import ValidationError
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.screen import Screen
from textual.widgets import Button, Footer, Input, Label, Select, Static, Switch

from beaconwarden import __author__, __license__, __version__, config
from beaconwarden.errors import ConfigError
from beaconwarden.i18n import _

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


class ModuleScreen(Screen[None]):
    BINDINGS = [("escape", "app.pop_screen", _("Volver"))]


class SettingsScreen(ModuleScreen):
    def compose(self) -> ComposeResult:
        app = cast("BeaconWardenApp", self.app)
        with VerticalScroll(classes="panel") as panel:
            panel.border_title = _("CONFIGURACIÓN")
            with Horizontal(classes="field"):
                yield Label(_("Animaciones"))
                yield Switch(app.config.animation, id="animation")
            with Horizontal(classes="field"):
                yield Label(_("Detalle de los logs"))
                yield Select(
                    [(level, level) for level in LOG_LEVELS],
                    value=app.config.log_level,
                    allow_blank=False,
                    id="log-level",
                )
            with Horizontal(classes="field"):
                yield Label(_("Carpeta de informes"))
                yield Input(
                    app.config.reports_dir,
                    placeholder=str(app.config_path.parent / "reports"),
                    id="reports-dir",
                )
            yield Button(_("Guardar"), variant="primary", id="save")
            yield Static(
                Content.from_markup(
                    "[$text-muted]" + _("Carpeta de datos") + "[/]\n$path",
                    path=app.config_path.parent,
                ),
                classes="note",
            )
        yield Footer()

    def on_button_pressed(self) -> None:
        app = cast("BeaconWardenApp", self.app)
        try:
            new = config.Config.model_validate(
                app.config.model_dump()
                | {
                    "animation": self.query_one("#animation", Switch).value,
                    "log_level": self.query_one("#log-level", Select).value,
                    "reports_dir": self.query_one("#reports-dir", Input).value,
                }
            )
        except ValidationError:
            self.notify(
                _("La carpeta de informes debe ser una ruta completa, como C:\\Informes."),
                title="Error",
                severity="error",
                markup=False,
            )
            return
        try:
            config.save(new, app.config_path)
        except ConfigError as error:
            logging.getLogger(__name__).exception("No se pudo guardar la configuración")
            self.notify(str(error), title="Error", severity="error", markup=False)
            return
        app.apply_config(new)
        self.notify(_("Configuración guardada."))


class HelpScreen(ModuleScreen):
    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="panel") as panel:
            panel.border_title = _("AYUDA")
            yield Static(
                _(
                    "[b $primary]Teclas[/]\n"
                    "  ↑ ↓      Moverse por el menú\n"
                    "  Intro    Abrir un módulo\n"
                    "  Tab      Cambiar de control\n"
                    "  Esc      Volver al dashboard\n"
                    "  q        Salir\n\n"
                    "[b $primary]Módulos[/]\n"
                    "  Cada uno muestra abajo sus teclas.\n"
                    "  Laboratory permite practicar sin adaptador.\n\n"
                    "[b $primary]Uso autorizado[/]\n"
                    "  Solo para redes propias, laboratorios o auditorías con autorización\n"
                    "  expresa. BeaconWarden no ataca redes ni captura credenciales.\n\n"
                    "[b $primary]Privacidad[/]\n"
                    "  Los datos se guardan en este equipo y no se envían a terceros."
                )
            )
        yield Footer()


class AboutScreen(ModuleScreen):
    def compose(self) -> ComposeResult:
        rows = (
            (_("Autor y creador"), __author__),
            (_("Versión"), __version__),
            (_("Licencia"), __license__),
            (_("Ejecución"), datetime.now().strftime("%d/%m/%Y %H:%M")),
            (_("Repositorio"), _("pendiente de publicar en GitHub")),
        )
        with VerticalScroll(classes="panel") as panel:
            panel.border_title = "ABOUT KEVIN ALFREDO"
            yield Static(
                "[b $primary]BeaconWarden[/]\n"
                + _("Suite de auditoría pasiva y análisis de seguridad Wi-Fi.")
                + "\n"
            )
            for label, value in rows:
                yield Static(Content.from_markup(f"[$text-muted]{label:<17}[/]$value", value=value))
        yield Footer()
