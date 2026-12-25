"""Plugin Manager: aprobar, desactivar y ejecutar extensiones."""

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Static
from textual.worker import get_current_worker

from beaconwarden import config, plugins
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import BeaconWardenError, ConfigError, PluginError
from beaconwarden.i18n import _
from beaconwarden.plugins import PERMISSIONS, Manifest, Plugin, PluginResult
from beaconwarden.sources.scenarios import SCENARIOS
from beaconwarden.tui.live import read_networks
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp

_LEVELS = {
    "info": (_("Información"), "$text-primary"),
    "low": (_("Bajo"), "$text-primary"),
    "medium": (_("Medio"), "$text-warning"),
    "high": (_("Alto"), "$text-error"),
}
_STATES = {
    "activo": "$text-success",
    "inactivo": "$text-muted",
    "modificado": "$text-warning",
    "no válido": "$text-error",
}


class PluginsScreen(ModuleScreen):
    BINDINGS = [
        ("space", "toggle_active", _("Activar/quitar")),
        ("x", "run(False)", _("Ejecutar")),
        ("p", "run(True)", _("Simulado")),
        ("e", "examples", _("Ejemplos")),
        ("r", "reload", _("Recargar")),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._plugins: list[Plugin] = []
        self._busy = False

    def compose(self) -> ComposeResult:
        yield Static(id="scan-status", markup=False)
        yield DataTable(id="plugins", cursor_type="row")
        with VerticalScroll(id="plugin-box") as box:
            box.border_title = _("DETALLE")
            yield Static(id="plugin-detail")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns(_("Estado"), _("Nombre"), _("Versión"), _("Autor"), _("Carpeta"))
        table.focus()
        self.action_reload()

    @property
    def _app(self) -> "BeaconWardenApp":
        return cast("BeaconWardenApp", self.app)

    @property
    def _root(self) -> Path:
        return self._app.config_path.parent / "plugins"

    @property
    def _selected(self) -> Plugin | None:
        row = self.query_one(DataTable).cursor_row
        return self._plugins[row] if row < len(self._plugins) else None

    def action_reload(self) -> None:
        try:
            self._plugins = plugins.discover(self._root)
        except PluginError as error:
            self._error(error)
            return
        table = self.query_one(DataTable)
        row = table.cursor_row
        table.clear()
        approved = self._app.config.plugins
        for plugin in self._plugins:
            m = plugin.manifest
            table.add_row(
                plugin.state(approved),
                Text(m.name if m else "—"),
                Text(m.version if m else "—"),
                Text(m.author if m else "—"),
                Text(plugin.folder.name),
            )
        table.move_cursor(row=row)
        active = sum(p.state(approved) == "activo" for p in self._plugins)
        self._status(
            _("plugins: {n} · activos: {a} · {path}").format(
                n=len(self._plugins), a=active, path=self._root
            )
        )
        self._show_detail()

    def _status(self, message: str) -> None:
        self.query_one("#scan-status", Static).update(message)

    def _error(self, error: BeaconWardenError) -> None:
        self.notify(f"{error} {error.hint}".strip(), title="Error", severity="error", markup=False)

    @on(DataTable.RowHighlighted)
    def _show_detail(self) -> None:
        plugin = self._selected
        if plugin:
            detail = _detail(plugin, plugin.state(self._app.config.plugins))
        else:
            detail = Content(
                _(
                    "No hay plugins. Pulsa e para añadir dos ejemplos, o copia una carpeta en la "
                    "ruta de arriba y pulsa r."
                )
            )
        self.query_one("#plugin-detail", Static).update(detail)

    def action_examples(self) -> None:
        try:
            added = plugins.add_examples(self._root)
        except PluginError as error:
            self._error(error)
            return
        self.action_reload()
        self.notify(_("Ejemplos añadidos, sin activar: {n}.").format(n=added))

    @on(DataTable.RowSelected)
    def action_toggle_active(self) -> None:
        if not (plugin := self._selected):
            return
        manifest, state = plugin.manifest, plugin.state(self._app.config.plugins)
        if state == "activo":
            self._approve(plugin.folder.name, None)
        elif state == "no válido" or not manifest:
            self.notify(plugin.problem, severity="warning", markup=False)
        else:
            changed = state == "modificado"

            def answer(accepted: bool | None) -> None:
                if accepted:
                    self._approve(manifest.id, plugin.fingerprint)

            self.app.push_screen(ApproveScreen(manifest, changed), answer)

    def _approve(self, id_: str, fingerprint: str | None) -> None:
        approved = {k: v for k, v in self._app.config.plugins.items() if k != id_}
        if fingerprint:
            approved[id_] = fingerprint
        new = self._app.config.model_copy(update={"plugins": approved})
        try:
            config.save(new, self._app.config_path)
        except ConfigError as error:
            logging.getLogger(__name__).exception("No se pudo guardar el plugin")
            self._error(error)
            return
        self._app.apply_config(new)
        logging.getLogger(__name__).info(
            "Plugin activado" if fingerprint else "Plugin desactivado",
            extra={"plugin": id_, "fingerprint": fingerprint},
        )
        self.action_reload()

    def action_run(self, simulated: bool) -> None:
        plugin = self._selected
        if not plugin or self._busy:
            return
        if plugin.state(self._app.config.plugins) != "activo":
            self.notify(_("Actívalo antes con la barra espaciadora."), severity="warning")
            return
        self._busy = True
        self._status(_("Ejecutando {name}…").format(name=plugin.folder.name))
        self._run(plugin, self._app.config.plugins[plugin.folder.name], simulated)

    @work(thread=True)
    def _run(self, plugin: Plugin, approved: str, simulated: bool) -> None:
        worker = get_current_worker()
        logger = logging.getLogger(__name__)
        results: list[PluginResult] | BeaconWardenError
        try:
            manifest = plugin.manifest
            wanted = manifest is not None and "networks" in manifest.permissions
            scan = _laboratory() if simulated or not wanted else self._app.scan(False)
            networks = read_networks(scan) if wanted else []
            results = plugins.run(plugin.folder, approved, networks)
            logger.info("Plugin ejecutado", extra={"plugin": plugin.folder.name})
        except BeaconWardenError as error:
            logger.exception("Falló un plugin", extra={"plugin": plugin.folder.name})
            results = error
        if not worker.is_cancelled:
            self.app.call_from_thread(self._finished, plugin, simulated, results)

    def _finished(
        self, plugin: Plugin, simulated: bool, results: list[PluginResult] | BeaconWardenError
    ) -> None:
        self._busy = False
        self.action_reload()
        if self._selected and self._selected.folder == plugin.folder:
            content = _results(plugin, simulated, results)
            # Tras los avisos de la tabla, que volverían a mostrar la ficha.
            self.call_after_refresh(self.query_one("#plugin-detail", Static).update, content)


class ApproveScreen(ModalScreen[bool]):
    BINDINGS = [("escape", "dismiss(False)", _("Cancelar"))]

    def __init__(self, manifest: Manifest, changed: bool) -> None:
        super().__init__()
        self._manifest, self._changed = manifest, changed

    def compose(self) -> ComposeResult:
        m = self._manifest
        lines = [Content.styled(f"{m.name} {m.version} · {m.author}", "b")]
        if self._changed:
            lines.append(Content.styled(_("Ha cambiado desde que lo aprobaste."), "$text-warning"))
        lines += [Content(""), Content(_("Recibirá:")), *_permissions(m), Content("")]
        lines.append(
            Content.styled(
                _(
                    "Actívalo solo si confías en su autor. BeaconWarden limita lo que recibe y "
                    "bloquea acciones como usar la red, pero un plugin malicioso podría saltarse "
                    "ese bloqueo y actuar con los permisos de tu usuario."
                ),
                "$text-warning",
            )
        )
        with VerticalScroll(classes="dialog small") as dialog:
            dialog.border_title = _("ACTIVAR PLUGIN")
            yield Static(Content("\n").join(lines))
            with Horizontal(classes="buttons"):
                yield Button(_("Cancelar"), id="no")
                yield Button(_("Activar"), variant="warning", id="yes")

    def on_mount(self) -> None:
        self.query_one("#no").focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")


def _laboratory() -> Scan:
    observations = tuple(ap.observe() for s in SCENARIOS for ap in s.rounds[-1])
    return Scan("lab", _("Laboratorio (ficticio)"), True, datetime.now(UTC), observations)


def _permissions(manifest: Manifest) -> list[Content]:
    if not manifest.permissions:
        return [Content(_("  • Ningún dato"))]
    return [Content(f"  • {PERMISSIONS[p]}") for p in manifest.permissions]


def _detail(plugin: Plugin, state: str) -> Content:
    lines = [Content.styled(state.capitalize(), _STATES[state])]
    if plugin.problem:
        lines.append(Content(plugin.problem))
    if m := plugin.manifest:
        lines += [
            Content.styled(f"{m.name} {m.version}", "b"),
            Content(m.description),
            Content(""),
            Content(_("Recibe:")),
            *_permissions(m),
        ]
        if m.requires:
            lines.append(Content(_("Necesita: {list}").format(list=", ".join(m.requires))))
    if state == "modificado":
        lines.append(Content(_("Sus archivos han cambiado. Revísalos y actívalo de nuevo.")))
    if plugin.fingerprint:
        lines += [
            Content(""),
            Content.styled(_("Huella: {n}…").format(n=plugin.fingerprint[:16]), "$text-muted"),
        ]
    return Content("\n").join(lines)


def _results(
    plugin: Plugin, simulated: bool, results: list[PluginResult] | BeaconWardenError
) -> Content:
    origin = _("SIMULADO") if simulated else _("real")
    lines = [
        Content.styled(
            _("Resultado de {name} · {origin}").format(name=plugin.folder.name, origin=origin), "b"
        ),
        Content.styled(
            _("Lo afirma el plugin. No cambia la puntuación ni los informes."), "$text-muted"
        ),
    ]
    if isinstance(results, BeaconWardenError):
        lines += [Content(""), Content.styled(str(results), "$text-error"), Content(results.hint)]
        return Content("\n").join(lines)
    for result in results:
        name, color = _LEVELS[result.level]
        lines += [
            Content(""),
            Content.assemble((f"{name} ", color), (result.title, "b")),
        ]
        if result.text:
            lines.append(Content(result.text))
    if not results:
        lines += [Content(""), Content(_("Sin resultados."))]
    return Content("\n").join(lines)
