"""Línea de comandos. Sin argumentos abre el dashboard."""

import logging
import sys

import typer
from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from beaconwarden import __author__, __license__, __version__, config, log
from beaconwarden.errors import BeaconWardenError
from beaconwarden.i18n import _
from beaconwarden.sources import list_adapters, scan
from beaconwarden.storage.repository import Repository

app = typer.Typer(
    help=_("BeaconWarden: auditoría pasiva y análisis de seguridad Wi-Fi. Por Kevin Alfredo."),
    add_completion=False,
    pretty_exceptions_enable=False,
)


@app.callback(invoke_without_command=True)
def dashboard(context: typer.Context) -> None:
    if context.invoked_subcommand is None:
        _run_dashboard()


@app.command(help=_("Muestra la versión, el autor y la licencia."))
def version() -> None:
    typer.echo(f"BeaconWarden {__version__}")
    typer.echo(_("Autor: {author}").format(author=__author__))
    typer.echo(_("Licencia: {license}").format(license=__license__))


def _run_dashboard() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise BeaconWardenError(
            _("El dashboard necesita una terminal interactiva."),
            _("Ábrelo desde Windows Terminal o usa: bwarden --help"),
        )
    from beaconwarden.tui.app import BeaconWardenApp  # Textual solo se carga si hace falta.

    home = config.data_dir()
    config_path = home / "config.json"
    settings = config.load(config_path)
    log.setup(settings.log_level, home / "beaconwarden.log")
    repository = Repository(home / "beaconwarden.db")
    logger = logging.getLogger(__name__)
    logger.info("Inicio", extra={"version": __version__})
    try:
        tui = BeaconWardenApp(settings, config_path, repository, list_adapters, scan)
        tui.run()
    finally:
        repository.close()
        logger.info("Cierre")
    if tui.return_code:
        raise typer.Exit(tui.return_code)


def main() -> None:
    # Sin esto, un error anterior a log.setup() se imprimiría dos veces.
    logging.getLogger("beaconwarden").addHandler(logging.NullHandler())
    try:
        app()
    except BeaconWardenError as error:
        logging.getLogger(__name__).error(str(error))
        body = Group(Text(str(error)), Text(error.hint, style="cyan"))
        Console(stderr=True).print(
            Panel(body if error.hint else Text(str(error)), title="Error", border_style="red")
        )
        sys.exit(1)
