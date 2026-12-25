"""Base de las pantallas que leen las redes cercanas sin bloquear la interfaz."""

import logging
from typing import TYPE_CHECKING, cast

from textual import work
from textual.timer import Timer
from textual.worker import get_current_worker

from beaconwarden.domain.networks import Network, Scan, parse
from beaconwarden.errors import BeaconWardenError
from beaconwarden.i18n import _
from beaconwarden.sources.oui import vendor
from beaconwarden.tui.screens import ModuleScreen

if TYPE_CHECKING:
    from beaconwarden.tui.app import BeaconWardenApp


OBSERVE_SECONDS = 15


class LiveScreen(ModuleScreen):
    def __init__(self) -> None:
        super().__init__()
        self._busy = False
        self._observing = False
        self._observer: Timer | None = None

    def action_observe(self) -> None:
        self._set_observing(not self._observing)
        if self._observing:
            self.action_scan(True)

    def _set_observing(self, observing: bool) -> None:
        self._observing = observing
        if self._observer:
            self._observer.stop()
            self._observer = None
        if observing:
            self._observer = self.set_interval(OBSERVE_SECONDS, lambda: self.action_scan(True))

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
            self.app.call_from_thread(self._finished, scan, networks)

    def _failed(self, error: BeaconWardenError) -> None:
        self._busy = False
        self._set_observing(False)
        self._status(f"{error} {error.hint}".strip())

    def _finished(self, scan: Scan, networks: list[Network]) -> None:
        self._busy = False
        self._received(scan, networks)

    def _received(self, scan: Scan, networks: list[Network]) -> None:
        """Recibe las redes, de la más intensa a la más débil."""
        raise NotImplementedError

    def _status(self, message: str) -> None:
        raise NotImplementedError


def read_networks(scan: Scan) -> list[Network]:
    return [parse(o, vendor(o.bssid)) for o in scan.observations]
