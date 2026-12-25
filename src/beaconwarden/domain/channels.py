"""Ocupación de canales según las redes visibles. No mide interferencias físicas."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from beaconwarden.domain.adapters import Band
from beaconwarden.domain.networks import Network

BANDS: tuple[Band, ...] = ("2,4 GHz", "5 GHz", "6 GHz")
# Por debajo de unos -82 dBm, un equipo no está obligado a ceder el turno a otra red.
RELEVANT_DBM = -82
MIN_NETWORKS = 3


@dataclass(frozen=True)
class Option:
    """Canal o bloque de 80 MHz que se puede recomendar. Límites en MHz."""

    band: Band
    first: int
    last: int
    low: int
    high: int
    radar: bool = False

    @property
    def name(self) -> str:
        return str(self.first) if self.first == self.last else f"{self.first}-{self.last}"


@dataclass(frozen=True)
class Usage:
    option: Option
    networks: tuple[Network, ...]

    @property
    def relevant(self) -> int:
        return sum(n.rssi >= RELEVANT_DBM for n in self.networks)

    @property
    def strongest(self) -> int | None:
        return max((n.rssi for n in self.networks), default=None)

    @property
    def load_percent(self) -> int | None:
        """El mayor uso del canal que anuncia alguna de las redes."""
        return max(
            (n.load_percent for n in self.networks if n.load_percent is not None), default=None
        )

    @property
    def order(self) -> tuple[int, int]:
        return self.relevant, len(self.networks)


# En 2,4 GHz solo 1, 6 y 11 no se solapan entre sí. En 5 y 6 GHz se proponen bloques de 80 MHz
# de uso común en Europa: se excluyen el 144 y los superiores a 149, que dependen del país.
OPTIONS: dict[Band, tuple[Option, ...]] = {
    "2,4 GHz": tuple(Option("2,4 GHz", c, c, 2396 + 5 * c, 2418 + 5 * c) for c in (1, 6, 11)),
    "5 GHz": tuple(
        Option("5 GHz", c, c + 12, 4990 + 5 * c, 5070 + 5 * c, radar=c > 48)
        for c in (36, 52, 100, 116)
    ),
    "6 GHz": tuple(
        Option("6 GHz", c, c + 12, 5940 + 5 * c, 6020 + 5 * c) for c in range(1, 94, 16)
    ),
}


def overlapping(networks: Iterable[Network], low: int, high: int) -> tuple[Network, ...]:
    return tuple(n for n in networks if any(a < high and b > low for a, b in n.spans))


def on_channel(networks: Iterable[Network], band: Band, channel: int) -> tuple[Network, ...]:
    """Redes que ocupan total o parcialmente un canal de 20 MHz."""
    base = {"2,4 GHz": 2407, "5 GHz": 5000, "6 GHz": 5950}[band]
    half = 11 if band == "2,4 GHz" else 10
    center = base + 5 * channel
    return overlapping((n for n in networks if n.band == band), center - half, center + half)


def rank(networks: Iterable[Network], band: Band) -> list[Usage]:
    """De la opción menos ocupada a la más ocupada; a igualdad, antes las que no exigen radar."""
    networks = tuple(networks)
    usage = [Usage(o, overlapping(networks, o.low, o.high)) for o in OPTIONS[band]]
    return sorted(
        usage,
        key=lambda u: (*u.order, -200 if u.strongest is None else u.strongest, u.option.radar),
    )


def enough_data(networks: Sequence[Network], band: Band) -> bool:
    """Sin ninguna red en la banda no se distingue un canal libre de una banda que no se ve."""
    return len(networks) >= MIN_NETWORKS and any(n.band == band for n in networks)


def current(network: Network) -> Option | None:
    """Opción en la que ya está una red, si coincide con una de las recomendables."""
    return next((o for o in OPTIONS[network.band] if o.first <= network.channel <= o.last), None)
