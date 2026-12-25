"""Interpreta lo que anuncia cada punto de acceso, lo filtra y lo compara."""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from beaconwarden.domain.adapters import Band
from beaconwarden.domain.models import Observation, ssid_text
from beaconwarden.i18n import _

Security = Literal[
    "Abierta",
    "OWE",
    "WEP",
    "WPA",
    "WPA/WPA2",
    "WPA2",
    "WPA2-Enterprise",
    "WPA2/WPA3",
    "WPA3",
    "WPA3-Enterprise",
    "Desconocida",
]
Pmf = Literal["no", "opcional", "obligatorio"]

_RSN_OUI = b"\x00\x0f\xac"
_MICROSOFT_OUI = b"\x00\x50\xf2"
_CIPHERS = {1: "WEP-40", 2: "TKIP", 4: "CCMP", 5: "WEP-104", 8: "GCMP", 9: "GCMP-256"}
# Métodos de autenticación (AKM) de IEEE 802.11.
_PSK = {2, 4, 6}
_SAE = {8, 9, 24, 25}
_OWE = {18}
_ENTERPRISE_192 = {12, 13}


@dataclass(frozen=True)
class Scan:
    """Redes vistas en un momento."""

    source: str
    adapter: str
    simulated: bool
    at: datetime
    observations: tuple[Observation, ...]


@dataclass(frozen=True)
class Network:
    """None significa que la trama no permite saberlo."""

    observation: Observation
    name: str
    hidden: bool
    vendor: str
    band: Band
    channel: int
    security: Security
    ciphers: tuple[str, ...]
    pmf: Pmf | None
    wps: bool | None
    wifi: int | None
    stations: int | None
    load_percent: int | None
    country: str | None
    ad_hoc: bool
    incomplete: bool
    width: int | None  # Ancho de canal en MHz.
    spans: tuple[tuple[int, int], ...]  # Límites en MHz; dos tramos en 80+80.

    @property
    def bssid(self) -> str:
        return self.observation.bssid

    @property
    def rssi(self) -> int:
        return self.observation.rssi_dbm


@dataclass(frozen=True)
class _Rsn:
    ciphers: tuple[str, ...]
    akms: frozenset[int]
    pmf: Pmf


def parse(observation: Observation, vendor: str = "") -> Network:
    elements, incomplete = _elements(observation.ies)
    rsn = None
    if (body := elements.get(48)) is not None:
        rsn = _rsn(body)
        incomplete = incomplete or rsn is None
    vendor_types = _vendor_types(observation.ies)
    wpa = _MICROSOFT_OUI + b"\x01" in vendor_types
    wps = _MICROSOFT_OUI + b"\x04" in vendor_types
    band, channel = channel_of(observation.frequency_mhz)
    blocks = _blocks(observation.ies, elements, band, observation.frequency_mhz)
    load = elements.get(11, b"")
    country = elements.get(7, b"")[:2]
    hidden = not observation.ssid.strip(b"\x00")
    security = _security(rsn, wpa, bool(observation.capabilities & 0x10), incomplete)
    return Network(
        observation=observation,
        name=_("(oculto)") if hidden else ssid_text(observation.ssid),
        hidden=hidden,
        vendor=vendor,
        band=band,
        channel=channel,
        security=security,
        ciphers=rsn.ciphers if rsn else (),
        pmf=rsn.pmf if rsn else None if security == "Desconocida" else "no",
        wps=True if wps else None if incomplete else False,
        wifi=_generation(observation.ies),
        stations=int.from_bytes(load[:2], "little") if len(load) >= 3 else None,
        load_percent=round(load[2] / 255 * 100) if len(load) >= 3 else None,
        country=country.decode() if country.isalpha() and country.isascii() else None,
        ad_hoc=bool(observation.capabilities & 0x02),
        incomplete=incomplete,
        width=None if incomplete else sum(width for _center, width in blocks),
        # En 2,4 GHz un canal de «20 MHz» ocupa 22: por eso 1 y 5 aún se tocan.
        spans=tuple(
            (center - half, center + half)
            for center, width in blocks
            for half in (11 if band == "2,4 GHz" and width == 20 else width // 2,)
        ),
    )


def channel_of(frequency: int) -> tuple[Band, int]:
    if frequency == 2484:
        return "2,4 GHz", 14
    if frequency < 3000:
        return "2,4 GHz", (frequency - 2407) // 5
    if frequency < 5925:
        return "5 GHz", (frequency - 5000) // 5
    return "6 GHz", (frequency - 5950) // 5


def _blocks(
    ies: bytes, elements: dict[int, bytes], band: Band, frequency: int
) -> tuple[tuple[int, int], ...]:
    """Centro y ancho en MHz de lo que ocupa la red. Si no lo anuncia bien, 20 MHz."""
    base = 5950 if band == "6 GHz" else 5000

    def wide(first: int, second: int) -> tuple[tuple[int, int], ...]:
        """160 MHz contiguos u 80+80, según la distancia entre los dos centros."""
        if second and abs(second - first) == 8:
            return ((base + 5 * second, 160),)
        if second and abs(second - first) > 16:
            return ((base + 5 * first, 80), (base + 5 * second, 80))
        return ((base + 5 * first, 80),)

    blocks: tuple[tuple[int, int], ...] = ()
    ht, vht = elements.get(61, b""), elements.get(192, b"")
    he, eht = _extension(ies, 36), _extension(ies, 106)
    if (
        band != "6 GHz"
        and len(ht) >= 2
        and ht[1] & 4
        and (offset := {1: 10, 3: -10}.get(ht[1] & 3))
    ):
        blocks = ((frequency + offset, 40),)
    if band == "5 GHz" and len(vht) >= 3 and vht[0]:
        if vht[0] == 2:
            blocks = ((5000 + 5 * vht[1], 160),)
        elif vht[0] in (1, 3):
            blocks = wide(vht[1], vht[2])
    if band == "6 GHz" and len(he) >= 6:
        flags = int.from_bytes(he[:3], "little")
        # Antes de los datos de 6 GHz pueden ir los de VHT (3 bytes) y los de varios BSSID (1).
        info = he[6 + (3 if flags & 1 << 14 else 0) + (1 if flags & 1 << 15 else 0) :]
        if flags & 1 << 17 and len(info) >= 4 and (code := info[1] & 3):
            blocks = wide(info[2], info[3]) if code == 3 else ((base + 5 * info[2], 40 * code),)
    if band != "2,4 GHz" and len(eht) >= 8 and eht[0] & 1:
        code, first, second = eht[5] & 7, eht[6], eht[7]
        if code in (1, 2):
            blocks = ((base + 5 * first, 40 * code),)
        elif code in (3, 4):
            blocks = ((base + 5 * second, 160 if code == 3 else 320),)
    # El canal principal debe caer dentro; si no, el anuncio es erróneo o malicioso.
    if any(abs(center - frequency) <= width // 2 - 10 for center, width in blocks):
        return blocks
    return ((frequency, 20),)


def _extension(ies: bytes, number: int) -> bytes:
    return next((d[1:] for n, d in _walk(ies) if n == 255 and d and d[0] == number), b"")


def _walk(ies: bytes) -> Iterator[tuple[int, bytes | None]]:
    """Recorre los elementos (número, longitud, datos). None indica un elemento cortado."""
    position = 0
    while position < len(ies):
        header = ies[position : position + 2]
        data = ies[position + 2 : position + 2 + header[-1]]
        if len(header) < 2 or len(data) < header[1]:
            yield header[0], None
            return
        yield header[0], data
        position += 2 + len(data)


def _elements(ies: bytes) -> tuple[dict[int, bytes], bool]:
    found: dict[int, bytes] = {}
    for number, data in _walk(ies):
        if data is None:
            return found, True
        found.setdefault(number, data)
    return found, False


def _vendor_types(ies: bytes) -> set[bytes]:
    return {data[:4] for number, data in _walk(ies) if number == 221 and data}


def _generation(ies: bytes) -> int | None:
    seen = {(n, data[0]) if n == 255 else (n, 0) for n, data in _walk(ies) if data}
    for element, generation in (((255, 108), 7), ((255, 35), 6), ((191, 0), 5), ((45, 0), 4)):
        if element in seen:
            return generation
    return None


def _rsn(body: bytes) -> _Rsn | None:
    """Los campos finales son opcionales, pero ninguno puede quedar a medias."""
    if len(body) < 2:
        return None
    position = 2
    if len(body) == position:
        return _Rsn(("CCMP",), frozenset({1}), "no")
    position += 4  # Cifrado de grupo.
    lists: list[list[bytes]] = []
    for _field in range(2):
        if len(body) == position:
            break
        count = int.from_bytes(body[position : position + 2], "little")
        end = position + 2 + 4 * count
        if len(body) < end or not count:
            return None
        lists.append([body[i : i + 4] for i in range(position + 2, end, 4)])
        position = end
    remaining = len(body) - position
    if remaining < 0 or remaining == 1:
        return None
    flags = body[position] if remaining else 0
    ciphers = lists[0] if lists else [_RSN_OUI + b"\x04"]
    akms = lists[1] if len(lists) > 1 else [_RSN_OUI + b"\x01"]
    return _Rsn(
        tuple(_CIPHERS.get(c[3], f"#{c[3]}") for c in ciphers if c[:3] == _RSN_OUI),
        frozenset(a[3] for a in akms if a[:3] == _RSN_OUI),
        "obligatorio" if flags & 0x40 else "opcional" if flags & 0x80 else "no",
    )


def _security(rsn: _Rsn | None, wpa: bool, privacy: bool, incomplete: bool) -> Security:
    if rsn is None:
        if incomplete:
            return "Desconocida"
        return "WPA" if wpa else "WEP" if privacy else "Abierta"
    if not rsn.akms:
        return "Desconocida"  # Solo métodos propios de un fabricante.
    if wpa:
        return "WPA/WPA2"
    if rsn.akms & _SAE:
        return "WPA2/WPA3" if rsn.akms & _PSK else "WPA3"
    if rsn.akms & _PSK:
        return "WPA2"
    if rsn.akms & _OWE:
        return "OWE"
    # WPA3-Enterprise se distingue de WPA2-Enterprise porque obliga a usar PMF.
    if rsn.akms & _ENTERPRISE_192 or rsn.pmf == "obligatorio":
        return "WPA3-Enterprise"
    return "WPA2-Enterprise"


# Filtros: «clave:valor» o palabras sueltas. Deben cumplirse todos.
_FILTERS: dict[str, Callable[[Network, str], bool]] = {
    "nombre": lambda n, v: v in n.name.casefold(),
    "bssid": lambda n, v: v in n.bssid.casefold(),
    "canal": lambda n, v: n.channel == int(v),
    "frecuencia": lambda n, v: n.observation.frequency_mhz == int(v),
    "banda": lambda n, v: n.band.startswith(v.replace(".", ",")),
    "seguridad": lambda n, v: v in n.security.casefold(),
    "señal": lambda n, v: n.rssi >= int(v),
    "fabricante": lambda n, v: v in n.vendor.casefold(),
}


def filter_networks(networks: Iterable[Network], query: str) -> list[Network]:
    """Lanza ValueError si un filtro numérico no contiene un número."""
    result = list(networks)
    for word in query.casefold().split():
        key, separator, value = word.partition(":")
        if separator and key in _FILTERS:
            if key in ("canal", "frecuencia", "señal") and value:
                int(value)  # Se valida aunque no haya redes.
            if value:
                result = [n for n in result if _FILTERS[key](n, value)]
        else:
            result = [
                n
                for n in result
                if any(word in t.casefold() for t in (n.name, n.bssid, n.vendor, n.security))
            ]
    return result


def changes(before: Iterable[Network], after: Iterable[Network]) -> list[str]:
    """Describe qué ha cambiado entre dos lecturas."""
    old = {n.bssid: n for n in before}
    new = {n.bssid: n for n in after}
    lines = [_("Nueva: {n}").format(n=label(new[b])) for b in new if b not in old]
    lines += [_("Ya no aparece: {n}").format(n=label(old[b])) for b in old if b not in new]
    return lines + [
        _("Cambio de {field} en {n}: {a} → {b}").format(field=field, n=label(new[bssid]), a=a, b=b)
        for bssid in new
        if bssid in old
        for field, a, b in differences(old[bssid], new[bssid])
    ]


def differences(before: Network, after: Network) -> list[tuple[str, object, object]]:
    """Campo, valor anterior y valor actual. Un dato desconocido no cuenta como cambio."""
    fields: tuple[tuple[str, Callable[[Network], object]], ...] = (
        (_("nombre"), lambda n: None if n.hidden else n.name),
        (_("canal"), lambda n: n.channel),
        (_("banda"), lambda n: n.band),
        (_("seguridad"), lambda n: None if n.security == "Desconocida" else n.security),
        ("PMF", lambda n: n.pmf),
        ("WPS", lambda n: n.wps),
    )
    return [
        (name, _show(get(before)), _show(get(after)))
        for name, get in fields
        if None not in (get(before), get(after)) and get(before) != get(after)
    ]


def label(network: Network) -> str:
    return f"{network.name} ({network.bssid})"


def _show(value: object) -> object:
    return {True: _("sí"), False: _("no")}[value] if isinstance(value, bool) else value
