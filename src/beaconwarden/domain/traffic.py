"""Resume, filtra y busca indicios en las cabeceras de una captura."""

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from beaconwarden.domain.anomalies import Anomaly
from beaconwarden.domain.packets import Packet
from beaconwarden.i18n import _

# Umbrales orientativos: por debajo, lo observado es habitual en una red normal.
BURST, BURST_SECONDS = 10, 10
SWEEP = 50
RETRY_PERCENT, RETRY_MINIMUM = 20, 100
_CLEAR = ("FTP", "Telnet", "HTTP", "POP3", "IMAP")

Show = Callable[[str], str]


def is_mac(address: str) -> bool:
    return len(address) == 17 and address.count(":") == 5


class Aliases:
    """Sustituye cada dirección por un alias estable: `ip-1`, `mac-2`…"""

    def __init__(self) -> None:
        self._names: dict[str, str] = {}
        self._count = {"ip": 0, "mac": 0}

    def __call__(self, address: str) -> str:
        if address not in self._names:
            kind = "mac" if is_mac(address) else "ip"
            if not address or is_group(address):
                self._names[address] = address  # No identifica a ningún equipo.
            else:
                self._count[kind] += 1
                self._names[address] = f"{kind}-{self._count[kind]}"
        return self._names[address]


def is_group(address: str) -> bool:
    """Difusión, multidifusión o sin asignar: no es un equipo."""
    if is_mac(address):
        return bool(int(address[:2], 16) & 1)
    ip = ip_address(address)
    return ip.is_multicast or ip.is_unspecified or address == "255.255.255.255"


@dataclass
class Traffic:
    packets: int = 0
    size: int = 0
    start: float | None = None
    end: float | None = None
    protocols: Counter[str] = field(default_factory=Counter)
    protocol_bytes: Counter[str] = field(default_factory=Counter)
    frames: Counter[str] = field(default_factory=Counter)  # Tipos de trama 802.11.
    sent: Counter[str] = field(default_factory=Counter)
    received: Counter[str] = field(default_factory=Counter)
    device_packets: Counter[str] = field(default_factory=Counter)

    @property
    def seconds(self) -> float:
        return 0.0 if self.start is None or self.end is None else self.end - self.start


def summarize(packets: Iterable[Packet]) -> Traffic:
    t = Traffic()
    for p in packets:
        t.packets += 1
        t.size += p.size
        if p.at is not None:
            t.start = p.at if t.start is None else min(t.start, p.at)
            t.end = p.at if t.end is None else max(t.end, p.at)
        t.protocols[p.protocol] += 1
        t.protocol_bytes[p.protocol] += p.size
        if p.wifi and p.protocol == "802.11":
            t.frames[p.info.split(",")[0]] += 1
        for address, total in ((p.source, t.sent), (p.target, t.received)):
            if address:
                total[address] += p.size
                t.device_packets[address] += 1
    return t


def moment(at: float | None) -> str:
    """La fecha la escribe el archivo y puede ser absurda."""
    if at is None:
        return "—"
    try:
        when = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=at)
        return when.astimezone().strftime("%d/%m/%Y %H:%M:%S")
    except (OverflowError, ValueError, OSError):
        return _("fecha no válida")


def find(packets: Iterable[Packet], query: str, show: Show) -> list[Packet]:
    """«clave:valor» o palabras sueltas; deben cumplirse todas. ValueError si falta un número.

    Las direcciones se comparan tal como se muestran, para no revelar las ocultas.
    """
    tests: list[Callable[[Packet], bool]] = []
    for word in query.casefold().split():
        key, separator, value = word.partition(":")
        key = key.replace("ó", "o").replace("ñ", "n")
        if separator and key in ("protocolo", "origen", "destino", "direccion", "puerto", "tamano"):
            if value:
                tests.append(_test(key, value, show))
        else:
            tests.append(lambda p, w=word: w in p.protocol.casefold() or w in p.info.casefold())  # type: ignore[misc]
    return [p for p in packets if all(test(p) for test in tests)]


def _test(key: str, value: str, show: Show) -> Callable[[Packet], bool]:
    if key == "protocolo":
        return lambda p: p.protocol.casefold() == value
    if key == "puerto":
        port = int(value)
        return lambda p: port in (p.source_port, p.target_port)
    if key == "tamano":
        size = int(value)
        return lambda p: p.size >= size

    def same(address: str) -> bool:
        shown = show(address) if address else ""
        # «ip-3» no debe encontrar «ip-30»; una dirección real sí se busca por partes.
        return shown == value or (shown == address and value in shown)

    return lambda p: (
        (key != "destino" and (same(p.source_ip) or same(p.source_mac)))
        or (key != "origen" and (same(p.target_ip) or same(p.target_mac)))
    )


def detect(packets: Sequence[Packet], secrets: bool, show: Show) -> tuple[Anomaly, ...]:
    """Lo que conviene revisar. Ningún indicio demuestra un ataque."""
    found = [
        *_disconnections(packets, show),
        *_address_conflicts(packets, show),
        *_sweeps(packets, show),
        _dhcp(packets, show),
        _open_wifi(packets),
        _clear_text(packets),
        _retries(packets),
        _malformed(packets),
    ]
    if secrets:
        found.append(
            Anomaly(
                ("secrets", ""),
                "media",
                _("La captura incluye claves de descifrado"),
                (_("El archivo tiene un bloque de claves. BeaconWarden no lo ha leído."),),
                _("Quien tenga el archivo podría descifrar parte del tráfico."),
                _("No lo compartas. Para hacerlo, guarda antes una copia sin las claves."),
            )
        )
    order = ("alta", "media", "baja")
    return tuple(sorted((a for a in found if a), key=lambda a: order.index(a.confidence)))


def _disconnections(packets: Sequence[Packet], show: Show) -> list[Anomaly]:
    times: dict[str, list[float]] = defaultdict(list)
    for p in packets:
        if p.wifi in ((0, 10), (0, 12)) and p.at is not None:
            times[p.bssid].append(p.at)
    found = []
    for bssid, moments in times.items():
        moments.sort()
        most = first = 0
        for last, at in enumerate(moments):
            while at - moments[first] > BURST_SECONDS:
                first += 1
            most = max(most, last - first + 1)
        if most >= BURST:
            found.append(
                Anomaly(
                    ("disconnections", bssid),
                    "alta" if most >= 5 * BURST else "media",
                    _("Muchas desconexiones Wi-Fi seguidas"),
                    (
                        _("{n} avisos en {s} segundos en la red {b}.").format(
                            n=most, s=BURST_SECONDS, b=show(bssid)
                        ),
                    ),
                    _(
                        "Puede ser el reinicio de un punto de acceso, un problema de cobertura o "
                        "alguien falsificando avisos para desconectar equipos."
                    ),
                    _("Si la red es tuya, activa PMF (802.11w): impide falsificar estos avisos."),
                )
            )
    return found


def _address_conflicts(packets: Sequence[Packet], show: Show) -> list[Anomaly]:
    owners: dict[str, set[str]] = defaultdict(set)
    for p in packets:
        if p.protocol == "ARP" and p.source_ip not in ("", "0.0.0.0"):  # noqa: S104
            owners[p.source_ip].add(p.source_mac)
    return [
        Anomaly(
            ("arp", ip),
            "media",
            _("Varios equipos anuncian la misma dirección IP"),
            (
                _("{ip} la anuncian {macs}.").format(
                    ip=show(ip), macs=", ".join(show(m) for m in sorted(macs)[:5])
                ),
            ),
            _(
                "Puede ser una IP repetida, un cambio de equipo, un sistema de respaldo o una "
                "suplantación ARP."
            ),
            _("Comprueba a qué equipos corresponden. Es más importante si es la IP del router."),
        )
        for ip, macs in owners.items()
        if len(macs) > 1
    ]


def _sweeps(packets: Sequence[Packet], show: Show) -> list[Anomaly]:
    ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    hosts: dict[tuple[str, int], set[str]] = defaultdict(set)
    for p in packets:
        # SYN sin ACK: intento de abrir una conexión.
        if p.flags & 0x12 == 2 and p.target_port is not None:
            ports[p.source_ip, p.target_ip].add(p.target_port)
            hosts[p.source_ip, p.target_port].add(p.target_ip)
    lines = [
        (source, _("{a} probó {n} puertos de {b}.").format(a=show(source), n=len(s), b=show(b)))
        for (source, b), s in ports.items()
        if len(s) >= SWEEP
    ] + [
        (source, _("{a} probó el puerto {p} en {n} equipos.").format(a=show(source), p=q, n=len(s)))
        for (source, q), s in hosts.items()
        if len(s) >= SWEEP and q not in (80, 443)  # Navegar abre muchas conexiones a estos.
    ]
    return [
        Anomaly(
            ("sweep", source),
            "media",
            _("Posible exploración de puertos"),
            tuple(line for s, line in lines if s == source)[:5],
            _("Puede ser un inventario de red, un diagnóstico o un reconocimiento."),
            _("Comprueba si ese equipo tenía autorización para hacerlo."),
        )
        for source in dict.fromkeys(s for s, _line in lines)
    ]


def _dhcp(packets: Sequence[Packet], show: Show) -> Anomaly | None:
    servers = {p.source_ip: None for p in packets if (p.source_port, p.target_port) == (67, 68)}
    if len(servers) < 2:
        return None
    return Anomaly(
        ("dhcp", ""),
        "media",
        _("Responde más de un servidor DHCP"),
        (_("Servidores: {s}.").format(s=", ".join(show(s) for s in list(servers)[:5])),),
        _("Puede ser un segundo router, una red con respaldo o un servidor no autorizado."),
        _("En una red doméstica solo debería responder el router."),
    )


def _open_wifi(packets: Sequence[Packet]) -> Anomaly | None:
    count = sum(1 for p in packets if p.wifi and p.source_ip and not p.protected)
    if not count:
        return None
    return Anomaly(
        ("open", ""),
        "media",
        _("Hay tráfico Wi-Fi sin cifrar"),
        (_("{n} paquetes con direcciones IP legibles.").format(n=count),),
        _("La red es abierta, o la captura se descifró antes de guardarla."),
        _("Si la red es tuya, usa WPA2 o WPA3. No compartas el archivo."),
    )


def _clear_text(packets: Sequence[Packet]) -> Anomaly | None:
    # Solo cuenta si transporta datos por TCP: abrir la conexión no revela nada.
    used = Counter(p.protocol for p in packets if p.protocol in _CLEAR and p.flags and p.payload)
    if not used:
        return None
    return Anomaly(
        ("clear", ""),
        "baja" if set(used) == {"HTTP"} else "media",
        _("Se usan protocolos que no suelen ir cifrados"),
        tuple(_("{p}: {n} paquetes con datos.").format(p=p, n=n) for p, n in used.most_common()),
        _("Se deduce del puerto, sin abrir el contenido: podría ser otro protocolo o ir cifrado."),
        _("Sustitúyelos por HTTPS, SSH, SFTP, IMAPS o POP3S."),
    )


def _retries(packets: Sequence[Packet]) -> Anomaly | None:
    sent = [p for p in packets if p.wifi and p.wifi[0] in (0, 2)]
    percent = 100 * sum(p.retry for p in sent) / len(sent) if sent else 0
    if len(sent) < RETRY_MINIMUM or percent < RETRY_PERCENT:
        return None
    return Anomaly(
        ("retries", ""),
        "baja",
        _("Muchas tramas Wi-Fi repetidas"),
        (_("El {p:.0f} % de {n} tramas son repeticiones.").format(p=percent, n=len(sent)),),
        _("Suele indicar poca cobertura, un canal ocupado o interferencias."),
        _("Compara los canales en Radio Frequency Analysis."),
    )


def _malformed(packets: Sequence[Packet]) -> Anomaly | None:
    numbers = [p.number for p in packets if p.malformed]
    if not numbers:
        return None
    return Anomaly(
        ("malformed", ""),
        "baja",
        _("Paquetes con cabeceras incorrectas"),
        (
            _("{n} en total. Los primeros: {list}.").format(
                n=len(numbers), list=", ".join(map(str, numbers[:5]))
            ),
        ),
        _("Puede deberse a errores de captura, a un equipo defectuoso o a pruebas con paquetes."),
        _("Si vienen siempre del mismo equipo, revísalo."),
    )
