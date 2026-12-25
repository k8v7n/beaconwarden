"""Interpreta las cabeceras de una trama. El contenido no se lee, se muestra ni se conserva."""

import struct
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv6Address

from beaconwarden.i18n import _

ETHERNET, WIFI, RADIOTAP = 1, 105, 127
LINKS = {
    0: "Loopback",
    ETHERNET: "Ethernet",
    101: "IP",
    WIFI: "Wi-Fi (802.11)",
    113: "Linux SLL",
    RADIOTAP: "Wi-Fi (802.11 con radiotap)",
    228: "IPv4",
    229: "IPv6",
}
# El puerto solo sugiere el protocolo: no se abre el contenido para confirmarlo.
_PORTS = {
    **dict.fromkeys((20, 21), "FTP"),
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    **dict.fromkeys((67, 68), "DHCP"),
    **dict.fromkeys((80, 8080), "HTTP"),
    110: "POP3",
    123: "NTP",
    **dict.fromkeys((137, 138, 139), "NetBIOS"),
    143: "IMAP",
    161: "SNMP",
    443: "TLS",
    445: "SMB",
    **dict.fromkeys((546, 547), "DHCPv6"),
    853: "DNS cifrado",
    993: "IMAPS",
    995: "POP3S",
    1900: "SSDP",
    3389: "RDP",
    5353: "mDNS",
    5355: "LLMNR",
}
_ETHERTYPES = {0x888E: "EAPOL", 0x88CC: "LLDP", 0x8863: "PPPoE", 0x8864: "PPPoE"}
_IP_PROTOCOLS = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 132: "SCTP"}
_MANAGEMENT = {
    0: _("solicitud de asociación"),
    1: _("respuesta de asociación"),
    2: _("solicitud de reasociación"),
    3: _("respuesta de reasociación"),
    4: _("búsqueda de redes"),
    5: _("respuesta de búsqueda"),
    8: _("baliza"),
    10: _("desasociación"),
    11: _("autenticación"),
    12: _("desautenticación"),
    13: _("acción"),
}
_CONTROL = {8: "Block Ack Req", 9: "Block Ack", 10: "PS-Poll", 11: "RTS", 12: "CTS", 13: "ACK"}


@dataclass(slots=True)
class Packet:
    number: int
    at: float | None
    size: int
    protocol: str = ""
    info: str = ""  # Datos técnicos. Nunca direcciones ni contenido.
    source_mac: str = ""
    target_mac: str = ""
    source_ip: str = ""
    target_ip: str = ""
    source_port: int | None = None
    target_port: int | None = None
    flags: int = 0  # De TCP.
    payload: int = 0  # Bytes de datos que transporta TCP o UDP.
    wifi: tuple[int, int] | None = None  # Tipo y subtipo de la trama 802.11.
    bssid: str = ""
    retry: bool = False
    protected: bool = False
    signal: int | None = None
    frequency: int | None = None
    malformed: bool = False

    @property
    def source(self) -> str:
        return self.source_ip or self.source_mac

    @property
    def target(self) -> str:
        return self.target_ip or self.target_mac


class _Short(Exception):
    """La cabecera no está completa."""


def dissect(number: int, link: int, at: float | None, length: int, data: bytes) -> Packet:
    packet = Packet(number, at, length)
    try:
        _link(packet, link, data)
    except (_Short, struct.error, IndexError):
        # Si la captura guardó solo el principio de la trama, que falten datos es normal.
        packet.malformed = len(data) >= length
        packet.protocol = packet.protocol or _("Desconocido")
        packet.info = _("cabecera incorrecta") if packet.malformed else _("cabecera recortada")
    return packet


def _need(data: bytes, size: int) -> None:
    if len(data) < size:
        raise _Short


@lru_cache(maxsize=4096)
def _mac(raw: bytes) -> str:
    if len(raw) != 6:
        raise _Short
    return raw.hex(":")


@lru_cache(maxsize=4096)
def _ip(raw: bytes) -> str:
    return ".".join(map(str, raw)) if len(raw) == 4 else str(IPv6Address(raw))


def _link(p: Packet, link: int, data: bytes) -> None:
    if link == ETHERNET:
        p.target_mac, p.source_mac = _mac(data[:6]), _mac(data[6:12])
        kind = int.from_bytes(data[12:14], "big")
        _need(data, 14)
        if kind < 0x600:
            _llc(p, data[14:])
        else:
            _network(p, kind, data[14:])
    elif link == RADIOTAP:
        _radiotap(p, data)
    elif link == WIFI:
        _wifi(p, data)
    elif link == 113:
        _need(data, 16)
        _network(p, int.from_bytes(data[14:16], "big"), data[16:])
    elif link in (0, 101, 228, 229):
        body = data[4:] if link == 0 else data
        _need(body, 1)
        _network(p, 0x86DD if body[0] >> 4 == 6 else 0x0800, body)
    else:
        p.protocol = _("Enlace {n} no compatible").format(n=link)


def _radiotap(p: Packet, data: bytes) -> None:
    _need(data, 8)
    size = int.from_bytes(data[2:4], "little")
    _need(data, size)
    present = int.from_bytes(data[4:8], "little")
    position, word = 8, present
    while word & 1 << 31:  # Hay más palabras de campos antes de los datos.
        if position + 4 > size:
            raise _Short
        word = int.from_bytes(data[position : position + 4], "little")
        position += 4
    # Campos 0 a 5: tamaño y alineación. Los siguientes no se usan.
    for bit, (width, align) in enumerate(((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1))):
        if not present & 1 << bit:
            continue
        position += -position % align
        if position + width > size:
            raise _Short
        value = data[position : position + width]
        position += width
        if bit == 1 and value[0] & 0x40:
            p.protocol, p.info = "802.11", _("recibida con errores de radio")
            return
        if bit == 3:
            p.frequency = int.from_bytes(value[:2], "little")
        if bit == 5:
            p.signal = int.from_bytes(value, "little", signed=True)
    _wifi(p, data[size:])


def _wifi(p: Packet, data: bytes) -> None:
    p.protocol = "802.11"
    _need(data, 10)
    kind, subtype, flags = data[0] >> 2 & 3, data[0] >> 4, data[1]
    p.wifi = (kind, subtype)
    p.retry, p.protected = bool(flags & 0x08), bool(flags & 0x40)
    p.target_mac = _mac(data[4:10])
    if kind == 1:
        p.info = _CONTROL.get(subtype, _("control"))
        if subtype in (8, 9, 10, 11):
            p.source_mac = _mac(data[10:16])
        return
    if kind == 3:
        p.info = _("extensión")
        return
    _need(data, 24)
    second, third = _mac(data[10:16]), _mac(data[16:22])
    to_ap, from_ap = bool(flags & 1), bool(flags & 2)
    p.source_mac = second
    p.bssid = {(False, False): third, (True, False): p.target_mac, (False, True): second}.get(
        (to_ap, from_ap), ""
    )
    if kind == 0:
        p.info = _MANAGEMENT.get(subtype, _("gestión"))
        if subtype in (10, 12) and not p.protected:
            _need(data, 26)
            p.info += _(", motivo {n}").format(n=int.from_bytes(data[24:26], "little"))
        return
    header = 24
    if to_ap:
        p.target_mac = third
    elif from_ap:
        p.source_mac = third
    if to_ap and from_ap:
        p.source_mac = _mac(data[24:30])
        header += 6
    p.info = _("datos")
    if subtype & 4:
        p.info = _("sin datos (ahorro de energía)")
        return
    if p.protected:
        p.info = _("datos cifrados")
        return
    if subtype & 8:
        _need(data, header + 2)
        aggregated = data[header] & 0x80
        header += 2 + (4 if flags & 0x80 else 0)
        if aggregated:
            p.info = _("datos agrupados")
            return
    _llc(p, data[header:])


def _llc(p: Packet, data: bytes) -> None:
    _need(data, 3)
    if data[:3] == b"\xaa\xaa\x03":
        _need(data, 8)
        _network(p, int.from_bytes(data[6:8], "big"), data[8:])
    else:
        p.protocol = "STP" if data[0] == 0x42 else "LLC"


def _network(p: Packet, kind: int, data: bytes) -> None:
    for _tag in range(3):  # Etiquetas VLAN; más de dos no son válidas.
        if kind not in (0x8100, 0x88A8):
            break
        _need(data, 4)
        kind, data = int.from_bytes(data[2:4], "big"), data[4:]
    if kind == 0x0800:
        _ipv4(p, data)
    elif kind == 0x86DD:
        _ipv6(p, data)
    elif kind == 0x0806:
        p.protocol = "ARP"
        _need(data, 28)
        if data[:6] != b"\x00\x01\x08\x00\x06\x04":
            raise _Short
        operation = int.from_bytes(data[6:8], "big")
        p.info = {1: _("pregunta"), 2: _("respuesta")}.get(operation, _("otra operación"))
        # La dirección anunciada va dentro, y puede no ser la de la trama.
        p.source_mac = _mac(data[8:14])
        p.source_ip, p.target_ip = _ip(data[14:18]), _ip(data[24:28])
    else:
        p.protocol = _ETHERTYPES.get(kind, f"0x{kind:04x}")


def _ipv4(p: Packet, data: bytes) -> None:
    p.protocol = "IPv4"
    _need(data, 20)
    header, total = (data[0] & 15) * 4, int.from_bytes(data[2:4], "big")
    if data[0] >> 4 != 4 or header < 20 or 0 < total < header:
        raise _Short
    p.source_ip, p.target_ip = _ip(data[12:16]), _ip(data[16:20])
    if int.from_bytes(data[6:8], "big") & 0x1FFF:
        p.info = _("fragmento")
        return
    # Con la segmentación en la tarjeta, la longitud puede llegar a cero.
    _transport(p, data[9], data[header:], (total or p.size) - header)


def _ipv6(p: Packet, data: bytes) -> None:
    p.protocol = "IPv6"
    _need(data, 40)
    if data[0] >> 4 != 6:
        raise _Short
    p.source_ip, p.target_ip = _ip(data[8:24]), _ip(data[24:40])
    left, following, body = int.from_bytes(data[4:6], "big"), data[6], data[40:]
    while following in (0, 43, 44, 60):
        _need(body, 8)
        if following == 44 and int.from_bytes(body[2:4], "big") >> 3:
            p.info = _("fragmento")
            return
        size = 8 if following == 44 else 8 + body[1] * 8
        _need(body, size)
        following, body, left = body[0], body[size:], left - size
    _transport(p, following, body, left)


def _transport(p: Packet, kind: int, data: bytes, size: int) -> None:
    """`size`: bytes que ocupa según IP, aunque la captura guarde menos."""
    if kind not in (6, 17):
        p.protocol = {1: "ICMP", 58: "ICMPv6"}.get(kind) or _IP_PROTOCOLS.get(kind, f"IP {kind}")
        return
    name = p.protocol = "TCP" if kind == 6 else "UDP"
    _need(data, 4)
    p.source_port, p.target_port = struct.unpack("!HH", data[:4])
    p.info = f"{p.source_port} → {p.target_port}"
    low, high = sorted((p.source_port, p.target_port))
    p.protocol = _PORTS.get(low) or _PORTS.get(high) or name
    if name == "UDP":
        if p.protocol == "TLS":
            p.protocol = "QUIC"
        p.payload = max(0, size - 8)
        return
    _need(data, 14)
    header, p.flags = (data[12] >> 4) * 4, data[13] & 0x3F
    if header < 20:
        raise _Short
    p.payload = max(0, size - header)
    names = [
        n
        for bit, n in ((2, "SYN"), (16, "ACK"), (8, "PSH"), (1, "FIN"), (4, "RST"), (32, "URG"))
        if p.flags & bit
    ]
    p.info += f" · {' '.join(names)}"
