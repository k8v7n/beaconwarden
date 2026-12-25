"""Captura PCAPNG ficticia, para probar el módulo sin tráfico real de nadie."""

import struct

from beaconwarden.domain.packets import ETHERNET, RADIOTAP

START = 1_767_225_600  # 1 de enero de 2026.
_ROUTER, _LAPTOP, _OTHER = (bytes((2, 0, 0, 0, 0, n)) for n in (1, 2, 3))
_ROUTER_IP, _LAPTOP_IP, _SERVER_IP = (
    bytes(ip) for ip in ((192, 0, 2, 1), (192, 0, 2, 20), (198, 51, 100, 7))
)


def block(kind: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


def option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def section(options: bytes = b"") -> bytes:
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + options)


def interface(link: int, options: bytes = b"") -> bytes:
    return block(1, struct.pack("<HHI", link, 0, 262_144) + options)


def packet(number: int, at: float, data: bytes) -> bytes:
    stamp = round(at * 1_000_000)
    header = struct.pack("<IIIII", number, stamp >> 32, stamp & 0xFFFFFFFF, len(data), len(data))
    return block(6, header + data)


def ethernet(source: bytes, target: bytes, kind: int, body: bytes) -> bytes:
    return target + source + struct.pack("!H", kind) + body


def arp(operation: int, mac: bytes, ip: bytes, target_ip: bytes) -> bytes:
    header = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
    return ethernet(mac, b"\xff" * 6, 0x0806, header + mac + ip + bytes(6) + target_ip)


def ipv4(kind: int, source: bytes, target: bytes, body: bytes) -> bytes:
    return struct.pack("!BBHIBBH", 0x45, 0, 20 + len(body), 0, 64, kind, 0) + source + target + body


def tcp(source: int, target: int, flags: int, size: int = 0) -> bytes:
    return struct.pack("!HHIIBBHI", source, target, 0, 0, 0x50, flags, 1024, 0) + bytes(size)


def udp(source: int, target: int, size: int) -> bytes:
    return struct.pack("!HHHH", source, target, 8 + size, 0) + bytes(size)


def wifi(control: int, flags: int, one: bytes, two: bytes, three: bytes, body: bytes) -> bytes:
    return struct.pack("<BBH", control, flags, 0) + one + two + three + b"\x00\x00" + body


def radiotap(signal: int, frame: bytes) -> bytes:
    # Campos presentes: canal y señal.
    return struct.pack("<BBHIHHb", 0, 0, 13, 0b101000, 2437, 0xA0, signal) + frame


def sample() -> bytes:
    """Navegación normal, HTTP sin cifrar, un conflicto ARP y una ráfaga de desconexiones."""
    parts = [
        section(option(3, _SYSTEM) + option(4, _APPLICATION)),
        interface(ETHERNET),
        interface(RADIOTAP),
    ]

    def wired(at: float, source: bytes, target: bytes, kind: int, body: bytes) -> None:
        macs = (_LAPTOP, _ROUTER) if source == _LAPTOP_IP else (_ROUTER, _LAPTOP)
        data = ethernet(*macs, 0x0800, ipv4(kind, source, target, body))
        parts.append(packet(0, START + at, data))

    parts.append(packet(0, START, arp(1, _LAPTOP, _LAPTOP_IP, _ROUTER_IP)))
    parts.append(packet(0, START + 0.01, arp(2, _ROUTER, _ROUTER_IP, _LAPTOP_IP)))
    for turn in range(12):
        at = 0.1 + turn * 0.8
        for port, size in ((443, 900), (80, 300)) if turn % 3 == 0 else ((443, 1200),):
            local = 50_000 + turn * 2 + (port == 80)
            wired(at, _LAPTOP_IP, _ROUTER_IP, 17, udp(local, 53, 32))
            wired(at + 0.02, _ROUTER_IP, _LAPTOP_IP, 17, udp(53, local, 80))
            wired(at + 0.03, _LAPTOP_IP, _SERVER_IP, 6, tcp(local, port, 2))
            wired(at + 0.05, _SERVER_IP, _LAPTOP_IP, 6, tcp(port, local, 0x12))
            wired(at + 0.06, _LAPTOP_IP, _SERVER_IP, 6, tcp(local, port, 0x18, 200))
            wired(at + 0.09, _SERVER_IP, _LAPTOP_IP, 6, tcp(port, local, 0x18, size))
    parts.append(packet(0, START + 5, arp(2, _OTHER, _ROUTER_IP, _LAPTOP_IP)))
    everyone = b"\xff" * 6
    for turn in range(40):
        beacon = wifi(0x80, 0, everyone, _ROUTER, _ROUTER, bytes(12))
        parts.append(packet(1, START + turn / 4, radiotap(-52, beacon)))
        data = wifi(0x88, 0x41, _ROUTER, _LAPTOP, _ROUTER, bytes(120))
        parts.append(packet(1, START + turn / 4 + 0.05, radiotap(-58, data)))
    for turn in range(24):
        notice = wifi(0xC0, 0, everyone, _ROUTER, _ROUTER, b"\x07\x00")
        parts.append(packet(1, START + 7 + turn / 10, radiotap(-41, notice)))
    return b"".join(parts)


_SYSTEM, _APPLICATION = b"ficticio", b"BeaconWarden (captura simulada)"
