"""Lee archivos PCAP y PCAPNG. Cada trama se entrega de una en una y no se conserva."""

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from beaconwarden.domain.models import printable
from beaconwarden.errors import SourceError
from beaconwarden.i18n import _

MAX_FRAME = 262_144  # Límite de tcpdump y Wireshark. Un valor mayor indica un archivo dañado.
_MAX_HEADER = 1_048_576
_MAX_LINKS = 32  # Una captura real tiene pocos. Buscar entre miles bloquearía la lectura.
_PCAP = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
_SECTION, _INTERFACE, _SIMPLE, _ENHANCED, _SECRETS = 0x0A0D0D0A, 1, 3, 6, 10


@dataclass(frozen=True, slots=True)
class Frame:
    link: int
    at: float | None
    length: int  # Tamaño original; `data` puede ser más corta.
    data: bytes


@dataclass
class Metadata:
    """Se completa mientras se lee."""

    format: str = ""
    links: list[int] = field(default_factory=list)
    system: str = ""
    application: str = ""
    secrets: bool = False  # Contiene claves de descifrado, que no se leen.
    damaged: bool = False  # Termina antes de tiempo o tiene un bloque imposible.


@dataclass
class _Interface:
    link: int
    snap: int
    units: float = 1e6
    offset: int = 0


class _Damaged(Exception):
    pass


def read(stream: BinaryIO, metadata: Metadata) -> Iterator[Frame]:
    """Lanza SourceError si no es una captura. Si está dañada, entrega lo legible."""
    magic = stream.read(4)
    if magic in _PCAP:
        metadata.format = "PCAP"
        frames = _pcap(stream, metadata, *_PCAP[magic])
    elif magic == b"\x0a\x0d\x0d\x0a":
        metadata.format = "PCAPNG"
        frames = _pcapng(stream, metadata)
    elif magic[:2] == b"\x1f\x8b":
        raise SourceError(_("La captura está comprimida."), _("Descomprímela y ábrela de nuevo."))
    else:
        raise SourceError(
            _("El archivo no es una captura PCAP ni PCAPNG."),
            _("En Wireshark, usa «Guardar como» y elige uno de esos formatos."),
        )
    try:
        yield from frames
    except (_Damaged, struct.error):
        metadata.damaged = True


def _exactly(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) < size:
        raise _Damaged
    return data


def _pcap(stream: BinaryIO, metadata: Metadata, order: str, units: float) -> Iterator[Frame]:
    link = struct.unpack(order + "16xI", _exactly(stream, 20))[0] & 0xFFFF
    metadata.links.append(link)
    header = struct.Struct(order + "IIII")
    while first := stream.read(16):
        seconds, fraction, captured, length = header.unpack(first)
        if captured > MAX_FRAME:
            raise _Damaged
        yield Frame(link, seconds + fraction / units, length, _exactly(stream, captured))


def _pcapng(stream: BinaryIO, metadata: Metadata) -> Iterator[Frame]:
    order = "<"
    interfaces: list[_Interface] = []
    stream.seek(0)
    while first := stream.read(8):
        if len(first) < 8:
            raise _Damaged
        kind, size = struct.unpack(order + "II", first)
        if kind == _SECTION:  # Se lee igual en ambos órdenes de bytes.
            mark = _exactly(stream, 4)
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(mark, "")
            if not order:
                raise _Damaged
            size = struct.unpack(order + "I", first[4:])[0]
            body = _exactly(stream, _body_size(size, _MAX_HEADER) - 4)[:-4]
            interfaces = []
            options = _options(body[12:], order)
            metadata.system = metadata.system or _text(options.get(3, b""))
            metadata.application = metadata.application or _text(options.get(4, b""))
        elif kind == _INTERFACE:
            body = _exactly(stream, _body_size(size, _MAX_HEADER))[:-4]
            link, snap = struct.unpack(order + "HxxI", body[:8])
            interfaces.append(_interface(link, snap, _options(body[8:], order), order))
            if len(metadata.links) < _MAX_LINKS and link not in metadata.links:
                metadata.links.append(link)
        elif kind in (_ENHANCED, _SIMPLE):
            body = _exactly(stream, _body_size(size, MAX_FRAME + _MAX_HEADER))[:-4]
            yield _packet(kind, body, order, interfaces)
        else:
            metadata.secrets = metadata.secrets or kind == _SECRETS
            stream.seek(_body_size(size, 0xFFFFFFFF), 1)


def _body_size(size: int, limit: int) -> int:
    """Bytes tras la cabecera, incluida la longitud repetida al final."""
    if size < 12 or size % 4 or size > limit:
        raise _Damaged
    return size - 8


def _packet(kind: int, body: bytes, order: str, interfaces: list[_Interface]) -> Frame:
    if kind == _SIMPLE:
        number, at = 0, None
        length = struct.unpack(order + "I", body[:4])[0]
        captured, start = min(length, len(body) - 4), 4
    else:
        number, high, low, captured, length = struct.unpack(order + "IIIII", body[:20])
        at, start = high << 32 | low, 20
    if number >= len(interfaces) or captured > min(MAX_FRAME, len(body) - start):
        raise _Damaged
    interface = interfaces[number]
    if kind == _SIMPLE and interface.snap:
        captured = min(captured, interface.snap)
    return Frame(
        interface.link,
        None if at is None else at / interface.units + interface.offset,
        length,
        body[start : start + captured],
    )


def _interface(link: int, snap: int, options: dict[int, bytes], order: str) -> _Interface:
    result = _Interface(link, snap)
    if resolution := options.get(9):
        power = resolution[0] & 0x7F
        result.units = 2.0**power if resolution[0] & 0x80 else 10.0**power
    if len(offset := options.get(14, b"")) == 8:
        result.offset = struct.unpack(order + "q", offset)[0]
    return result


def _options(data: bytes, order: str) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    position = 0
    while position + 4 <= len(data):
        code, size = struct.unpack_from(order + "HH", data, position)
        if not code:
            break
        found.setdefault(code, data[position + 4 : position + 4 + size])
        position += 4 + size + -size % 4
    return found


def _text(value: bytes) -> str:
    """Lo escribe quien creó el archivo: se escapa lo no imprimible y se limita."""
    return printable(value.decode("utf-8", errors="backslashreplace"))[:120]
