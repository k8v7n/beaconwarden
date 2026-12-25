import io
import random
import struct

import pytest

from beaconwarden.domain.packets import ETHERNET, RADIOTAP, WIFI, Packet, dissect
from beaconwarden.domain.traffic import Aliases, detect, find, moment, summarize
from beaconwarden.errors import SourceError
from beaconwarden.sources import sample_capture as make
from beaconwarden.sources.capture import MAX_FRAME, Frame, Metadata, read
from beaconwarden.tui import packets as screen
from beaconwarden.tui.packets import analyze, size, summary_text

A, B, C = (bytes((2, 0, 0, 0, 0, n)) for n in (10, 11, 12))
IP_A, IP_B = bytes((192, 0, 2, 10)), bytes((192, 0, 2, 11))


def frames(data: bytes) -> tuple[Metadata, list[Frame]]:
    metadata = Metadata()
    return metadata, list(read(io.BytesIO(data), metadata))


def pcap(order: str, magic: int, link: int, records: list[tuple[int, int, bytes]]) -> bytes:
    data = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)
    for seconds, fraction, body in records:
        data += struct.pack(order + "IIII", seconds, fraction, len(body), len(body) + 5) + body
    return data


def ether(kind: int, body: bytes) -> bytes:
    return make.ethernet(A, B, kind, body)


def one(data: bytes, link: int = ETHERNET, length: int | None = None) -> Packet:
    return dissect(1, link, 0.0, len(data) if length is None else length, data)


def tcp_packet(number: int, source: bytes, target: bytes, port: int, flags: int = 2) -> Packet:
    body = make.ipv4(6, source, target, make.tcp(50_000, port, flags))
    data = ether(0x0800, body)
    return dissect(number, ETHERNET, number / 100, len(data), data)


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize(("magic", "fraction"), [(0xA1B2C3D4, 500_000), (0xA1B23C4D, 500_000_000)])
def test_pcap_in_both_byte_orders_and_resolutions(order: str, magic: int, fraction: int) -> None:
    metadata, found = frames(pcap(order, magic, 1, [(10, fraction, b"abc")]))
    assert found == [Frame(1, 10.5, 8, b"abc")]
    assert metadata.format == "PCAP" and metadata.links == [1] and not metadata.damaged


def test_pcapng_metadata_resolution_and_secrets_are_not_read() -> None:
    secret = b"CLIENT_RANDOM clave-secreta"
    data = (
        make.section(make.option(4, b"Prog\x1b[31m\xff"))
        + make.interface(1, make.option(9, b"\x09") + make.option(14, struct.pack("<q", 100)))
        + make.block(10, struct.pack("<II", 0x544C534B, len(secret)) + secret)
        + make.block(6, struct.pack("<IIIII", 0, 0, 2_000_000_000, 3, 3) + b"abc")
        + make.block(3, struct.pack("<I", 4) + b"wxyz")
    )
    metadata, found = frames(data)
    assert found == [Frame(1, 102.0, 3, b"abc"), Frame(1, None, 4, b"wxyz")]
    assert metadata.secrets and "clave-secreta" not in repr(metadata)
    assert metadata.application == "Prog\\x1b[31m\\xff"


def test_big_endian_pcapng() -> None:
    def block(kind: int, body: bytes) -> bytes:
        length = struct.pack(">I", len(body) + 12)
        return struct.pack(">I", kind) + length + body + length

    data = (
        block(0x0A0D0D0A, struct.pack(">IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(1, struct.pack(">HHI", 1, 0, 0))
        + block(6, struct.pack(">IIIII", 0, 0, 1_000_000, 4, 4) + b"abcd")
    )
    assert frames(data)[1] == [Frame(1, 1.0, 4, b"abcd")]


@pytest.mark.parametrize("data", [b"", b"hola", b"\x1f\x8b\x08\x00", b"MZ\x90\x00" * 9])
def test_other_files_are_rejected_with_a_hint(data: bytes) -> None:
    with pytest.raises(SourceError) as error:
        frames(data)
    assert error.value.hint


def test_damaged_files_keep_what_is_readable() -> None:
    good = pcap("<", 0xA1B2C3D4, 1, [(1, 0, b"abc")])
    huge = good + struct.pack("<IIII", 1, 0, MAX_FRAME + 1, 9)
    for data in (good + b"\x00" * 7, huge, good + struct.pack("<IIII", 1, 0, 50, 50) + b"x"):
        metadata, found = frames(data)
        assert len(found) == 1 and metadata.damaged
    whole = make.sample()
    wrong_interface = make.section() + make.packet(3, 1, b"abc")
    zero_block = make.section() + struct.pack("<II", 77, 0)
    for data in (whole[:-10], wrong_interface, zero_block, whole[:20]):
        assert frames(data)[0].damaged


def test_thousands_of_interfaces_do_not_block_the_reader() -> None:
    section = b"\n\r\r\n" + struct.pack("<IIHHqI", 28, 0x1A2B3C4D, 1, 0, -1, 28)
    interfaces = b"".join(struct.pack("<IIHHII", 1, 20, n, 0, 0, 20) for n in range(65536))
    metadata, found = frames(section + interfaces)
    assert len(metadata.links) == 32 and not found and not metadata.damaged


def test_random_damage_never_raises() -> None:
    chance = random.Random(7)  # noqa: S311
    whole = make.sample()
    for _turn in range(150):
        data = bytearray(whole)
        for _byte in range(20):
            data[chance.randrange(4, len(data))] = chance.randrange(256)
        capture = analyze("x", False, io.BytesIO(bytes(data)))
        assert summary_text(capture)
    for _turn in range(20_000):
        link = chance.choice((0, 1, 101, 105, 113, 127, 228, 229, 999))
        body = chance.randbytes(chance.randrange(80))
        dissect(1, link, 0.0, len(body) + chance.randrange(2), body)


@pytest.mark.parametrize(
    ("source", "target", "kind", "expected"),
    [
        (50_000, 53, 17, "DNS"),
        (443, 50_000, 17, "QUIC"),
        (443, 50_000, 6, "TLS"),
        (50_000, 50_001, 6, "TCP"),
        (50_000, 50_001, 17, "UDP"),
        (5353, 5353, 17, "mDNS"),
    ],
)
def test_protocols_by_port(source: int, target: int, kind: int, expected: str) -> None:
    body = make.tcp(source, target, 0x18, 9) if kind == 6 else make.udp(source, target, 9)
    packet = one(ether(0x0800, make.ipv4(kind, IP_A, IP_B, body)))
    assert (packet.protocol, packet.source, packet.target) == (expected, "192.0.2.10", "192.0.2.11")
    assert packet.payload == 9 and not packet.malformed


def test_other_headers() -> None:
    inner = make.ipv4(1, IP_A, IP_B, bytes(8))
    assert one(ether(0x8100, b"\x00\x05\x08\x00" + inner)).protocol == "ICMP"
    assert one(inner, 101).protocol == "ICMP"
    assert one(b"\x02\x00\x00\x00" + inner, 0).protocol == "ICMP"
    assert one(bytes(14) + b"\x08\x00" + inner, 113).protocol == "ICMP"
    hop = b"\x11\x00" + bytes(6)
    v6 = struct.pack("!IHBB", 6 << 28, 8 + 12, 0, 64) + bytes(15) + b"\x01" + bytes(15) + b"\x02"
    packet = one(ether(0x86DD, v6 + hop + make.udp(5000, 53, 4)))
    assert (packet.protocol, packet.source, packet.target) == ("DNS", "::1", "::2")
    assert packet.payload == 4
    assert one(ether(0x888E, b"clave")).protocol == "EAPOL"
    assert one(ether(38, b"\x42\x42\x03")).protocol == "STP"
    assert one(b"abc", 999).protocol == "Enlace 999 no compatible"
    fragment = bytearray(make.ipv4(17, IP_A, IP_B, b"dato"))
    fragment[7] = 9
    assert one(ether(0x0800, bytes(fragment))).info == "fragmento"


def test_a_cut_capture_is_not_malformed_but_a_short_packet_is() -> None:
    data = ether(0x0800, make.ipv4(6, IP_A, IP_B, make.tcp(1, 2, 2)))[:40]
    assert not one(data, length=90).malformed
    assert one(data).malformed


def test_wifi_directions_and_details() -> None:
    llc = b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + make.ipv4(17, IP_A, IP_B, make.udp(5000, 53, 4))
    up = one(make.wifi(0x08, 0x01, A, B, C, llc), WIFI)
    assert (up.bssid, up.source_mac, up.target_mac) == (A.hex(":"), B.hex(":"), C.hex(":"))
    assert up.protocol == "DNS"
    down = one(make.wifi(0x88, 0x0A, A, B, C, b"\x00\x00" + llc), WIFI)
    assert (down.bssid, down.source_mac, down.target_mac) == (B.hex(":"), C.hex(":"), A.hex(":"))
    assert down.protocol == "DNS" and down.retry
    hidden = one(make.wifi(0x08, 0x41, A, B, C, llc), WIFI)
    assert hidden.protected and hidden.source_ip == "" and hidden.info == "datos cifrados"
    notice = one(make.radiotap(-70, make.wifi(0xC0, 0, A, B, B, b"\x07\x00")), RADIOTAP)
    assert notice.info == "desautenticación, motivo 7"
    assert (notice.signal, notice.frequency) == (-70, 2437)
    ack = one(b"\xd4\x00\x00\x00" + A, WIFI)
    assert ack.info == "ACK" and ack.target == A.hex(":") and ack.source == ""


def test_network_names_and_contents_are_never_kept() -> None:
    body = bytes(12) + b"\x00\x0bRedDeVecino"
    probe = one(make.wifi(0x40, 0, A, B, C, body), WIFI)
    login = make.tcp(5000, 80, 0x18) + b"Cookie: sesion=SECRETO"
    web = one(ether(0x0800, make.ipv4(6, IP_A, IP_B, login)))
    assert probe.info == "búsqueda de redes" and web.payload == 22
    assert "Vecino" not in repr(probe) and "SECRETO" not in repr(web)


def test_the_sample_shows_its_signs_without_addresses() -> None:
    capture = analyze("ejemplo", True, io.BytesIO(make.sample()))
    assert {a.key[0] for a in capture.hidden_alerts} == {"disconnections", "arp", "clear"}
    text = summary_text(capture)
    assert "Equipos: 5 direcciones" in text  # La de difusión no cuenta.
    assert "DATOS SIMULADOS" in text and "192.0.2" not in text and "02:00:00" not in text
    assert "192.0.2.1" in capture.full_alerts[1].evidence[0]
    assert not capture.metadata.damaged and not capture.cut


def test_normal_traffic_gives_no_signs() -> None:
    packets = [tcp_packet(n, IP_A, bytes((198, 51, 100, n)), 443) for n in range(1, 100)]
    notice = make.wifi(0xC0, 0, A, B, B, b"\x03\x00")
    spread = [dissect(n, WIFI, n * 60.0, len(notice), notice) for n in range(30)]
    assert detect([*packets, *spread], False, str) == ()


def test_each_sign() -> None:
    def keys(packets: list[Packet], secrets: bool = False) -> list[str]:
        return [a.key[0] for a in detect(packets, secrets, str)]

    assert keys([], secrets=True) == ["secrets"]
    assert keys([tcp_packet(n, IP_A, IP_B, n) for n in range(1, 60)]) == ["sweep"]
    hosts = [tcp_packet(n, IP_A, bytes((192, 0, 2, n)), 445) for n in range(1, 60)]
    assert keys(hosts) == ["sweep"]
    offers = [
        one(ether(0x0800, make.ipv4(17, ip, b"\xff" * 4, make.udp(67, 68, 9))))
        for ip in (IP_A, IP_B)
    ]
    assert keys(offers) == ["dhcp"] and keys(offers[:1]) == []
    llc = b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + make.ipv4(17, IP_A, IP_B, make.udp(5000, 53, 4))
    assert keys([one(make.wifi(0x08, 0x01, A, B, C, llc), WIFI)]) == ["open"]
    assert keys([one(make.wifi(0x08, 0x49, A, B, C, b""), WIFI)] * 100) == ["retries"]
    assert keys([one(ether(0x0800, b"\x45"))]) == ["malformed"]
    assert keys([tcp_packet(1, IP_A, IP_B, 23, flags=2)]) == []  # Sin datos no revela nada.
    notice = make.wifi(0xC0, 0, A, B, B, b"\x03\x00")
    burst = [dissect(n, WIFI, n / 10, len(notice), notice) for n in range(60)]
    assert detect(burst, False, str)[0].confidence == "alta"


def test_filters_use_what_is_shown() -> None:
    packets = analyze("x", True, io.BytesIO(make.sample())).packets
    aliases = Aliases()
    alias = aliases("192.0.2.20")
    assert len(find(packets, "", aliases)) == len(packets)
    assert all(p.protocol == "DNS" for p in find(packets, "protocolo:dns", aliases))
    assert find(packets, f"origen:{alias} puerto:443", aliases)
    assert find(packets, "origen:192.0.2.20", aliases) == []
    assert find(packets, "dirección:192.0.2.", str)
    assert find(packets, "tamaño:1000", str)
    assert len(find(packets, "desautenticación", str)) == 24
    for wrong in ("puerto:x", "tamaño:x"):
        with pytest.raises(ValueError):
            find(packets, wrong, str)


def test_aliases_are_stable_and_exact() -> None:
    aliases = Aliases()
    names = [aliases(f"10.0.0.{n}") for n in range(1, 31)]
    assert names[2] == "ip-3" == aliases("10.0.0.3") and aliases("02:00:00:00:00:01") == "mac-1"
    for group in ("ff:ff:ff:ff:ff:ff", "224.0.0.251", "ff02::fb", "255.255.255.255", "::"):
        assert aliases(group) == group
    packets = [tcp_packet(n, bytes((10, 0, 0, n)), IP_B, 443) for n in range(1, 31)]
    assert len(find(packets, "origen:ip-3", aliases)) == 1


def test_limits_and_formats(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(screen, "MAX_PACKETS", 50)
    capture = analyze("x", True, io.BytesIO(make.sample()))
    assert capture.cut and capture.traffic.packets == 50
    assert "primeros 50" in summary_text(capture)
    assert (size(999), size(1500), size(2e9), size(5e12)) == (
        "999 B",
        "1,5 KB",
        "2,0 GB",
        "5000,0 GB",
    )
    assert moment(1e30) == "fecha no válida" and moment(None) == "—"
    assert summarize([]).seconds == 0
    empty = analyze("x", False, io.BytesIO(pcap("<", 0xA1B2C3D4, 1, [])))
    assert "Paquetes: 0" in summary_text(empty)
