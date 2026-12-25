from dataclasses import replace

import pytest

from beaconwarden.domain.channels import current, enough_data, on_channel, rank
from beaconwarden.domain.networks import Network, parse
from beaconwarden.sources.scenarios import SCENARIOS
from tests.test_lab import ap
from tests.test_networks import BASE

CROWDED = [parse(a.observe()) for a in SCENARIOS[3].rounds[-1]]


def element(number: int, data: str) -> bytes:
    body = bytes.fromhex(data)
    return bytes([number, len(body)]) + body


@pytest.mark.parametrize(
    ("mhz", "ies", "width", "spans"),
    [
        # Canal 6 sin datos, 40 MHz hacia arriba y hacia abajo.
        (2437, b"", 20, ((2426, 2448),)),
        (2437, element(61, "0605"), 40, ((2427, 2467),)),
        (2437, element(61, "0607"), 40, ((2407, 2447),)),
        # Indica canal secundario, pero no permite usarlo.
        (2437, element(61, "0601"), 20, ((2426, 2448),)),
        # Canal 36: 80, 160 en las dos codificaciones y 80+80 (42 y 106).
        (5180, element(61, "2405") + element(192, "012a00"), 80, ((5170, 5250),)),
        (5180, element(192, "012a32"), 160, ((5170, 5330),)),
        (5180, element(192, "023200"), 160, ((5170, 5330),)),
        (5180, element(192, "012a6a"), 160, ((5170, 5250), (5490, 5570))),
        # Un centro que no incluye el canal principal no es creíble.
        (5180, element(192, "01ff00"), 20, ((5170, 5190),)),
        # 6 GHz, canal 37: HE de 80 y 160, también con el campo VHT opcional, y EHT de 320.
        (6135, element(255, "24" + "000002" + "000000" + "2502270000"), 80, ((6105, 6185),)),
        (6135, element(255, "24" + "000002" + "000000" + "2503272f00"), 160, ((6105, 6265),)),
        (
            6135,
            element(255, "24" + "004002" + "000000" + "ffffff" + "2502270000"),
            80,
            ((6105, 6185),),
        ),
        (6135, element(255, "6a" + "0100000000" + "042f1f"), 320, ((5945, 6265),)),
        (6135, element(255, "24000002"), 20, ((6125, 6145),)),
    ],
)
def test_channel_width(
    mhz: int, ies: bytes, width: int, spans: tuple[tuple[int, int], ...]
) -> None:
    network = parse(replace(BASE, frequency_mhz=mhz, ies=ies))
    assert (network.width, network.spans) == (width, spans)


@pytest.mark.parametrize(
    ("band", "channel", "width", "low"),
    [
        ("2,4 GHz", 6, 40, 2427),
        ("5 GHz", 36, 40, 5170),
        ("5 GHz", 40, 40, 5170),
        ("5 GHz", 48, 80, 5170),
        ("5 GHz", 100, 80, 5490),
        ("5 GHz", 157, 80, 5735),
        ("6 GHz", 37, 80, 6105),
    ],
)
def test_laboratory_width_is_read_back(band: str, channel: int, width: int, low: int) -> None:
    network = parse(ap(band=band, channel=channel, width=width).observe())
    assert (network.width, network.spans) == (width, ((low, low + width),))


def test_unreadable_width_is_unknown() -> None:
    assert parse(replace(BASE, ies=b"\x3d\x16\x24")).width is None


def test_overlap_and_ranking_match_the_laboratory_exercise() -> None:
    assert [len(on_channel(CROWDED, "2,4 GHz", c)) for c in (1, 3, 6, 8, 11, 13)] == [
        2, 5, 4, 3, 0, 0,
    ]  # fmt: skip
    ranking = rank(CROWDED, "2,4 GHz")
    assert [u.option.name for u in ranking] == ["11", "1", "6"]
    assert [(u.relevant, u.strongest) for u in ranking] == [(0, None), (2, -62), (4, -48)]
    # Una red de 80 MHz ocupa todo su bloque; entre los libres, el 52 va antes que el 100.
    five = rank(CROWDED, "5 GHz")
    assert [u.option.name for u in five] == ["52-64", "100-112", "116-128", "36-48"]


def _at(channel: int, rssi: int) -> Network:
    return parse(ap(channel=channel, rssi_dbm=rssi).observe())


def test_weak_networks_count_less_and_radar_only_breaks_ties() -> None:
    names = [u.option.name for u in rank([_at(36, -90), _at(40, -90), _at(52, -50)], "5 GHz")]
    assert names == ["100-112", "116-128", "36-48", "52-64"]
    assert rank([], "5 GHz")[0].option.name == "36-48"


def test_recommendation_needs_data_from_that_band() -> None:
    assert enough_data(CROWDED, "2,4 GHz") and enough_data(CROWDED, "5 GHz")
    assert not enough_data(CROWDED, "6 GHz")
    assert not enough_data(CROWDED[:2], "2,4 GHz")


def test_current_option() -> None:
    assert [o.name if (o := current(n)) else None for n in CROWDED[:3]] == ["1", None, "6"]
