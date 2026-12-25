from dataclasses import replace

import pytest

from beaconwarden.domain.models import Observation
from beaconwarden.domain.networks import Network, changes, channel_of, filter_networks, parse
from beaconwarden.sources.lab import LabAp
from beaconwarden.sources.oui import vendor
from beaconwarden.sources.scenarios import SCENARIOS

ALL_APS = [ap for s in SCENARIOS for aps in s.rounds for ap in aps]
BASE = Observation("02:00:00:00:00:01", b"LAB", 5180, -50, 0x11, b"")


@pytest.mark.parametrize("ap", ALL_APS, ids=lambda ap: f"{ap.bssid}-{ap.security}")
def test_laboratory_is_read_back_from_its_frames(ap: LabAp) -> None:
    network = parse(ap.observe())
    assert (network.band, network.channel, network.hidden) == (ap.band, ap.channel, ap.hidden)
    if ap.damaged:
        assert network.incomplete and network.security == "Desconocida"
        assert network.pmf is None and network.wps is None
    else:
        assert not network.incomplete
        assert (network.security, network.pmf, network.wps) == (ap.security, ap.pmf, ap.wps)


@pytest.mark.parametrize(
    ("rsn", "security", "pmf"),
    [
        ("0100", "WPA2-Enterprise", "no"),
        ("0100000fac04", "WPA2-Enterprise", "no"),
        ("0100000fac040100000fac040100000fac02", "WPA2", "no"),
        ("0100000fac040100000fac040100000fac06c000", "WPA2", "obligatorio"),
        ("0100000fac040100000fac040100000fac18c000", "WPA3", "obligatorio"),
        ("0100000fac040100000fac040100000fac05c000", "WPA3-Enterprise", "obligatorio"),
        ("0100000fac040100000fac0401000011220100", "Desconocida", None),
        ("0100000fac04ffff000fac04", "Desconocida", None),
        ("01", "Desconocida", None),
        ("", "Desconocida", None),
    ],
)
def test_rsn_variants(rsn: str, security: str, pmf: str | None) -> None:
    body = bytes.fromhex(rsn)
    network = parse(replace(BASE, ies=bytes([48, len(body)]) + body))
    assert (network.security, network.pmf) == (security, pmf)


def test_wpa_with_wpa2_and_optional_details() -> None:
    wpa = LabAp(b"X", BASE.bssid, "5 GHz", 36, -50, "WPA").observe().ies
    wpa2 = LabAp(b"X", BASE.bssid, "5 GHz", 36, -50, "WPA2").observe().ies
    extra = bytes.fromhex("0b050300800000" + "0706455320010d14" + "2d0100" + "ff0123" + "ff016c")
    network = parse(replace(BASE, ies=wpa + wpa2 + extra))
    assert network.security == "WPA/WPA2" and network.ciphers == ("CCMP",)
    assert (network.stations, network.load_percent) == (3, 50)
    assert (network.country, network.wifi) == ("ES", 7)


def test_no_truncation_or_corruption_breaks_the_parser() -> None:
    ies = parse(ALL_APS[0].observe()).observation.ies + bytes.fromhex("0b050300800000ff0123")
    for end in range(len(ies) + 1):
        parse(replace(BASE, ies=ies[:end]))
    for position in range(len(ies)):
        for value in (0, 1, 48, 127, 221, 255):
            parse(replace(BASE, ies=ies[:position] + bytes([value]) + ies[position + 1 :]))


@pytest.mark.parametrize(
    ("frequency", "expected"),
    [
        (2412, ("2,4 GHz", 1)),
        (2484, ("2,4 GHz", 14)),
        (5180, ("5 GHz", 36)),
        (5885, ("5 GHz", 177)),
        (5955, ("6 GHz", 1)),
        (7115, ("6 GHz", 233)),
    ],
)
def test_channels(frequency: int, expected: tuple[str, int]) -> None:
    assert channel_of(frequency) == expected


def test_vendor_is_offline_and_ignores_local_addresses() -> None:
    assert "Cisco" in vendor("00:00:0C:12:34:56")
    assert vendor("02:00:0C:12:34:56") == "dirección local"


def networks(scenario: int, scan: int = -1) -> list[Network]:
    return [parse(ap.observe(), "Fabricante SA") for ap in SCENARIOS[scenario].rounds[scan]]


@pytest.mark.parametrize(
    ("query", "count"),
    [
        ("", 6),
        ("canal:6", 3),
        ("banda:2.4", 5),
        ("banda:5", 1),
        ("frecuencia:2437", 3),
        ("señal:-60", 3),
        ("SEÑAL:-60 canal:6", 2),
        ("seguridad:wpa2", 6),
        ("fabricante:fabricante", 6),
        ("bssid:04:00:03", 1),
        ("nombre:piso-1", 1),
        ("piso-2", 1),
        ("04:00:02", 1),
        ("canal:", 6),
        ("nada", 0),
    ],
)
def test_filters(query: str, count: int) -> None:
    assert len(filter_networks(networks(3), query)) == count


def test_bad_numeric_filter_is_rejected() -> None:
    with pytest.raises(ValueError):
        filter_networks([], "canal:seis")


def test_changes_between_readings() -> None:
    before, after = networks(4, 0), networks(4, 1)
    assert changes(before, before) == []
    assert changes(before, after) == ["Nueva: LAB-Oficina (06:00:00:99:00:01)"]
    assert changes(after, before) == ["Ya no aparece: LAB-Oficina (06:00:00:99:00:01)"]
    moved = replace(before[0], channel=100, security="WPA2", pmf=None)
    assert changes(before, [moved, before[1]]) == [
        "Cambio de canal en LAB-Oficina (02:00:00:05:00:01): 36 → 100",
        "Cambio de seguridad en LAB-Oficina (02:00:00:05:00:01): WPA2-Enterprise → WPA2",
    ]
