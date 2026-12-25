import pytest

from beaconwarden.domain.models import ssid_text
from beaconwarden.sources.lab import LabAp
from beaconwarden.sources.scenarios import SCENARIOS, Scenario

RULES = {"WEP": ("critical", "confirmed"), "WPA": ("high", "weak"), "Abierta": ("high", "weak")}


def ap(**changes: object) -> LabAp:
    values = {"ssid": b"X", "bssid": "02:00:00:00:00:01", "band": "5 GHz", "channel": 36}
    return LabAp(**{**values, "rssi_dbm": -50, "security": "WPA2", **changes})  # type: ignore[arg-type]


def test_elements_match_the_80211_format() -> None:
    base = "000158" + "010882848b960c121824"
    seen = ap(pmf="opcional", wps=True).observe()
    assert seen.ies.hex() == (
        base + "dd0e0050f204104a0001101044000102" + "30140100000fac040100000fac040100000fac028000"
    )
    assert ap(security="WPA").observe().ies.hex() == (
        base + "dd160050f20101000050f20201000050f20201000050f202"
    )
    mixed = ap(security="WPA2/WPA3", pmf="obligatorio").observe().ies.hex()
    assert mixed.endswith("0200000fac02000fac08c000")


def test_frequency_capabilities_and_hidden_ssid() -> None:
    assert ap(band="2,4 GHz", channel=6).observe().frequency_mhz == 2437
    assert ap(band="5 GHz", channel=149).observe().frequency_mhz == 5745
    assert ap(band="6 GHz", channel=37).observe().frequency_mhz == 6135
    assert ap(security="Abierta").observe().capabilities == 0x0001
    wep = ap(security="WEP").observe()
    assert wep.capabilities == 0x0011 and len(wep.ies) == len(ap(security="Abierta").observe().ies)
    hidden = ap(hidden=True).observe()
    assert hidden.ssid == b"" and hidden.ies.startswith(b"\x00\x00")


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("Señal ✓".encode(), "Señal ✓"),
        (b"a\x1b[31m\n", r"a\x1b[31m\n"),
        (b"\xff", r"\xff"),
        ("\u202e".encode(), r"\u202e"),
    ],
)
def test_ssid_text_escapes_control_characters(raw: bytes, shown: str) -> None:
    assert ssid_text(raw) == shown


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_scenarios_are_fictional_and_consistent(scenario: Scenario) -> None:
    assert 0 <= scenario.correct < len(scenario.answers)
    for aps in scenario.rounds:
        assert len({x.bssid for x in aps}) == len(aps)
        for x in aps:
            assert b"LAB" in x.ssid and len(x.ssid) <= 32
            assert int(x.bssid[:2], 16) & 0b11 == 0b10  # Local, no asignada a un fabricante.

    # Los hallazgos escritos a mano deben seguir la tabla del documento de diseño.
    wanted = []
    for x in scenario.rounds[-1]:
        if x.damaged:
            wanted.append((x.bssid, "info", "insufficient"))
            continue
        if x.security in RULES:
            wanted.append((x.bssid, *RULES[x.security]))
        if x.security == "WPA2/WPA3":
            wanted.append((x.bssid, "low", "weak"))
        if x.security.startswith("WPA2") and x.pmf == "no":
            wanted.append((x.bssid, "medium", "weak"))
        if x.wps:
            wanted.append((x.bssid, "medium", "weak"))
    declared = [
        (e.bssid, e.severity, e.certainty) for e in scenario.expected if e.certainty != "suspicious"
    ]
    assert sorted(declared) == sorted(wanted)
