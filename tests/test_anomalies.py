from dataclasses import replace

import pytest

from beaconwarden.domain.anomalies import Anomaly, detect
from beaconwarden.domain.networks import Network, parse
from beaconwarden.sources.scenarios import SCENARIOS
from tests.test_lab import ap

OFFICE, ATTACK = ([parse(a.observe()) for a in r] for r in SCENARIOS[4].rounds)


def network(ssid: str, bssid: str, vendor: str = "", **changes: object) -> Network:
    return parse(ap(ssid=ssid.encode(), bssid=bssid, **changes).observe(), vendor)


OWN = network("MiCasa", "10:00:00:00:00:01", "Uno", pmf="opcional")


def only(*found: Anomaly) -> Anomaly:
    (anomaly,) = found
    return anomaly


def test_laboratory_twin_has_evidence_but_is_never_called_an_attack() -> None:
    assert detect(OFFICE, OFFICE, {}) == ()
    twin = only(*detect(ATTACK, OFFICE, {}))
    assert twin.key == ("same-name", "06:00:00:99:00:01") and twin.confidence == "alta"
    evidence = " ".join(twin.evidence)
    assert "Su seguridad es «Abierta»" in evidence and "más señal" in evidence
    assert "no lo demuestran" in twin.explanation


def test_same_name_alone_is_low_confidence() -> None:
    other = network("MiCasa", "20:AA:BB:CC:00:09", "Uno", pmf="opcional", rssi_dbm=-70)
    found = only(*detect([OWN, other], [OWN], {}))
    assert found.confidence == "baja" and found.evidence == ("No está en tu inventario.",)


def test_each_sign_raises_confidence() -> None:
    other = network("MiCasa", "20:AA:BB:CC:00:09", "Dos", pmf="opcional", rssi_dbm=-70)
    assert only(*detect([OWN, other], [OWN], {})).confidence == "baja"
    history = {OWN.bssid: [-50]}
    assert only(*detect([OWN, other], [OWN], history)).confidence == "media"
    alone = only(*detect([other], [OWN], history))
    assert alone.confidence == "alta" and "cambio de BSSID" in " ".join(alone.evidence)


def test_another_radio_of_the_same_device_is_not_alarming() -> None:
    radio = network("MiCasa", "12:00:00:00:00:02", "dirección local", rssi_dbm=-30, wps=True)
    found = only(*detect([OWN, radio], [OWN], {OWN.bssid: [-50]}))
    assert found.confidence == "baja" and "mismo equipo" in found.evidence[-1]
    weak = network("MiCasa", "12:00:00:00:00:02", security="Abierta", rssi_dbm=-30)
    assert only(*detect([OWN, weak], [OWN], {})).confidence == "alta"


@pytest.mark.parametrize(
    ("name", "similar"),
    [
        ("MiCasa", True),  # Con la «а» cirílica, ver abajo.
        ("micasa", True),
        ("Mi Casa", True),
        ("Mi-Casá", True),
        ("MlCasa", True),
        ("MiCaza", False),
        ("MiCasa_5G", False),
        ("Vecino", False),
    ],
)
def test_similar_names(name: str, similar: bool) -> None:
    name = name.replace("MiCasa", "MiC\u0430sa") if name == "MiCasa" else name
    other = network(name, "20:AA:BB:CC:00:09")
    found = detect([OWN, other], [OWN], {})
    assert [a.key[0] for a in found] == (["similar-name"] if similar else [])


def test_provider_names_that_differ_in_digits_are_not_similar() -> None:
    own = network("PROVEEDOR_1234", "10:00:00:00:00:01")
    assert detect([own, network("PROVEEDOR_1235", "20:AA:BB:CC:00:09")], [own], {}) == ()


def test_names_made_only_of_symbols_are_not_similar() -> None:
    own = network("***", "10:00:00:00:00:01")
    assert detect([own, network("---", "20:AA:BB:CC:00:09")], [own], {}) == ()


def test_changes_against_the_inventory() -> None:
    def confidence(**changes: object) -> str:
        current = network("MiCasa", OWN.bssid, "Uno", **{"pmf": "opcional", **changes})
        return only(*detect([current], [OWN], {})).confidence

    assert confidence(security="Abierta") == "alta"
    assert confidence(wps=True) == "media"
    assert confidence(channel=44) == "baja"
    unreadable = network("MiCasa", OWN.bssid, damaged=True)
    assert detect([unreadable], [OWN], {}) == ()


def test_signal_needs_enough_readings_and_a_clear_difference() -> None:
    def found(rssi: int, readings: list[int]) -> int:
        return len(
            detect(
                [network("MiCasa", OWN.bssid, pmf="opcional", rssi_dbm=rssi)],
                [OWN],
                {OWN.bssid: readings},
            )
        )

    steady = [-50, -51, -49, -50, -52]
    assert found(-30, steady) == 1 and found(-70, steady) == 1
    assert found(-64, steady) == 0
    assert found(-30, steady[:4]) == 0
    assert found(-30, [-40, -60, -50, -65, -35]) == 0  # Una señal que ya variaba mucho.


def test_new_networks_need_history_and_are_grouped() -> None:
    others = [network(f"Vecino{i}", f"20:AA:BB:CC:00:0{i}") for i in range(3)]
    assert detect([OWN, *others], [OWN], {}) == ()
    history = {OWN.bssid: [-50], others[0].bssid: [-60]}
    found = only(*detect([OWN, *others], [OWN], history))
    assert found.confidence == "baja" and len(found.evidence) == 2
    assert detect(others, [], history) == ()


def test_hidden_networks_are_not_compared_by_name() -> None:
    hidden = replace(network("", "10:00:00:00:00:01"), hidden=True)
    assert detect([network("", "20:AA:BB:CC:00:09")], [hidden], {}) == ()
