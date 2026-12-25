from dataclasses import replace

import pytest

from beaconwarden.domain.audit import Result, evaluate
from beaconwarden.domain.networks import Network, parse
from beaconwarden.sources.lab import LabAp
from beaconwarden.sources.scenarios import SCENARIOS, Scenario


def ap(security: str = "WPA2", pmf: str = "opcional", number: int = 1, **more: object) -> Network:
    values: dict[str, object] = {
        "ssid": b"LAB",
        "bssid": f"02:00:00:00:00:{number:02}",
        "band": "5 GHz",
    }
    values |= {"channel": 36, "rssi_dbm": -50, "security": security, "pmf": pmf, **more}
    return parse(LabAp(**values).observe())  # type: ignore[arg-type]


def audit(*networks: Network) -> tuple[Result, ...]:
    return evaluate(networks, networks)


def rules(result: Result) -> list[str]:
    return [f.rule.id for f in result.findings]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_audit_finds_exactly_what_the_laboratory_expects(scenario: Scenario) -> None:
    found = [
        (f.bssid, f.rule.severity, f.rule.certainty)
        for result in audit(*(parse(x.observe()) for x in scenario.rounds[-1]))
        for f in result.findings
    ]
    assert sorted(found) == sorted((e.bssid, e.severity, e.certainty) for e in scenario.expected)


@pytest.mark.parametrize(
    ("network", "value"),
    [
        (ap("WPA3", "obligatorio"), 100),
        (ap("WPA2/WPA3"), 95),
        (ap("WPA2", "no"), 85),
        (ap("WPA2", "no", wps=True), 70),
        (ap("Abierta", "no"), 60),
        (ap("WPA", "no", wps=True), 50),
        (ap("WEP", "no"), 25),
        (ap("WEP", "no", wps=True), 25),
    ],
)
def test_score_is_the_documented_sum(network: Network, value: int) -> None:
    (result,) = audit(network)
    assert result.score is not None
    assert (result.score.value, result.score.coverage) == (value, 100)
    assert len(result.score.steps) >= 1 + len(result.findings)


def test_missing_evidence_gives_no_score_instead_of_a_bad_one() -> None:
    (damaged,) = audit(ap(damaged=True))
    assert damaged.score is not None and damaged.score.value is None
    assert rules(damaged) == ["incomplete"]
    (partial,) = audit(replace(ap(), wps=None, incomplete=True))
    assert partial.score is not None
    assert (partial.score.value, partial.score.coverage) == (100, 67)


def test_tkip_and_mixed_mode_are_not_counted_twice() -> None:
    tkip = replace(ap(), ciphers=("CCMP", "TKIP"))
    assert rules(audit(tkip)[0]) == ["tkip"]
    assert rules(audit(replace(tkip, security="WPA/WPA2"))[0]) == ["wpa-mixed"]


def test_only_a_weaker_twin_is_suspicious() -> None:
    mine, twin = ap("WPA2", number=1), ap("Abierta", "no", number=2)
    other = ap("Abierta", "no", number=3, ssid=b"OTRA")
    results = evaluate([mine], [mine, twin, other])
    assert [r.network.bssid for r in results] == [mine.bssid, twin.bssid]
    assert rules(results[0]) == [] and rules(results[1]) == ["same-name-weaker"]
    assert results[1].score is None  # Fuera del alcance: se avisa, pero no se audita.

    migration = audit(ap("WPA2", number=1), ap("WPA3", "obligatorio", number=2))
    assert all("same-name-weaker" not in rules(r) for r in migration)
    hidden = audit(ap(hidden=True, number=1), ap("Abierta", "no", hidden=True, number=2))
    assert all("same-name-weaker" not in rules(r) for r in hidden)


def test_suspicion_does_not_lower_the_score() -> None:
    results = audit(ap("WPA2-Enterprise", number=1), ap("WPA2", number=2))
    twin = next(r for r in results if r.findings)
    assert rules(twin) == ["same-name-weaker"]
    assert twin.score is not None and twin.score.value == 100


def test_worst_first() -> None:
    results = audit(
        ap("WPA3", "obligatorio", number=1, ssid=b"A"),
        ap(damaged=True, number=2, ssid=b"B"),
        ap("WEP", "no", number=3, ssid=b"C", wps=True),
    )
    assert [r.network.name for r in results] == ["C", "A", "B"]
    assert rules(results[0]) == ["wep", "wps"]
