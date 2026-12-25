from dataclasses import replace
from datetime import UTC, datetime, timedelta

from beaconwarden.domain.audit import Audit, Result, evaluate
from beaconwarden.domain.history import compare_audits, diff_audits, evolution, timeline
from beaconwarden.domain.networks import Network, Scan, changes, parse
from beaconwarden.sources.scenarios import SCENARIOS

START = datetime(2026, 1, 1, tzinfo=UTC)


def networks(scenario: int, number: int = -1) -> list[Network]:
    return [parse(ap.observe()) for ap in SCENARIOS[scenario].rounds[number]]


def audit(*chosen: Network) -> tuple[Result, ...]:
    return evaluate(chosen, chosen)


def lines(*seen: Network) -> list[str]:
    return [line for _at, line in timeline((START + timedelta(i), n) for i, n in enumerate(seen))]


def test_unknown_data_neither_is_nor_hides_a_change() -> None:
    base = networks(4)[0]
    unknown = replace(
        base, security="Desconocida", pmf=None, wps=None, name="(oculto)", hidden=True
    )
    assert changes([base], [unknown]) == []
    assert lines(base, unknown, base) == []
    assert lines(base, unknown, replace(base, wps=True, name="Otra", channel=40)) == [
        "Cambio de nombre: LAB-Oficina → Otra",
        "Cambio de canal: 36 → 40",
        "Cambio de WPS: no → sí",
    ]


def test_comparing_audits_shows_score_and_findings() -> None:
    router = networks(2)[0]
    fixed = replace(router, wps=False)
    name = "LAB-Router (02:00:00:03:00:01)"
    assert compare_audits(audit(router), audit(router)) == []
    assert compare_audits(audit(router), audit(fixed)) == [
        f"Nota de {name}: 70 → 85",
        f"Cambio de WPS en {name}: sí → no",
        f"Resuelto en {name}: WPS anunciado",
    ]
    assert f"Hallazgo nuevo en {name}: WPS anunciado" in compare_audits(audit(fixed), audit(router))


def test_missing_data_is_not_presented_as_resolved() -> None:
    router = networks(2)[0]
    cut = replace(router, pmf=None, wps=None, incomplete=True)
    after = "\n".join(compare_audits(audit(router), audit(cut)))
    assert "Resuelto" not in after and "faltan datos: WPS anunciado" in after
    before = "\n".join(compare_audits(audit(cut), audit(router)))
    assert "Hallazgo nuevo" not in before and "antes no se podía comprobar: WPS anunciado" in before


def test_audits_with_different_networks_and_new_suspicions() -> None:
    first, second = networks(4, 0)
    assert compare_audits(audit(first), audit(second)) == [
        "Solo se auditó en la segunda: LAB-Oficina (02:00:00:05:00:02)",
        "Solo se auditó en la primera: LAB-Oficina (02:00:00:05:00:01)",
    ]
    twin = evaluate([first], networks(4, 1))
    assert compare_audits(audit(first), twin) == [
        "Indicio nuevo en LAB-Oficina (06:00:00:99:00:01): Mismo nombre con seguridad más débil"
    ]
    assert compare_audits(twin, audit(first)) == [
        "Indicio que ya no se observa: LAB-Oficina (06:00:00:99:00:01)"
    ]


def test_leaving_the_scope_is_not_presented_as_resolved() -> None:
    seen = networks(4, 1)
    weak = [n for n in seen if n.security == "Abierta"]
    good = [n for n in seen if n.security != "Abierta"][:1]
    alone, twin = evaluate(weak, weak), evaluate(good, seen)
    text = "\n".join(compare_audits(alone, twin))
    assert "Resuelto" not in text and "faltan datos: Red sin cifrado" in text
    text = "\n".join(compare_audits(twin, alone))
    assert "Hallazgo nuevo" not in text and "no se podía comprobar: Red sin cifrado" in text
    # Que un indicio deje de verse tampoco prueba que se resolviera.
    (d,) = [d for d in diff_audits(twin, alone) if d.before and d.after]
    assert [r.id for r in d.unseen] == ["same-name-weaker"] and not d.resolved


def test_evolution_follows_the_audited_networks() -> None:
    router = networks(2)[0]
    fixed = replace(router, wps=False)

    def saved(
        day: int, network: Network, simulated: bool = True
    ) -> tuple[Audit, tuple[Result, ...]]:
        scan = Scan("lab", "f", simulated, START + timedelta(day), (network.observation,))
        return Audit(f"Día {day}", "Propia", scan, frozenset({network.bssid})), audit(network)

    found = evolution([saved(2, fixed), saved(1, router), saved(3, router, simulated=False)])
    assert [(p.audit, p.score) for p in found[True, router.bssid]] == [("Día 1", 70), ("Día 2", 85)]
    assert [p.score for p in found[False, router.bssid]] == [70]
    # Una red fuera del alcance aparece en los resultados, pero no se auditó.
    seen = networks(4, 1)
    scan = Scan("lab", "f", True, START, ())
    twin = evaluate(seen[:1], seen)
    assert len(twin) > 1
    assert list(evolution([(Audit("A", "B", scan, frozenset()), twin)])) == [(True, seen[0].bssid)]
