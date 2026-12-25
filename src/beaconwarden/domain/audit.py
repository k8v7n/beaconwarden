"""Auditoría de seguridad: reglas, hallazgos y puntuación.

Solo se usa lo que la red anuncia. Un hallazgo separa su gravedad de su certeza, y los
indicios sospechosos no restan puntos porque no demuestran nada por sí solos.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from beaconwarden.domain.models import Certainty, Severity
from beaconwarden.domain.networks import Network, Scan
from beaconwarden.i18n import _

PENALTIES: dict[Severity, int] = {"critical": 60, "high": 35, "medium": 15, "low": 5, "info": 0}
CAPS: dict[Severity, int] = {"critical": 25, "high": 60}
MIN_COVERAGE = 50
_ORDER = list(PENALTIES)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    certainty: Certainty
    title: str
    description: str
    impact: str
    recommendation: str
    reference: str = ""


@dataclass(frozen=True)
class Finding:
    rule: Rule
    bssid: str
    evidence: str


@dataclass(frozen=True)
class Score:
    """`value` es None si la evidencia no basta. `steps` explica cada ajuste."""

    value: int | None
    coverage: int
    steps: tuple[str, ...]


@dataclass(frozen=True)
class Result:
    """`score` es None en las redes fuera del alcance, que no se evalúan."""

    network: Network
    findings: tuple[Finding, ...]
    score: Score | None


@dataclass(frozen=True)
class Audit:
    """Los hallazgos no forman parte: se recalculan con las reglas actuales al abrirla."""

    name: str
    scope: str
    scan: Scan
    authorized: frozenset[str]


WEP = Rule(
    "wep",
    "critical",
    "confirmed",
    _("Cifrado WEP"),
    _("La red usa WEP, un protocolo roto desde 2001 y retirado del estándar."),
    _("La clave puede recuperarse sea cual sea su longitud, y con ella leer el tráfico."),
    _("Cambia a WPA3 o WPA2 con CCMP. Si el equipo no lo admite, sustitúyelo."),
    "Fluhrer, Mantin y Shamir (2001); CWE-327",
)
OPEN = Rule(
    "open",
    "high",
    "weak",
    _("Red sin cifrado"),
    _("Cualquiera puede conectarse y el tráfico viaja sin cifrado Wi-Fi."),
    _("Quien esté cerca puede leer lo que no vaya protegido por otro medio, como HTTPS."),
    _("Activa WPA3 o WPA2. En redes públicas, usa OWE (Enhanced Open)."),
    "RFC 8110 (OWE); CWE-319",
)
WPA = Rule(
    "wpa",
    "high",
    "weak",
    _("WPA original con TKIP"),
    _("La red solo ofrece la primera versión de WPA, basada en TKIP y ya obsoleta."),
    _("TKIP tiene debilidades conocidas y limita la velocidad a la de equipos antiguos."),
    _("Cambia a WPA3 o WPA2 con CCMP y desactiva TKIP."),
    "IEEE 802.11-2012 (TKIP obsoleto); CWE-327",
)
WPA_MIXED = Rule(
    "wpa-mixed",
    "medium",
    "weak",
    _("Modo mixto WPA/WPA2"),
    _("La red ofrece WPA2, pero también acepta la versión original de WPA."),
    _("Un dispositivo antiguo puede conectarse con el protocolo más débil."),
    _("Elige solo WPA2, o WPA2/WPA3, si ningún equipo necesita WPA."),
    "IEEE 802.11-2012 (TKIP obsoleto)",
)
TKIP = Rule(
    "tkip",
    "medium",
    "weak",
    _("Admite el cifrado TKIP"),
    _("La red permite negociar TKIP además de un cifrado moderno."),
    _("Las conexiones que usen TKIP tendrán una protección obsoleta."),
    _("Deja solo CCMP (AES) o GCMP en la configuración de seguridad."),
    "IEEE 802.11-2012 (TKIP obsoleto)",
)
WPS = Rule(
    "wps",
    "medium",
    "weak",
    _("WPS anunciado"),
    _("WPS está activo. No se puede saber si acepta PIN ni si limita los intentos."),
    _("Si acepta PIN sin límite de intentos, alguien cercano podría llegar a obtener la clave."),
    _("Desactiva WPS en el router, o al menos el método por PIN."),
    "CERT/CC VU#723755",
)
NO_PMF = Rule(
    "no-pmf",
    "medium",
    "weak",
    _("Sin protección de tramas de gestión (PMF)"),
    _("La red no ofrece 802.11w, que autentica las órdenes de gestión como la desconexión."),
    _("Un equipo cercano podría falsificar esas órdenes y cortar conexiones."),
    _("Activa PMF (802.11w), como mínimo en modo opcional."),
    "IEEE 802.11w-2009",
)
TRANSITION = Rule(
    "wpa3-transition",
    "low",
    "weak",
    _("WPA3 en modo de transición"),
    _("La red ofrece WPA3, pero sigue aceptando WPA2 por compatibilidad."),
    _("Los dispositivos que usen WPA2 no tienen las mejoras de WPA3."),
    _("Usa solo WPA3 cuando todos tus dispositivos lo admitan."),
    "Wi-Fi Alliance, WPA3 Specification",
)
INCOMPLETE = Rule(
    "incomplete",
    "info",
    "insufficient",
    _("Datos incompletos"),
    _("La baliza llegó cortada o usa métodos desconocidos; no se puede evaluar por completo."),
    _("Podría haber debilidades que no se han detectado."),
    _("Acércate al punto de acceso y repite el escaneo."),
)
SAME_NAME = Rule(
    "same-name-weaker",
    "medium",
    "suspicious",
    _("Mismo nombre con seguridad más débil"),
    _("Otro punto de acceso usa el mismo nombre con mejor protección que este."),
    _("Podría ser un equipo mal configurado o una imitación de la red. No demuestra un ataque."),
    _("Comprueba si este BSSID es de un equipo tuyo. Si no lo es, no te conectes a él."),
    "MITRE ATT&CK T1557.004",
)

# Cada comprobación devuelve la evidencia observada, o None si no se cumple.
_CHECKS: tuple[tuple[Rule, Callable[[Network], str | None]], ...] = (
    (
        WEP,
        lambda n: _("Indica cifrado, pero no anuncia WPA ni RSN.") if n.security == "WEP" else None,
    ),
    (
        OPEN,
        lambda n: _("No indica cifrado ni anuncia WPA o RSN.") if n.security == "Abierta" else None,
    ),
    (
        WPA,
        lambda n: _("Anuncia el elemento WPA y no RSN.") if n.security == "WPA" else None,
    ),
    (
        WPA_MIXED,
        lambda n: _("Anuncia los elementos WPA y RSN.") if n.security == "WPA/WPA2" else None,
    ),
    (
        TKIP,
        lambda n: (
            _("Cifrados anunciados: {c}.").format(c=", ".join(n.ciphers))
            if "TKIP" in n.ciphers and n.security != "WPA/WPA2"
            else None
        ),
    ),
    (WPS, lambda n: _("La baliza incluye el elemento WPS.") if n.wps else None),
    (
        NO_PMF,
        # En redes abiertas, WEP o WPA original PMF no existe: ya se señala lo principal.
        lambda n: (
            _("El elemento RSN no activa los indicadores de PMF.")
            if n.pmf == "no" and n.security not in ("Abierta", "WEP", "WPA")
            else None
        ),
    ),
    (
        TRANSITION,
        lambda n: _("Anuncia PSK y SAE a la vez.") if n.security == "WPA2/WPA3" else None,
    ),
    (
        INCOMPLETE,
        lambda n: (
            _("No se ha podido interpretar toda la baliza.")
            if n.incomplete or n.security == "Desconocida"
            else None
        ),
    ),
)


def evaluate(selected: Iterable[Network], visible: Iterable[Network]) -> tuple[Result, ...]:
    """Audita las redes elegidas.

    De las demás solo se señalan las que comparten nombre con una elegida y son más débiles.
    """
    chosen = {n.bssid: n for n in selected}
    everything = {n.bssid: n for n in visible} | chosen
    results = []
    for network in chosen.values():
        findings = [
            Finding(rule, network.bssid, evidence)
            for rule, check in _CHECKS
            if (evidence := check(network)) is not None
        ]
        findings += _same_name(network, everything.values())
        findings.sort(key=lambda f: _ORDER.index(f.rule.severity))
        results.append(Result(network, tuple(findings), score(network, findings)))

    names = {n.observation.ssid for n in chosen.values() if not n.hidden}
    for network in everything.values():
        if network.bssid not in chosen and network.observation.ssid in names:
            if suspicious := _same_name(network, everything.values()):
                results.append(Result(network, tuple(suspicious), None))
    # Primero lo peor; al final, lo que no se puede puntuar o queda fuera del alcance.
    return tuple(sorted(results, key=_priority))


def score(network: Network, findings: Iterable[Finding]) -> Score:
    known = [network.security != "Desconocida", network.pmf is not None, network.wps is not None]
    coverage = round(100 * sum(known) / len(known))
    if coverage < MIN_COVERAGE:
        reason = _("Evidencia insuficiente: hace falta al menos un {n} %.").format(n=MIN_COVERAGE)
        return Score(None, coverage, (reason,))
    value, steps = 100, [_("Punto de partida: 100")]
    limit = 100
    for finding in findings:
        rule = finding.rule
        if rule.certainty == "suspicious":
            steps.append(_("{t}: no resta, es un indicio").format(t=rule.title))
        elif PENALTIES[rule.severity]:
            value -= PENALTIES[rule.severity]
            limit = min(limit, CAPS.get(rule.severity, 100))
            steps.append(f"{rule.title}: −{PENALTIES[rule.severity]}")
    if value > limit:
        value = limit
        steps.append(_("Límite por la gravedad de un hallazgo: {n}").format(n=limit))
    if value < 0:
        value = 0
        steps.append(_("Mínimo: 0"))
    return Score(value, coverage, tuple(steps))


def _priority(result: Result) -> tuple[bool, bool, int]:
    value = result.score.value if result.score else None
    return result.score is None, value is None, value or 0


def _strength(network: Network) -> int | None:
    """Compara grandes niveles: WPA2 y WPA3 juntos son normales durante una migración."""
    if network.security == "Desconocida":
        return None
    if network.security.endswith("Enterprise"):
        return 4
    return {"Abierta": 0, "WEP": 1, "WPA": 2}.get(network.security, 3)


def _same_name(network: Network, visible: Iterable[Network]) -> list[Finding]:
    strength = _strength(network)
    if network.hidden or strength is None:
        return []
    stronger = [
        other
        for other in visible
        if other.observation.ssid == network.observation.ssid and (_strength(other) or 0) > strength
    ]
    if not stronger:
        return []
    evidence = _("Este usa {a}; {b} usa {c}.").format(
        a=network.security, b=stronger[0].bssid, c=stronger[0].security
    )
    return [Finding(SAME_NAME, network.bssid, evidence)]
