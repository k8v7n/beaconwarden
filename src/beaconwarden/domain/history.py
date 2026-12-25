"""Evolución de una red y diferencias entre dos auditorías."""

from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime

from beaconwarden.domain.audit import Finding, Result
from beaconwarden.domain.networks import Network, changes, differences, label
from beaconwarden.i18n import _


def timeline(seen: Iterable[tuple[datetime, Network]]) -> list[tuple[datetime, str]]:
    """Cambios de una misma red, del más antiguo al más reciente.

    Un dato desconocido no es un cambio: se compara con el último valor que se conoció.
    """
    result: list[tuple[datetime, str]] = []
    known: Network | None = None
    for at, current in seen:
        if known:
            result += [
                (at, _("Cambio de {field}: {a} → {b}").format(field=field, a=a, b=b))
                for field, a, b in differences(known, current)
            ]
            current = replace(
                current,
                name=known.name if current.hidden else current.name,
                hidden=known.hidden and current.hidden,
                security=known.security if current.security == "Desconocida" else current.security,
                pmf=current.pmf or known.pmf,
                wps=known.wps if current.wps is None else current.wps,
            )
        known = current
    return result


def compare_audits(before: Iterable[Result], after: Iterable[Result]) -> list[str]:
    """Diferencias de nota, configuración y hallazgos. Ambas deben usar las mismas reglas."""
    old = {r.network.bssid: r for r in before}
    new = {r.network.bssid: r for r in after}
    lines = []
    for bssid, result in new.items():
        name = label(result.network)
        if previous := old.get(bssid):
            a, b = _score(previous), _score(result)
            if a != b:
                lines.append(_("Nota de {n}: {a} → {b}").format(n=name, a=a, b=b))
            lines += changes([previous.network], [result.network])
            lines += _finding_changes(name, previous.findings, result.findings)
        elif result.score:
            lines.append(_("Solo se auditó en la segunda: {n}").format(n=name))
        else:
            lines += [
                _("Indicio nuevo en {n}: {f}").format(n=name, f=f.rule.title)
                for f in result.findings
            ]
    for bssid, result in old.items():
        if bssid not in new:
            text = (
                _("Solo se auditó en la primera: {n}")
                if result.score
                else _("Indicio que ya no se observa: {n}")
            )
            lines.append(text.format(n=label(result.network)))
    return lines


def _score(result: Result) -> str:
    if result.score is None:
        return _("fuera del alcance")
    return _("sin nota") if result.score.value is None else str(result.score.value)


def _finding_changes(
    name: str, before: tuple[Finding, ...], after: tuple[Finding, ...]
) -> list[str]:
    old = {f.rule.id: f.rule.title for f in before}
    new = {f.rule.id: f.rule.title for f in after}
    # Si faltan datos, que un hallazgo aparezca o desaparezca no prueba que la red haya cambiado.
    appeared = (
        _("Detectado ahora en {n}, antes faltaban datos: {f}")
        if "incomplete" in old
        else _("Hallazgo nuevo en {n}: {f}")
    )
    gone = (
        _("No se puede comprobar en {n}, faltan datos: {f}")
        if "incomplete" in new
        else _("Resuelto en {n}: {f}")
    )
    return [appeared.format(n=name, f=new[id_]) for id_ in new if id_ not in old] + [
        gone.format(n=name, f=old[id_]) for id_ in old if id_ not in new
    ]
