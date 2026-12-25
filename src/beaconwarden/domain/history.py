"""Evolución de una red y diferencias entre dos auditorías."""

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime

from beaconwarden.domain.audit import Audit, Result, Rule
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


@dataclass(frozen=True)
class Difference:
    """Qué cambió en una red. `before` o `after` es None si solo está en una auditoría."""

    before: Result | None
    after: Result | None
    fields: tuple[tuple[str, object, object], ...] = ()
    new: tuple[Rule, ...] = ()
    resolved: tuple[Rule, ...] = ()
    remaining: tuple[Rule, ...] = ()
    detected: tuple[Rule, ...] = ()  # Aparecen ahora, pero antes no se podían comprobar.
    unverified: tuple[Rule, ...] = ()  # Ya no aparecen, pero no se han podido comprobar.
    unseen: tuple[Rule, ...] = ()  # Indicios que ya no se observan. No prueba que se resolvieran.

    @property
    def result(self) -> Result:
        result = self.after or self.before
        assert result  # noqa: S101 - siempre hay al menos uno.
        return result


@dataclass(frozen=True)
class Point:
    at: datetime
    audit: str
    score: int | None
    findings: tuple[Rule, ...]


def diff_audits(before: Iterable[Result], after: Iterable[Result]) -> list[Difference]:
    """Ambas deben evaluarse con las mismas reglas."""
    old = {r.network.bssid: r for r in before}
    new = {r.network.bssid: r for r in after}
    return [
        _difference(old[bssid], result) if bssid in old else Difference(None, result)
        for bssid, result in new.items()
    ] + [Difference(result, None) for bssid, result in old.items() if bssid not in new]


def _difference(before: Result, after: Result) -> Difference:
    old = {f.rule.id: f.rule for f in before.findings}
    new = {f.rule.id: f.rule for f in after.findings}
    gone = [rule for id_, rule in old.items() if id_ not in new]
    appeared = [rule for id_, rule in new.items() if id_ not in old]
    # Fuera del alcance solo se buscan indicios: que falte lo demás no significa nada.
    unchecked = "incomplete" in new or after.score is None

    def was_unknown(rule: Rule) -> bool:
        return "incomplete" in old or (before.score is None and rule.certainty != "suspicious")

    return Difference(
        before,
        after,
        fields=tuple(differences(before.network, after.network)),
        new=tuple(r for r in appeared if not was_unknown(r)),
        detected=tuple(r for r in appeared if was_unknown(r)),
        remaining=tuple(rule for id_, rule in new.items() if id_ in old),
        resolved=tuple(r for r in gone if r.certainty != "suspicious" and not unchecked),
        unverified=tuple(r for r in gone if r.certainty != "suspicious" and unchecked),
        unseen=tuple(r for r in gone if r.certainty == "suspicious"),
    )


def compare_audits(before: Iterable[Result], after: Iterable[Result]) -> list[str]:
    """Las diferencias de `diff_audits`, en frases."""
    lines = []
    for d in diff_audits(before, after):
        name = label(d.result.network)
        if d.before and d.after:
            a, b = score_text(d.before), score_text(d.after)
            if a != b:
                lines.append(_("Nota de {n}: {a} → {b}").format(n=name, a=a, b=b))
            lines += changes([d.before.network], [d.after.network])
        elif d.after and d.after.score:
            lines.append(_("Solo se auditó en la segunda: {n}").format(n=name))
        elif d.after:
            lines += [
                _("Indicio nuevo en {n}: {f}").format(n=name, f=f.rule.title)
                for f in d.after.findings
            ]
        elif d.before and d.before.score:
            lines.append(_("Solo se auditó en la primera: {n}").format(n=name))
        else:
            lines.append(_("Indicio que ya no se observa: {n}").format(n=name))
        for text, rules in (
            (_("Hallazgo nuevo en {n}: {f}"), d.new),
            (_("Detectado ahora en {n}, antes no se podía comprobar: {f}"), d.detected),
            (_("Resuelto en {n}: {f}"), d.resolved),
            (_("No se puede comprobar en {n}, faltan datos: {f}"), d.unverified),
            (_("Indicio que ya no se observa en {n}: {f}"), d.unseen),
        ):
            lines += [text.format(n=name, f=rule.title) for rule in rules]
    return lines


def evolution(
    audits: Iterable[tuple[Audit, tuple[Result, ...]]],
) -> dict[tuple[bool, str], list[Point]]:
    """Notas por fecha de cada red auditada, según si es simulada y su BSSID."""
    points: dict[tuple[bool, str], list[Point]] = {}
    for audit, results in sorted(audits, key=lambda item: item[0].scan.at):
        for r in results:
            if r.score:
                points.setdefault((audit.scan.simulated, r.network.bssid), []).append(
                    Point(
                        audit.scan.at,
                        audit.name,
                        r.score.value,
                        tuple(f.rule for f in r.findings),
                    )
                )
    return points


def score_text(result: Result) -> str:
    if result.score is None:
        return _("fuera del alcance")
    return _("sin nota") if result.score.value is None else str(result.score.value)
