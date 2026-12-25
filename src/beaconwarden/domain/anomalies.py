"""Indicios de redes sospechosas frente a un inventario autorizado. Ninguno prueba un ataque."""

import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from statistics import median
from typing import Literal

from beaconwarden.domain.audit import strength
from beaconwarden.domain.networks import Network, differences, label
from beaconwarden.i18n import _

Confidence = Literal["alta", "media", "baja"]
_CONFIDENCE: tuple[Confidence, ...] = ("alta", "media", "baja")

MIN_READINGS = 5
MIN_SIGNAL_CHANGE = 15
# Letras cirílicas y griegas, y cifras, que a la vista se confunden con otras latinas.
_LOOKALIKES = str.maketrans("аеорсухіјѕκοαν0135", "aeopcyxijskoavoles")  # noqa: RUF001


@dataclass(frozen=True)
class Anomaly:
    """`confidence` indica cuánto conviene investigarlo, no la probabilidad de un ataque."""

    key: tuple[str, str]
    confidence: Confidence
    title: str
    evidence: tuple[str, ...]
    explanation: str
    advice: str


def detect(
    visible: Sequence[Network],
    inventory: Sequence[Network],
    history: Mapping[str, Sequence[int]],
) -> tuple[Anomaly, ...]:
    """Compara lo que se ve con el inventario y con las señales guardadas de cada BSSID."""
    own = {n.bssid: n for n in inventory}
    names = {n.observation.ssid for n in inventory if not n.hidden}
    lookalikes = {_skeleton(n.name): n.name for n in inventory if not n.hidden}
    lookalikes.pop("", None)  # Nombres solo con símbolos.
    found: list[Anomaly | None] = []
    new = []
    for network in visible:
        if known := own.get(network.bssid):
            found += [_changed(known, network), _signal(network, history.get(network.bssid, ()))]
        elif not network.hidden and network.observation.ssid in names:
            found.append(_same_name(network, visible, inventory, history))
        elif not network.hidden and (similar := lookalikes.get(_skeleton(network.name))):
            found.append(_similar_name(network, similar))
        elif history and network.bssid not in history:
            new.append(network)
    if new and inventory:
        found.append(_new(new))
    return tuple(sorted((a for a in found if a), key=lambda a: _CONFIDENCE.index(a.confidence)))


def _skeleton(name: str) -> str:
    """Dos nombres que se leen casi igual dan el mismo resultado."""
    text = unicodedata.normalize("NFKD", name).casefold().translate(_LOOKALIKES)
    text = "".join(c for c in text if c.isalnum())
    return text.replace("rn", "m").replace("vv", "w").replace("i", "l")


def _same_name(
    network: Network,
    visible: Sequence[Network],
    inventory: Sequence[Network],
    history: Mapping[str, Sequence[int]],
) -> Anomaly:
    twins = [n for n in inventory if n.observation.ssid == network.observation.ssid]
    present = [n for n in visible if any(n.bssid == t.bssid for t in twins)]
    signs = []

    level = strength(network)
    best = max(twins, key=lambda n: strength(n) or 0)
    weaker = level is not None and level < (strength(best) or 0)
    if weaker:
        signs.append(
            _("Su seguridad es «{a}»; la de tu punto {b}, «{c}».").format(
                a=network.security, b=best.bssid, c=best.security
            )
        )
    # Las radios de un mismo equipo suelen tener direcciones casi iguales.
    kin = next((t for t in twins if t.bssid[3:14] == network.bssid[3:14]), None)
    makers = {t.vendor for t in twins if _identified(t)}
    if not kin and _identified(network) and makers and network.vendor not in makers:
        signs.append(
            _("Es de {a}; los tuyos, de {b}.").format(a=network.vendor, b=", ".join(sorted(makers)))
        )
    if None not in (network.pmf, network.wps) and all(
        None not in (t.pmf, t.wps) and (t.pmf, t.wps) != (network.pmf, network.wps) for t in twins
    ):
        signs.append(_("Anuncia PMF o WPS de forma distinta a los tuyos."))
    if not present:
        signs.append(
            _("Ninguno de tus puntos con ese nombre es visible: puede ser un cambio de BSSID.")
        )
    elif network.rssi > max(n.rssi for n in present):
        signs.append(_("Se recibe con más señal que los tuyos ({n} dBm).").format(n=network.rssi))
    if history and network.bssid not in history:
        signs.append(_("No aparece en los análisis guardados."))

    weight = len(signs) + weaker
    confidence: Confidence = "alta" if weight >= 3 else "media" if weight == 2 else "baja"
    if kin and not weaker:
        confidence = "baja"
        signs.append(
            _("Su BSSID es casi igual al de {n}: puede ser otra radio del mismo equipo.").format(
                n=kin.bssid
            )
        )
    return Anomaly(
        ("same-name", network.bssid),
        confidence,
        _("Punto no inventariado con el nombre de tu red: {n}").format(n=label(network)),
        (_("No está en tu inventario."), *signs),
        _(
            "Un repetidor, una red mesh u otra radio de tu router también comparten nombre. Una "
            "imitación (Evil Twin) se vería igual: estos indicios no lo demuestran."
        ),
        _(
            "Busca ese BSSID en la configuración de tus equipos. Si es tuyo, añádelo al "
            "inventario. Si no, no te conectes a él."
        ),
    )


def _similar_name(network: Network, own: str) -> Anomaly:
    return Anomaly(
        ("similar-name", network.bssid),
        "media",
        _("Nombre muy parecido al de tu red: {n}").format(n=label(network)),
        (_("Se lee casi igual que «{n}», pero no es el mismo nombre.").format(n=own),),
        _("Puede ser casual o una red tuya con otro nombre, pero también sirve para confundir."),
        _("Comprueba a qué red se conectan tus dispositivos y no uses esta si no es tuya."),
    )


def _changed(known: Network, network: Network) -> Anomaly | None:
    changed = differences(known, network)
    if not changed:
        return None
    before, after = strength(known), strength(network)
    if before is not None and after is not None and after < before:
        confidence: Confidence = "alta"
    # Muchos routers cambian solos de canal.
    elif {field for field, _a, _b in changed} <= {_("canal"), _("banda")}:
        confidence = "baja"
    else:
        confidence = "media"
    return Anomaly(
        ("changed", network.bssid),
        confidence,
        _("Configuración distinta de la inventariada: {n}").format(n=label(network)),
        tuple(
            _("Cambio de {field}: {a} → {b}").format(field=field, a=a, b=b)
            for field, a, b in changed
        ),
        _(
            "Suele deberse a un ajuste, una actualización o la elección automática de canal. "
            "También ocurriría si otro equipo usara el mismo BSSID, que se puede copiar."
        ),
        _("Si el cambio es tuyo, quita la red del inventario y vuelve a añadirla."),
    )


def _signal(network: Network, readings: Sequence[int]) -> Anomaly | None:
    if len(readings) < MIN_READINGS:
        return None
    usual = median(readings)
    # Desviación absoluta mediana: un valor extremo aislado no amplía el margen.
    spread = 3 * 1.4826 * median(abs(r - usual) for r in readings)
    if abs(network.rssi - usual) <= max(MIN_SIGNAL_CHANGE, spread):
        return None
    return Anomaly(
        ("signal", network.bssid),
        "baja",
        _("Señal fuera de lo habitual: {n}").format(n=label(network)),
        (
            _("Ahora {a} dBm; lo habitual en {n} análisis es {b:.0f} dBm.").format(
                a=network.rssi, n=len(readings), b=usual
            ),
        ),
        _("Casi siempre se debe a que has movido el portátil o el router, o a un obstáculo."),
        _("Repite el escaneo desde el lugar habitual."),
    )


def _new(networks: Sequence[Network]) -> Anomaly:
    return Anomaly(
        ("new", " ".join(sorted(n.bssid for n in networks))),
        "baja",
        _("Redes que no estaban en tus análisis guardados: {n}").format(n=len(networks)),
        tuple(f"{label(n)}, {n.security}, {n.rssi} dBm" for n in networks),
        _("Lo normal es que sean de vecinos, móviles compartiendo Internet o señales débiles."),
        _("Interesa sobre todo en lugares donde no debería aparecer ninguna red nueva."),
    )


def _identified(network: Network) -> bool:
    return network.vendor not in ("", _("dirección local"), _("desconocido"))
