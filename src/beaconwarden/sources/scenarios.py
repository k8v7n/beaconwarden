"""Escenarios del laboratorio. Todas las redes son ficticias.

Los BSSID usan direcciones administradas localmente, que no pertenecen a ningún fabricante.
"""

from dataclasses import dataclass

from beaconwarden.domain.models import Certainty, Severity
from beaconwarden.i18n import _
from beaconwarden.sources.lab import LabAp


@dataclass(frozen=True)
class Expected:
    """Hallazgo que una auditoría correcta debe producir en la última ronda."""

    bssid: str
    severity: Severity
    certainty: Certainty
    text: str


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    rounds: tuple[tuple[LabAp, ...], ...]  # Una ronda por cada momento observado.
    question: str
    answers: tuple[str, ...]
    correct: int
    explanation: str
    expected: tuple[Expected, ...] = ()


_OFFICE = (
    LabAp(b"LAB-Oficina", "02:00:00:05:00:01", "5 GHz", 36, -48, "WPA2-Enterprise", "opcional"),
    LabAp(b"LAB-Oficina", "02:00:00:05:00:02", "5 GHz", 52, -61, "WPA2-Enterprise", "opcional"),
)

SCENARIOS = (
    Scenario(
        name=_("Red bien configurada"),
        description=_("Una vivienda con un router moderno y una red de invitados separada."),
        rounds=(
            (
                LabAp(b"LAB-Casa", "02:00:00:01:00:01", "5 GHz", 36, -45, "WPA3", "obligatorio"),
                LabAp(b"LAB-Invitados", "02:00:00:01:00:02", "5 GHz", 36, -46, "WPA2", "opcional"),
            ),
        ),
        question=_("¿Qué aporta PMF (802.11w) a estas redes?"),
        answers=(
            _("Aumenta la velocidad"),
            _("Protege las tramas de gestión frente a falsificaciones"),
            _("Oculta el nombre de la red"),
        ),
        correct=1,
        explanation=_(
            "PMF autentica tramas de gestión como las de desconexión. WPA3 lo exige; en WPA2 es "
            "opcional y conviene activarlo."
        ),
    ),
    Scenario(
        name=_("Cifrado obsoleto"),
        description=_("Un local con equipos antiguos que nadie ha actualizado."),
        rounds=(
            (
                LabAp(b"LAB-Almacen", "02:00:00:02:00:01", "2,4 GHz", 1, -58, "WEP"),
                LabAp(b"LAB-Caja", "02:00:00:02:00:02", "2,4 GHz", 6, -52, "WPA"),
                LabAp(b"LAB-Clientes", "02:00:00:02:00:03", "2,4 GHz", 11, -60, "Abierta"),
            ),
        ),
        question=_("¿Qué red hay que corregir primero?"),
        answers=("LAB-Almacen (WEP)", "LAB-Caja (WPA)", _("LAB-Clientes (abierta)")),
        correct=0,
        explanation=_(
            "WEP está roto: su clave se puede recuperar con independencia de lo larga que sea, y "
            "da una falsa sensación de protección. WPA con TKIP está obsoleto y la red abierta no "
            "cifra; ambas también deben corregirse."
        ),
        expected=(
            Expected(
                "02:00:00:02:00:01", "critical", "confirmed", _("LAB-Almacen usa WEP, ya roto")
            ),
            Expected("02:00:00:02:00:02", "high", "weak", _("LAB-Caja usa WPA con TKIP")),
            Expected("02:00:00:02:00:03", "high", "weak", _("LAB-Clientes no cifra el tráfico")),
        ),
    ),
    Scenario(
        name=_("WPS, PMF y transición"),
        description=_("Tres redes con cifrado aceptable, pero con ajustes mejorables."),
        rounds=(
            (
                LabAp(
                    b"LAB-Router", "02:00:00:03:00:01", "2,4 GHz", 6, -50, "WPA2", "no", wps=True
                ),
                LabAp(b"LAB-Estudio", "02:00:00:03:00:02", "5 GHz", 44, -55, "WPA2", "opcional"),
                LabAp(
                    b"LAB-Mixta", "02:00:00:03:00:03", "5 GHz", 100, -57, "WPA2/WPA3", "opcional"
                ),
            ),
        ),
        question=_("LAB-Router anuncia WPS. ¿Qué se puede afirmar?"),
        answers=(
            _("Que es vulnerable: está confirmado"),
            _("Que WPS está activo, pero no que sea explotable"),
            _("Nada, porque WPS no se puede observar"),
        ),
        correct=1,
        explanation=_(
            "El anuncio demuestra que WPS está activo, y por eso es una configuración débil. No "
            "revela si acepta PIN ni si limita los intentos. Lo prudente es desactivarlo."
        ),
        expected=(
            Expected("02:00:00:03:00:01", "medium", "weak", _("LAB-Router anuncia WPS")),
            Expected("02:00:00:03:00:01", "medium", "weak", _("LAB-Router no ofrece PMF")),
            Expected("02:00:00:03:00:03", "low", "weak", _("LAB-Mixta aún admite WPA2")),
        ),
    ),
    Scenario(
        name=_("Canales saturados"),
        description=_("Un edificio con muchas redes en 2,4 GHz y pocas en 5 GHz."),
        rounds=(
            (
                LabAp(b"LAB-Piso-1", "02:00:00:04:00:01", "2,4 GHz", 1, -62, "WPA2", "opcional"),
                LabAp(b"LAB-Piso-2", "02:00:00:04:00:02", "2,4 GHz", 3, -70, "WPA2", "opcional"),
                LabAp(b"LAB-Piso-3", "02:00:00:04:00:03", "2,4 GHz", 6, -48, "WPA2", "opcional"),
                LabAp(b"LAB-Piso-4", "02:00:00:04:00:04", "2,4 GHz", 6, -55, "WPA2", "opcional"),
                LabAp(b"LAB-Piso-5", "02:00:00:04:00:05", "2,4 GHz", 6, -66, "WPA2", "opcional"),
                LabAp(
                    b"LAB-Piso-6",
                    "02:00:00:04:00:06",
                    "5 GHz",
                    36,
                    -59,
                    "WPA2",
                    "opcional",
                    width=80,
                ),
            ),
        ),
        question=_("En 2,4 GHz, ¿qué canal tiene menos redes que lo solapen?"),
        answers=("1", "6", "11"),
        correct=2,
        explanation=_(
            "Con canales de 20 MHz, el 1, el 6 y el 11 no se solapan entre sí. El canal 3 invade "
            "tanto el 1 como el 6, y el 11 queda libre. Esto cuenta redes visibles; no mide "
            "interferencias físicas."
        ),
    ),
    Scenario(
        name=_("Posible Evil Twin"),
        description=_(
            "Una oficina con dos puntos de acceso legítimos. En la segunda ronda aparece otro."
        ),
        rounds=(
            _OFFICE,
            (
                *_OFFICE,
                LabAp(b"LAB-Oficina", "06:00:00:99:00:01", "2,4 GHz", 6, -39, "Abierta"),
            ),
        ),
        question=_("¿Qué hace sospechoso al punto de acceso nuevo?"),
        answers=(
            _("Solo que repite el nombre de la red"),
            _("Que tiene mucha señal"),
            _("La suma de indicios: es nuevo, no cifra y repite el nombre"),
        ),
        correct=2,
        explanation=_(
            "Repetir el SSID es normal: los dos puntos legítimos ya lo hacen. Lo que justifica "
            "investigar es la combinación de indicios. Sigue sin demostrar un ataque; hay que "
            "contrastarlo con el inventario autorizado."
        ),
        expected=(
            Expected("06:00:00:99:00:01", "high", "weak", _("El punto nuevo no cifra el tráfico")),
            Expected(
                "06:00:00:99:00:01",
                "medium",
                "suspicious",
                _("Mismo SSID que la oficina, con otra seguridad"),
            ),
        ),
    ),
    Scenario(
        name=_("Red oculta y 6 GHz"),
        description=_("Redes modernas que tu adaptador quizá no pueda ver."),
        rounds=(
            (
                LabAp(
                    b"LAB-Oculta",
                    "02:00:00:06:00:01",
                    "5 GHz",
                    149,
                    -54,
                    "WPA3",
                    "obligatorio",
                    hidden=True,
                ),
                LabAp(
                    b"LAB-Rapida",
                    "02:00:00:06:00:02",
                    "6 GHz",
                    37,
                    -51,
                    "WPA3",
                    "obligatorio",
                    width=80,
                ),
                LabAp(b"LAB-Cafe", "02:00:00:06:00:03", "5 GHz", 48, -63, "OWE", "obligatorio"),
            ),
        ),
        question=_("¿Ocultar el SSID protege una red?"),
        answers=(
            _("No: la red sigue anunciándose y su nombre acaba viéndose"),
            _("Sí, porque nadie puede detectarla"),
            _("Sí, si además usa WPA3"),
        ),
        correct=0,
        explanation=_(
            "La baliza sigue emitiéndose, solo que sin nombre, y los dispositivos lo revelan al "
            "conectarse. La protección viene de WPA3. LAB-Cafe usa OWE: no pide contraseña, pero "
            "sí cifra el tráfico."
        ),
    ),
    Scenario(
        name=_("Datos hostiles o dañados"),
        description=_("Tramas pensadas para confundir a la herramienta que las lee."),
        rounds=(
            (
                LabAp(
                    b"LAB-<script>alert(1)",
                    "02:00:00:07:00:01",
                    "5 GHz",
                    36,
                    -60,
                    "WPA2",
                    "opcional",
                ),
                LabAp(
                    b"LAB-[red]\x1b[31m\xff",
                    "02:00:00:07:00:02",
                    "5 GHz",
                    40,
                    -61,
                    "WPA2",
                    "opcional",
                ),
                LabAp(b"=LAB+1", "02:00:00:07:00:03", "5 GHz", 44, -62, "WPA2", "opcional"),
                LabAp(b"LAB-Cortada", "02:00:00:07:00:04", "5 GHz", 48, -80, "WPA2", damaged=True),
            ),
        ),
        question=_("Los datos de LAB-Cortada llegan incompletos. ¿Cómo se clasifica?"),
        answers=(
            _("Red insegura"),
            _("Red segura"),
            _("Información insuficiente"),
        ),
        correct=2,
        explanation=_(
            "Sin los datos completos no se puede concluir nada, ni bueno ni malo. Los otros SSID "
            "contienen HTML, órdenes de terminal y una fórmula de Excel: deben mostrarse como "
            "texto y nunca ejecutarse."
        ),
        expected=(
            Expected(
                "02:00:00:07:00:04", "info", "insufficient", _("LAB-Cortada llegó incompleta")
            ),
        ),
    ),
)
