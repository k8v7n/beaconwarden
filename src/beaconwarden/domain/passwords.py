"""Evalúa y genera contraseñas Wi-Fi en memoria. Ningún resultado repite lo introducido."""

import re
import secrets
import string
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from itertools import groupby
from math import factorial, log2

from beaconwarden.i18n import _

MIN_LENGTH, MAX_LENGTH = 8, 63  # Límites de una frase de paso WPA.
SYMBOLS = "!#$%&*+-=?@_"
AMBIGUOUS = "Il1O0"
# Intentos por segundo sin conexión contra WPA2: una tarjeta gráfica potente y mil de ellas.
SPEEDS = ((_("con una tarjeta gráfica"), 2.5e6), (_("con mil"), 2.5e9))

_LEET = [str.maketrans("@4301$57!", "aaeo" + one + "sst" + "i") for one in "il"]
_KEYBOARD = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc4rfv5tgb6yhn7ujm")
_YEAR = re.compile(r"19[3-9]\d|20[0-4]\d")
_DATE = re.compile(r"\d{8}|\d{6}|\d{1,2}([-/.])\d{1,2}\1(?:\d{4}|\d{2})")


@dataclass(frozen=True)
class Assessment:
    bits: float
    level: str
    problems: tuple[str, ...]
    advice: tuple[str, ...]


@dataclass(frozen=True)
class _Match:
    start: int
    end: int
    bits: float
    kind: str


def assess(password: str, common: Mapping[str, int]) -> Assessment:
    """`common` da el puesto de cada contraseña o palabra habitual."""
    bits, used = _estimate(password, common)
    raw_key = len(password) == 64 and all(c in string.hexdigits for c in password)
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(_("Tiene menos de 8 caracteres: WPA no la admite."))
    elif len(password) > MAX_LENGTH and not raw_key:
        problems.append(_("Tiene más de 63 caracteres: WPA no la admite."))
    if not all(" " <= c <= "~" for c in password):
        problems.append(
            _("Contiene tildes, eñes u otros caracteres que muchos equipos no admiten.")
        )
    if password.casefold() in common:
        problems.append(_("Está en la lista de contraseñas más usadas: no la utilices."))
        bits = min(bits, 20.0)
    names = {
        "word": _("una palabra o contraseña habitual"),
        "repeat": _("una repetición"),
        "sequence": _("una secuencia, como abc o 321"),
        "keyboard": _("un patrón de teclado, como qwerty"),
        "date": _("una fecha o un año"),
    }
    for match in used:
        if match.kind in names:
            problems.append(
                _("Caracteres {a} a {b}: {what}.").format(
                    a=match.start + 1, b=match.end, what=names[match.kind]
                )
            )
    kinds = sum(any(c in group for c in password) for group in _groups())
    if kinds == 1 and len(password) < 16:
        problems.append(_("Solo usa un tipo de carácter y es corta."))
    level = next(
        name
        for limit, name in (
            (40, _("muy débil")),
            (55, _("débil")),
            (70, _("aceptable")),
            (90, _("fuerte")),
            (float("inf"), _("muy fuerte")),
        )
        if bits < limit
    )
    advice = []
    if bits < 70:
        advice.append(_("Usa una generada al azar: 16 caracteres o una frase de 7 palabras."))
    if len(password) < 16:
        advice.append(_("Alargarla ayuda más que añadir símbolos."))
    if used and any(m.kind in ("word", "date") for m in used):
        advice.append(_("Cambiar letras por cifras (a por 4) apenas protege."))
    advice.append(_("No la reutilices en otros servicios."))
    return Assessment(bits, level, tuple(problems), tuple(advice))


def crack_time(bits: float, speed: float) -> str:
    """Tiempo medio: se recorre la mitad de las posibilidades."""
    if bits - 1 - log2(speed) > 45:
        return _("más de un millón de años")
    seconds = 2 ** (bits - 1) / speed
    if seconds < 1:
        return _("menos de un segundo")
    units = (
        (31_557_600, _("año"), _("años")),
        (86_400, _("día"), _("días")),
        (3_600, _("hora"), _("horas")),
        (60, _("minuto"), _("minutos")),
        (1, _("segundo"), _("segundos")),
    )
    size, one, many = next(unit for unit in units if seconds >= unit[0])
    number = int(float(f"{round(seconds / size):.2g}"))  # Dos cifras: es una estimación.
    return f"{number:,} {one if number == 1 else many}".replace(",", ".")


def generate(length: int, groups: Sequence[str]) -> tuple[str, float]:
    """Contraseña al azar con al menos un carácter de cada grupo, y sus bits de entropía."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(_("La longitud debe estar entre 8 y 63."))
    if not groups or not all(groups):
        raise ValueError(_("Elige al menos un tipo de carácter."))
    alphabet = "".join(groups)
    # Repetir hasta cumplir, en vez de forzar posiciones, mantiene todas igual de probables.
    while True:
        password = "".join(secrets.choice(alphabet) for _i in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password, length * log2(len(alphabet))


def generate_phrase(count: int, words: Sequence[str]) -> tuple[str, float]:
    if not 5 <= count <= 7:
        raise ValueError(_("El número de palabras debe estar entre 5 y 7."))
    phrase = "-".join(secrets.choice(words) for _i in range(count))
    return phrase, count * log2(len(words))


def _groups() -> tuple[str, ...]:
    return string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation + " "


def _estimate(password: str, common: Mapping[str, int]) -> tuple[float, list[_Match]]:
    """Descomposición más barata para un atacante, en log2 de intentos.

    No se usa caché: conservaría fragmentos de la contraseña en memoria.
    """
    size = len(password)
    ending: dict[int, list[_Match]] = {end: [] for end in range(size + 1)}
    for match in _matches(password, common):
        ending[match.end].append(match)
    # best[fin][(tramos, el último es al azar)] = (bits, camino)
    best: list[dict[tuple[int, bool], tuple[float, tuple[_Match, ...]]]] = [{(0, False): (0.0, ())}]
    for end in range(1, size + 1):
        options: dict[tuple[int, bool], tuple[float, tuple[_Match, ...]]] = {}
        random = [
            _Match(start, end, _random_bits(password[start:end]), "random") for start in range(end)
        ]
        for match in [*ending[end], *random]:
            is_random = match.kind == "random"
            for (count, after_random), (bits, path) in best[match.start].items():
                if is_random and after_random:
                    continue
                key, total = (count + 1, is_random), bits + match.bits
                if key not in options or total < options[key][0]:
                    options[key] = (total, (*path, match))
        best.append(options)
    # El atacante tampoco sabe en qué orden van los tramos.
    bits, path = min(
        ((bits + log2(factorial(count)), path) for (count, _r), (bits, path) in best[size].items()),
        key=lambda item: item[0],
    )
    return bits, list(path)


def _random_bits(text: str) -> float:
    """Las letras sueltas suelen formar palabras: solo cuentan como azar si se mezclan tipos."""
    body = text[:1].lower() + text[1:]
    groups = [g for g in _groups() if any(c in g for c in body)]
    known = sum(len(g) for g in groups)
    if any(ord(c) > 126 for c in body):
        known += 100
    if len(groups) == 1 and body.isalnum():
        known = 10
    return len(text) * log2(max(known, 10))


def _matches(password: str, common: Mapping[str, int]) -> Iterator[_Match]:
    plain = "".join(unicodedata.normalize("NFKD", c)[0] for c in password)
    lower = "".join(c.lower() if len(c.lower()) == 1 else c for c in plain)
    size = len(password)
    for start in range(size):
        for end in range(start + 3, size + 1):
            text = lower[start:end]
            pattern = _pattern(text)
            if pattern:
                yield _Match(start, end, pattern[1], pattern[0])
            if (bits := _word_bits(password[start:end], text, common)) is not None:
                # «qwerty» también está en la lista, pero es más útil decir qué patrón sigue.
                yield _Match(start, end, bits, pattern[0] if pattern else "word")
        if repeat := re.compile(r"(.+?)\1+", re.DOTALL).match(password, start):
            unit, whole = repeat.group(1), repeat.group()
            if len(whole) >= 3:
                bits = _estimate(unit, common)[0] + log2(len(whole) / len(unit))
                yield _Match(start, repeat.end(), bits, "repeat")


def _pattern(text: str) -> tuple[str, float] | None:
    if _is_sequence(text):
        return "sequence", log2(52 * len(text))
    if len(text) >= 4 and any(text in row or text[::-1] in row for row in _KEYBOARD):
        return "keyboard", log2(120 * len(text))
    if _YEAR.fullmatch(text):
        return "date", log2(120)
    if _DATE.fullmatch(text) and _is_date(text):
        return "date", log2(366 * 120)
    return None


def _word_bits(original: str, lower: str, common: Mapping[str, int]) -> float | None:
    costs = []
    for text, extra in (
        (lower, 0),
        (lower[::-1], 1),
        *((lower.translate(table), 2) for table in _LEET),
    ):
        if rank := common.get(text):
            costs.append(log2(rank + 1) + extra)
    if not costs:
        return None
    capitals = sum(c.isupper() for c in original)
    if not capitals:
        extra = 0
    elif original[1:].islower() or original.isupper() or not original[1:].isalpha():
        extra = 1
    else:
        extra = min(capitals, len(original) - capitals) + 1
    return min(costs) + extra


def _is_sequence(text: str) -> bool:
    if not (text.isascii() and (text.isdigit() or text.isalpha())):
        return False
    steps = {ord(b) - ord(a) for a, b in zip(text, text[1:], strict=False)}
    return steps in ({1}, {-1})


def _is_date(text: str) -> bool:
    if text.isdigit():
        orders = (
            ((4, 8), (2, 4), (0, 2)), ((0, 4), (4, 6), (6, 8)), ((4, 8), (0, 2), (2, 4)),
        ) if len(text) == 8 else (((4, 6), (2, 4), (0, 2)), ((0, 2), (2, 4), (4, 6)))  # fmt: skip
        parts = [[int(text[a:b]) for a, b in order] for order in orders]
    else:
        day, month, year = (int("".join(g)) for ok, g in groupby(text, str.isdigit) if ok)
        parts = [[year, month, day]]
    for year, month, day in parts:
        try:
            date(year + 1900 if year < 100 else year, month, day)
        except ValueError:
            continue
        if year < 100 or 1930 <= year < 2050:
            return True
    return False
