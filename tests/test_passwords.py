import string
import time
from collections import Counter

import pytest

from beaconwarden.domain.passwords import (
    MAX_LENGTH,
    SYMBOLS,
    assess,
    crack_time,
    generate,
    generate_phrase,
)
from beaconwarden.sources.wordlists import common_passwords, spanish_words

GROUPS = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)


def bits(password: str) -> float:
    return assess(password, common_passwords()).bits


@pytest.mark.parametrize(
    ("password", "problem"),
    [
        ("12345678", "más usadas"),
        ("PASSWORD", "más usadas"),
        ("P4ssw0rd!", "palabra"),
        ("drowssap99", "palabra"),
        ("xk7%abcdefgh", "secuencia"),
        ("xk7%98765432", "secuencia"),
        ("zxcvbnm%7Kp", "teclado"),
        ("Kp%7aaaaaaaaaaa", "repetición"),
        ("kP7%kP7%kP7%kP7%", "repetición"),
        ("kP%x24121999", "fecha"),
        ("kP%x24/12/99", "fecha"),
        ("Kp%7x1987", "un año"),
        ("Contraseña%7Kq", "tildes"),
        ("kP7%x", "menos de 8"),
        ("kP7%" * 16, "más de 63"),
        ("qzkvjxwp", "un tipo"),
    ],
)
def test_weak_points_are_found_without_repeating_the_password(password: str, problem: str) -> None:
    result = assess(password, common_passwords())
    assert problem in " ".join(result.problems)
    assert password not in " ".join((*result.problems, *result.advice))


def test_common_tricks_barely_help_and_randomness_does() -> None:
    assert bits("password") < bits("P4ssw0rd!") < 40
    assert bits("Tequiero2024") < 45
    assert bits("a" * 63) < 25
    assert bits("tV9#mQ2$xL7!") > 65
    assert assess("tV9#mQ2$xL7!wR4&", common_passwords()).problems == ()


def test_generated_passwords_are_rated_strong() -> None:
    for _i in range(20):
        assert bits(generate(20, GROUPS)[0]) > 90
        phrase, entropy = generate_phrase(7, spanish_words())
        assert entropy == 77 and 8 <= len(phrase) <= MAX_LENGTH and phrase.isascii()
        assert bits(phrase) >= 65


def test_generator_respects_its_options_and_is_uniform() -> None:
    for length in (8, 20, 63):
        password, _entropy = generate(length, GROUPS)
        assert len(password) == length
        assert all(any(c in group for c in password) for group in GROUPS)
        assert set(password) <= set("".join(GROUPS))
    assert generate(10, ("ab",))[1] == 10
    counts = Counter("".join(generate(50, (string.digits,))[0] for _i in range(400)))
    assert len(counts) == 10 and max(counts.values()) < 1.25 * min(counts.values())


@pytest.mark.parametrize(("length", "groups"), [(7, GROUPS), (64, GROUPS), (20, ()), (20, ("",))])
def test_impossible_options_are_rejected(length: int, groups: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        generate(length, groups)
    with pytest.raises(ValueError):
        generate_phrase(8, spanish_words())


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1, "menos de un segundo"),
        (23, "2 segundos"),
        (40, "3 días"),
        (77, "más de un millón de años"),
        (65, "230.000 años"),
    ],
)
def test_crack_time(value: float, expected: str) -> None:
    assert crack_time(value, 2.5e6) == expected


def test_raw_key_and_odd_input_do_not_fail() -> None:
    assert assess("0f" * 32, common_passwords()).problems[0].startswith("Caracteres")
    for text in ("ﬃİ\u0301", "\x00" * 9, "ñ" * 63, " " * 8, "99999999", "00/00/0000", "𝟙𝟚𝟛𝟜²³"):
        assess(text, common_passwords())


def test_worst_cases_are_fast() -> None:
    start = time.perf_counter()
    for text in ("a" * 64, "ab" * 32, "abc1" * 16, generate(63, GROUPS)[0], "1" * 32 + "a" * 32):
        assess(text, common_passwords())
    assert time.perf_counter() - start < 3
