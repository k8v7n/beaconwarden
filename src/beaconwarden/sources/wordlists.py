"""Listas incluidas en el programa: contraseñas débiles y palabras en español."""

import gzip
from collections.abc import Mapping
from functools import cache
from pathlib import Path

_DATA = Path(__file__).parents[1] / "data"


@cache
def common_passwords() -> Mapping[str, int]:
    """Puesto de cada contraseña o palabra, desde 1 para la más usada."""
    ranks = {text: rank for rank, text in enumerate(_read("debiles"), start=1)}
    for word in spanish_words():
        ranks[word] = min(ranks.get(word, len(spanish_words())), len(spanish_words()))
    return ranks


@cache
def spanish_words() -> tuple[str, ...]:
    return tuple(_read("palabras"))


def _read(name: str) -> list[str]:
    return gzip.decompress((_DATA / f"{name}.txt.gz").read_bytes()).decode().split("\n")
