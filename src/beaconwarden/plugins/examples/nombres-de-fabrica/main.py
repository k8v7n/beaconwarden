"""Ejemplo con el permiso «identifiers», necesario para leer los nombres."""

import re

# Lista corta y orientativa: que un nombre no coincida no significa nada.
FACTORY = re.compile(
    r"^(movistar|vodafone|orange|digi|jazztel|tp-link|netgear|linksys|dlink|asus)[-_ ]?\w*$",
    re.IGNORECASE,
)


def run(data):
    results = [
        {
            "title": network["name"],
            "text": "Parece un nombre de fábrica. Si la red es tuya, puedes cambiarlo.",
            "level": "low",
        }
        for network in data["networks"]
        if not network["hidden"] and FACTORY.match(network["name"])
    ]
    return results or [{"title": "Ningún nombre parece de fábrica"}]
