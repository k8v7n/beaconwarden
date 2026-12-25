"""Ejemplo mínimo: solo pide datos técnicos, sin nombres de red."""

from collections import Counter

WEAK = {"Abierta", "WEP", "WPA"}


def run(data):
    networks = data["networks"]
    if not networks:
        return [{"title": "No hay redes visibles"}]
    count = Counter(network["security"] for network in networks)
    lines = [f"{security}: {number}" for security, number in count.most_common()]
    results = [{"title": f"{len(networks)} redes", "text": "\n".join(lines)}]
    weak = [n for n in networks if n["security"] in WEAK]
    if weak:
        results.append(
            {
                "title": f"Con protección débil o sin ella: {len(weak)}",
                "text": ", ".join(n["id"] for n in weak),
                "level": "medium",
            }
        )
    return results
