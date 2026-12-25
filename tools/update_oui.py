"""Regenera la lista de fabricantes a partir del registro público del IEEE.

Uso: descarga https://standards-oui.ieee.org/oui/oui.csv y ejecuta
    python tools/update_oui.py ruta/a/oui.csv
"""

import csv
import gzip
import re
import sys
from pathlib import Path

TARGET = Path(__file__).parents[1] / "src/beaconwarden/data/oui.tsv.gz"


def main(source: Path) -> None:
    with source.open(encoding="utf-8", newline="") as file:
        entries = {
            row["Assignment"].upper(): " ".join(row["Organization Name"].split())
            for row in csv.DictReader(file)
        }
    entries = {k: v for k, v in entries.items() if re.fullmatch("[0-9A-F]{6}", k) and v}
    if len(entries) < 30_000:
        sys.exit(f"Archivo incompleto: solo {len(entries)} prefijos. No se ha cambiado nada.")
    text = "".join(f"{prefix}\t{name}\n" for prefix, name in sorted(entries.items()))
    TARGET.write_bytes(gzip.compress(text.encode(), mtime=0))
    print(f"{len(entries)} prefijos en {TARGET}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
