"""Regenera las listas del módulo de contraseñas a partir de sus fuentes públicas (licencia MIT).

Uso: descarga los dos archivos y ejecuta
    python tools/update_passwords.py 100k-most-used-passwords-NCSC.txt spanish.txt

- https://github.com/danielmiessler/SecLists (Passwords/Common-Credentials)
- https://github.com/trezor/python-mnemonic (src/mnemonic/wordlist)
"""

import gzip
import re
import sys
import unicodedata
from pathlib import Path

DATA = Path(__file__).parents[1] / "src/beaconwarden/data"


def main(weak: Path, words: Path) -> None:
    lines = weak.read_text(encoding="utf-8").splitlines()
    # Se conserva el orden, de más a menos usada. Se descarta lo que parezca un correo.
    common = dict.fromkeys(
        line.casefold() for line in lines if len(line) >= 3 and not re.search(r"@.+\.", line)
    )
    # Las claves WPA solo admiten ASCII: se quitan las tildes.
    decomposed = unicodedata.normalize("NFKD", words.read_text(encoding="utf-8"))
    spanish = "".join(c for c in decomposed if not unicodedata.combining(c)).split()
    if len(common) < 90_000 or len(set(spanish)) != 2048 or not "".join(spanish).isascii():
        sys.exit("Archivos incompletos o inesperados. No se ha cambiado nada.")
    for name, items in (("debiles", list(common)), ("palabras", spanish)):
        target = DATA / f"{name}.txt.gz"
        target.write_bytes(gzip.compress("\n".join(items).encode(), mtime=0))
        print(f"{len(items)} entradas en {target}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
