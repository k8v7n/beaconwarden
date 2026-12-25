"""Traducciones. Los textos del código están en español y son la clave de cada catálogo."""

import gettext
from pathlib import Path

# Sin catálogo se devuelve el texto original; añadir inglés será crear locale/en.
_ = gettext.translation(
    "beaconwarden", Path(__file__).parent / "locale", languages=["es"], fallback=True
).gettext
