# BeaconWarden

*Escucha. Analiza. Protege.*

Suite de auditoría pasiva y análisis de seguridad Wi-Fi, creada por **Kevin Alfredo**.

> **Estado: en desarrollo.** Funcionan el dashboard, la configuración, el laboratorio y el
> diagnóstico del adaptador.
> BeaconWarden todavía no escanea redes reales: el menú marca como «pendiente» lo que falta. El plan está en [docs/FASE-1-DISENO.md](docs/FASE-1-DISENO.md).

## Preparar el entorno de desarrollo (Windows 11)

Requiere Python 3.11 o posterior; se desarrolla con 3.13. Desde la carpeta del proyecto:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

## Uso

```powershell
.venv\Scripts\bwarden            # abre el dashboard
.venv\Scripts\bwarden version    # versión, autor y licencia
.venv\Scripts\bwarden --help
```

En el dashboard: flechas para moverse, Intro para abrir un módulo, Esc para volver y `q` para salir.

## Diagnóstico del adaptador

El módulo 8 muestra modelo, fabricante, MAC, controlador, bandas y estándares de cada tarjeta Wi-Fi,
y explica qué funciones admite tu equipo y por qué otras no. No necesita ser administrador, no inicia
escaneos y no guarda nada. Pulsa `r` para actualizar. Por ahora solo funciona en Windows.

Si Windows deniega el acceso, activa la ubicación y el acceso de las aplicaciones de escritorio en
**Configuración > Privacidad y seguridad > Ubicación**.

## Laboratorio

Siete escenarios con redes ficticias para aprender sin tocar redes reales: configuración correcta,
cifrado obsoleto, WPS y PMF, canales saturados, posible Evil Twin, red oculta y 6 GHz, y datos
hostiles. Cada uno plantea un ejercicio y, al acertar, explica la respuesta y los hallazgos que
debería producir una auditoría.

«Guardar como análisis simulado» añade el escenario al historial, siempre marcado como `SIMULADO`.
No se emite nada por radio. Las redes están en `src/beaconwarden/sources/scenarios.py` y se
codifican con el formato real de las tramas 802.11, así que servirán para probar los demás módulos.

## Datos locales

Todo se guarda en `%LOCALAPPDATA%\BeaconWarden`; la variable `BEACONWARDEN_HOME` permite usar otra
carpeta. Nada se envía a Internet. Para borrar los datos, elimina esa carpeta.

| Archivo | Contenido |
|---|---|
| `config.json` | Preferencias |
| `beaconwarden.db` | Historial (SQLite) |
| `beaconwarden.log` | Logs en JSON, uno por línea; máximo 4 archivos de 1 MB |

## Comprobaciones

```powershell
.venv\Scripts\python -m ruff check .
.venv\Scripts\python -m ruff format --check .
.venv\Scripts\python -m mypy
.venv\Scripts\python -m pytest
```

## Uso autorizado

Solo para redes propias, laboratorios o auditorías con autorización expresa. BeaconWarden no
desautentica dispositivos, no suplanta puntos de acceso y no captura credenciales.

## Licencia

[MIT](LICENSE) © 2026 Kevin Alfredo
