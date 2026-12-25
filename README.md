# BeaconWarden

*Escucha. Analiza. Protege.*

Suite de auditoría pasiva y análisis de seguridad Wi-Fi, creada por **Kevin Alfredo**.

> **Estado: en desarrollo.** El núcleo funciona: dashboard, configuración, logs y base de datos.
> Los módulos de análisis Wi-Fi todavía no están implementados y el menú los marca como
> «pendiente». El plan está en [docs/FASE-1-DISENO.md](docs/FASE-1-DISENO.md).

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
