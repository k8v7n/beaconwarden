# BeaconWarden

*Escucha. Analiza. Protege.*

Suite de auditoría pasiva y análisis de seguridad Wi-Fi, creada por **Kevin Alfredo**.

> **Estado: en desarrollo.** El entorno está preparado, pero todavía no hay ninguna función
> disponible. El plan está en [docs/FASE-1-DISENO.md](docs/FASE-1-DISENO.md).

## Preparar el entorno de desarrollo (Windows 11)

Requiere Python 3.11 o posterior; se desarrolla con 3.13. Desde la carpeta del proyecto:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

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
