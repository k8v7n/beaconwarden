# Crear un plugin para BeaconWarden

Un plugin es una carpeta con dos archivos. Recibe datos de las redes visibles y devuelve una lista de
resultados, que se muestran en Plugin Manager. No cambia la puntuación ni los informes.

## Empezar

1. Abre el módulo 12 y pulsa `e`: añade dos ejemplos, sin activarlos.
2. En `%LOCALAPPDATA%\BeaconWarden\plugins`, copia la carpeta de uno con otro nombre.
3. En `plugin.json`, pon ese mismo nombre en `id`.
4. Pulsa `r` para recargar, la barra espaciadora para activarlo y `p` para probarlo con datos simulados.

Cada vez que cambies un archivo tendrás que activarlo de nuevo: la aprobación va unida al contenido.

## plugin.json

```json
{
  "id": "mi-plugin",
  "name": "Mi plugin",
  "version": "1.0.0",
  "author": "Tu nombre",
  "description": "Qué hace, en una frase.",
  "api": 1,
  "permissions": ["networks"],
  "requires": []
}
```

| Campo | Contenido |
|---|---|
| `id` | Igual que la carpeta: minúsculas sin tildes, cifras y guiones, hasta 40 caracteres |
| `api` | Versión de esta interfaz. Ahora es la `1`; otra distinta se rechaza |
| `permissions` | Los datos que necesita. Pide solo los imprescindibles |
| `requires` | Paquetes de Python que deben estar instalados. BeaconWarden no los instala ni comprueba su versión |

| Permiso | Qué entrega |
|---|---|
| `networks` | Datos técnicos de cada red, con un alias (`red-1`) en lugar del nombre |
| `identifiers` | Añade `name` y `bssid`. Necesita también `networks` |

## main.py

```python
def run(data):
    abiertas = [n["id"] for n in data["networks"] if n["security"] == "Abierta"]
    return [
        {"title": f"Redes abiertas: {len(abiertas)}", "text": ", ".join(abiertas), "level": "info"}
    ]
```

Cada red incluye `id`, `hidden`, `vendor`, `band`, `channel`, `width`, `signal` (dBm), `security`, `pmf`,
`wps` y `wifi`. Un valor `None` significa que no se sabe: no lo trates como «no».

Los nombres de red los elige cualquiera que esté cerca. Trátalos siempre como texto, nunca como código.

Cada resultado admite `title` (obligatorio, hasta 200 caracteres), `text` (hasta 2.000) y `level`: `info`,
`low`, `medium` o `high`. Se muestran los primeros 200.

## Límites

- Se ejecuta en un proceso aparte, con 15 segundos como máximo y sin tus variables de entorno.
- Puede leer sus propios archivos y los de Python. Se bloquean la red, otros programas, el registro de
  Windows, `ctypes`, los hilos y la escritura de archivos.
- Un plugin no puede incluir bibliotecas nativas (`.pyd`, `.so`), que no pasarían por estos bloqueos.
- Las rutas deben ser texto: abrir un archivo con una ruta en `bytes` se bloquea.
- Hasta 100 archivos y 5 MB por plugin. `print()` no muestra nada.

**Estos bloqueos no son un aislamiento completo.** Python no puede contener a un plugin malicioso, que
podría saltárselos y actuar con los permisos de tu usuario. Activa solo los de autores en quienes confíes y
lee antes su código. BeaconWarden no descarga plugins.
