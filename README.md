# BeaconWarden

*Escucha. Analiza. Protege.*

Suite de auditoría pasiva y análisis de seguridad Wi-Fi, creada por **Kevin Alfredo**.

> **Estado: en desarrollo.** Funcionan el dashboard, la configuración, el laboratorio, el
> diagnóstico del adaptador y el descubrimiento de redes. Todavía no evalúa su seguridad: el menú
> marca como «pendiente» lo que falta. El plan está en [docs/FASE-1-DISENO.md](docs/FASE-1-DISENO.md).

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

## Wireless Discovery

El módulo 1 muestra las redes cercanas con su señal, canal, banda, seguridad, WPS, PMF y fabricante.
Al seleccionar una se ve todo lo que anuncia. Al abrirse solo lee la lista que Windows ya tiene.

| Tecla | Acción |
|---|---|
| `s` | Escanear: tarda 4 segundos |
| `o` | Observar: escanea cada 15 segundos y anota los cambios en la pestaña «Cambios» |
| `f` | Filtrar |
| `g` | Guardar el análisis en el historial |
| `h` | Historial: abrir o borrar análisis |
| `e` | Exportar a CSV las redes visibles, en la carpeta `exports` |

Los filtros se combinan con espacios: `nombre:`, `bssid:`, `canal:6`, `frecuencia:5180`, `banda:5`,
`seguridad:wpa2`, `señal:-65` (esa intensidad o más) y `fabricante:`. Una palabra suelta busca en
nombre, BSSID, fabricante y seguridad.

- Escanear hace que tu tarjeta pregunte qué redes hay, igual que al abrir el menú Wi-Fi de Windows.
  No se conecta a ninguna.
- Nada se guarda hasta que pulsas `g` o `e`. Los nombres y BSSID de redes ajenas pueden revelar una
  ubicación: revisa los archivos antes de compartirlos.
- El fabricante sale del prefijo del BSSID. Muchos equipos usan direcciones locales, que no lo
  identifican. La lista procede del
  [registro público del IEEE](https://standards-oui.ieee.org/oui/oui.csv) y se renueva con
  `tools/update_oui.py`.
- «Ya no aparece» significa que Windows no la ha visto en esa lectura, no que se haya apagado.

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
| `exports\` | Inventarios exportados en CSV |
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
