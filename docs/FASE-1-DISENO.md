# BeaconWarden: diseño de la fase 1

**Autor y creador:** Kevin Alfredo
**Fecha:** 25 de diciembre de 2026
**Estado:** aprobado por Kevin Alfredo el 25 de diciembre de 2026.

## 1. Nombre e identidad

**Nombre propuesto: BeaconWarden**, «el guardián de las balizas». Un *beacon* es la trama con la que cada punto de acceso anuncia su identidad y su seguridad, y es la materia prima de la herramienta. El nombre describe lo que hace: observar y vigilar, no atacar.

- **Lema:** *Escucha. Analiza. Protege.*
- **Descripción:** suite de auditoría pasiva y análisis de seguridad Wi-Fi.
- **Paquete y comando:** `beaconwarden`, con el alias corto `bwarden`.

| Candidato | PyPI | Repositorios en GitHub con ese nombre | Decisión |
|---|---|---|---|
| **BeaconWarden** | libre | 1, una web sin relación | **Elegido** |
| EtherWarden | libre | 0 | Alternativa; sugiere Ethernet más que Wi-Fi |
| SpectraWarden | libre | 0 | Descartado: SpectraGuard ya es un producto de seguridad Wi-Fi |
| ShadowTrace | libre | 222 | Descartado: saturado |
| AirGuard | libre | 620, uno con unas 2.600 estrellas | Descartado: proyecto conocido |
| NetShadow | libre | 12 | Descartado: usado y con tono ofensivo |

La comprobación cubre PyPI, GitHub y una búsqueda web. No es una búsqueda de marcas registradas.

### Boceto visual

```text
      .  · ─ ─ ·  .
    (   (   ◉   )   )    B E A C O N W A R D E N   v0.1.0
      '  · ─┬─ ·  '      Escucha. Analiza. Protege.
            │            por Kevin Alfredo
 ───────────┴──────────────────────────────────────────────────────
 ┌ SISTEMA ──────────────────────┐ ┌ ACTIVIDAD ───────────────────┐
 │ SO         Windows 11         │ │ Redes detectadas          8  │
 │ Adaptador  Intel AX201      ● │ │ Último análisis       10:42  │
 │ Ubicación  permitida        ● │ │ Alertas        1 alta 2 med. │
 │ Bandas     2,4 / 5 GHz        │ │ Origen de datos        REAL  │
 └───────────────────────────────┘ └──────────────────────────────┘
  1 Discovery     2 Intelligence   3 Audit         4 Passwords
  5 RF Analysis   6 Anomalies      7 Packets       8 Adapters
  9 Reports      10 Laboratory    11 Settings     12 Plugins
 13 Help         14 About Kevin Alfredo
```

- **Paleta:** fondo casi negro; verde para correcto, cian para información y azul eléctrico para el foco. Ámbar y rojo quedan reservados para avisos y errores.
- Ningún estado se comunica solo con el color: siempre hay texto o símbolo.
- La animación de inicio dura menos de un segundo y se puede desactivar.
- Los datos simulados llevan siempre la etiqueta `SIMULADO`, también en los informes.

## 2. Viabilidad en tu equipo

Comprobado el 25 de diciembre de 2026 en modo lectura.

| Elemento | Resultado | Consecuencia |
|---|---|---|
| Sistema | Windows 11 Home, 10.0.26300, 64 bits | Compatible |
| Adaptador | Intel Wi-Fi 6 AX201, controlador 22.170.2.1 (2022) | 2,4 y 5 GHz. **Sin 6 GHz** |
| Python | 3.11, 3.13.17 y 3.15; `py` abre la 3.15 | Se usará 3.13 de forma explícita |
| Git | Instalado | Listo |
| Npcap y TShark | No instalados | No se necesitan |
| GitHub CLI | No instalado | Opcional, fase 7 |
| Ubicación | Permitida | Imprescindible para escanear |

### La prueba decisiva

`netsh` ofrece poca información y su salida cambia con el idioma de Windows. La alternativa es llamar a la API nativa `wlanapi.dll` mediante `ctypes`, incluido en Python. Una sonda desechable, ajena al proyecto, obtuvo **sin ser administrador**:

- 8 puntos de acceso: 7 en 5 GHz, 1 en 2,4 GHz y 2 con SSID oculto.
- Los *Information Elements* (IE) en bruto de todos ellos.
- WPS anunciado en 7 de 8, y RSN y sus bits de PMF en los 8.

Con esto son viables la detección de WPS, PMF, WPA2/WPA3 y capacidades Wi-Fi 4/5/6 en Windows, sin controladores adicionales.

### Qué se puede hacer y qué no

| Función | Windows 11 | Explicación o alternativa |
|---|---|---|
| Inventario, canal, señal, cifrado, fabricante | Sí | API nativa |
| WPS, PMF y capacidades anunciadas | Sí | Se leen de los IE |
| Saber si WPS es explotable | No | Solo se ve que se anuncia |
| 6 GHz | Con tu tarjeta, no | Requiere adaptador Wi-Fi 6E/7. Se prueba con datos simulados |
| Revelar SSID ocultos | Parcial | Solo si el sistema ya recibió el nombre |
| Ver los clientes de cada red | No | Requiere modo monitor; tampoco es necesario |
| Interferencia física | No | Requiere analizador de espectro. Se ofrece ocupación de canales, y se rotula así |
| Uso real del canal | Parcial | Solo si el punto de acceso anuncia *BSS Load* (6 de 8 IE en la prueba) |
| Captura en modo monitor | No fiable | Depende del controlador. Se analizan archivos PCAP ya existentes |

**Permiso de ubicación.** Microsoft documenta que las API Wi-Fi devuelven «acceso denegado» sin consentimiento de ubicación. El diagnóstico lo detectará e indicará la ruta de Configuración.

**Matiz sobre «pasivo».** Pedir un escaneo a Windows puede hacer que la tarjeta emita *probe requests*, igual que al abrir la lista de redes. Habrá un modo estricto que solo lea la caché del sistema.

## 3. Alcance

**Primera versión útil (v0.1):** laboratorio, descubrimiento, auditoría, motor de riesgos, diagnóstico de adaptador e informes JSON y HTML. Es un recorrido completo de principio a fin; el resto se construye encima.

**Después, hasta v1.0:** inteligencia, anomalías, radiofrecuencia, contraseñas, paquetes, historial completo, PDF, plugins y Linux.

**Fuera del proyecto:** desautenticación, interferencia, suplantación de puntos de acceso, captura de credenciales o *handshakes*, y acceso a redes. No habrá interfaces preparadas para añadirlos.

## 4. Arquitectura

```text
        INTERFAZ       cli (Typer)          tui (Textual)
                             └───────┬───────────┘
        SERVICIOS      escaneo · auditoría · anomalías · informes
                                     │
        DOMINIO        modelos · parser IE · reglas · riesgo · RF
                       (puro: sin red, disco ni pantalla)
                                     ▲
        INFRAESTRUCTURA  fuentes: windows · linux · laboratorio
                         pcap · SQLite · plantillas · OUI
```

La interfaz no toca la base de datos ni la API de Windows, y el dominio no conoce ninguna de las capas externas. Por eso casi todo se puede probar sin tarjeta Wi-Fi.

```text
beaconwarden/
├── pyproject.toml
├── src/beaconwarden/
│   ├── __init__.py        versión y autoría, única fuente
│   ├── cli.py             comandos Typer
│   ├── config.py  log.py  errors.py  i18n.py
│   ├── domain/            models, ie_parser, rules, risk, rf, anomalies, passwords
│   ├── sources/           base, windows, linux, lab
│   ├── services/          scan, audit, report, pcap
│   ├── storage/           repository, migraciones SQL
│   ├── plugins/           manifiesto, registro, ejecución y ejemplos
│   ├── tui/               app, tema y una pantalla por módulo
│   └── data/              OUI, escenarios, plantillas, idiomas
├── tests/                 unit, integration, fixtures
├── docs/
└── .github/
```

Cada archivo se crea cuando su módulo se implementa, sin carpetas vacías ni pantallas falsas. Un módulo pendiente aparece en el menú como «No disponible todavía».

### Decisiones técnicas principales

1. **Una sola interfaz de fuente.** Windows, Linux y laboratorio devuelven las mismas observaciones. El resto del programa no distingue el origen, salvo por la marca `simulado`.
2. **Se guardan los IE en bruto.** Una regla futura podrá reanalizar auditorías antiguas.
3. **El SSID son bytes, no texto.** Puede contener cualquier valor.
4. **Todo dato recibido por radio es hostil.** Un SSID puede llevar HTML, códigos de terminal o fórmulas de Excel. Se neutralizan en informes, pantalla y CSV, y el parser tolera IE truncados.

### Modelo de datos (SQLite)

| Tabla | Contenido |
|---|---|
| `audits` | Nombre, alcance autorizado, confirmación y fecha |
| `scans` | Auditoría, origen, adaptador, hora y marca de simulado |
| `observations` | BSSID, SSID, frecuencia, señal e IE en bruto |
| `findings` | Regla, gravedad, certeza, evidencia y recomendación |
| `notes` | Observaciones del auditor |
| `authorized_aps` | Inventario autorizado de cada auditoría |

Todo el SQL vive en `storage/`. Cambiar de motor supondrá reescribir solo esa carpeta.

## 5. Tecnologías

Versiones y licencias consultadas en PyPI el 25 de diciembre de 2026.

| Tecnología | Decisión | Motivo |
|---|---|---|
| Python 3.13 | **Sí** (mínimo 3.11) | Estable y ya instalado; Typer exige 3.11 |
| Textual 8.2 | **Sí** | Dashboard, tablas vivas y adaptación al tamaño |
| Rich 15 | **Sí** | Salida de los comandos; Textual ya lo usa |
| Typer 0.29 | **Sí** | Comandos y ayuda |
| Pydantic 2.14 | **Sí**, en las fronteras | Configuración, manifiestos y JSON importado |
| platformdirs 4.16 | **Sí**, añadido en la fase 3 | Carpeta de datos correcta en Windows y Linux; Textual ya lo instalaba |
| Jinja2 3.1 | **Sí** | Informes HTML con autoescape |
| `ctypes`, `sqlite3`, `logging` | **Sí** | Biblioteca estándar |
| pytest, Ruff, Mypy | **Sí**, solo desarrollo | Calidad |
| dpkt 1.9.8 | **Descartado** en la fase 4.10 | Solo se necesitan las cabeceras, y un lector propio con `struct` evita la dependencia, sin versiones desde 2022 |
| Scapy 2.8 | **No**, salvo que prefieras GPL | Es GPL-2.0-only y condiciona la licencia de tu proyecto |
| PyShark 0.6 | **No** | Sin versiones desde 2023 y necesita TShark |
| Psutil | **No** | `wlanapi` y la biblioteca estándar cubren lo necesario |
| Biblioteca de PDF | **No** | Edge puede convertir el informe HTML a PDF sin interfaz: una sola plantilla |

**Licencia propuesta: MIT.** Es simple, conocida y exige conservar tu aviso de autoría.

## 6. Hallazgos y puntuación

Cada hallazgo tiene dos ejes independientes:

- **Gravedad:** Informativo, Bajo, Medio, Alto o Crítico.
- **Certeza:** vulnerabilidad confirmada, configuración débil, indicador sospechoso o información insuficiente.

| Observación | Gravedad | Certeza |
|---|---|---|
| WEP | Crítico | Vulnerabilidad confirmada: el protocolo está roto |
| Red abierta sin OWE | Alto | Configuración débil |
| WPA/TKIP | Alto | Configuración débil |
| Modo mixto WPA/WPA2, o WPA2 que admite TKIP | Medio | Configuración débil (añadido en la fase 4.4) |
| WPS anunciado | Medio | Configuración débil; no prueba que sea explotable |
| WPA2 sin PMF | Medio | Configuración débil |
| WPA2/WPA3 en transición | Bajo | Configuración débil |
| Mismo SSID con seguridad más débil | Medio | Indicador sospechoso; el fabricante se valora en el módulo 6 |
| IE ausentes o dañados | Informativo | Información insuficiente |

### Cálculo

1. Se parte de 100 y se resta por hallazgo: crítico 60, alto 35, medio 15 y bajo 5.
2. Un crítico limita la nota a 25 como máximo; un alto, a 60.
3. Los indicadores sospechosos **no restan**: se muestran aparte.
4. La **cobertura de evidencia** se publica junto a la nota. Por debajo del 50 % aparece «sin puntuación».
5. El informe muestra cada resta y advierte de que no es una certificación.

*Ejemplo:* WPA2 con WPS y sin PMF = 100 − 15 − 15 = **70**. Los pesos son criterio de diseño, no un estándar; se documentarán y se podrán revisar.

### Evil Twin

Se combinan varios indicadores: seguridad distinta, fabricante distinto, capacidades distintas, aparición reciente y ausencia del inventario autorizado. Las redes *mesh* y los repetidores comparten SSID legítimamente, así que esa coincidencia por sí sola solo da un indicio de confianza baja, y únicamente si el punto no está en el inventario (ajustado en la fase 4.8). El resultado es un nivel de confianza con sus evidencias, nunca «ataque confirmado».

## 7. Seguridad y privacidad

- Datos en `%LOCALAPPDATA%\BeaconWarden`, protegidos por los permisos de tu usuario.
- Ninguna conexión de red en el funcionamiento normal. Actualizar la base OUI será manual y con confirmación.
- Contraseñas: se piden con entrada oculta, nunca como argumento, y no se guardan ni registran. Python no garantiza borrarlas de la memoria, y se documentará.
- Informes con BSSID y SSID **enmascarados por defecto**: un BSSID puede revelar una ubicación física.
- PCAP: solo cabeceras, protocolos y estadísticas. El contenido no se muestra ni se guarda.
- Crear una auditoría exige indicar el alcance y confirmar la autorización.

### Límite importante: los plugins

Python **no puede aislar de verdad** un plugin: uno malicioso tendría los permisos de tu usuario. Propuesta honesta para v1:

- Plugins desactivados por defecto y ejecutados en un proceso aparte.
- Ese proceso bloquea la red, otros programas y los archivos ajenos (añadido en la fase 4.11). Es una barrera, no un aislamiento.
- Reciben solo los datos que declaran en su manifiesto.
- Se aprueban uno a uno, con huella del contenido: si el archivo cambia, hay que aprobarlo de nuevo.
- La interfaz avisa de que solo deben instalarse plugins de confianza.

Esto controla qué datos entrega BeaconWarden, pero **no cumple por completo** el requisito de impedir cualquier acción no autorizada. Hacerlo exigiría aislamiento del sistema operativo, como AppContainer, y sería un proyecto posterior.

## 8. Los 14 módulos

| # | Módulo | Depende de | Fase |
|---|---|---|---|
| 10 | Laboratory | Núcleo | 4.1 |
| 8 | Device & Adapter | Núcleo | 4.2 |
| 1 | Wireless Discovery | 8, 10 | 4.3 |
| 3 | Security Audit y motor de riesgos | 1 | 4.4 |
| 9 | Security Reports (JSON y HTML) | 3 | 4.5, **v0.1** |
| 2 | Network Intelligence | 1, 3, historial | 4.6 |
| 5 | RF Analysis | 1 | 4.7 |
| 6 | Anomaly Detection | 2 | 4.8 |
| 4 | Password Security | Núcleo | 4.9 |
| 7 | Packet Analysis | Núcleo | 4.10 |
| 12 | Plugin Manager | Contratos estables | 4.11 |
| 11, 13, 14 | Configuration, Help, About | Núcleo | 3 |

## 9. Hoja de ruta

| Fase | Entrega | Condición para avanzar |
|---|---|---|
| 1 | Este diseño | Tu aprobación |
| 2 | Entorno virtual, Git y herramientas | Ruff, Mypy y pytest funcionan |
| 3 | Configuración, logs, errores, **SQLite** y dashboard | Arranca en Windows Terminal y pasa las pruebas |
| 4 | Módulos, uno a uno | Cada uno probado con datos simulados y, si procede, reales |
| 5 | CSV, PDF, comparación y evolución | Informes revisados visualmente |
| 6 | Rendimiento, seguridad y Linux | Sin errores importantes abiertos |
| 7 | Documentación, CI y v1.0 | Instalación limpia verificada |

### Cambios respecto a tu orden

1. **SQLite pasa de la fase 5 a la 3.** Inteligencia y anomalías comparan en el tiempo y no pueden funcionar sin historial.
2. **El laboratorio va primero en la fase 4.** Aporta los datos con los que se prueba todo lo demás.
3. **Los plugins pasan de la fase 3 al final de la 4.** Un contrato público diseñado antes que los módulos se rompería enseguida.
4. **Linux queda sin escaneo por ahora** (decidido en la fase 6). No hay un equipo con Linux y tarjeta Wi-Fi donde probarlo, y una función sin probar no se da por terminada.

### Mejoras propuestas

- `bwarden doctor`: diagnóstico completo en un solo comando.
- Enmascarado de identificadores por defecto en los informes.
- Reanálisis de auditorías antiguas con reglas nuevas.

## 10. Riesgos

| Riesgo | Respuesta |
|---|---|
| Microsoft restringe más las API Wi-Fi | Diagnóstico claro; el laboratorio sigue funcionando |
| IE mal formados provocan fallos | Parser defensivo y pruebas con datos corruptos |
| Falsos positivos de Evil Twin | Varios indicadores, nivel de confianza e inventario autorizado |
| El alcance crece demasiado | v0.1 cerrada antes de seguir |
| Un PCAP dañado o malicioso | Lector propio con límites de tamaño, probado con archivos alterados al azar |

## 11. Siguiente paso: fase 2

- **Qué se construye:** el repositorio local y su entorno, sin funciones todavía.
- **Por qué:** para que cada módulo nazca con pruebas y control de calidad.
- **Dónde:** `C:\Users\Kevin\Projects\beaconwarden` (propuesta).
- **Archivos:** `pyproject.toml`, `.gitignore`, `LICENSE`, `README.md`, `src\beaconwarden\__init__.py` y una prueba mínima.
- **Qué se ejecutará:** `py -3.13 -m venv .venv` y `.venv\Scripts\python -m pip install -e ".[dev]"`.
- **Resultado esperado:** entorno activo y paquete instalado en modo desarrollo.
- **Cómo comprobarlo:** Ruff, Mypy y pytest terminan sin errores.
- **Posibles problemas:** usar por descuido Python 3.15, o que PowerShell bloquee `Activate.ps1`. Se evita llamando directamente al Python del entorno.

## Fuentes

- [Cambios de acceso Wi-Fi y ubicación, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wi-fi-access-location-changes)
- [WlanGetNetworkBssList, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlangetnetworkbsslist)
- [Guía de Npcap](https://npcap.com/guide/)
- [Compatibilidad de adaptadores con Npcap, SecWiki](https://secwiki.org/w/Npcap/WiFi_adapters)
- [SpectraGuard, UC Berkeley](https://www.ischool.berkeley.edu/projects/2023/spectraguard)
