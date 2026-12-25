# BeaconWarden

*Escucha. Analiza. Protege.*

Suite de auditoría pasiva y análisis de seguridad Wi-Fi, creada por **Kevin Alfredo**.

Muestra las redes cercanas, explica qué debilidades anuncian y crea informes con evidencias. Solo observa:
no ataca, no se conecta a redes ajenas y no envía nada a Internet.

![Menú principal de BeaconWarden](docs/dashboard.png)

- Funciona en la terminal de Windows 11, sin permisos de administrador ni controladores adicionales.
- Incluye un laboratorio con redes simuladas para probarla sin tarjeta Wi-Fi.
- En Linux funciona sin acceso al Wi-Fi: consulta [Linux](#linux).

## Instalación (Windows 11)

Necesitas Python 3.11 o posterior; se prueba con 3.11 y 3.13. Descarga el archivo `.whl` de la
[página de versiones](https://github.com/k8v7n/beaconwarden/releases) y ejecuta, en la carpeta donde lo guardaste:

```powershell
py -m venv beaconwarden
beaconwarden\Scripts\python -m pip install (Get-Item beaconwarden-*.whl).FullName
beaconwarden\Scripts\bwarden
```

La instalación descarga las dependencias de PyPI; después, el programa funciona sin conexión. Para ver
redes, Windows exige tener activada la ubicación.

## Uso

```powershell
bwarden            # abre el dashboard
bwarden version    # versión, autor y licencia
bwarden --help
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

## Linux

El acceso al Wi-Fi solo está implementado en Windows. En Linux no funcionan el escaneo, el inventario en
directo, la auditoría de redes reales ni el diagnóstico del adaptador; esas pantallas lo indican. Tampoco
se crea el PDF, aunque sí los demás formatos.

El laboratorio, Password Security, Packet Analysis, los plugins, el historial y los informes no dependen
de Windows. Las pruebas automáticas pasan en Ubuntu, pero nadie lo ha usado todavía a diario en Linux.

## Network Intelligence

El módulo 2 trabaja solo con lo que has guardado: los análisis de Wireless Discovery y las auditorías.
No escanea.

- **Lista:** todas las redes del historial, primero las de mayor riesgo. Las reales y las simuladas no
  se mezclan.
- **Resumen:** qué conviene revisar, por qué, y la ficha técnica. No da nota; eso corresponde a
  Security Audit.
- **Evolución:** cuántas veces se vio, su señal y los cambios de nombre, canal, banda, seguridad, PMF y
  WPS. Si la has auditado, también la nota y los hallazgos de cada auditoría.
- **Comparar (`c`):** elige dos análisis o dos auditorías con la barra espaciadora. Entre auditorías
  muestra también el cambio de nota y los hallazgos nuevos o resueltos, y con `i` se crea el informe
  comparativo.

Un dato que no se pudo leer no se presenta como un cambio ni como un problema resuelto. Que una red
«ya no aparezca» solo significa que no se captó esa vez.

## Security Audit

El módulo 3 evalúa las redes que elijas. Márcalas con la barra espaciadora, pulsa `a`, escribe un
nombre y el alcance, y confirma que son tuyas o que tienes autorización. La auditoría es pasiva: solo
interpreta lo que cada red anuncia. Se guarda en este equipo y se abre o se borra con `h`.

| Hallazgo | Gravedad | Certeza | Resta |
|---|---|---|---|
| Cifrado WEP | Crítico | Vulnerabilidad confirmada | 60 |
| Red sin cifrado | Alto | Configuración débil | 35 |
| WPA original con TKIP | Alto | Configuración débil | 35 |
| Modo mixto WPA/WPA2 | Medio | Configuración débil | 15 |
| Admite TKIP | Medio | Configuración débil | 15 |
| WPS anunciado | Medio | Configuración débil | 15 |
| Sin PMF | Medio | Configuración débil | 15 |
| WPA3 en modo de transición | Bajo | Configuración débil | 5 |
| Mismo nombre con seguridad más débil | Medio | Indicador sospechoso | 0 |
| Datos incompletos | Informativo | Información insuficiente | 0 |

La puntuación parte de 100. Un hallazgo crítico la limita a 25 y uno alto, a 60. Si se conoce menos
del 50 % de los datos necesarios, no se puntúa. Los pesos son un criterio propio y orientativo: **no
son un estándar ni una certificación**, y una nota de 100 solo indica que no hay debilidades en lo que
la red anuncia. No evalúa, por ejemplo, la contraseña ni el firmware del router.

De las redes no elegidas solo se guardan las que comparten nombre con una tuya, porque son la
evidencia de algunos hallazgos.
Al abrir una auditoría antigua se vuelve a evaluar con las reglas actuales.

Con `n`, desde los resultados, añades notas a la auditoría. Se guardan sin cifrar en este equipo y se
borran con ella: no escribas contraseñas. Una auditoría del laboratorio sin guardar no admite notas.

En el laboratorio, `a` audita el escenario elegido sin guardarlo.

## Security Reports

El módulo 9 crea el informe de una auditoría guardada en cuatro formatos con los mismos datos: HTML y PDF
para leer, CSV para hojas de cálculo y JSON para otros programas. También se abre con `i` desde los
resultados de cualquier auditoría, incluidas las del laboratorio, que salen marcadas como SIMULADO.

- **Los nombres de red y los BSSID se ocultan por defecto.** Cada red pasa a ser «Red 1», «Red 2»…, y
  del BSSID solo queda el prefijo del fabricante. Desactiva la opción si necesitas verlos.
- **Tus notas no se incluyen** salvo que lo actives. Se copian tal cual, aunque nombren una red.
- El nombre y el alcance de la auditoría aparecen siempre, tal como los escribiste. También el
  fabricante, el canal, la señal, el modelo del adaptador y la versión de Windows.
- Los archivos van a la carpeta `reports`, o a la que elijas en Configuration, y nunca se sobrescriben.
- El HTML es un solo archivo, sin JavaScript ni recursos externos.
- El PDF se crea a partir del HTML con Microsoft Edge, en segundo plano y con un perfil temporal. Si Edge
  no está o falla, se conservan los demás formatos y puedes imprimir el HTML como PDF desde el navegador.
- El CSV tiene una fila por hallazgo, separada por punto y coma. Los textos que Excel interpretaría como
  fórmulas llevan un apóstrofo delante.

El **informe comparativo** se crea desde Network Intelligence (`c`, elegir dos auditorías, `i`) en los
mismos formatos. Separa lo resuelto, lo nuevo y lo pendiente de lo que no se pudo comprobar, y su CSV
tiene una fila por cambio. No incluye notas. No compara redes reales con simuladas.

## Radio Frequency Analysis

El módulo 5 muestra cuántas redes ocupan cada canal y cuál conviene usar. **Cuenta las redes Wi-Fi
visibles; no mide interferencias físicas**, como las de Bluetooth o un microondas. Pulsa `s` para
escanear y marca tus redes con la barra espaciadora, para que no cuenten como ocupación.

- **Canales:** redes que emiten en cada canal y las que lo solapan, según el ancho que anuncian.
- **Recomendación:** opciones de menos a más ocupadas. Cuentan primero las redes con señal de −82 dBm
  o más, después el total y por último la señal más intensa. A igualdad, se evitan los canales que
  comparten banda con radares. También valora la cobertura de tus redes en el punto donde estás.
- **Evolución:** los últimos 20 análisis guardados en Wireless Discovery.

En 2,4 GHz se proponen los canales 1, 6 y 11; en 5 y 6 GHz, bloques de 80 MHz de uso común en Europa.
Comprueba qué permite tu país. No hay recomendación con menos de 3 redes visibles o ninguna en esa
banda, porque un canal vacío no se distingue de una banda que el adaptador no ve.

## Network Anomaly Detection

El módulo 6 compara lo que se ve con **tu inventario de puntos de acceso autorizados**. Añade o quita
los tuyos con la barra espaciadora. Con `s` escaneas y con `o` vigilas: escanea cada 15 segundos y
avisa de cada indicio nuevo mientras la pantalla esté abierta.

| Indicio | Confianza |
|---|---|
| Un punto no inventariado usa el nombre de tu red | De baja a alta, según cuántas señales se sumen |
| Un nombre se lee casi igual que el tuyo | Media |
| Un punto tuyo cambia respecto al inventario | Alta si baja su seguridad; baja si solo cambia el canal |
| La señal de un punto tuyo se aleja de lo habitual (con 5 análisis guardados o más) | Baja |
| Redes que no estaban en tus análisis guardados | Baja |

En el primer caso se suman: seguridad más débil (cuenta doble), otro fabricante, PMF o WPS distintos,
más señal que los tuyos, ausencia de los tuyos y no haberse visto antes. Con dos, la confianza es media;
con tres, alta. Si el BSSID es casi igual al de un punto tuyo y su seguridad no es más débil, es baja.

La confianza indica cuánto conviene investigarlo. **Ningún indicio demuestra un ataque**: los
repetidores y las redes mesh también comparten nombre. Tampoco se detecta todo: una copia con el mismo
nombre, BSSID y configuración no se distingue de la original. El módulo solo observa.

En el laboratorio, `d` toma la primera ronda del escenario como inventario y analiza la última, sin
guardar nada.

## Password Security

El módulo 4 evalúa la contraseña de tu red y genera otras nuevas. Funciona sin conexión y **no prueba
contraseñas contra ninguna red**.

- **Evaluar:** longitud, tipos de carácter, palabras habituales, repeticiones, secuencias, patrones de
  teclado y fechas. La compara con unas 97.000 contraseñas muy usadas y 2.048 palabras en español,
  también al revés o con cifras en lugar de letras.
- **Generar:** contraseñas de 8 a 63 caracteres o frases de 7 palabras, con el generador seguro del
  sistema (`secrets`).

La resistencia es una estimación. Supone que alguien ya capturó datos de la conexión y prueba claves sin
conexión: unos 2,5 millones por segundo con una tarjeta gráfica potente. No reconoce nombres propios ni
datos personales, así que puede ser optimista con ellos.

Lo que escribes no se muestra salvo que lo actives, y no se guarda ni llega a los logs. Python no permite
garantizar que se borre de la memoria. Si copias una contraseña, el historial del portapapeles de Windows
puede conservarla.

Las listas proceden de [SecLists](https://github.com/danielmiessler/SecLists) y
[python-mnemonic](https://github.com/trezor/python-mnemonic), ambas con licencia MIT. Sus avisos están en
`src/beaconwarden/data/TERCEROS.txt`; las listas se regeneran con `tools/update_passwords.py`.

## Packet Analysis

El módulo 7 resume capturas PCAP y PCAPNG **que ya tengas**, propias o autorizadas. No captura tráfico.
Escribe la ruta del archivo o pulsa «Ejemplo» para abrir una captura simulada.

- **Resumen, protocolos y equipos:** duración, volumen, protocolos, tipos de trama Wi-Fi y direcciones.
- **Paquetes:** se filtran con `protocolo:dns`, `puerto:443`, `origen:`, `destino:`, `dirección:`,
  `tamaño:500` (o más) o palabras sueltas.
- **Indicios:** ráfagas de desconexiones Wi-Fi, conflictos ARP, varios servidores DHCP, exploración de
  puertos, tráfico Wi-Fi sin cifrar, protocolos sin cifrar, muchas repeticiones, cabeceras incorrectas y
  claves de descifrado incluidas en el archivo. Ninguno demuestra un ataque.

**Privacidad.** Solo se interpretan las cabeceras. No se muestran ni se guardan contenidos, contraseñas,
cookies, nombres de red ni nombres consultados por DNS. Las direcciones aparecen como `ip-1` o `mac-1`
hasta que actives «Direcciones», y «Guardar resumen» nunca las incluye; sí incluye el nombre del archivo.

**Límites.** Los protocolos sobre TCP y UDP se deducen del puerto, así que pueden no ser exactos. Se
analizan los primeros 200.000 paquetes. No se admiten archivos comprimidos ni se comprueban las sumas de
verificación. Los umbrales de los indicios son orientativos.

## Plugin Manager

El módulo 12 amplía BeaconWarden con extensiones que tú apruebas. Pulsa `e` para añadir dos ejemplos, la
barra espaciadora para activar o desactivar, `x` para ejecutar con las redes visibles y `p` con datos
simulados. Los plugins están en la subcarpeta `plugins` de tus datos.

- **Empiezan desactivados.** Antes de activar uno ves qué datos recibirá. Si sus archivos cambian, hay que
  aprobarlo otra vez.
- **Se ejecutan en un proceso aparte,** con 15 segundos como máximo, y se bloquean acciones como usar la
  red, abrir programas o escribir archivos.
- **No es un aislamiento completo:** un plugin malicioso podría saltarse esos bloqueos. Activa solo los de
  autores en quienes confíes.

Para crear uno, consulta [docs/PLUGINS.md](docs/PLUGINS.md).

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
codifican con el formato real de las tramas 802.11.

## Datos locales

Todo se guarda en `%LOCALAPPDATA%\BeaconWarden`; la variable `BEACONWARDEN_HOME` permite usar otra
carpeta. Nada se envía a Internet. Para borrar los datos, elimina esa carpeta.

| Archivo | Contenido |
|---|---|
| `config.json` | Preferencias y huellas de los plugins aprobados |
| `plugins\` | Plugins, uno por carpeta |
| `beaconwarden.db` | Historial e inventario autorizado (SQLite) |
| `exports\` | Inventarios exportados en CSV |
| `reports\` | Informes en HTML, PDF, CSV y JSON, y resúmenes de capturas |
| `beaconwarden.log` | Logs en JSON, uno por línea; máximo 4 archivos de 1 MB |

## Desarrollo

Desde la carpeta del proyecto:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

Comprobaciones, que también se ejecutan en GitHub con Windows y Linux:

```powershell
.venv\Scripts\python -m ruff check .
.venv\Scripts\python -m ruff format --check .
.venv\Scripts\python -m mypy
.venv\Scripts\python -m pytest
```

El diseño y sus decisiones están en [docs/FASE-1-DISENO.md](docs/FASE-1-DISENO.md), y los cambios de cada
versión, en [CHANGELOG.md](CHANGELOG.md).

## Uso autorizado

Solo para redes propias, laboratorios o auditorías con autorización expresa. BeaconWarden no
desautentica dispositivos, no suplanta puntos de acceso y no captura credenciales.

## Licencia

[MIT](LICENSE) © 2026 Kevin Alfredo
