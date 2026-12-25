"""Lectura de adaptadores mediante la API nativa de Windows (wlanapi.dll)."""

import sys

if sys.platform != "win32":
    raise ImportError("Este módulo solo funciona en Windows")

import ctypes
import logging
import re
import subprocess
import time
import uuid
import winreg
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path

from beaconwarden.domain.adapters import (
    LOCATION_HINT,
    RADIO_HINT,
    Adapter,
    Band,
    ScanAccess,
    State,
)
from beaconwarden.domain.models import Observation
from beaconwarden.domain.networks import Scan
from beaconwarden.errors import SourceError
from beaconwarden.i18n import _

logger = logging.getLogger(__name__)

ERROR_ACCESS_DENIED = 5
ERROR_BUFFER_OVERFLOW = 111
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_RADIO_OFF = 0x80342002

SCAN_SECONDS = 4  # Plazo que Microsoft exige a los controladores para completar un escaneo.

# Valores de WLAN_INTF_OPCODE.
OPCODE_RADIO_STATE = 4
OPCODE_AUTH_CIPHER_PAIRS = 9
OPCODE_PMF_CAPABLE = 16

STATES: dict[int, State] = {0: "not_ready", 1: "connected", 4: "disconnected"}
# Valores de DOT11_PHY_TYPE.
STANDARDS = {4: "a", 5: "b", 6: "g", 7: "n", 8: "ac", 10: "ax", 11: "be"}
WPA3_AUTH = {8, 9, 11}  # WPA3-Enterprise de 192 bits, WPA3-SAE y WPA3-Enterprise.
BANDS: dict[bytes, Band] = {b"2": "2,4 GHz", b"5": "5 GHz", b"6": "6 GHz"}

_NET_CLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
_ENUM = r"SYSTEM\CurrentControlSet\Enum"


class _InterfaceInfo(ctypes.Structure):
    _fields_ = [
        ("guid", ctypes.c_ubyte * 16),
        ("description", ctypes.c_wchar * 256),
        ("state", ctypes.c_uint),
    ]


class _InterfaceCapability(ctypes.Structure):
    _fields_ = [
        ("interface_type", ctypes.c_uint),
        ("dot11d", wintypes.BOOL),
        ("max_ssid_list", wintypes.DWORD),
        ("max_bssid_list", wintypes.DWORD),
        ("phy_count", wintypes.DWORD),
        ("phy_types", ctypes.c_uint * 64),
    ]


class _BssEntry(ctypes.Structure):
    _fields_ = [
        ("ssid_length", wintypes.ULONG),
        ("ssid", ctypes.c_ubyte * 32),
        ("phy_id", wintypes.ULONG),
        ("bssid", ctypes.c_ubyte * 6),
        ("bss_type", ctypes.c_uint),
        ("phy_type", ctypes.c_uint),
        ("rssi", wintypes.LONG),
        ("link_quality", wintypes.ULONG),
        ("in_regulatory_domain", ctypes.c_ubyte),
        ("beacon_period", wintypes.USHORT),
        ("timestamp", ctypes.c_uint64),
        ("host_timestamp", ctypes.c_uint64),
        ("capabilities", wintypes.USHORT),
        ("frequency_khz", wintypes.ULONG),
        ("rate_count", wintypes.ULONG),
        ("rates", wintypes.USHORT * 126),
        ("ie_offset", wintypes.ULONG),
        ("ie_size", wintypes.ULONG),
    ]


class _PhyRadioState(ctypes.Structure):
    _fields_ = [
        ("index", wintypes.DWORD),
        ("software", ctypes.c_uint),
        ("hardware", ctypes.c_uint),
    ]


class _AdapterAddresses(ctypes.Structure):
    """Primeros campos de IP_ADAPTER_ADDRESSES; el resto no se usa."""


_AdapterAddresses._fields_ = [
    ("length", wintypes.ULONG),
    ("index", wintypes.DWORD),
    ("next", ctypes.POINTER(_AdapterAddresses)),
    ("guid", ctypes.c_char_p),
    ("unused", ctypes.c_void_p * 5),
    ("description", ctypes.c_wchar_p),
    ("name", ctypes.c_wchar_p),
    ("mac", ctypes.c_ubyte * 8),
    ("mac_length", wintypes.ULONG),
]


def list_adapters() -> list[Adapter]:
    with _wlan() as (api, handle):
        addresses = _addresses()
        return [_adapter(api, handle, info, addresses) for info in _interfaces(api, handle)]


def scan(active: bool) -> Scan:
    """Lee las redes cercanas; con `active` pide antes a Windows que las busque."""
    with _wlan() as (api, handle):
        interfaces = _interfaces(api, handle)
        if not interfaces:
            raise SourceError(
                _("No se ha encontrado ningún adaptador Wi-Fi."),
                _("El laboratorio funciona sin adaptador."),
            )
        # shortcut: solo el primer adaptador listo; elegir cuando haya equipos con varios.
        info = next((i for i in interfaces if STATES.get(i.state) != "not_ready"), interfaces[0])
        if active:
            code = api.WlanScan(handle, ctypes.byref(info.guid), None, None, None)
            if code:
                logger.warning("Escaneo no iniciado", extra={"code": code})
                raise _scan_error(code)
            time.sleep(SCAN_SECONDS)
        code, data = _bss_list(api, handle, info)
        if code:
            logger.warning("Lista de redes no disponible", extra={"code": code})
            raise _scan_error(code)
    return Scan("windows", info.description, False, datetime.now(UTC), parse_bss_list(data))


def parse_bss_list(data: bytes) -> tuple[Observation, ...]:
    """WLAN_BSS_LIST: tamaño total, número de redes y sus entradas."""
    count = int.from_bytes(data[4:8], "little")
    size = ctypes.sizeof(_BssEntry)
    found: dict[str, Observation] = {}
    for start in range(8, 8 + count * size, size):
        if start + size > len(data):
            break
        entry = _BssEntry.from_buffer_copy(data, start)
        bssid = ":".join(f"{byte:02X}" for byte in entry.bssid)
        ies_start = start + entry.ie_offset
        observation = Observation(
            bssid=bssid,
            ssid=bytes(entry.ssid[: min(entry.ssid_length, 32)]),
            frequency_mhz=entry.frequency_khz // 1000,
            rssi_dbm=entry.rssi,
            capabilities=entry.capabilities,
            ies=data[ies_start : ies_start + entry.ie_size],
        )
        if bssid not in found or found[bssid].rssi_dbm < observation.rssi_dbm:
            found[bssid] = observation
    return tuple(found.values())


def _scan_error(code: int) -> SourceError:
    if code == ERROR_ACCESS_DENIED:
        return SourceError(_("Windows deniega el acceso a las redes Wi-Fi."), LOCATION_HINT)
    if code & 0xFFFFFFFF == ERROR_RADIO_OFF:
        return SourceError(_("El Wi-Fi está apagado."), RADIO_HINT)
    return SourceError(
        _("El adaptador no ha podido buscar redes (error {code}).").format(code=code),
        _("Consulta el diagnóstico en Device & Adapter Information."),
    )


def _interfaces(api: ctypes.WinDLL, handle: wintypes.HANDLE) -> list[_InterfaceInfo]:
    result = ctypes.c_void_p()
    code = api.WlanEnumInterfaces(handle, None, ctypes.byref(result))
    if code or not result.value:
        raise SourceError(
            _("Windows no permite consultar los adaptadores Wi-Fi (error {code}).").format(
                code=code
            )
        )
    try:
        count = wintypes.DWORD.from_address(result.value).value
        # La lista empieza tras dos DWORD: número de elementos e índice.
        size = ctypes.sizeof(_InterfaceInfo)
        data = ctypes.string_at(result.value + 8, count * size)
        return [_InterfaceInfo.from_buffer_copy(data, i * size) for i in range(count)]
    finally:
        api.WlanFreeMemory(result)


def _bss_list(
    api: ctypes.WinDLL, handle: wintypes.HANDLE, info: _InterfaceInfo
) -> tuple[int, bytes]:
    result = ctypes.c_void_p()
    any_bss_type = 3
    code = api.WlanGetNetworkBssList(
        handle, ctypes.byref(info.guid), None, any_bss_type, False, None, ctypes.byref(result)
    )
    if code or not result.value:
        return code, b""
    try:
        return 0, ctypes.string_at(result.value, wintypes.DWORD.from_address(result.value).value)
    finally:
        api.WlanFreeMemory(result)


@contextmanager
def _wlan() -> Iterator[tuple[ctypes.WinDLL, wintypes.HANDLE]]:
    try:
        api = ctypes.WinDLL("wlanapi")
    except OSError as error:
        raise SourceError(_("Este Windows no incluye el componente Wi-Fi.")) from error
    api.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    api.WlanFreeMemory.restype = None
    handle, version = wintypes.HANDLE(), wintypes.DWORD()
    code = api.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle))
    if code == ERROR_SERVICE_NOT_ACTIVE:
        raise SourceError(
            _("El servicio Wi-Fi de Windows está detenido."),
            _("Inicia «Configuración automática de WLAN» en la aplicación Servicios."),
        )
    if code:
        raise SourceError(
            _("No se puede abrir la API Wi-Fi de Windows (error {code}).").format(code=code)
        )
    try:
        yield api, handle
    finally:
        api.WlanCloseHandle(handle, None)


def _adapter(
    api: ctypes.WinDLL,
    handle: wintypes.HANDLE,
    info: _InterfaceInfo,
    addresses: dict[str, tuple[str, str | None]],
) -> Adapter:
    guid = f"{{{uuid.UUID(bytes_le=bytes(info.guid))}}}".upper()
    name, mac = addresses.get(guid, (info.description, None))
    manufacturer, driver, driver_date = _driver(guid)

    radio = _query(api, handle, info, OPCODE_RADIO_STATE)
    pmf = _query(api, handle, info, OPCODE_PMF_CAPABLE)
    pairs = _query(api, handle, info, OPCODE_AUTH_CIPHER_PAIRS)
    return Adapter(
        name=name,
        model=info.description,
        state=STATES.get(info.state, "busy"),
        scan_access=_scan_access(api, handle, info),
        manufacturer=manufacturer,
        mac=mac,
        driver=driver,
        driver_date=driver_date,
        standards=_standards(api, handle, info),
        bands=_bands(name),
        wpa3=None if pairs is None else bool(WPA3_AUTH & _auth_algorithms(pairs)),
        pmf=None if pmf is None else any(pmf),
        radio_on=None if radio is None else _radio_on(radio),
    )


def _query(
    api: ctypes.WinDLL, handle: wintypes.HANDLE, info: _InterfaceInfo, opcode: int
) -> bytes | None:
    size, data = wintypes.DWORD(), ctypes.c_void_p()
    code = api.WlanQueryInterface(
        handle,
        ctypes.byref(info.guid),
        opcode,
        None,
        ctypes.byref(size),
        ctypes.byref(data),
        None,
    )
    if code or not data.value:
        logger.info("Consulta no disponible", extra={"opcode": opcode, "code": code})
        return None
    try:
        return ctypes.string_at(data.value, size.value)
    finally:
        api.WlanFreeMemory(data)


def _radio_on(data: bytes) -> bool | None:
    """La radio está encendida si alguna no está apagada por software ni por hardware."""
    count = min(int.from_bytes(data[:4], "little"), 64)
    size = ctypes.sizeof(_PhyRadioState)
    radios = [
        _PhyRadioState.from_buffer_copy(data, 4 + i * size)
        for i in range(count)
        if len(data) >= 4 + (i + 1) * size
    ]
    off = 2
    return any(off not in (r.software, r.hardware) for r in radios) if radios else None


def _auth_algorithms(data: bytes) -> set[int]:
    """WLAN_AUTH_CIPHER_PAIR_LIST: un contador y parejas (autenticación, cifrado)."""
    return {int.from_bytes(data[i : i + 4], "little") for i in range(4, len(data) - 7, 8)}


def _scan_access(api: ctypes.WinDLL, handle: wintypes.HANDLE, info: _InterfaceInfo) -> ScanAccess:
    """Comprueba el permiso pidiendo la lista que Windows ya tiene; no se lee ni se guarda."""
    code, _data = _bss_list(api, handle, info)
    if not code:
        return "ok"
    logger.warning("Lista de redes no disponible", extra={"code": code})
    return "denied" if code == ERROR_ACCESS_DENIED else "error"


def _standards(
    api: ctypes.WinDLL, handle: wintypes.HANDLE, info: _InterfaceInfo
) -> tuple[str, ...]:
    result = ctypes.c_void_p()
    code = api.WlanGetInterfaceCapability(
        handle, ctypes.byref(info.guid), None, ctypes.byref(result)
    )
    if code or not result.value:
        return ()
    try:
        capability = _InterfaceCapability.from_address(result.value)
        present = set(capability.phy_types[: min(capability.phy_count, 64)])
    finally:
        api.WlanFreeMemory(result)
    return tuple(name for number, name in STANDARDS.items() if number in present)


def _bands(interface: str) -> tuple[Band, ...] | None:
    """La API no distingue Wi-Fi 6 de 6E, así que las bandas se leen de netsh."""
    netsh = Path(_system_directory()) / "netsh.exe"
    try:
        output = subprocess.run(  # noqa: S603 - ruta fija y argumentos sin shell.
            [netsh, "wlan", "show", "drivers", f"interface={interface}"],
            capture_output=True,
            timeout=10,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        logger.warning("netsh no disponible", exc_info=True)
        return None
    return parse_bands(output)


def parse_bands(output: bytes) -> tuple[Band, ...] | None:
    """Busca solo cifras y «GHz»: el resto del texto cambia con el idioma de Windows."""
    # Entre el número y «GHz» puede haber un espacio de no separación de uno o dos bytes.
    found = re.findall(rb"(?m)^\s*(2(?=[.,]4)|5|6)(?:[.,]4)?[^0-9A-Za-z]{1,3}GHz", output)
    return tuple(band for key, band in BANDS.items() if key in found) or None


def _system_directory() -> str:
    buffer = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
    ctypes.windll.kernel32.GetSystemDirectoryW(buffer, wintypes.MAX_PATH)
    return buffer.value


def _addresses() -> dict[str, tuple[str, str | None]]:
    """Nombre visible y dirección MAC de cada interfaz, por GUID."""
    function = ctypes.WinDLL("iphlpapi").GetAdaptersAddresses
    size = wintypes.ULONG(15_000)
    code = ERROR_BUFFER_OVERFLOW
    for _attempt in range(3):  # La lista puede crecer entre dos llamadas.
        buffer = ctypes.create_string_buffer(size.value)
        code = function(0, 0, None, buffer, ctypes.byref(size))
        if code != ERROR_BUFFER_OVERFLOW:
            break
    if code:
        logger.warning("Direcciones no disponibles", extra={"code": code})
        return {}
    result = {}
    node = ctypes.cast(buffer, ctypes.POINTER(_AdapterAddresses))
    while node:
        item = node.contents
        mac = ":".join(f"{byte:02X}" for byte in item.mac[: item.mac_length])
        result[item.guid.decode("ascii").upper()] = (item.name, mac or None)
        node = item.next
    return result


def _driver(guid: str) -> tuple[str | None, str | None, str | None]:
    """Fabricante, versión y fecha del controlador según el registro."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NET_CLASS) as root:
        for index in range(winreg.QueryInfoKey(root)[0]):
            try:
                with winreg.OpenKey(root, winreg.EnumKey(root, index)) as key:
                    if (_value(key, "NetCfgInstanceId") or "").upper() != guid:
                        continue
                    return (
                        _manufacturer(_value(key, "DeviceInstanceID"))
                        or _value(key, "ProviderName"),
                        _value(key, "DriverVersion"),
                        parse_driver_date(_value(key, "DriverDate")),
                    )
            except OSError:
                continue  # Hay subclaves reservadas al sistema.
    return None, None, None


def _manufacturer(device: str | None) -> str | None:
    if not device:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{_ENUM}\{device}") as key:
            # Formato habitual: «@oem44.inf,%intel%;Intel Corporation».
            return (_value(key, "Mfg") or "").rpartition(";")[2] or None
    except OSError:
        return None


def _value(key: winreg.HKEYType, name: str) -> str | None:
    try:
        return str(winreg.QueryValueEx(key, name)[0])
    except FileNotFoundError:
        return None


def parse_driver_date(raw: str | None) -> str | None:
    """El registro usa mes-día-año."""
    try:
        return datetime.strptime(raw or "", "%m-%d-%Y").strftime("%d/%m/%Y")
    except ValueError:
        return raw
