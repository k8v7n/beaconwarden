"""Puntos de acceso ficticios, codificados como los anunciaría uno real.

Los Information Elements siguen el formato de IEEE 802.11, de modo que el resto de la
aplicación procesa el laboratorio igual que un escaneo.
"""

from dataclasses import dataclass

from beaconwarden.domain.adapters import Band
from beaconwarden.domain.models import Observation
from beaconwarden.domain.networks import Pmf, Security

_BAND_BASE_MHZ = {"2,4 GHz": 2407, "5 GHz": 5000, "6 GHz": 5950}
_PMF_BITS = {"no": 0x00, "opcional": 0x80, "obligatorio": 0xC0}
# Métodos de autenticación (AKM) de cada tipo de red con RSN.
_AKMS = {"OWE": (18,), "WPA2": (2,), "WPA2-Enterprise": (1,), "WPA2/WPA3": (2, 8), "WPA3": (8,)}
_RSN_OUI = b"\x00\x0f\xac"
_MICROSOFT_OUI = b"\x00\x50\xf2"


@dataclass(frozen=True)
class LabAp:
    ssid: bytes
    bssid: str
    band: Band
    channel: int
    rssi_dbm: int
    security: Security
    pmf: Pmf = "no"
    wps: bool = False
    hidden: bool = False
    width: int = 20  # MHz: 20, 40 u 80.
    damaged: bool = False  # Trama cortada: el último elemento queda incompleto.

    def observe(self) -> Observation:
        ssid = b"" if self.hidden else self.ssid
        ies = _ie(0, ssid) + _ie(1, bytes.fromhex("82848b960c121824"))
        if self.band == "2,4 GHz":
            ies += _ie(3, bytes([self.channel]))
        ies += self._operation()
        if self.wps:
            # Versión 1.0 y estado «configurado».
            ies += _ie(221, _MICROSOFT_OUI + bytes.fromhex("04104a0001101044000102"))
        if self.security == "WPA":
            tkip = _MICROSOFT_OUI + b"\x02"
            psk = _MICROSOFT_OUI + b"\x02"
            ies += _ie(
                221,
                _MICROSOFT_OUI + b"\x01\x01\x00" + tkip + b"\x01\x00" + tkip + b"\x01\x00" + psk,
            )
        elif self.security in _AKMS:
            ies += _ie(48, _rsn(_AKMS[self.security], self.pmf))
        return Observation(
            bssid=self.bssid,
            ssid=ssid,
            frequency_mhz=_BAND_BASE_MHZ[self.band] + 5 * self.channel,
            rssi_dbm=self.rssi_dbm,
            # Bit 0: infraestructura. Bit 4: privacidad, es decir, red cifrada.
            capabilities=0x0001 if self.security == "Abierta" else 0x0011,
            ies=ies[:-6] if self.damaged else ies,
        )

    def _operation(self) -> bytes:
        """Elementos que anuncian el ancho. Los bloques empiezan en el canal 1, 36 o 149."""
        if self.width == 20:
            return b""
        size = self.width // 5
        start = {"2,4 GHz": self.channel, "5 GHz": 149 if self.channel >= 149 else 36}.get(
            self.band, 1
        )
        first = start + (self.channel - start) // size * size
        center = first + size // 2 - 2
        if self.band == "6 GHz":
            info = bytes([self.channel, self.width // 40, center, 0, 0])
            return _ie(255, bytes([36]) + (1 << 17).to_bytes(3, "little") + bytes(3) + info)
        above = (self.channel - first) % 8 == 0
        ies = _ie(61, bytes([self.channel, 5 if above else 7]) + bytes(20))
        return ies + _ie(192, bytes([1, center, 0, 0, 0])) if self.width == 80 else ies


def _ie(number: int, data: bytes) -> bytes:
    return bytes([number, len(data)]) + data


def _rsn(akms: tuple[int, ...], pmf: Pmf) -> bytes:
    ccmp = _RSN_OUI + b"\x04"
    return (
        b"\x01\x00"
        + ccmp
        + b"\x01\x00"
        + ccmp
        + len(akms).to_bytes(2, "little")
        + b"".join(_RSN_OUI + bytes([akm]) for akm in akms)
        + bytes([_PMF_BITS[pmf], 0])
    )
