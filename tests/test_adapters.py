import sys
from dataclasses import replace

import pytest

from beaconwarden import sources
from beaconwarden.domain.adapters import Adapter, diagnose
from beaconwarden.domain.networks import parse
from beaconwarden.errors import SourceError

ADAPTER = Adapter(
    name="Wi-Fi [ficticio]",
    model="Adaptador de prueba",
    state="connected",
    scan_access="ok",
    bands=("2,4 GHz", "5 GHz"),
    radio_on=True,
)


def status(adapter: Adapter) -> dict[str, str]:
    return {check.name: check.status for check in diagnose(adapter)}


def test_working_adapter_without_6ghz() -> None:
    result = status(ADAPTER)
    assert result["Detectar redes"] == result["Leer cifrado, WPS y PMF"] == "yes"
    assert (result["Banda de 5 GHz"], result["Banda de 6 GHz"]) == ("yes", "no")
    assert result["Capturar tráfico (modo monitor)"] == "no"


@pytest.mark.parametrize(
    ("adapter", "reason"),
    [
        (replace(ADAPTER, radio_on=False, scan_access="error"), "apagado"),
        (replace(ADAPTER, state="not_ready"), "no está listo"),
        (replace(ADAPTER, scan_access="denied"), "Ubicación"),
        (replace(ADAPTER, scan_access="error"), "controlador"),
    ],
)
def test_scan_problems_are_explained(adapter: Adapter, reason: str) -> None:
    scan, reading, *_ = diagnose(adapter)
    assert scan.status == reading.status == "no" and reason in scan.reason


def test_unknown_data_is_not_presented_as_missing() -> None:
    unknown = replace(ADAPTER, bands=None, radio_on=None)
    result = status(unknown)
    assert result["Detectar redes"] == "yes"
    assert result["Banda de 6 GHz"] == "limited"


@pytest.mark.skipif(sys.platform == "win32", reason="comprueba el aviso en otros sistemas")
def test_other_systems_get_a_clear_message() -> None:
    with pytest.raises(SourceError):
        sources.list_adapters()


if sys.platform == "win32":
    import struct

    from beaconwarden.sources import windows

    @pytest.mark.parametrize(
        ("output", "bands"),
        [
            ("  2,4\u00a0GHz [ 0 MHz]\r\n  5 GHz [ 0 MHz]\r\n".encode(), ("2,4 GHz", "5 GHz")),
            (b"  2,4\xffGHz [\r\n  5 GHz [\r\n  6 GHz [\r\n", ("2,4 GHz", "5 GHz", "6 GHz")),
            (b"  2.4 GHz [\r\n", ("2,4 GHz",)),
            (b"Wi-Fi 6 AX201 160MHz\r\n Driver 5.6\r\n", None),
        ],
    )
    def test_bands_do_not_depend_on_language(output: bytes, bands: tuple[str, ...] | None) -> None:
        assert windows.parse_bands(output) == bands

    def test_binary_answers() -> None:
        on, off = 1, 2
        assert windows._radio_on(struct.pack("<7I", 2, 0, off, on, 1, on, on)) is True
        assert windows._radio_on(struct.pack("<4I", 1, 0, off, on)) is False
        assert windows._radio_on(struct.pack("<I", 9)) is None
        assert windows._auth_algorithms(struct.pack("<5I", 2, 7, 4, 9, 4)) == {7, 9}

    def test_driver_date() -> None:
        assert windows.parse_driver_date("8-31-2022") == "31/08/2022"
        assert windows.parse_driver_date("raro") == "raro"
        assert windows.parse_driver_date(None) is None

    def test_real_system_answers_or_explains() -> None:
        """No exige tarjeta Wi-Fi: solo que la respuesta sea coherente o el error, claro."""
        try:
            adapters = windows.list_adapters()
        except SourceError as error:
            assert str(error)
            return
        for adapter in adapters:
            assert adapter.model and len(diagnose(adapter)) == 7
            assert adapter.mac is None or len(adapter.mac) == 17

    def test_real_scan_answers_or_explains() -> None:
        try:
            scan = windows.scan(active=False)
        except SourceError as error:
            assert str(error)
            return
        for observation in scan.observations:
            network = parse(observation)
            assert len(network.bssid) == 17 and 2400 < observation.frequency_mhz < 7200
            assert not network.incomplete

    def test_corrupt_bss_list_does_not_read_outside() -> None:
        assert windows.parse_bss_list(b"") == ()
        assert windows.parse_bss_list(struct.pack("<II", 8, 5)) == ()
        entry = bytearray(360)
        entry[352:360] = struct.pack("<II", 360, 9999)
        (observation,) = windows.parse_bss_list(struct.pack("<II", 370, 1) + entry + b"\x00\x00")
        assert observation.ies == b"\x00\x00"

    def test_scan_errors_have_a_solution() -> None:
        assert "Ubicación" in windows._scan_error(5).hint
        assert "apagado" in str(windows._scan_error(0x80342002 - 2**32))
