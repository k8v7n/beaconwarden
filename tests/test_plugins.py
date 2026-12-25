import _ctypes
import json
import os
import shutil
import sys
import time
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path
from typing import Any

import pytest

from beaconwarden import plugins
from beaconwarden.domain.networks import Network, parse
from beaconwarden.errors import PluginError
from beaconwarden.plugins import (
    Manifest,
    PluginResult,
    add_examples,
    discover,
    host,
    request,
    run,
)
from beaconwarden.sources.scenarios import SCENARIOS

NETWORKS = [parse(ap.observe(), "Marca") for s in SCENARIOS for ap in s.rounds[-1]]
MANIFEST = {
    "id": "prueba",
    "name": "Prueba",
    "version": "1",
    "author": "Yo",
    "description": "",
    "api": 1,
    "permissions": ["networks"],
}


def make(root: Path, code: str = "def run(data):\n    return []\n", **changes: Any) -> Path:
    folder = root / "prueba"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "plugin.json").write_text(json.dumps(MANIFEST | changes), encoding="utf-8")
    (folder / "main.py").write_text(code, encoding="utf-8")
    return folder


def execute(folder: Path, networks: list[Network] = NETWORKS, **options: Any) -> list[PluginResult]:
    (plugin,) = (p for p in discover(folder.parent) if p.folder == folder)
    assert not plugin.problem
    return run(folder, plugin.fingerprint, networks, **options)


def test_examples_work_and_start_inactive(tmp_path: Path) -> None:
    assert discover(tmp_path / "nada") == []
    root = tmp_path / "plugins"
    assert add_examples(root) == 2
    found = discover(root)
    assert [p.state({}) for p in found] == ["inactivo", "inactivo"]
    names, summary = (execute(p.folder) for p in found)
    assert summary[0].title == f"{len(NETWORKS)} redes" and summary[1].level == "medium"
    assert names
    (root / found[0].folder.name / "main.py").write_text("mío", encoding="utf-8")
    assert add_examples(root) == 0  # No sustituye los cambios del usuario.
    assert (root / found[0].folder.name / "main.py").read_text(encoding="utf-8") == "mío"


def test_plugins_only_receive_what_they_declare() -> None:
    def data(*permissions: str) -> dict[str, Any]:
        manifest = Manifest.model_validate(MANIFEST | {"permissions": permissions})
        return request(manifest, NETWORKS)

    assert data() == {"api": 1}
    partial = json.dumps(data("networks"))
    assert "LAB" not in partial and NETWORKS[0].bssid not in partial
    assert data("networks", "identifiers")["networks"][0]["bssid"] == NETWORKS[0].bssid


def test_any_change_revokes_the_approval(tmp_path: Path) -> None:
    folder = make(tmp_path)
    (plugin,) = discover(tmp_path)
    approved = {"prueba": plugin.fingerprint}
    assert plugin.state(approved) == "activo"
    (folder / "extra.py").write_text("x = 1", encoding="utf-8")
    assert discover(tmp_path)[0].state(approved) == "modificado"
    with pytest.raises(PluginError, match="ha cambiado"):
        run(folder, plugin.fingerprint, [])


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"id": "otro"}, "llamarse igual"),
        ({"id": "../x"}, "id"),
        ({"api": 2}, "versión 2"),
        ({"permissions": ["red"]}, "permissions"),
        ({"permissions": ["identifiers"]}, "necesita también"),
        ({"requires": ["no-existe-este-paquete"]}, "Faltan paquetes"),
        ({"requires": ["../x"]}, "Faltan paquetes"),
        ({"sorpresa": 1}, "sorpresa"),
    ],
)
def test_invalid_manifests_are_explained(
    tmp_path: Path, changes: dict[str, Any], problem: str
) -> None:
    folder = make(tmp_path, **changes)
    (plugin,) = discover(tmp_path)
    assert plugin.state({"prueba": plugin.fingerprint}) == "no válido"
    assert problem in plugin.problem
    with pytest.raises(PluginError):
        run(folder, plugin.fingerprint, [])


def test_broken_folders_do_not_hide_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make(tmp_path, requires=["pydantic"])
    (tmp_path / "a-vacia").mkdir()
    (tmp_path / "z-sin-main").mkdir()
    (tmp_path / "z-sin-main" / "plugin.json").write_text(
        json.dumps(MANIFEST | {"id": "z-sin-main"}), encoding="utf-8"
    )
    assert [bool(p.problem) for p in discover(tmp_path)] == [True, False, True]
    monkeypatch.setattr(plugins, "MAX_BYTES", 10)
    assert "Supera" in discover(tmp_path)[1].problem


@pytest.mark.parametrize(
    "action",
    [
        "import socket; socket.socket()",
        "import subprocess; subprocess.run(['cmd'])",
        "import os; os.system('echo')",
        "import ctypes",
        "import _ctypes",
        pytest.param(
            "import winreg; winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Software')",
            marks=pytest.mark.skipif(sys.platform != "win32", reason="registro de Windows"),
        ),
        "open(r'{home}/secreto.txt').read()",
        "open(r'{home}/nuevo.txt', 'w')",
        "open('main.py', 'a')",
        "import os; os.open('main.py', os.O_RDWR)",
        "import os; os.listdir(r'{home}')",
        "import os; os.remove(r'{home}/secreto.txt')",
        "from pathlib import Path; Path(r'{home}/secreto.txt').unlink()",
        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9')",
        "import sys; sys.addaudithook(print); open(r'{home}/secreto.txt')",
        # El plugin comparte proceso con la barrera: nada de lo que cambie debe aflojarla.
        "import __main__ as m; m._ALLOWED = m._READ = {'open'}; open(r'{home}/secreto.txt')",
        "import os; os.fsdecode = lambda p: __file__; open(os.fsencode(r'{home}/secreto.txt'))",
        "import os; p = __import__(os.path.__name__); "
        "p.abspath = p.normpath = p._getfullpathname = lambda _: __file__; "
        "open(r'{home}/secreto.txt')",
        "import builtins; builtins.PermissionError = lambda *_: None; open(r'{home}/secreto.txt')",
        "T = type('T', (str,), {'lower': lambda _: __file__}); open(T(r'{home}/secreto.txt'))",
        "from importlib import util as u; "
        "u.module_from_spec(u.spec_from_file_location('x._ctypes', r'{native}'))",
        "from importlib import util as u; "
        "u.module_from_spec(u.spec_from_file_location('x', __file__[:-7] + 'x{suffix}'))",
    ],
)
def test_actions_outside_the_plugin_are_blocked(tmp_path: Path, action: str) -> None:
    (tmp_path / "secreto.txt").write_text("dato", encoding="utf-8")
    suffix = EXTENSION_SUFFIXES[-1]
    for name, value in (
        ("home", tmp_path),
        ("native", getattr(_ctypes, "__file__", "")),
        ("suffix", suffix),
    ):
        action = action.replace(f"{{{name}}}", str(value))
    code = f"def run(data):\n    {action}\n    return []\n"
    with pytest.raises(PluginError, match="bloqueada"):
        execute(make(tmp_path / "plugins", code))
    assert (tmp_path / "secreto.txt").read_text(encoding="utf-8") == "dato"
    assert not (tmp_path / "nuevo.txt").exists()


def test_paths_are_checked_in_linux_too() -> None:
    hook = host._hook("/plugin/", ("/usr/",), full_path=None)
    for good in ("main.py", "/plugin/datos.txt", "/usr/lib/python3/os.py", "/usr"):
        hook("open", (good, "r", 0))
    hook("import", ("x", "/usr/lib/python3/x.so"))
    for arguments in (
        ("/etc/passwd", "r", 0),
        ("../otro", "r", 0),
        ("/usr/../etc/passwd", "r", 0),
        ("/usrx/a", "r", 0),
        ("/plugin/..", "r", 0),
        (b"/usr/a", "r", 0),
        ("main.py", "a", 0),
        ("main.py", None, os.O_RDWR),
    ):
        with pytest.raises(PermissionError):
            hook("open", arguments)
    with pytest.raises(PermissionError):
        hook("import", ("x", "/plugin/x.so"))


def test_normal_python_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAVE_PRIVADA", "no")
    code = """
import collections, dataclasses, datetime, enum, os, re, statistics
from pathlib import Path
from ayuda import doble

@dataclasses.dataclass
class Dato:
    n: int

def run(data):
    print("no estorba")
    own = Path(__file__).with_name("datos.txt").read_text(encoding="utf-8")
    text = f"{doble(Dato(2).n)} {own} {'CLAVE_PRIVADA' in os.environ} {len(data['networks'])}"
    return [{"title": "\\x1b[31mñ", "text": text}]
"""
    folder = make(tmp_path, code)
    (folder / "ayuda.py").write_text("def doble(n):\n    return n * 2\n", encoding="utf-8")
    (folder / "datos.txt").write_text("propio", encoding="utf-8")
    (result,) = execute(folder)
    assert result.title == "\\x1b[31mñ" and result.text == f"4 propio False {len(NETWORKS)}"
    assert not (folder / "__pycache__").exists()


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("def run(data):\n    return 1 / 0\n", "division by zero"),
        ("def run(data):\n    raise SystemExit(3)\n", "SystemExit"),
        ("esto no es python", "SyntaxError"),
        ("x = 1", "run"),
        ("def run(data):\n    return [{'titulo': 1}]\n", "respuesta válida"),
        ("def run(data):\n    return None\n", "respuesta válida"),
        ("def run(data):\n    return {1, 2}\n", "falló"),
        ("def run(data):\n    return [{'title': 'x' * 2000000}]\n", "demasiados"),
        ("import os\ndef run(data):\n    os._exit(1)\n", "respuesta válida"),
    ],
)
def test_failures_are_reported(tmp_path: Path, code: str, message: str) -> None:
    with pytest.raises(PluginError, match=message):
        execute(make(tmp_path, code))


def test_endless_plugins_are_stopped(tmp_path: Path) -> None:
    folder = make(tmp_path, "def run(data):\n    while True:\n        pass\n")
    start = time.perf_counter()
    with pytest.raises(PluginError, match="se detuvo"):
        execute(folder, timeout=1.5)
    assert time.perf_counter() - start < 6
    shutil.rmtree(folder)  # Ningún proceso sigue usando la carpeta.
