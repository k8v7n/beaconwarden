"""Ejecuta un plugin en un proceso propio. Se lanza con `python -I`, nunca se importa.

La barrera de `_hook` evita accidentes y abusos sencillos. No es un aislamiento completo:
un plugin malicioso puede saltársela, y por eso hay que aprobar cada uno.
"""

import importlib
import json
import os
import sys
import traceback
from collections.abc import Callable
from typing import Any

# Lo que no aparece aquí se bloquea: red, procesos, registro, borrar archivos…
_ALLOWED = frozenset(
    {
        "array.__new__",
        "builtins.id",
        "code.__new__",
        "compile",
        "exec",
        "marshal.loads",
        "object.__getattr__",
        "object.__setattr__",
        "sys._getframe",
        "sys._getframemodulename",
        "time.sleep",
    }
)
_READ = frozenset({"open", "os.listdir", "os.scandir"})
_MODULES = frozenset({"_ctypes", "_posixsubprocess", "_testcapi", "_testinternalcapi", "ctypes"})
_WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# En C: a diferencia de os.path.abspath, el plugin no puede cambiar lo que hace por dentro.
_FULL_PATH = sys.modules["nt"]._getfullpathname if sys.platform == "win32" else None


def _root(path: str) -> str:
    path = os.path.abspath(path)
    return (path.lower() if _FULL_PATH else path).rstrip(os.sep) + os.sep


def _hook(
    folder: str, python: tuple[str, ...], full_path: Any = _FULL_PATH
) -> Callable[[str, tuple[Any, ...]], None]:
    """`folder` y `python`: carpetas legibles, preparadas con `_root`."""

    # El plugin comparte proceso y puede cambiar módulos, variables globales y `builtins`. Por eso
    # todo lo necesario llega como valor por defecto inmutable: no uses aquí nombres globales.
    def hook(
        event: str,
        arguments: tuple[Any, ...],
        *,
        folder: str = folder,
        python: tuple[str, ...] = python,
        full_path: Any = full_path,
        allowed: frozenset[str] = _ALLOWED,
        read: frozenset[str] = _READ,
        modules: frozenset[str] = _MODULES,
        write: int = _WRITE,
        kind: Any = type,
        text: Any = str,
        error: Any = PermissionError,
    ) -> None:
        if event in allowed:
            return
        native = False
        if event == "import":
            name, path = arguments[0], arguments[1]
            # Una biblioteca se busca por el final de su nombre: «x._ctypes» también es _ctypes.
            if kind(name) is not text or name[name.rfind(".") + 1 :] in modules:
                raise error(f"Acción bloqueada: importar {name}")
            if path is None:
                return
            native = True  # Código nativo, que no pasa por esta barrera: solo el de Python.
        elif event not in read:
            raise error(f"Acción bloqueada: {event}")
        else:
            path = arguments[0]
        # Una subclase de str podría responder otra cosa a cada consulta.
        if kind(path) is not text:
            raise error(f"Acción bloqueada: {event}")
        if full_path:
            path = full_path(path).lower() + "\\"
        else:
            path = (path if path[:1] == "/" else folder + path) + "/"
            if "/../" in path:
                raise error(f"Acción bloqueada: {event}")
        if not path.startswith(python) and (native or not path.startswith(folder)):
            raise error(f"Acción bloqueada: {event}")
        if event == "open":
            mode, flags = arguments[1], arguments[2]
            if flags and flags & write:
                raise error("Acción bloqueada: open")
            if mode is not None:
                for letter in "wax+":
                    if letter in mode:
                        raise error("Acción bloqueada: open")

    return hook


def main(folder: str) -> None:
    request = json.loads(sys.stdin.buffer.read())
    output = sys.stdout.buffer
    # Un print() del plugin no debe mezclarse con la respuesta.
    sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    sys.path.insert(0, folder)
    sys.addaudithook(_hook(_root(folder), (_root(sys.prefix), _root(sys.base_prefix))))
    try:
        answer = {"results": importlib.import_module("main").run(request)}
        data = json.dumps(answer).encode()
    except BaseException:  # Incluye SystemExit: siempre hay una respuesta.
        data = json.dumps({"error": traceback.format_exc(limit=-3)[-2000:]}).encode()
    output.write(data)
    output.flush()
    os._exit(0)


if __name__ == "__main__":
    main(sys.argv[1])
