"""Ejecuta un plugin en un proceso propio. Se lanza con `python -I`, nunca se importa.

La barrera de `_guard` evita accidentes y abusos sencillos. No es un aislamiento completo:
un plugin malicioso puede saltársela, y por eso hay que aprobar cada uno.
"""

import importlib
import json
import os
import sys
import traceback
from typing import Any

# Lo que no aparece aquí se bloquea: red, procesos, registro, borrar archivos…
_ALLOWED = {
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
_READ = {"open", "os.listdir", "os.scandir"}
_MODULES = {"_ctypes", "_posixsubprocess", "_testcapi", "_testinternalcapi", "ctypes"}
_WRITE = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def _guard(folder: str) -> None:
    # Se guardan aquí para que el plugin no pueda cambiarlas después.
    normcase, abspath, separator = os.path.normcase, os.path.abspath, os.sep
    roots = tuple(
        normcase(abspath(root)).rstrip(separator) + separator
        for root in (folder, sys.prefix, sys.base_prefix)
    )

    def readable(path: Any) -> bool:
        if not isinstance(path, (str, bytes)):
            return False
        text = os.fsdecode(path) if isinstance(path, bytes) else path
        return (normcase(abspath(text)) + separator).startswith(roots)

    def hook(event: str, arguments: tuple[Any, ...]) -> None:
        if event in _ALLOWED:
            return
        if event == "import":
            if arguments[0] not in _MODULES:
                return
            raise PermissionError(f"Acción bloqueada: importar {arguments[0]}")
        if event in _READ and readable(arguments[0]):
            if event != "open":
                return
            mode, flags = arguments[1] or "", arguments[2] or 0
            if not set(mode) & set("wax+") and not flags & _WRITE:
                return
        raise PermissionError(f"Acción bloqueada: {event}")

    sys.addaudithook(hook)


def main(folder: str) -> None:
    request = json.loads(sys.stdin.buffer.read())
    output = sys.stdout.buffer
    # Un print() del plugin no debe mezclarse con la respuesta.
    sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    sys.path.insert(0, folder)
    _guard(folder)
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
