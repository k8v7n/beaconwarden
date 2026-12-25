"""Información básica del equipo."""

import ctypes
import os
import platform
import sys


def os_name() -> str:
    return f"{platform.system()} {platform.release()} ({platform.version()})"


def is_admin() -> bool:
    if sys.platform == "win32":
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0
