"""Errores previstos: siempre llevan un mensaje claro y, si se puede, una solución."""


class BeaconWardenError(Exception):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.hint = hint


class ConfigError(BeaconWardenError):
    """La configuración no se puede leer, validar o guardar."""


class StorageError(BeaconWardenError):
    """La base de datos o la carpeta de datos no están disponibles."""


class SourceError(BeaconWardenError):
    """El sistema no permite consultar el hardware Wi-Fi."""


class PluginError(BeaconWardenError):
    """Un plugin no es válido o ha fallado."""
