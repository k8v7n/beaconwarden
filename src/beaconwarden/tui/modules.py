"""Los módulos del menú principal, en orden."""

from dataclasses import dataclass

from textual.screen import Screen

from beaconwarden.i18n import _
from beaconwarden.tui.adapters import AdaptersScreen
from beaconwarden.tui.anomalies import AnomaliesScreen
from beaconwarden.tui.audit import AuditScreen
from beaconwarden.tui.discovery import DiscoveryScreen
from beaconwarden.tui.intelligence import IntelligenceScreen
from beaconwarden.tui.laboratory import LaboratoryScreen
from beaconwarden.tui.packets import PacketsScreen
from beaconwarden.tui.passwords import PasswordsScreen
from beaconwarden.tui.plugins import PluginsScreen
from beaconwarden.tui.reports import ReportsScreen
from beaconwarden.tui.screens import AboutScreen, HelpScreen, SettingsScreen
from beaconwarden.tui.spectrum import SpectrumScreen


@dataclass(frozen=True)
class Module:
    name: str
    description: str
    screen: type[Screen[None]] | None = None  # None: todavía sin implementar.


MODULES = (
    Module("Wireless Discovery", _("Descubrimiento e inventario de redes"), DiscoveryScreen),
    Module("Network Intelligence", _("Comparación e historial de redes"), IntelligenceScreen),
    Module("Security Audit", _("Auditoría de seguridad y puntuación"), AuditScreen),
    Module("Password Security", _("Evaluación y generación de contraseñas"), PasswordsScreen),
    Module("Radio Frequency Analysis", _("Ocupación de canales y cobertura"), SpectrumScreen),
    Module("Network Anomaly Detection", _("Cambios y redes sospechosas"), AnomaliesScreen),
    Module("Packet Analysis", _("Análisis de capturas PCAP"), PacketsScreen),
    Module("Device & Adapter Information", _("Diagnóstico del adaptador Wi-Fi"), AdaptersScreen),
    Module("Security Reports", _("Informes de auditoría"), ReportsScreen),
    Module("Laboratory", _("Escenarios simulados para aprender"), LaboratoryScreen),
    Module("Configuration", _("Preferencias de BeaconWarden"), SettingsScreen),
    Module("Plugin Manager", _("Extensiones aprobadas por ti"), PluginsScreen),
    Module("Help & Documentation", _("Teclas y uso autorizado"), HelpScreen),
    Module("About Kevin Alfredo", _("Autor, versión y licencia"), AboutScreen),
)
