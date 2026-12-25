"""Informes de auditoría en HTML, JSON y CSV, a partir de los mismos datos."""

import csv
import io
import json
import re
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from beaconwarden import __author__, __version__, system
from beaconwarden.domain.audit import Audit, Result, Rule
from beaconwarden.domain.models import CERTAINTY, SEVERITY
from beaconwarden.errors import StorageError
from beaconwarden.export import safe
from beaconwarden.i18n import _

SCHEMA_VERSION = 1

LIMITATIONS = (
    _("La auditoría es pasiva: solo interpreta lo que cada red anuncia en sus balizas."),
    _("No evalúa la contraseña, el firmware del router ni los dispositivos conectados."),
    _("Solo incluye las redes que el adaptador pudo ver en el momento del análisis."),
    _("Un indicador sospechoso no demuestra un ataque y debe comprobarse sobre el terreno."),
    _("La puntuación es orientativa, con pesos propios. No es un estándar ni una certificación."),
)


def build(audit: Audit, results: Iterable[Result], masked: bool, now: datetime) -> dict[str, Any]:
    """Datos del informe, ya listos para JSON. Con `masked` no contiene SSID ni BSSID completos."""
    results = tuple(results)
    label = _labels(results, masked)
    networks = [_network(result, *label[result.network.bssid], label, masked) for result in results]
    scored = [n for n in networks if n["score"] is not None]
    findings = [f for r in results for f in r.findings]
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "BeaconWarden", "version": __version__, "author": __author__},
        "generated_at": now.isoformat(timespec="seconds"),
        "system": system.os_name(),
        "audit": {
            "name": audit.name,
            "scope": audit.scope,
            "scanned_at": audit.scan.at.astimezone().isoformat(timespec="seconds"),
            "adapter": audit.scan.adapter,
            "simulated": audit.scan.simulated,
        },
        "identifiers_masked": masked,
        "summary": {
            "networks": len(audit.authorized),
            "findings": len(findings),
            "lowest_score": min((n["score"] for n in scored), default=None),
            "by_severity": {
                severity: sum(f.rule.severity == severity for f in findings)
                for severity in reversed(SEVERITY)
            },
        },
        "recommendations": _recommendations(results, label),
        "networks": networks,
        "limitations": list(LIMITATIONS),
    }


def write(data: dict[str, Any], folder: Path) -> tuple[Path, Path, Path]:
    """Escribe el HTML, el JSON y el CSV con el mismo nombre. No sobrescribe informes anteriores."""
    prefix = "simulado" if data["audit"]["simulated"] else "informe"
    text = {
        ".html": _render(data),
        ".json": json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        ".csv": _csv(data),
    }
    now = datetime.fromisoformat(data["generated_at"])
    html, json_file, csv_file = _save(text, prefix, now, folder)
    return html, json_file, csv_file


def write_text(text: str, prefix: str, now: datetime, folder: Path) -> Path:
    return _save({".txt": text}, prefix, now, folder)[0]


def _save(text: dict[str, str], prefix: str, now: datetime, folder: Path) -> list[Path]:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        first = stem = f"{prefix}-{now:%Y%m%d-%H%M%S}"
        number = 1
        while any((folder / f"{stem}{suffix}").exists() for suffix in (*text, ".pdf")):
            number += 1
            stem = f"{first}-{number}"
        paths = []
        for suffix, content in text.items():
            path = folder / f"{stem}{suffix}"
            with path.open("x", encoding="utf-8", newline="\n") as file:
                file.write(content)
            paths.append(path)
    except OSError as error:
        raise StorageError(
            _("No se puede guardar el informe en {path}").format(path=folder),
            _("Comprueba la carpeta de informes en Configuration."),
        ) from error
    return paths


def _csv(data: dict[str, Any]) -> str:
    """Una fila por hallazgo; las redes sin hallazgos ocupan una. Con BOM y «;» para Excel."""
    audit, tool = data["audit"], data["tool"]
    common = {
        _("Auditoría"): audit["name"],
        _("Alcance"): audit["scope"],
        _("Origen"): _("SIMULADO") if audit["simulated"] else _("real"),
        _("Analizada"): audit["scanned_at"],
        _("Adaptador"): audit["adapter"],
        _("Sistema"): data["system"],
        _("Informe"): data["generated_at"],
        _("Herramienta"): f"{tool['name']} {tool['version']}",
        _("Autor"): tool["author"],
    }
    words = {None: "?", True: _("sí"), False: _("no")}
    rows = [
        common
        | {
            _("Red"): n["name"],
            "BSSID": n["bssid"],
            _("En el alcance"): words[n["in_scope"]],
            _("Fabricante"): n["vendor"],
            _("Banda"): n["band"],
            _("Canal"): n["channel"],
            "dBm": n["signal_dbm"],
            _("Seguridad"): n["security"],
            "PMF": n["pmf"] or "?",
            "WPS": words[n["wps"]],
            _("Puntuación"): "" if n["score"] is None else n["score"],
            _("Evidencia disponible (%)"): ""
            if n["evidence_percent"] is None
            else n["evidence_percent"],
            _("Hallazgo"): f.get("title", _("ninguno")),
            _("Gravedad"): SEVERITY[f["severity"]] if f else "",
            _("Certeza"): CERTAINTY[f["certainty"]] if f else "",
            _("Evidencia"): f.get("evidence", ""),
            _("Impacto"): f.get("impact", ""),
            _("Recomendación"): f.get("recommendation", ""),
            _("Referencia"): f.get("reference", ""),
            _("Limitaciones"): " ".join(data["limitations"]),
        }
        for n in data["networks"]
        for f in n["findings"] or [{}]
    ]
    output = io.StringIO()
    writer = csv.writer(output, delimiter=";")
    writer.writerow(rows[0] if rows else common)
    for row in rows:
        writer.writerow(safe(v) if isinstance(v, str) else v for v in row.values())
    return "\ufeff" + output.getvalue()


def _render(data: dict[str, Any]) -> str:
    # autoescape: los SSID los elige un tercero y pueden contener HTML.
    environment = Environment(
        loader=PackageLoader("beaconwarden", "data"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["date"] = lambda text: datetime.fromisoformat(text).strftime(
        "%d/%m/%Y %H:%M"
    )
    return environment.get_template("informe.html.j2").render(
        r=data, severities=SEVERITY, certainties=CERTAINTY
    )


def _labels(results: tuple[Result, ...], masked: bool) -> dict[str, tuple[str, str]]:
    """Nombre y BSSID que se muestran de cada red."""
    if not masked:
        return {r.network.bssid: (r.network.name, r.network.bssid) for r in results}
    names: dict[bytes, str] = {}
    labels = {}
    for number, result in enumerate(results, start=1):
        network = result.network
        # Las redes que comparten nombre conservan esa relación, salvo si están ocultas.
        key = network.bssid.encode() if network.hidden else network.observation.ssid
        name = names.setdefault(key, _("Red {n}").format(n=len(names) + 1))
        labels[network.bssid] = (name, f"{network.bssid[:8]}:••:••:•• (AP {number})")
    return labels


def _network(
    result: Result, name: str, bssid: str, label: dict[str, tuple[str, str]], masked: bool
) -> dict[str, Any]:
    network, score = result.network, result.score
    return {
        "name": name,
        "bssid": bssid,
        "in_scope": score is not None,
        "vendor": network.vendor,
        "band": network.band,
        "channel": network.channel,
        "signal_dbm": network.rssi,
        "security": network.security,
        "pmf": network.pmf,
        "wps": network.wps,
        "score": score.value if score else None,
        "evidence_percent": score.coverage if score else None,
        "score_steps": list(score.steps) if score else [],
        "findings": [
            {
                "rule": f.rule.id,
                "title": f.rule.title,
                "severity": f.rule.severity,
                "certainty": f.rule.certainty,
                "description": f.rule.description,
                "evidence": _mask_bssids(f.evidence, label) if masked else f.evidence,
                "impact": f.rule.impact,
                "recommendation": f.rule.recommendation,
                "reference": f.rule.reference,
            }
            for f in result.findings
        ],
    }


def _mask_bssids(text: str, label: dict[str, tuple[str, str]]) -> str:
    for bssid, (_name, shown) in label.items():
        text = text.replace(bssid, shown)
    # La evidencia puede citar redes que no están en el informe.
    return re.sub(r"((?:[0-9A-F]{2}:){3})(?:[0-9A-F]{2}:){2}[0-9A-F]{2}", r"\1••:••:••", text)


def _recommendations(
    results: tuple[Result, ...], label: dict[str, tuple[str, str]]
) -> list[dict[str, Any]]:
    """Una por regla, de mayor a menor gravedad, con las redes afectadas."""
    affected: dict[Rule, list[str]] = {}
    for result in results:
        for finding in result.findings:
            names = affected.setdefault(finding.rule, [])
            if (name := label[finding.bssid][0]) not in names:
                names.append(name)
    order = list(SEVERITY)
    return [
        {"severity": rule.severity, "action": rule.recommendation, "networks": names}
        for rule, names in sorted(
            affected.items(), key=lambda item: (-order.index(item[0].severity), -len(item[1]))
        )
    ]
