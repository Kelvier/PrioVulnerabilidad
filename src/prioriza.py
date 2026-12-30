#!/usr/bin/env python3
"""Prioriza resultados Nessus/OpenVAS con CVSS, KEV, EPSS y contexto del activo."""
import argparse
import csv
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


@dataclass
class Finding:
    host: str
    name: str
    cve: str
    cvss: float
    port: str = ""
    asset: str = "Sin clasificar"
    kev: bool = False
    epss: float = 0.0
    score: float = 0.0
    reasons: list = field(default_factory=list)


def number(value, default=0.0):
    try:
        return float(value) if value not in (None, "") else default
    except (ValueError, TypeError):
        return default


def parse_nessus(path):
    root = ET.parse(path).getroot()
    findings = []
    for host in root.findall(".//ReportHost"):
        hostname = host.get("name", "unknown")
        for item in host.findall("ReportItem"):
            cves = sorted(set(CVE_RE.findall(" ".join(x.text or "" for x in item.findall("cve"))))) or [""]
            cvss = number(item.findtext("cvss3_base_score"), number(item.findtext("cvss_base_score"), {1: 2, 2: 4, 3: 7}.get(int(number(item.get("severity"))), 0)))
            for cve in cves:
                findings.append(Finding(hostname, item.get("pluginName", "Hallazgo"), cve.upper(), cvss, item.get("port", "")))
    return findings


def parse_openvas(path):
    root = ET.parse(path).getroot()
    findings = []
    for result in root.findall(".//result"):
        nvt = result.find("nvt")
        name = result.findtext("name") or (nvt.findtext("name") if nvt is not None else None) or "Hallazgo"
        cve_text = nvt.findtext("cve") if nvt is not None else ""
        cves = [c.strip().upper() for c in (cve_text or "").split(",") if CVE_RE.fullmatch(c.strip())] or [""]
        for cve in cves:
            findings.append(Finding(result.findtext("host") or "unknown", name, cve, number(result.findtext("severity")), (result.findtext("port") or "").split("/")[0]))
    return findings


def read_assets(path):
    if not path:
        return {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {r["host"].strip(): r for r in csv.DictReader(f)}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "priorizavuln/1.0"})
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.load(response)


def intel(findings):
    kev = fetch(KEV_URL)
    scores = {}
    cves = sorted({f.cve for f in findings if f.cve})
    for start in range(0, len(cves), 70):
        result = fetch(EPSS_URL + ",".join(cves[start:start + 70]))
        scores.update({r["cve"].upper(): number(r.get("epss")) for r in result.get("data", [])})
    return {v["cveID"].upper() for v in kev.get("vulnerabilities", [])}, scores


def load_intel(kev_path, epss_path):
    kev = set()
    scores = {}
    if kev_path:
        data = json.loads(Path(kev_path).read_text(encoding="utf-8"))
        kev = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
    if epss_path:
        with open(epss_path, newline="", encoding="utf-8-sig") as f:
            scores = {r["cve"].upper(): number(r["epss"]) for r in csv.DictReader(f)}
    return kev, scores


def rank(findings, assets, kev, epss):
    for f in findings:
        asset = assets.get(f.host, {})
        f.asset = asset.get("asset", "Sin clasificar")
        exposed = asset.get("exposure", "internal").lower() in ("internet", "public", "exposed")
        criticality = asset.get("criticality", "medium").lower()
        critical = {"low": 0, "medium": .5, "high": 1, "critical": 1}.get(criticality, .5)
        f.kev, f.epss = f.cve in kev, epss.get(f.cve, 0.0)
        context = 6 * exposed + 4 * critical
        f.score = round(45 * f.cvss / 10 + 25 * f.epss + 20 * f.kev + context, 2)
        f.reasons = []
        if f.kev: f.reasons.append("CISA KEV: explotación observada")
        if f.epss >= .1: f.reasons.append(f"EPSS {f.epss:.1%}")
        if f.cvss >= 7: f.reasons.append(f"CVSS {f.cvss:.1f}")
        if exposed: f.reasons.append("activo expuesto a internet")
        if critical >= 1: f.reasons.append("activo de importancia alta/crítica")
        if not f.reasons: f.reasons.append("prioridad por CVSS y contexto")
    return sorted(findings, key=lambda x: (-x.score, -x.cvss, x.host, x.cve))


def write_report(findings, out):
    out.mkdir(parents=True, exist_ok=True)
    ordered = sorted(findings, key=lambda x: (-x.score, -x.cvss, x.host))
    with (out / "prioritized.csv").open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["prioridad", "host", "activo", "hallazgo", "CVE", "CVSS", "KEV", "EPSS", "score", "motivo"])
        for i, v in enumerate(ordered, 1):
            writer.writerow([i, v.host, v.asset, v.name, v.cve, v.cvss, v.kev, f"{v.epss:.6f}", v.score, "; ".join(v.reasons)])
    cvss_order = sorted(findings, key=lambda x: (-x.cvss, x.host))
    combined_pos = {id(v): i for i, v in enumerate(ordered, 1)}
    md = ["# Informe de priorización de vulnerabilidades", "", f"**Hallazgos:** {len(findings)} · **KEV:** {sum(v.kev for v in findings)} · **Activos:** {len({v.host for v in findings})}", "", "## Resumen ejecutivo", "", "El ranking combinado considera severidad técnica, evidencia de explotación, probabilidad EPSS y contexto del activo. CVSS por sí solo no refleja explotación observada ni importancia empresarial.", "", "## Detalle de remediación", "", "| # | Host / activo | CVE | CVSS | KEV | EPSS | Prioridad | Motivo |", "|---:|---|---|---:|:---:|---:|---:|---|"]
    for i, v in enumerate(ordered, 1):
        md.append(f"| {i} | {v.host} / {v.asset} | {v.cve or '—'} | {v.cvss:.1f} | {'Sí' if v.kev else 'No'} | {v.epss:.1%} | {v.score:.2f} | {'; '.join(v.reasons)} |")
    md += ["", "## Comparación con orden CVSS", "", "| Posición CVSS | CVE | CVSS | Posición combinada | Score |", "|---:|---|---:|---:|---:|"]
    for i, v in enumerate(cvss_order, 1):
        md.append(f"| {i} | {v.cve or '—'} | {v.cvss:.1f} | {combined_pos[id(v)]} | {v.score:.2f} |")
    md += ["", "## Fórmula", "", "`45 × CVSS/10 + 25 × EPSS + 20 si KEV + hasta 10 por contexto`", "", "El contexto aporta 6 puntos si el activo está expuesto a internet y hasta 4 por criticidad. Pesos heurísticos y configurables; validar con la política de cada organización. La ausencia de datos EPSS/KEV no demuestra que una vulnerabilidad sea segura.", "", "## Alcance", "", "El informe no valida versiones ni explotabilidad. Revisar falsos positivos, controles compensatorios y ventanas de mantenimiento antes de remediar."]
    (out / "informe.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def main():
    p = argparse.ArgumentParser(description="Prioriza hallazgos Nessus/OpenVAS usando CVSS, CISA KEV, EPSS y contexto.")
    p.add_argument("report", type=Path)
    p.add_argument("--format", choices=["auto", "nessus", "openvas"], default="auto")
    p.add_argument("--assets", type=Path)
    p.add_argument("--kev", type=Path, help="JSON de CISA KEV")
    p.add_argument("--epss", type=Path, help="CSV con columnas cve,epss")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--out", type=Path, default=Path("informe-priorizado"))
    args = p.parse_args()
    fmt = args.format if args.format != "auto" else ("nessus" if args.report.suffix.lower() == ".nessus" else "openvas")
    findings = parse_nessus(args.report) if fmt == "nessus" else parse_openvas(args.report)
    kev, epss = load_intel(args.kev, args.epss)
    if not args.offline and not args.kev and not args.epss:
        try: kev, epss = intel(findings)
        except Exception as exc: print(f"Aviso: no se pudo consultar KEV/EPSS ({exc}); se continúa con puntuación local.", file=sys.stderr)
    ranked = rank(findings, read_assets(args.assets), kev, epss)
    write_report(ranked, args.out)
    print(f"{len(ranked)} hallazgos procesados. Informe: {args.out / 'informe.md'}")


if __name__ == "__main__":
    main()
