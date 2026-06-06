"""Geração de relatórios HTML."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

import database as db

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "scans"


def generate_html_report(scan_id: int) -> str:
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError("Scan não encontrado")

    hosts = db.get_hosts(scan_id)
    ports = db.get_ports_for_scan(scan_id)
    findings = db.get_findings(scan_id)
    summary = scan.get("summary_json") or db.build_summary(scan_id)

    report_path = REPORTS_DIR / str(scan_id) / "relatorio.html"
    report_path.parent.mkdir(parents=True, exist_ok=True)

    html = _render_report(scan, hosts, ports, findings, summary)
    report_path.write_text(html, encoding="utf-8")
    return str(report_path)


def _render_report(scan, hosts, ports, findings, summary) -> str:
    sev_colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#ca8a04",
        "low": "#2563eb",
        "info": "#6b7280",
    }

    findings_rows = ""
    for f in findings:
        color = sev_colors.get(f.get("severity", "info"), "#6b7280")
        cves = f.get("cve_ids") or ""
        if isinstance(cves, list):
            cves = ", ".join(cves)
        evidence = (f.get("evidence") or "")[:500]
        findings_rows += f"""
        <tr>
            <td><span class="badge" style="background:{color}">{f.get('severity','').upper()}</span></td>
            <td>{_esc(f.get('source'))}</td>
            <td>{_esc(f.get('title'))}</td>
            <td>{_esc(f.get('host'))}</td>
            <td>{f.get('port') or '-'}</td>
            <td>{_esc(cves)}</td>
            <td><pre class="evidence">{_esc(evidence)}</pre></td>
        </tr>"""

    ports_rows = ""
    for p in ports:
        ports_rows += f"""
        <tr>
            <td>{_esc(p.get('ip'))}</td>
            <td>{p.get('port')}</td>
            <td>{_esc(p.get('service'))}</td>
            <td>{_esc(p.get('product'))} {_esc(p.get('version') or '')}</td>
            <td>{_esc(p.get('state'))}</td>
        </tr>"""

    hosts_rows = ""
    for h in hosts:
        hosts_rows += f"""
        <tr>
            <td>{_esc(h.get('ip'))}</td>
            <td>{_esc(h.get('hostname') or '-')}</td>
            <td>{_esc(h.get('status'))}</td>
            <td>{_esc(h.get('os_guess') or '-')}</td>
        </tr>"""

    networks = scan.get("networks") or []
    if isinstance(networks, str):
        networks = [networks]

    by_sev = summary.get("by_severity") or {}

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Relatório — {_esc(scan.get('name'))}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1f2937; }}
h1, h2 {{ color: #111827; }}
.meta {{ color: #6b7280; margin-bottom: 2rem; }}
.cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 1.5rem 0; }}
.card {{ background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.5rem; min-width: 120px; }}
.card strong {{ display: block; font-size: 1.8rem; }}
table {{ width: 100%; border-collapse: collapse; margin: 1rem 0 2rem; font-size: 0.9rem; }}
th, td {{ border: 1px solid #e5e7eb; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f4f6; }}
.badge {{ color: #fff; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }}
.evidence {{ white-space: pre-wrap; font-size: 0.8rem; max-width: 400px; margin: 0; }}
.sev-critical {{ border-left: 4px solid #dc2626; }}
.sev-high {{ border-left: 4px solid #ea580c; }}
</style>
</head>
<body>
<h1>Relatório de Vulnerabilidades Internas</h1>
<p class="meta">
  <strong>Escopo da Rede:</strong> {_esc(scan.get('name'))}<br>
  <strong>Redes:</strong> {_esc(', '.join(networks))}<br>
  <strong>Status:</strong> {_esc(scan.get('status'))}<br>
  <strong>Gerado em:</strong> {datetime.now().strftime('%d/%m/%Y %H:%M')}
</p>

<div class="cards">
  <div class="card"><strong>{summary.get('hosts', 0)}</strong>Hosts</div>
  <div class="card"><strong>{summary.get('ports', 0)}</strong>Portas</div>
  <div class="card sev-critical"><strong>{by_sev.get('critical', 0)}</strong>Critical</div>
  <div class="card sev-high"><strong>{by_sev.get('high', 0)}</strong>High</div>
  <div class="card"><strong>{by_sev.get('medium', 0)}</strong>Medium</div>
  <div class="card"><strong>{summary.get('unique_cves', 0)}</strong>CVEs únicos</div>
</div>

<h2>Hosts descobertos</h2>
<table><thead><tr><th>IP</th><th>Hostname</th><th>Status</th><th>SO estimado</th></tr></thead>
<tbody>{hosts_rows or '<tr><td colspan="4">Nenhum host</td></tr>'}</tbody></table>

<h2>Portas e serviços</h2>
<table><thead><tr><th>IP</th><th>Porta</th><th>Serviço</th><th>Produto/Versão</th><th>Estado</th></tr></thead>
<tbody>{ports_rows or '<tr><td colspan="5">Nenhuma porta</td></tr>'}</tbody></table>

<h2>Achados e vulnerabilidades</h2>
<table><thead><tr><th>Severidade</th><th>Fonte</th><th>Título</th><th>Host</th><th>Porta</th><th>CVEs</th><th>Evidência</th></tr></thead>
<tbody>{findings_rows or '<tr><td colspan="7">Nenhum achado</td></tr>'}</tbody></table>

<footer><p>Gerado por Análise de Vulnerabilidades Interna — uso autorizado apenas em redes da organização.</p></footer>
</body>
</html>"""


def _esc(text: Any) -> str:
    if text is None:
        return ""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
