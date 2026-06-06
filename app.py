#!/usr/bin/env python3
"""Análise de Vulnerabilidades Interna — plataforma web."""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file

import database as db
import lifecycle_service
import reports
from scanner.engine import abort_scan, start_scan
from scanner.tools import get_installed_tools
from services.snapshot import (
    build_consolidated_snapshot,
    build_snapshot,
    get_latest_scan_for_campaign,
    list_campaigns,
    list_campaign_scans,
)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "vuln-interna-dev-key")

BASE_DIR = Path(__file__).resolve().parent


@app.before_request
def _init():
    if not getattr(app, "_db_ready", False):
        db.init_db()
        app._db_ready = True


# ── Páginas ──────────────────────────────────────────────────────────────────

@app.route("/")
def exec_panel():
    tools = get_installed_tools()
    campaigns = list_campaigns()
    return render_template(
        "exec.html",
        nav_active="exec",
        tools=tools,
        campaigns=campaigns,
    )


@app.route("/consulta")
def consulta():
    return render_template("consulta.html", nav_active="consulta")


@app.route("/consulta-consolidada")
def consulta_consolidada():
    return render_template("consulta_consolidada.html", nav_active="consulta_consolidada")


@app.route("/mapa-mental")
def mapa_mental():
    return render_template("mapa_mental.html", nav_active="mapa_mental")


@app.route("/ciclo-vida")
def ciclo_vida():
    return render_template("ciclo_vida.html", nav_active="ciclo_vida")


# ── API Varredura ────────────────────────────────────────────────────────────

@app.route("/api/scans", methods=["GET"])
def api_list_scans():
    campaign = request.args.get("campaign", "").strip()
    if campaign:
        return jsonify(db.list_scans_by_campaign(campaign))
    return jsonify(db.list_scans())


@app.route("/api/scans", methods=["POST"])
def api_create_scan():
    data = request.json or {}
    name = str(data.get("name", "")).strip()
    networks = data.get("networks", "")
    if not name:
        return jsonify({"error": "Nome do escopo da rede é obrigatório"}), 400
    if not networks:
        return jsonify({"error": "Informe ao menos uma rede (IP ou CIDR)"}), 400

    options = {
        "discovery": data.get("discovery", True),
        "portscan": data.get("portscan", True),
        "nmap_vuln": data.get("nmap_vuln", True),
        "nuclei": data.get("nuclei", True),
        "nikto": data.get("nikto", True),
        "nvd_enrichment": data.get("nvd_enrichment", True),
        "full_scan": data.get("full_scan", False),
        "top_ports": int(data.get("top_ports", 1000)),
        "max_hosts": int(data.get("max_hosts", 4096)),
        "ad_scan": data.get("ad_scan", True),
        "smb_shares": data.get("smb_shares", True),
        "smb_null_session": data.get("smb_null_session", True),
        "enum4linux": data.get("enum4linux", True),
        "ldap_enum": data.get("ldap_enum", True),
        "smb_sensitive": data.get("smb_sensitive", True),
        "bloodhound": data.get("bloodhound", True),
        "certipy": data.get("certipy", True),
        "ad_username": str(data.get("ad_username", "")).strip(),
        "ad_password": str(data.get("ad_password", "")).strip(),
    }

    try:
        scan_id = start_scan(name, networks, options)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"scan_id": scan_id, "status": "started"})


@app.route("/api/scans/<int:scan_id>", methods=["GET"])
def api_get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan não encontrado"}), 404
    scan["summary"] = scan.get("summary_json") or db.build_summary(scan_id)
    return jsonify(scan)


@app.route("/api/scans/<int:scan_id>/snapshot", methods=["GET"])
def api_scan_snapshot(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan não encontrado"}), 404
    consolidated = request.args.get("consolidated", "").lower() in ("1", "true", "yes")
    if consolidated:
        return jsonify(build_consolidated_snapshot(scan_id))
    return jsonify(build_snapshot(scan_id))


@app.route("/api/scans/<int:scan_id>/logs", methods=["GET"])
def api_scan_logs(scan_id: int):
    return jsonify(db.get_logs(scan_id))


@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
def api_scan_findings(scan_id: int):
    severity = request.args.get("severity")
    return jsonify(db.get_findings(scan_id, severity=severity))


@app.route("/api/scans/<int:scan_id>/hosts", methods=["GET"])
def api_scan_hosts(scan_id: int):
    return jsonify(db.get_hosts(scan_id))


@app.route("/api/scans/<int:scan_id>/ports", methods=["GET"])
def api_scan_ports(scan_id: int):
    return jsonify(db.get_ports_for_scan(scan_id))


@app.route("/api/scans/<int:scan_id>/abort", methods=["POST"])
def api_abort_scan(scan_id: int):
    if abort_scan(scan_id):
        return jsonify({"status": "aborting"})
    return jsonify({"error": "Scan não está em execução"}), 400


@app.route("/api/scans/<int:scan_id>/report", methods=["GET"])
def api_report(scan_id: int):
    try:
        path = reports.generate_html_report(scan_id)
        return send_file(path, mimetype="text/html", as_attachment=False)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


# ── API Campanhas / Consulta ─────────────────────────────────────────────────

@app.route("/api/campaigns", methods=["GET"])
def api_campaigns():
    return jsonify({"campaigns": list_campaigns()})


@app.route("/api/scans/active", methods=["GET"])
def api_active_scan():
    scope = (request.args.get("scope") or request.args.get("campaign") or "").strip()
    active = db.get_active_scan(scope or None)
    if not active:
        return jsonify({"active": False})
    return jsonify({"active": True, "scan": active})


@app.route("/api/snapshot/latest", methods=["GET"])
def api_snapshot_latest():
    campaign = (request.args.get("campaign") or "").strip()
    if not campaign:
        return jsonify({"error": "campaign obrigatório"}), 400
    latest = get_latest_scan_for_campaign(campaign)
    if not latest:
        return jsonify({"error": "Nenhum scan concluído para este escopo"}), 404
    consolidated = request.args.get("consolidated", "").lower() in ("1", "true", "yes")
    scan_id = latest["id"]
    snap = build_consolidated_snapshot(scan_id) if consolidated else build_snapshot(scan_id)
    return jsonify({
        "scan_id": scan_id,
        "campaign": campaign,
        "created_at": latest.get("created_at"),
        "finished_at": latest.get("finished_at"),
        "snapshot": snap,
    })


# ── API Ciclo de vida ────────────────────────────────────────────────────────

@app.route("/api/ciclo-vida/snapshots", methods=["GET"])
def api_ciclo_snapshots():
    campaign = (request.args.get("campaign") or request.args.get("client") or "").strip()
    if not campaign:
        return jsonify({"error": "campaign obrigatório"}), 400
    rows = list_campaign_scans(campaign)
    return jsonify({
        "snapshots": [
            {"id": r["id"], "created_at": r.get("created_at"), "finished_at": r.get("finished_at")}
            for r in rows
        ]
    })


@app.route("/api/ciclo-vida/compare", methods=["GET"])
def api_ciclo_compare():
    campaign = (request.args.get("campaign") or request.args.get("client") or "").strip()
    older_id = request.args.get("older_id", type=int)
    newer_id = request.args.get("newer_id", type=int)
    if not campaign:
        return jsonify({"error": "campaign obrigatório"}), 400

    rows = list_campaign_scans(campaign)
    if len(rows) < 2:
        return jsonify({
            "error": "São necessários pelo menos dois scans concluídos para comparar."
        }), 400

    if not older_id or not newer_id:
        newer_id = int(rows[0]["id"])
        older_id = int(rows[1]["id"])

    older_scan = db.get_scan(older_id)
    newer_scan = db.get_scan(newer_id)
    if not older_scan or not newer_scan:
        return jsonify({"error": "Scan não encontrado"}), 404
    if older_scan.get("name") != campaign or newer_scan.get("name") != campaign:
        return jsonify({"error": "Scan não pertence a este escopo"}), 400

    if (older_scan.get("created_at") or "") > (newer_scan.get("created_at") or ""):
        older_scan, newer_scan = newer_scan, older_scan
        older_id, newer_id = newer_id, older_id

    bo = build_snapshot(older_id)
    bn = build_snapshot(newer_id)
    payload = lifecycle_service.compare_snapshots_payload(
        bo, bn,
        older_meta={"id": older_id, "created_at": older_scan.get("created_at")},
        newer_meta={"id": newer_id, "created_at": newer_scan.get("created_at")},
    )
    diff = payload.get("diff") or {}
    diff["older"] = payload.get("older")
    diff["newer"] = payload.get("newer")
    diff["campaign"] = campaign
    diff["scan_type"] = "internal_ip"
    # Aliases para o frontend
    diff["hosts_flat"] = diff.get("hosts_overview", [])
    diff["new_vulns_detail"] = (diff.get("new_vulnerabilities") or {}).get("items", [])
    diff["resolved_detail"] = (diff.get("corrections") or {}).get("items", [])
    exposure = diff.get("exposure") or {}
    diff["new_ports_detail"] = exposure.get("new_ports", [])
    diff["new_services_detail"] = exposure.get("new_services", [])
    return jsonify(diff)


@app.route("/api/tools", methods=["GET"])
def api_tools():
    return jsonify(get_installed_tools())


if __name__ == "__main__":
    db.init_db()
    host = os.environ.get("FLASK_RUN_HOST", "0.0.0.0")
    port = int(os.environ.get("FLASK_RUN_PORT", "5020"))
    print(f"Análise Vuln Interna em http://{host}:{port}")
    app.run(host=host, port=port, debug=False, threaded=True)
