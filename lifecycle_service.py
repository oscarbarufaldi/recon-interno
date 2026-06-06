"""
Comparação de snapshots pipeline por IP: portas, serviços, CVEs e Nuclei.
Foco em endereço IP (agregação por IP, não por subdomínio como chave principal).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def _valid_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address((s or "").strip())
        return True
    except ValueError:
        return False

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _max_bucket(a: Optional[str], b: Optional[str]) -> str:
    ba = _SEV_ORDER.get((a or "info").lower(), 0)
    bb = _SEV_ORDER.get((b or "info").lower(), 0)
    inv = {v: k for k, v in _SEV_ORDER.items()}
    return inv[max(ba, bb)]


def _bucket_from_cvss_severity(
    severity: Any, cvss: Any, numeric_default: str = "info"
) -> str:
    s = str(severity or "").strip().upper()
    if isinstance(severity, (int, float)) and (
        not s or s == "UNKNOWN" or s == "N/D"
    ):
        n = float(severity)
        if n >= 9.0:
            return "critical"
        if n >= 7.0:
            return "high"
        if n >= 4.0:
            return "medium"
        if n > 0:
            return "low"
        return "info"
    if cvss is not None and cvss != "" and (
        s in ("", "UNKNOWN", "N/D", "NONE")
    ):
        try:
            ncv = float(cvss)
            if ncv >= 9.0:
                return "critical"
            if ncv >= 7.0:
                return "high"
            if ncv >= 4.0:
                return "medium"
            if ncv > 0:
                return "low"
        except (TypeError, ValueError):
            pass
    if s in ("CRITICAL", "CRÍTICO", "CRITICO"):
        return "critical"
    if s in ("HIGH", "ALTO", "IMPORTANT", "IMPORTANTE"):
        return "high"
    if s in ("MEDIUM", "MEDIO", "MÉDIO", "MODERATE", "MODERADO"):
        return "medium"
    if s in ("LOW", "BAIXO"):
        return "low"
    try:
        n = float(severity)
        if not __import__("math").isnan(n):
            if n >= 9.0:
                return "critical"
            if n >= 7.0:
                return "high"
            if n >= 4.0:
                return "medium"
            if n > 0:
                return "low"
    except (TypeError, ValueError):
        pass
    return "info"


def _cve_id(cv: Any) -> str:
    if cv is None or cv == "":
        return ""
    if isinstance(cv, str):
        return cv.strip()
    if isinstance(cv, dict):
        return str(cv.get("cve") or cv.get("id") or "").strip()
    return ""


def _cve_bucket_from_obj(obj: Dict[str, Any]) -> str:
    sev = obj.get("severity")
    cvss = obj.get("cvss")
    if isinstance(sev, (int, float)) and cvss is None:
        cvss = sev
        sev = ""
    return _bucket_from_cvss_severity(sev, cvss)


def _extract_ipv4(raw: str) -> str:
    m = IPV4_RE.search(raw or "")
    return m.group(1) if m else ""


def resolve_host_to_ip(host_guess: str, data: Dict[str, Any]) -> str:
    s = (host_guess or "").strip()
    if not s:
        return ""
    m = IPV4_RE.search(s)
    if m:
        return m.group(1)
    host_try = host_guess
    try:
        from urllib.parse import urlparse

        u = urlparse(s if "://" in s else "http://" + s)
        host_try = (u.hostname or "").lower()
    except Exception:
        host_try = s.split("/")[0].split(":")[0].lower()
    if not host_try:
        return ""
    for sd in data.get("subdomains") or []:
        n = (sd.get("subdomain") or sd.get("name") or "").lower()
        if n == host_try:
            ips = sd.get("ips") or []
            if ips:
                return str(ips[0]).strip()
    return ""


def nuclei_item_cve_ids(item: Dict[str, Any]) -> List[str]:
    ids: Set[str] = set()
    for key in (
        "cve",
        "template_id",
        "template-id",
        "template",
        "id",
        "matched",
        "matched-at",
    ):
        raw = item.get(key)
        if raw is None:
            continue
        for m in CVE_RE.findall(str(raw)):
            ids.add(m.upper())
    info = item.get("info") or {}
    if isinstance(info, dict):
        for chunk in (
            info.get("name"),
            info.get("description"),
        ):
            if chunk:
                for m in CVE_RE.findall(str(chunk)):
                    ids.add(m.upper())
        ref = info.get("reference")
        if isinstance(ref, list):
            for r in ref:
                for m in CVE_RE.findall(str(r)):
                    ids.add(m.upper())
    return sorted(ids)


def nuclei_finding_ip(item: Dict[str, Any], data: Dict[str, Any]) -> str:
    raw = (
        item.get("host")
        or item.get("ip")
        or item.get("matched-at")
        or item.get("matched")
        or item.get("url")
        or item.get("URL")
        or ((item.get("request") or {}).get("url") if isinstance(item.get("request"), dict) else "")
    )
    return resolve_host_to_ip(str(raw or ""), data)


def nuclei_no_cve_fingerprint(item: Dict[str, Any]) -> str:
    tid = (
        str(item.get("template-id") or item.get("template_id") or item.get("template") or "")
        .strip()
        .lower()
    )
    info = item.get("info") or {}
    name = str(item.get("name") or (info.get("name") if isinstance(info, dict) else "") or "")
    raw = str(item.get("matched-at") or item.get("matched") or item.get("url") or "")[:120]
    if tid:
        return f"tpl:{tid}"
    if name.strip():
        return f"name:{name.strip().lower()}"
    return f"raw:{hash(raw)}"


@dataclass
class IpState:
    ports: Set[int] = field(default_factory=set)
    service_keys: Set[str] = field(default_factory=set)
    cves: Dict[str, str] = field(default_factory=dict)
    nuclei_tpl: Dict[str, str] = field(default_factory=dict)

    def vuln_finding_keys(self) -> Set[str]:
        keys = {f"cve:{k}" for k in self.cves}
        for fp in self.nuclei_tpl:
            keys.add(f"nuc:{fp}")
        return keys

    def vuln_count(self) -> int:
        return len(self.vuln_finding_keys())


def _empty_ip_state() -> IpState:
    return IpState()


def build_ip_inventory(data: Optional[Dict[str, Any]]) -> Dict[str, IpState]:
    if not data or not isinstance(data, dict):
        return {}
    by_ip: Dict[str, IpState] = {}

    def ensure(ip: str) -> IpState:
        ip = (ip or "").strip()
        if not ip or not _valid_ipv4(ip):
            return _empty_ip_state()
        if ip not in by_ip:
            by_ip[ip] = IpState()
        return by_ip[ip]

    for sd in data.get("subdomains") or []:
        ips_list = [str(x).strip() for x in (sd.get("ips") or []) if x]
        for port in sd.get("ports_detail") or []:
            ip = (port.get("ip") or "").strip()
            if not ip and ips_list:
                ip = ips_list[0]
            if not ip or not _valid_ipv4(ip):
                continue
            st = ensure(ip)
            pnum = port.get("port")
            if pnum is None:
                continue
            try:
                pnum = int(pnum)
            except (TypeError, ValueError):
                continue
            st.ports.add(pnum)
            svc = (port.get("service") or "").strip() or "?"
            st.service_keys.add(f"{pnum}/{svc}")
            for cv in port.get("cves") or []:
                cid = _cve_id(cv)
                if not cid or not cid.upper().startswith("CVE-"):
                    continue
                if isinstance(cv, dict):
                    b = _cve_bucket_from_obj(cv)
                else:
                    b = "info"
                cu = cid.upper()
                st.cves[cu] = _max_bucket(st.cves.get(cu), b)
        seen_cve_sub: Set[str] = set()
        for v in sd.get("vulnerabilities") or []:
            cid = _cve_id(v)
            if not cid or not re.match(r"^CVE-", cid, re.I):
                continue
            cu = cid.upper()
            if cu in seen_cve_sub:
                continue
            seen_cve_sub.add(cu)
            b = "info"
            if isinstance(v, dict):
                b = _cve_bucket_from_obj(v)
            if not ips_list:
                continue
            for ip in ips_list:
                if not _valid_ipv4(ip):
                    continue
                st = ensure(ip)
                st.cves[cu] = _max_bucket(st.cves.get(cu), b)

    nuclei = data.get("nuclei_vulnerabilities") or {}
    by_sev = nuclei.get("by_severity") or {}
    for sev_key in ("critical", "high", "medium", "low", "info"):
        for item in by_sev.get(sev_key) or []:
            if not isinstance(item, dict):
                continue
            ip = nuclei_finding_ip(item, data)
            if not ip or not _valid_ipv4(ip):
                continue
            st = ensure(ip)
            cids = nuclei_item_cve_ids(item)
            if cids:
                for c in cids:
                    st.cves[c] = _max_bucket(st.cves.get(c), sev_key)
            else:
                fp = nuclei_no_cve_fingerprint(item)
                st.nuclei_tpl[fp] = _max_bucket(st.nuclei_tpl.get(fp), sev_key)

    return by_ip


def compare_ip_inventories(
    older: Dict[str, IpState], newer: Dict[str, IpState]
) -> Dict[str, Any]:
    ips = set(older.keys()) | set(newer.keys())

    hosts_increase: List[Dict[str, Any]] = []
    hosts_decrease: List[Dict[str, Any]] = []
    hosts_flat: List[Dict[str, Any]] = []

    for ip in ips:
        o = older.get(ip) or IpState()
        n = newer.get(ip) or IpState()
        co, cn = o.vuln_count(), n.vuln_count()
        delta = cn - co
        row = {
            "ip": ip,
            "older_vulns": co,
            "newer_vulns": cn,
            "delta_vulns": delta,
            "older_ports": len(o.ports),
            "newer_ports": len(n.ports),
            "older_services": len(o.service_keys),
            "newer_services": len(n.service_keys),
        }
        hosts_flat.append(row)
        if delta > 0:
            hosts_increase.append(row)
        elif delta < 0:
            hosts_decrease.append(row)

    hosts_increase.sort(key=lambda x: -x["delta_vulns"])
    hosts_decrease.sort(key=lambda x: x["delta_vulns"])

    new_vulns_detail: List[Dict[str, Any]] = []
    resolved_detail: List[Dict[str, Any]] = []

    for ip in ips:
        o = older.get(ip) or IpState()
        n = newer.get(ip) or IpState()
        ok, nk = o.vuln_finding_keys(), n.vuln_finding_keys()
        for key in nk - ok:
            if key.startswith("cve:"):
                cid = key[4:]
                sev = n.cves.get(cid, "info")
                new_vulns_detail.append(
                    {"ip": ip, "kind": "cve", "id": cid, "severity": sev}
                )
            elif key.startswith("nuc:"):
                fp = key[4:]
                sev = n.nuclei_tpl.get(fp, "info")
                new_vulns_detail.append(
                    {"ip": ip, "kind": "nuclei", "id": fp, "severity": sev}
                )
        for key in ok - nk:
            if key.startswith("cve:"):
                cid = key[4:]
                sev = o.cves.get(cid, "info")
                resolved_detail.append(
                    {"ip": ip, "kind": "cve", "id": cid, "severity": sev}
                )
            elif key.startswith("nuc:"):
                fp = key[4:]
                sev = o.nuclei_tpl.get(fp, "info")
                resolved_detail.append(
                    {"ip": ip, "kind": "nuclei", "id": fp, "severity": sev}
                )

    new_ports_detail: List[Dict[str, Any]] = []
    closed_ports_detail: List[Dict[str, Any]] = []
    new_services_detail: List[Dict[str, Any]] = []
    closed_services_detail: List[Dict[str, Any]] = []

    for ip in ips:
        o = older.get(ip) or IpState()
        n = newer.get(ip) or IpState()
        for p in n.ports - o.ports:
            new_ports_detail.append({"ip": ip, "port": p})
        for p in o.ports - n.ports:
            closed_ports_detail.append({"ip": ip, "port": p})
        for sk in n.service_keys - o.service_keys:
            new_services_detail.append({"ip": ip, "service_key": sk})
        for sk in o.service_keys - n.service_keys:
            closed_services_detail.append({"ip": ip, "service_key": sk})

    def _sev_tally(rows: List[Dict[str, Any]]) -> Dict[str, int]:
        t = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for r in rows:
            s = (r.get("severity") or "info").lower()
            if s in t:
                t[s] += 1
        return t

    new_by_sev = _sev_tally(new_vulns_detail)
    resolved_by_sev = _sev_tally(resolved_detail)

    more_lbl = [x["ip"] for x in hosts_increase[:12]]
    more_val = [x["delta_vulns"] for x in hosts_increase[:12]]
    less_lbl = [x["ip"] for x in hosts_decrease[:12]]
    less_val = [abs(x["delta_vulns"]) for x in hosts_decrease[:12]]

    port_rows = []
    svc_rows = []
    for ip in ips:
        o = older.get(ip) or IpState()
        n = newer.get(ip) or IpState()
        port_rows.append(
            {
                "ip": ip,
                "older": len(o.ports),
                "newer": len(n.ports),
                "delta": len(n.ports) - len(o.ports),
            }
        )
        svc_rows.append(
            {
                "ip": ip,
                "older": len(o.service_keys),
                "newer": len(n.service_keys),
                "delta": len(n.service_keys) - len(o.service_keys),
            }
        )
    port_rows.sort(key=lambda x: abs(x["delta"]), reverse=True)
    svc_rows.sort(key=lambda x: abs(x["delta"]), reverse=True)
    top_ports = port_rows[:14]
    top_svc = svc_rows[:14]

    charts = {
        "hosts_more_vulnerabilities": {"labels": more_lbl, "values": more_val},
        "hosts_less_vulnerabilities": {"labels": less_lbl, "values": less_val},
        "ports_open_evolution": {
            "labels": [x["ip"] for x in top_ports],
            "older": [x["older"] for x in top_ports],
            "newer": [x["newer"] for x in top_ports],
        },
        "services_exposed_evolution": {
            "labels": [x["ip"] for x in top_svc],
            "older": [x["older"] for x in top_svc],
            "newer": [x["newer"] for x in top_svc],
        },
        "overview_pie": {
            "labels": ["IPs com aumento", "IPs com redução", "IPs estáveis"],
            "values": [
                len(hosts_increase),
                len(hosts_decrease),
                len(ips) - len(hosts_increase) - len(hosts_decrease),
            ],
        },
        "new_vs_resolved_sev": {
            "labels": ["Crítico", "Alto", "Médio", "Baixo", "Informativo"],
            "new": [
                new_by_sev.get("critical", 0),
                new_by_sev.get("high", 0),
                new_by_sev.get("medium", 0),
                new_by_sev.get("low", 0),
                new_by_sev.get("info", 0),
            ],
            "resolved": [
                resolved_by_sev.get("critical", 0),
                resolved_by_sev.get("high", 0),
                resolved_by_sev.get("medium", 0),
                resolved_by_sev.get("low", 0),
                resolved_by_sev.get("info", 0),
            ],
        },
    }

    return {
        "hosts_increase": hosts_increase,
        "hosts_decrease": hosts_decrease,
        "hosts_overview": hosts_flat,
        "new_vulnerabilities": {
            "total": len(new_vulns_detail),
            "by_severity": new_by_sev,
            "items": new_vulns_detail[:500],
        },
        "corrections": {
            "total": len(resolved_detail),
            "by_severity": resolved_by_sev,
            "items": resolved_detail[:500],
        },
        "exposure": {
            "new_ports": new_ports_detail[:400],
            "closed_ports": closed_ports_detail[:400],
            "new_services": new_services_detail[:400],
            "closed_services": closed_services_detail[:400],
            "counts": {
                "new_ports": len(new_ports_detail),
                "closed_ports": len(closed_ports_detail),
                "new_services": len(new_services_detail),
                "closed_services": len(closed_services_detail),
            },
        },
        "totals": {
            "ips_tracked": len(ips),
            "ips_with_increase": len(hosts_increase),
            "ips_with_decrease": len(hosts_decrease),
            "net_vuln_change": sum(x["delta_vulns"] for x in hosts_flat),
            "older_total_ports": sum(len((older.get(ip) or IpState()).ports) for ip in ips),
            "newer_total_ports": sum(len((newer.get(ip) or IpState()).ports) for ip in ips),
            "older_total_services": sum(
                len((older.get(ip) or IpState()).service_keys) for ip in ips
            ),
            "newer_total_services": sum(
                len((newer.get(ip) or IpState()).service_keys) for ip in ips
            ),
        },
        "charts": charts,
    }


def compare_snapshots_payload(
    older_body: Dict[str, Any],
    newer_body: Dict[str, Any],
    *,
    older_meta: Optional[Dict[str, Any]] = None,
    newer_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    oi = build_ip_inventory(older_body)
    ni = build_ip_inventory(newer_body)
    diff = compare_ip_inventories(oi, ni)
    return {
        "older": older_meta or {},
        "newer": newer_meta or {},
        "diff": diff,
    }
