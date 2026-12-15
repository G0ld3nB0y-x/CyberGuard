"""Executes one scan job. Pure function of its input: no database, no application secrets."""
import time
from urllib.parse import urlsplit

from . import dns_checks, guard, ports, rules, tls_checks
from .profiles import MAX_IPS_PER_TARGET, MAX_TARGETS, PROFILES

MAX_FINDINGS_PER_TARGET = 200


def _split(asset_type: str, value: str) -> tuple[str, int | None, bool]:
    """(host, tls_port or None, host_is_ip)"""
    if asset_type == "ip":
        return value, 443, True
    if asset_type == "web_app":
        u = urlsplit(value)
        host = u.hostname or ""
        is_ip = guard.parse_ip(host) is not None
        if u.scheme != "https":
            return host, None, is_ip
        return host, u.port or 443, is_ip
    return value, 443, False


def _scan_target(t: dict, *, query, tls_fn, ports_fn) -> dict:
    prof = PROFILES[t["profile"]]
    host, tls_port, is_ip = _split(t["asset_type"], t["value"])
    out = {"target_id": t["target_id"], "status": "failed", "error": None, "ran": [], "results": {}, "findings": [], "notes": []}
    wanted = ["tls"] + (["ports"] if prof["ports"] else [])
    if not is_ip:
        wanted = ["dns"] + wanted
    ips: list[str] = []
    non_public: list[str] = []

    if is_ip:
        try:
            ips = [guard.assert_public(host)]
        except guard.Blocked as e:
            out["error"] = f"cible refusée ({e})"
            return out
    else:
        try:
            dns = dns_checks.collect(host, query, deep_dkim=prof["dkim"] and t["asset_type"] == "domain")
            out["results"]["dns"] = dns
            resolves = any(dns[k] for k in ("a", "aaaa", "ns", "mx", "txt"))
            if len(dns["failed"]) < 7 and resolves:  # a name with no record at all gives nothing to analyse
                out["ran"].append("dns")
            for addr in dns["a"] + dns["aaaa"]:
                try:
                    ips.append(guard.assert_public(addr))
                except guard.Blocked:
                    non_public.append(addr)
            if "dns" in out["ran"]:
                out["findings"] += rules.dns_findings(t["asset_type"], host, dns, non_public)
        except Exception as e:  # noqa: BLE001 - a stage failing must not abort the whole job
            out["notes"].append(f"dns: {type(e).__name__}")
        if not ips and not non_public:
            out["error"] = ("le nom de domaine ne se résout pas" if "dns" not in out["ran"]
                            else "aucune adresse IP (A/AAAA) associée à ce nom")
            out["status"] = "completed" if "dns" in out["ran"] else "failed"
            out["findings"] = out["findings"][:MAX_FINDINGS_PER_TARGET]
            return out
    ips = list(dict.fromkeys(ips))[:MAX_IPS_PER_TARGET]
    out["results"]["resolved_ips"] = ips

    if tls_port is not None and ips:
        sni = None if is_ip else host
        tls_res = [tls_fn(ip, tls_port, sni, full=prof["tls"] == "full") for ip in ips]
        out["results"]["tls"] = tls_res
        if any(r.get("reachable") for r in tls_res):
            out["ran"].append("tls")  # category counted only if a handshake really happened
            out["findings"] += rules.tls_findings(host, tls_res)
        else:
            out["notes"].append("tls: aucun service HTTPS joignable")

    if prof["ports"]:
        allowed = set(t.get("port_scan_ips", []))
        targets = [ip for ip in ips if ip in allowed]
        if not targets:
            out["results"]["ports"] = {"skipped": "no_verified_ip"}
            out["notes"].append("ports: aucune adresse IP vérifiée de l'organisation pour ce nom")
        else:
            scans, ok = [], True
            for ip in targets:
                try:
                    scans.append(ports_fn(ip, prof["ports"]))
                except Exception as e:  # noqa: BLE001
                    ok = False
                    out["notes"].append(f"ports {ip}: {type(e).__name__}")
            out["results"]["ports"] = scans
            if ok and scans:
                out["ran"].append("ports")
                for s in scans:
                    out["findings"] += rules.port_findings(s["ip"], s)

    out["findings"] = out["findings"][:MAX_FINDINGS_PER_TARGET]
    got = [w for w in wanted if w in out["ran"]]
    skipped_ports = "ports" in wanted and out["results"].get("ports") == {"skipped": "no_verified_ip"}
    needed = [w for w in wanted if not (w == "ports" and skipped_ports) and not (w == "tls" and tls_port is None)]
    out["status"] = "completed" if got and len(got) >= len(needed) else ("partial" if got else "failed")
    if out["status"] == "failed" and not out["error"]:
        out["error"] = "aucune vérification n'a pu aboutir"
    return out


def execute(job: dict, *, query=None, tls_fn=None, ports_fn=None, now=time.time) -> dict:
    if now() > float(job.get("not_after", 0)):
        raise RuntimeError("job expired before execution")  # never run stale (possibly revoked) authorizations
    query = query or dns_checks.make_query(job.get("nameservers") or None)
    tls_fn = tls_fn or tls_checks.analyze
    ports_fn = ports_fn or ports.scan
    targets = job.get("targets", [])[:MAX_TARGETS]
    return {"scan_id": job["scan_id"], "targets": [_scan_target(t, query=query, tls_fn=tls_fn, ports_fn=ports_fn) for t in targets]}
