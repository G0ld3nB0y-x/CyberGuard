"""Change detection between two scans of the same asset."""


def _port_set(res: dict | None) -> set[tuple[str, int]] | None:
    ports = (res or {}).get("ports")
    if not isinstance(ports, list):
        return None  # skipped or not run: no basis for comparison
    return {(s.get("ip", ""), p["port"]) for s in ports for p in s.get("open", [])}


def diff_results(prev: dict | None, curr: dict | None) -> dict:
    out: dict = {}
    a, b = _port_set(prev), _port_set(curr)
    if a is not None and b is not None and a != b:
        out["ports"] = {"opened": [{"ip": ip, "port": p} for ip, p in sorted(b - a)],
                        "closed": [{"ip": ip, "port": p} for ip, p in sorted(a - b)]}
    dp, dc = (prev or {}).get("dns"), (curr or {}).get("dns")
    if isinstance(dp, dict) and isinstance(dc, dict):
        dns = {}
        for rtype in ("a", "aaaa", "ns", "mx", "txt", "caa"):
            if rtype.upper() in dp.get("failed", []) or rtype.upper() in dc.get("failed", []):
                continue  # a failed lookup is not a change
            old, new = set(dp.get(rtype, [])), set(dc.get(rtype, []))
            if old != new:
                dns[rtype] = {"added": sorted(new - old), "removed": sorted(old - new)}
        if dns:
            out["dns"] = dns
    tp, tc = (prev or {}).get("tls"), (curr or {}).get("tls")
    if isinstance(tp, list) and isinstance(tc, list):
        old = {r["ip"]: r.get("cert", {}).get("sha256") for r in tp if r.get("reachable")}
        new = {r["ip"]: r.get("cert", {}).get("sha256") for r in tc if r.get("reachable")}
        changed = sorted(ip for ip in old.keys() & new.keys() if old[ip] and new[ip] and old[ip] != new[ip])
        if changed:
            out["tls"] = {"certificate_changed": changed}
    return out
