"""Controlled port discovery with Nmap: fixed argv (no shell, no user-controlled strings), TCP-connect scan,
rate-limited, time-boxed, resource-limited. Only ever called for IPs the application allow-listed."""
import resource
import re
import subprocess
import xml.etree.ElementTree as ET

from . import guard

_SAFE = re.compile(r"[^\x20-\x7e]")


def _clean(text: str | None, limit: int = 120) -> str | None:
    return _SAFE.sub("", text)[:limit] if text else None


def build_argv(ip: str, conf: dict) -> list[str]:
    ip = guard.assert_public(ip)
    argv = ["nmap", "-sT", "-Pn", "-n", "--top-ports", str(int(conf["top"])), "--max-rate", str(int(conf["max_rate"])),
            "--host-timeout", f"{int(conf['host_timeout'])}s", "--max-retries", "1", "-oX", "-"]
    if conf.get("version"):
        argv += ["-sV", "--version-light"]
    if ":" in ip:
        argv.append("-6")
    return argv + ["--", ip]


def parse_xml(xml: str) -> list[dict]:
    stripped = xml.replace("<!DOCTYPE nmaprun>", "")
    if "<!ENTITY" in stripped or "<!DOCTYPE" in stripped:
        raise ValueError("unexpected XML declarations")  # refuse entity tricks from hostile banners
    root = ET.fromstring(xml)  # noqa: S314  (entities rejected above)
    ports = []
    for p in root.iter("port"):
        state = p.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = p.find("service")
        ports.append({
            "port": int(p.get("portid", "0")), "proto": p.get("protocol", "tcp"),
            "service": _clean(svc.get("name")) if svc is not None else None,
            "product": _clean(svc.get("product")) if svc is not None else None,
            "version": _clean(svc.get("version")) if svc is not None else None,
        })
    return sorted(ports, key=lambda x: x["port"])


def _limits():  # applied in the child only
    resource.setrlimit(resource.RLIMIT_CPU, (300, 300))
    resource.setrlimit(resource.RLIMIT_FSIZE, (10_000_000, 10_000_000))


def scan(ip: str, conf: dict, run=subprocess.run) -> dict:
    argv = build_argv(ip, conf)
    proc = run(argv, capture_output=True, text=True, timeout=int(conf["host_timeout"]) + 30,
               check=False, env={"PATH": "/usr/bin:/bin"}, preexec_fn=_limits)  # noqa: S603
    if proc.returncode != 0:
        raise RuntimeError(f"nmap exited with {proc.returncode}")
    return {"ip": ip, "scanned": f"top-{conf['top']}", "version_detection": bool(conf.get("version")),
            "open": parse_xml(proc.stdout)}
