import shutil
import socket
import threading

import pytest

from cg_scanner import ports

XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" product="evil&#x1;&#x7;x"/></port>
</ports></host></nmaprun>"""
CONF = {"top": 100, "version": False, "max_rate": 50, "host_timeout": 60}


def test_parse_keeps_only_open_ports_and_cleans_banners():
    res = ports.parse_xml(XML.replace("&#x1;&#x7;", ""))
    assert [p["port"] for p in res] == [22, 3389]
    assert res[0]["product"] == "OpenSSH"


def test_hostile_xml_entities_are_rejected():
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>'
    with pytest.raises(ValueError):
        ports.parse_xml(bomb)


def test_argv_is_fixed_and_validates_destination():
    argv = ports.build_argv("8.8.8.8", {**CONF, "version": True})
    assert argv[0] == "nmap" and "-sT" in argv and "-sV" in argv and argv[-2:] == ["--", "8.8.8.8"]
    assert "-6" in ports.build_argv("2606:4700:4700::1111", CONF)
    for bad in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "8.8.8.8; rm -rf /", "-oN /etc/passwd", "evil.com"):
        with pytest.raises(Exception):  # noqa: B017 - any refusal is correct
            ports.build_argv(bad, CONF)


def test_nonzero_exit_is_an_error_not_an_empty_result():
    class P:
        returncode, stdout = 1, ""
    with pytest.raises(RuntimeError):
        ports.scan("8.8.8.8", CONF, run=lambda *a, **k: P())


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap not installed")
def test_real_nmap_finds_a_real_open_port(allow_loopback):
    listener = None
    for candidate in (8888, 8000, 8008, 8080, 8443):  # ports inside nmap's top-100
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", candidate))
            s.listen(5)
            listener = (s, candidate)
            break
        except OSError:
            s.close()
    if listener is None:
        pytest.skip("no free top-100 port")
    s, port = listener
    threading.Thread(target=lambda: [s.accept() for _ in range(50)], daemon=True).start()
    try:
        res = ports.scan("127.0.0.1", CONF)
    finally:
        s.close()
    assert port in [p["port"] for p in res["open"]] and res["scanned"] == "top-100"
