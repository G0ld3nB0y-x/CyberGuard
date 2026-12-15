import pytest

from app.services.targets import InvalidAsset, normalize


@pytest.mark.parametrize("typ,raw,expected", [
    ("domain", "Exemple.SN.", "exemple.sn"),
    ("domain", "  EXAMPLE.com ", "example.com"),
    ("domain", "bücher.sn", "xn--bcher-kva.sn"),
    ("subdomain", "App.Exemple.sn", "app.exemple.sn"),
    ("ip", "8.8.8.8", "8.8.8.8"),
    ("ip", "2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"),
    ("web_app", "HTTPS://App.Exemple.sn:443/", "https://app.exemple.sn"),
    ("web_app", "http://exemple.sn:80/portal/", "http://exemple.sn/portal"),
    ("web_app", "https://exemple.sn:8443/api", "https://exemple.sn:8443/api"),
])
def test_normalisation(typ, raw, expected):
    assert normalize(typ, raw).value == expected


@pytest.mark.parametrize("typ,raw", [
    ("domain", "localhost"), ("domain", "intranet"), ("domain", "printer.local"), ("domain", "a.internal"),
    ("domain", "-bad.com"), ("domain", "no_underscore.com"), ("domain", "1.2.3.4"), ("domain", "a..com"),
    ("domain", "x" * 64 + ".com"), ("subdomain", "exemple.sn"),
    ("ip", "127.0.0.1"), ("ip", "10.0.0.1"), ("ip", "192.168.1.10"), ("ip", "169.254.169.254"), ("ip", "::1"),
    ("ip", "::ffff:127.0.0.1"), ("ip", "not-an-ip"), ("ip", "8.8.8.8/32"),
    ("web_app", "ftp://exemple.sn"), ("web_app", "exemple.sn"), ("web_app", "http://localhost/admin"),
    ("web_app", "http://127.0.0.1:8080"), ("web_app", "http://169.254.169.254/latest/meta-data"),
    ("web_app", "http://user:pass@exemple.sn"), ("web_app", "https://exemple.sn/?a=1"),
    ("web_app", "https://exemple.sn/#x"), ("web_app", "https://exemple.sn:99999"),
    ("nope", "exemple.sn"),
])
def test_rejected(typ, raw):
    with pytest.raises(InvalidAsset):
        normalize(typ, raw)
