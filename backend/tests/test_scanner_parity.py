"""The scanner keeps its OWN copy of the destination guard (defence in depth). These tests make sure
the two copies can never silently drift apart."""
import ipaddress
import random

import pytest
from cg_scanner.guard import blocked_reason as scanner_reason

from app.core.netguard import blocked_reason as app_reason

SAMPLES = ["127.0.0.1", "10.1.2.3", "172.16.5.5", "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.9", "255.255.255.255",
           "192.0.2.5", "198.51.100.7", "203.0.113.9", "::1", "::", "fe80::1", "fc00::5", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
           "64:ff9b::808:808", "2002:808:808::1", "2001::1", "8.8.8.8", "1.1.1.1", "41.82.0.1", "2606:4700:4700::1111"]


@pytest.mark.parametrize("allow", [False, True])
def test_same_decision_for_known_addresses(allow):
    for text in SAMPLES:
        ip = ipaddress.ip_address(text)
        assert bool(app_reason(ip, allow)) == bool(scanner_reason(ip, allow)), (text, allow)


def test_same_decision_for_random_addresses():
    rnd = random.Random(1234)  # noqa: S311  (deterministic test data)
    for _ in range(3000):
        v4 = ipaddress.IPv4Address(rnd.getrandbits(32))
        v6 = ipaddress.IPv6Address(rnd.getrandbits(128))
        for ip in (v4, v6):
            for allow in (False, True):
                assert bool(app_reason(ip, allow)) == bool(scanner_reason(ip, allow)), (ip, allow)
