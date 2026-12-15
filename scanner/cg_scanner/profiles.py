"""Scan profiles. Higher profiles are more thorough, NEVER less restricted: every profile goes
through the same destination guard, and the application caps the profile at the authorization scope."""
RANK = {"light": 1, "standard": 2, "advanced": 3}

PROFILES = {
    "light": {"dkim": False, "tls": "basic", "ports": None},
    "standard": {"dkim": True, "tls": "basic",
                 "ports": {"top": 100, "version": False, "max_rate": 50, "host_timeout": 120}},
    "advanced": {"dkim": True, "tls": "full",
                 "ports": {"top": 1000, "version": True, "max_rate": 100, "host_timeout": 600}},
}
MAX_TARGETS = 50
MAX_IPS_PER_TARGET = 4
