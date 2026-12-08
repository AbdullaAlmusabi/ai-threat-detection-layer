"""Host-header allowlist shared by the gateway and the SOC.

Both services listen on loopback, but a malicious website can point its own domain
at 127.0.0.1 (DNS rebinding) and reach them through the user's browser. Such requests
still carry the attacker's domain in the Host header, so unknown hosts are refused.
"""

import os
from urllib.parse import urlparse

_LOCAL_HOSTS = ("localhost", "127.0.0.1")
_PUBLIC_URL_SETTINGS = (
    "SOC_PUBLIC_URL",
    "OIDC_PUBLIC_BASE_URL",
    "OIDC_REDIRECT_URI",
    "API_INTERNAL_URL",
)


def allowed_hosts() -> list[str]:
    """Returns loopback names, hosts of configured URLs, and SHIELDGUARD_ALLOWED_HOSTS."""
    hosts = set(_LOCAL_HOSTS)
    for name in _PUBLIC_URL_SETTINGS:
        hostname = urlparse(os.environ.get(name, "").strip()).hostname
        if hostname:
            hosts.add(hostname)
    for host in os.environ.get("SHIELDGUARD_ALLOWED_HOSTS", "").split(","):
        # A bare "*" would turn the protection off.
        if host.strip() and host.strip() != "*":
            hosts.add(host.strip().lower())
    return sorted(hosts)
