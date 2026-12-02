"""Client identity: who is sending a request, so a person can be blocked, not just a chat.

Lean resolver, strongest signal first:

1. ``X-End-User-ID`` header: an ID supplied by an integrating application (for
   example a web shop passing its anonymous visitor session). See
   docs/integration-ecommerce.md.
2. Device fingerprint: source IP + client application family (version stripped, so
   an app update does not create a new client).

Ollama clients cannot carry cookies or tokens, so for Ollama Desktop and the CLI the
identity is "this device + this app".
"""

import hashlib
from dataclasses import dataclass
from typing import Optional

from fastapi import Request

END_USER_HEADER = "x-end-user-id"


@dataclass(frozen=True)
class ClientIdentity:
    client_id: str
    label: str
    source_ip: Optional[str]
    app: str
    method: str  # "end_user_header" or "device"


def app_family(user_agent: str) -> str:
    """Normalizes a User-Agent to a stable application family (no version)."""
    agent = user_agent.strip()
    lowered = agent.casefold()
    if not agent:
        return "unknown client"
    if lowered.startswith("ollama/"):
        return "Ollama app/CLI"
    if lowered.startswith("ollama-python"):
        return "ollama-python"
    if lowered.startswith("ollama-js"):
        return "ollama-js"
    if "mozilla" in lowered:
        return "Browser"
    return agent.split(" ", 1)[0].split("/", 1)[0][:48] or "unknown client"


def resolve_client(request: Request) -> ClientIdentity:
    source_ip = request.client.host if request.client else None
    app = app_family(request.headers.get("user-agent", ""))
    end_user = (request.headers.get(END_USER_HEADER) or "").strip()[:128]
    if end_user:
        digest = hashlib.sha256(f"user\x1f{end_user}".encode("utf-8")).hexdigest()[:16]
        return ClientIdentity(f"u-{digest}", f"End user {end_user}", source_ip, app, "end_user_header")
    digest = hashlib.sha256(f"device\x1f{source_ip}\x1f{app}".encode("utf-8")).hexdigest()[:16]
    return ClientIdentity(f"d-{digest}", f"{app} @ {source_ip or 'unknown'}", source_ip, app, "device")
