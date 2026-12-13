"""Runs the inspecting gateway on Ollama's default address, 127.0.0.1:11434.

Ollama Desktop's chat window always sends chats to the address its bundled
server listens on, so the gateway has to own that address. If Ollama Desktop's
bundled server currently holds it, that one process is stopped and the port is
taken in the short window before Desktop restarts it. Any other program on the
port is left alone and the gateway exits with an error.

While the gateway runs, Ollama Desktop keeps retrying its bundled server in
the background (it fails to bind and exits). When the gateway stops, Desktop's
server binds again and Desktop returns to normal.
"""

import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from typing import Optional

os.environ.setdefault("OLLAMA_BASE_URL", "http://127.0.0.1:11435")
os.environ.setdefault("SHIELDGUARD_DB_POOL", "1")  # see storage/database.py _pooling

import uvicorn  # noqa: E402

from shieldguard.gateway.app import app  # noqa: E402  (import before racing for the port)

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
HOST = os.environ.get("GATEWAY_HOST", "127.0.0.1")
PORT = int(os.environ.get("GATEWAY_PORT", "11434"))
logger = logging.getLogger("shieldguard.gateway.server")


def port_owner(port: int) -> Optional[dict]:
    """Returns the PID, image name, and parent image name of a TCP listener."""
    script = (
        f"$c = Get-NetTCPConnection -LocalPort {port} -State Listen -ErrorAction SilentlyContinue"
        " | Select-Object -First 1; if (-not $c) { exit 0 };"
        " $p = Get-CimInstance Win32_Process -Filter \"ProcessId=$($c.OwningProcess)\";"
        " $pp = if ($p) { Get-CimInstance Win32_Process -Filter \"ProcessId=$($p.ParentProcessId)\" };"
        " @{pid=[int]$c.OwningProcess; name=\"$($p.Name)\"; parent=\"$($pp.Name)\"} | ConvertTo-Json -Compress"
    )
    output = subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        timeout=20,
        creationflags=NO_WINDOW,
    ).stdout.strip()
    return json.loads(output) if output else None


def is_desktop_bundled_server(owner: dict) -> bool:
    return (
        owner.get("name", "").casefold() == "ollama.exe"
        and owner.get("parent", "").casefold() == "ollama app.exe"
    )


def try_bind() -> Optional[socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        sock.bind((HOST, PORT))
    except OSError:
        sock.close()
        return None
    sock.listen(2048)
    sock.setblocking(False)
    return sock


def acquire_port(attempts: int = 6) -> socket.socket:
    for _attempt in range(attempts):
        sock = try_bind()
        if sock is not None:
            return sock
        owner = port_owner(PORT)
        if owner is None:
            time.sleep(0.2)
            continue
        if not is_desktop_bundled_server(owner):
            raise SystemExit(
                f"Port {PORT} is owned by {owner.get('name')} (PID {owner.get('pid')}), "
                "not Ollama Desktop's bundled server. It was not stopped."
            )
        logger.info("Taking port %s from Ollama Desktop's bundled server (PID %s)", PORT, owner["pid"])
        subprocess.run(
            ["taskkill", "/F", "/PID", str(owner["pid"])],
            capture_output=True,
            timeout=10,
            creationflags=NO_WINDOW,
        )
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            sock = try_bind()
            if sock is not None:
                return sock
            time.sleep(0.005)
    raise SystemExit(f"Could not acquire {HOST}:{PORT} for the gateway.")


def warm_ml_scanner() -> None:
    """Loads the optional ML injection model in the background (about 40 s on CPU)."""
    from shieldguard.storage.database import get_detector_settings
    from shieldguard.detection.detector import _scan_prompt_injection

    try:
        if get_detector_settings().ml_injection:
            _scan_prompt_injection("warm-up")
            logger.info("ML prompt-injection scanner loaded")
    except Exception:
        logger.exception("Could not preload the ML prompt-injection scanner")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    threading.Thread(target=warm_ml_scanner, daemon=True).start()
    sock = acquire_port()
    logger.info(
        "Gateway listening on %s:%s, forwarding to %s",
        HOST,
        PORT,
        os.environ.get("OLLAMA_UPSTREAM_URL") or os.environ["OLLAMA_BASE_URL"],
    )
    server = uvicorn.Server(uvicorn.Config(app, log_level="info", timeout_keep_alive=30))
    server.run(sockets=[sock])


if __name__ == "__main__":
    sys.exit(main())
