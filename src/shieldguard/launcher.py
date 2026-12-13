"""Starts, stops, and reports the monitored Ollama stack.

    python -m shieldguard.launcher start | stop | status | preload

`start` also loads the chat model and Llama Guard in the background (`preload`), so
the first message does not wait for them.

Layout while running:

    Ollama Desktop / ollama CLI  ->  127.0.0.1:11434  inspecting gateway (gateway_server.py)
                                            |
                                            v
                                     127.0.0.1:11435  real Ollama server (same install and models)
    SOC dashboard                ->  127.0.0.1:8501   Streamlit (app.py)
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from shieldguard.paths import ENV_FILE, LOG_DIR, PROJECT_ROOT, RUN_DIR
from typing import Optional
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT = PROJECT_ROOT
BACKEND_URL = "http://127.0.0.1:11435"
GATEWAY_URL = "http://127.0.0.1:11434"
SOC_URL = "http://127.0.0.1:8501"
# CREATE_NO_WINDOW gives each service a hidden console that its own child processes
# (Ollama model runners, PowerShell, taskkill) inherit. DETACHED_PROCESS gave them *no*
# console, so every child process opened a new visible window.
HIDDEN = 0x08000000 | 0x00000200  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP


def load_env() -> dict[str, str]:
    environment = dict(os.environ)
    env_file = ENV_FILE
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            environment.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    environment["OLLAMA_BASE_URL"] = BACKEND_URL
    environment["OLLAMA_UPSTREAM_URL"] = BACKEND_URL
    environment.setdefault("OLLAMA_MODEL", "qwen3:4b")
    environment.setdefault("LLAMA_GUARD_MODEL", "llama-guard3:1b")
    environment.pop("OLLAMA_HOST", None)
    return environment


def http_get(url: str, timeout: float = 3.0) -> Optional[tuple[dict, dict]]:
    try:
        with urlopen(Request(url), timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
            headers = {key.lower(): value for key, value in response.headers.items()}
        try:
            return json.loads(body), headers
        except json.JSONDecodeError:
            return {"text": body}, headers
    except (URLError, OSError):
        return None


def gateway_running() -> bool:
    result = http_get(f"{GATEWAY_URL}/health/live")
    return bool(result and result[1].get("x-guardrail-gateway") == "1")


def wait_for(check, seconds: float, label: str) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.5)
    raise SystemExit(f"{label} did not become ready within {int(seconds)} seconds. See {LOG_DIR}.")


def http_post(url: str, payload: dict, timeout: float) -> dict:
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace") or "{}")


def guard_enabled(environment: dict[str, str]) -> bool:
    return environment.get("LLAMA_GUARD_ENABLED", "true").casefold() not in {"0", "false", "no", "off"}


def spawn(name: str, command: list[str], environment: dict[str, str], record_pid: bool = True) -> int:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = open(LOG_DIR / f"{name}.log", "ab")
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=environment,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        creationflags=HIDDEN,
        close_fds=True,
    )
    if record_pid:
        (RUN_DIR / f"{name}.pid").write_text(str(process.pid), encoding="ascii")
    return process.pid


def ollama_executable() -> str:
    candidates = [
        shutil.which("ollama"),
        str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    raise SystemExit("Ollama is not installed. Install it from https://ollama.com/download.")


def desktop_models_dir() -> Optional[str]:
    """Reads the model folder chosen in Ollama Desktop settings, if any (read-only)."""
    database = Path(os.environ.get("LOCALAPPDATA", "")) / "Ollama" / "db.sqlite"
    if not database.exists():
        return None
    try:
        connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True, timeout=2)
        try:
            row = connection.execute("SELECT models FROM settings WHERE id = 1").fetchone()
        finally:
            connection.close()
    except sqlite3.Error:
        return None
    return row[0] if row and row[0] else None


def start_backend(environment: dict[str, str]) -> None:
    if http_get(f"{BACKEND_URL}/api/version"):
        print("Ollama model server already running on 11435.")
        return
    backend_env = dict(environment)
    backend_env["OLLAMA_HOST"] = "127.0.0.1:11435"
    backend_env.setdefault("OLLAMA_MAX_LOADED_MODELS", "2")
    backend_env.setdefault("OLLAMA_KEEP_ALIVE", "30m")
    models_dir = backend_env.get("OLLAMA_MODELS") or desktop_models_dir()
    if models_dir:
        backend_env["OLLAMA_MODELS"] = models_dir
    spawn("ollama-backend", [ollama_executable(), "serve"], backend_env)
    wait_for(lambda: http_get(f"{BACKEND_URL}/api/version") is not None, 60, "Ollama model server")
    print("Ollama model server started on 127.0.0.1:11435.")


def ensure_model(environment: dict[str, str], model: str) -> None:
    tags = http_get(f"{BACKEND_URL}/api/tags", timeout=10)
    names = {
        name
        for entry in ((tags or ({}, {}))[0].get("models") or [])
        for name in (entry.get("name"), entry.get("model"))
        if name
    }
    if model in names or f"{model}:latest" in names:
        return
    print(f"Downloading {model} (first run only)...")
    pull_env = dict(environment)
    pull_env["OLLAMA_HOST"] = "127.0.0.1:11435"
    subprocess.run([ollama_executable(), "pull", model], env=pull_env, check=True)


def models_to_preload(environment: dict[str, str]) -> list[str]:
    """Llama Guard first: it checks every message before the chat model sees it."""
    models = [environment["LLAMA_GUARD_MODEL"]] if guard_enabled(environment) else []
    return [*models, environment["OLLAMA_MODEL"]]


def preload_models(environment: dict[str, str]) -> None:
    """Loads the models into memory so the first chat does not wait for them.

    A generate request with no prompt only loads the model (Ollama's documented way
    to preload). Models load one after another, which spares a PC that is short on
    memory, and go straight to the model server, so nothing shows in the SOC.
    """
    for model in models_to_preload(environment):
        started = time.monotonic()
        try:
            http_post(f"{BACKEND_URL}/api/generate", {"model": model, "stream": False}, timeout=600)
        except (URLError, OSError, ValueError) as error:
            print(f"Could not preload {model}: {error}", flush=True)
            continue
        print(f"Preloaded {model} in {time.monotonic() - started:.1f} s.", flush=True)


def start_preload(environment: dict[str, str]) -> None:
    # No pid file: the process ends by itself, and Stop.bat must never kill a PID
    # that Windows has since given to another program.
    spawn("preload", [sys.executable, "-m", "shieldguard.launcher", "preload"],
          environment, record_pid=False)
    print(f"Loading {', '.join(models_to_preload(environment))} in the background "
          "(log: var\\logs\\preload.log).")


def start_gateway(environment: dict[str, str]) -> None:
    if gateway_running():
        print("Security gateway already running on 11434.")
        return
    spawn("gateway", [sys.executable, "-m", "shieldguard.gateway.server"], environment)
    wait_for(gateway_running, 90, "Security gateway")
    print("Security gateway is listening on 127.0.0.1:11434 (Ollama's default address).")


def start_soc(environment: dict[str, str]) -> None:
    if http_get(f"{SOC_URL}/_stcore/health"):
        if (RUN_DIR / "soc.pid").exists():
            print("SOC dashboard already running.")
            return
        raise SystemExit(
            "Port 8501 is used by another program (for example the old Docker SOC "
            "container). Stop it, then run Start.bat again."
        )
    spawn(
        "soc",
        [
            sys.executable, "-m", "uvicorn", "shieldguard.soc.app:app",
            "--host", "127.0.0.1", "--port", "8501", "--log-level", "warning",
        ],
        environment,
    )
    wait_for(lambda: http_get(f"{SOC_URL}/_stcore/health") is not None, 90, "SOC dashboard")
    print(f"SOC dashboard is ready at {SOC_URL}")


def stop_pid(name: str) -> None:
    pid_file = RUN_DIR / f"{name}.pid"
    if not pid_file.exists():
        return
    pid = pid_file.read_text(encoding="ascii").strip()
    subprocess.run(["taskkill", "/T", "/F", "/PID", pid], capture_output=True)
    pid_file.unlink(missing_ok=True)
    print(f"Stopped {name} (PID {pid}).")


def start() -> None:
    environment = load_env()
    start_backend(environment)
    if guard_enabled(environment):
        ensure_model(environment, environment["LLAMA_GUARD_MODEL"])
    ensure_model(environment, environment["OLLAMA_MODEL"])
    start_preload(environment)
    start_gateway(environment)
    start_soc(environment)
    print()
    print("Monitoring is active. Chat normally in Ollama Desktop (or `ollama run`);")
    print("every request, tool call, and response is inspected and shown in the SOC.")
    webbrowser.open(SOC_URL)


def stop_legacy() -> None:
    """Stops processes recorded by the previous Start.bat (.streamlit.pid/.ollama.pid)."""
    for name, expected in ((".streamlit.pid", "python"), (".ollama.pid", "ollama")):
        pid_file = ROOT / name
        if not pid_file.exists():
            continue
        pid = pid_file.read_text(encoding="ascii").strip()
        image = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True, text=True,
        ).stdout.casefold()
        if expected in image:
            subprocess.run(["taskkill", "/T", "/F", "/PID", pid], capture_output=True)
            print(f"Stopped legacy process {pid} from {name}.")
        pid_file.unlink(missing_ok=True)


def stop() -> None:
    stop_legacy()
    stop_pid("soc")
    stop_pid("gateway")
    stop_pid("ollama-backend")
    print("Ollama Desktop will reclaim 127.0.0.1:11434 automatically if it is running.")


def status() -> None:
    print(f"model server (11435): {'up' if http_get(f'{BACKEND_URL}/api/version') else 'down'}")
    print(f"gateway      (11434): {'up' if gateway_running() else 'NOT the gateway / down'}")
    print(f"SOC          (8501) : {'up' if http_get(f'{SOC_URL}/_stcore/health') else 'down'}")
    loaded = http_get(f"{BACKEND_URL}/api/ps")
    if loaded:
        names = [entry.get("name", "?") for entry in loaded[0].get("models") or []]
        print(f"models in memory    : {', '.join(names) or 'none (the first message will load them)'}")


def cli() -> None:
    commands = {
        "start": start,
        "stop": stop,
        "status": status,
        "preload": lambda: preload_models(load_env()),
    }
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit(__doc__)
    commands[sys.argv[1]]()


if __name__ == "__main__":
    cli()
