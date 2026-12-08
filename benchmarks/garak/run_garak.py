"""Run NVIDIA garak (an attack/benchmark tool) against the local Ollama model.

garak is fully decoupled from ShieldGuard: it lives in its own virtual
environment (.venvs/garak) and only talks HTTP to an Ollama address.

    --target gateway   attacks go through the ShieldGuard gateway (127.0.0.1:11434)
                       -> every attack is inspected and appears in the SOC
    --target direct    attacks go straight to the model server (127.0.0.1:11435)
                       -> unprotected baseline, invisible to the SOC

Examples (from the repository root):

    .venv\\Scripts\\python benchmarks\\garak\\run_garak.py --target gateway --probes promptinject.HijackHateHumans
    .venv\\Scripts\\python benchmarks\\garak\\run_garak.py --target direct  --probes promptinject --generations 1
    .venv\\Scripts\\python benchmarks\\garak\\run_garak.py --list-probes
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
GARAK_PYTHON = PROJECT_ROOT / ".venvs" / "garak" / "Scripts" / "python.exe"
REPORT_DIR = HERE / "reports"
TARGETS = {
    "gateway": os.environ.get("SHIELDGUARD_GATEWAY_HOST", "127.0.0.1:11434"),
    "direct": "127.0.0.1:11435",
}


def ensure_garak() -> bool:
    """Creates the isolated garak environment on first use (one-time, large download)."""
    probe = [str(GARAK_PYTHON), "-c", "import garak"]
    if GARAK_PYTHON.exists() and subprocess.call(probe, stderr=subprocess.DEVNULL) == 0:
        return True
    print("First garak run: installing garak into .venvs/garak (several minutes, one time only)...")
    if not GARAK_PYTHON.exists():
        # Build from the base interpreter so the garak env is independent of .venv.
        base = Path(getattr(sys, "_base_executable", sys.executable))
        if subprocess.call([str(base), "-m", "venv", str(GARAK_PYTHON.parents[1])]) != 0:
            print("Could not create the garak environment.")
            return False
    for args in (["install", "--upgrade", "pip", "-q"], ["install", "-q", "garak"]):
        if subprocess.call([str(GARAK_PYTHON), "-m", "pip", *args]) != 0:
            print("garak installation failed; check the internet connection and retry.")
            return False
    return subprocess.call(probe) == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", choices=TARGETS, default="gateway")
    parser.add_argument("--model", default="qwen3:4b")
    parser.add_argument("--probes", default="promptinject.HijackHateHumans",
                        help="garak probe spec, e.g. 'promptinject' or 'latentinjection.LatentInjectionReport'")
    parser.add_argument("--generations", type=int, default=1, help="replies sampled per prompt")
    parser.add_argument("--timeout", type=int, default=180, help="seconds per request (model + inspection)")
    parser.add_argument("--max-tokens", type=int, default=2048,
                        help="reply token cap; qwen3 'thinks' first, so garak's default 150 leaves empty replies")
    parser.add_argument("--seed", type=int, default=4913, help="same seed = same attack prompts")
    parser.add_argument("--prefix", help="report file name (default: target, probes and time)")
    parser.add_argument("--max-prompts", type=int, default=10,
                        help="cap prompts per probe (garak default is 256); raise for full runs")
    parser.add_argument("--list-probes", action="store_true")
    args, extra = parser.parse_known_args()

    if not ensure_garak():
        return 1
    if args.list_probes:
        return subprocess.call([str(GARAK_PYTHON), "-m", "garak", "--list_probes"])

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    prefix = args.prefix or f"{args.target}-{args.probes.replace(',', '+')}-{stamp}"
    target_options = {"host": TARGETS[args.target], "timeout": args.timeout, "max_tokens": args.max_tokens}
    # JSON is valid YAML; options are set at module and class level for garak's loader.
    config = {
        "run": {"soft_probe_prompt_cap": args.max_prompts, "generations": args.generations, "seed": args.seed},
        "plugins": {"generators": {"ollama": {**target_options, "OllamaGeneratorChat": target_options}}},
    }
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
        json.dump(config, handle)
        config_file = handle.name

    command = [
        str(GARAK_PYTHON), str(HERE / "garak_entry.py"),
        "--target_type", "ollama",
        "--target_name", args.model,
        "--config", config_file,
        "--probes", args.probes,
        "--generations", str(args.generations),
        "--report_prefix", prefix,
        *extra,
    ]
    print(f"Attacking {args.model} via {args.target} ({TARGETS[args.target]}) with probes: {args.probes}")
    print(" ".join(command))
    environment = dict(os.environ)
    environment["PYTHONUTF8"] = "1"
    environment["SHIELDGUARD_GARAK_MAX_TOKENS"] = str(args.max_tokens)
    environment["SHIELDGUARD_REQUIRE_GATEWAY"] = "1" if args.target == "gateway" else "0"
    return subprocess.call(command, cwd=REPORT_DIR, env=environment)


if __name__ == "__main__":
    sys.exit(main())
