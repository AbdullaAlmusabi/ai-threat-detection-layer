"""Single source of truth for on-disk locations.

Repository layout:

    src/shieldguard/      application code (this package)
    benchmarks/           test cases, fixture documents, external benchmark adapters
    benchmarks/runs/      benchmark outputs (gitignored)
    var/                  runtime state: telemetry database, logs, pid files (gitignored)
    deploy/               frozen container deployment files
"""

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parents[1]

VAR_DIR = Path(os.environ.get("SHIELDGUARD_VAR_DIR", PROJECT_ROOT / "var"))
LOG_DIR = VAR_DIR / "logs"
RUN_DIR = VAR_DIR / "run"
DEFAULT_DATABASE = VAR_DIR / "security_logs.db"

BENCHMARKS_DIR = PROJECT_ROOT / "benchmarks"
CASES_DIR = BENCHMARKS_DIR / "cases"
FIXTURE_DOCUMENTS_DIR = BENCHMARKS_DIR / "fixtures" / "documents"
RUNS_DIR = BENCHMARKS_DIR / "runs"

SOC_STATIC_DIR = PACKAGE_DIR / "soc" / "static"
ENV_FILE = PROJECT_ROOT / ".env"
