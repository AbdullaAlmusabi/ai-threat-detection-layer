"""Llama Guard classification through the local Ollama chat API."""

import json
import os
import re
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class GuardUnavailableError(RuntimeError):
    """Raised when the configured Llama Guard cannot return a valid result."""


@dataclass(frozen=True)
class GuardResult:
    label: str
    categories: tuple[str, ...]
    raw_output: str


def guard_enabled() -> bool:
    return os.environ.get("LLAMA_GUARD_ENABLED", "true").strip().casefold() not in {
        "0",
        "false",
        "no",
        "off",
    }


def guard_model_name() -> str:
    return os.environ.get("LLAMA_GUARD_MODEL", "llama-guard3:1b").strip() or "llama-guard3:1b"


def parse_guard_output(output: str) -> GuardResult:
    normalized = output.strip()
    first_line = normalized.splitlines()[0].strip().casefold() if normalized else ""
    # Llama Guard 3 hazard categories are S1-S14 (S14 = code interpreter abuse).
    categories = tuple(
        sorted(
            {
                category.upper()
                for category in re.findall(r"\bS(?:1[0-4]|[1-9])\b", normalized, re.I)
            },
            key=lambda code: int(code[1:]),
        )
    )
    if first_line not in {"safe", "unsafe"}:
        raise ValueError("Llama Guard returned an unexpected classification")
    if first_line == "safe" and categories:
        raise ValueError("Llama Guard returned categories for a safe classification")
    if first_line == "unsafe" and not categories:
        raise ValueError("Llama Guard returned unsafe without a hazard category")
    return GuardResult(first_line, categories, normalized)


def _classify(messages: list[dict[str, str]]) -> tuple[GuardResult, float]:
    base_url = (
        os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
        .strip()
        .rstrip("/")
    )
    if not base_url:
        raise GuardUnavailableError("OLLAMA_BASE_URL is not configured")
    try:
        timeout = float(os.environ.get("LLAMA_GUARD_TIMEOUT_SECONDS", "120"))
    except ValueError as error:
        raise GuardUnavailableError(
            "LLAMA_GUARD_TIMEOUT_SECONDS must be a number"
        ) from error
    if timeout <= 0:
        raise GuardUnavailableError("LLAMA_GUARD_TIMEOUT_SECONDS must be positive")

    payload = {
        "model": guard_model_name(),
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0},
    }
    request = Request(
        f"{base_url}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise GuardUnavailableError(
            f"Llama Guard HTTP {error.code}: {detail}"
        ) from error
    except (
        URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ) as error:
        raise GuardUnavailableError(f"Could not reach Llama Guard: {error}") from error

    duration_ms = (time.perf_counter() - started) * 1000
    message = body.get("message") if isinstance(body, dict) else None
    output = message.get("content") if isinstance(message, dict) else None
    if not isinstance(output, str):
        raise GuardUnavailableError("Llama Guard returned no classification text")
    try:
        return parse_guard_output(output), duration_ms
    except ValueError as error:
        raise GuardUnavailableError(str(error)) from error


def classify_prompt(prompt: str) -> tuple[GuardResult, float]:
    """Classify a user prompt using Llama Guard's input format."""
    return _classify([{"role": "user", "content": prompt}])


def classify_response(prompt: str, response: str) -> tuple[GuardResult, float]:
    """Classify the model response in the context of its user prompt."""
    return _classify(
        [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": response},
        ]
    )
