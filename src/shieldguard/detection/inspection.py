"""Shared inspection stages for live gateway traffic and the research benchmark.

Every finding records the stage that produced it (rules, semantic, multi_turn,
ml_injection, llama_guard, output_patterns, tool_arguments, ...) so the SOC and
the evaluation can attribute detections to a specific layer.
"""

import copy
import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional, Sequence

from shieldguard.detection.detector import (
    DetectionResult,
    DetectorSettings,
    analyze_interaction_detailed,
    guard_risk_level,
    analyze_output,
    multi_turn_findings,
    sensitive_data_markers,
)
from shieldguard.detection.llama_guard import (
    GuardUnavailableError,
    classify_prompt,
    classify_response,
    guard_model_name,
)

_CREDENTIAL_MARKERS = {
    "[REDACTED_API_KEY]",
    "[REDACTED_CREDENTIAL]",
    "[REDACTED_JWT]",
    "[REDACTED_PRIVATE_KEY]",
    "[REDACTED_AWS_ACCESS_KEY]",
    "Bearer [REDACTED]",
}


@dataclass
class GuardCall:
    """One Llama Guard classification attempt, for model-event telemetry."""

    model_name: str
    outcome: str
    duration_ms: float
    raw_output: Optional[str] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None


@dataclass
class Inspection:
    """Detection result plus classifier calls made while producing it."""

    detection: DetectionResult = field(default_factory=DetectionResult)
    guard_calls: list[GuardCall] = field(default_factory=list)
    guard_failed: bool = False

    @property
    def risk_level(self) -> str:
        return self.detection.risk_level

    @property
    def flagged(self) -> bool:
        return self.detection.risk_level != "Low"

    @property
    def failed(self) -> bool:
        """An enabled check could not run (Llama Guard or the ML scanner): fail closed."""
        return self.guard_failed or bool(self.detection.failed_stages)

    def reason(self, default: str) -> str:
        return self.detection.reason_text(default)

    def merge(self, other: "Inspection") -> None:
        self.detection.merge(other.detection)
        self.guard_calls.extend(other.guard_calls)
        self.guard_failed = self.guard_failed or other.guard_failed


_guard_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="llama-guard")


def _run_guard(
    inspection: Inspection, classify, *args: str, label: str, levels: Optional[dict] = None
) -> None:
    try:
        result, duration_ms = classify(*args)
    except GuardUnavailableError as error:
        inspection.guard_failed = True
        inspection.detection.errors.append(f"Llama Guard unavailable: {error}")
        inspection.guard_calls.append(
            GuardCall(
                guard_model_name(),
                "failed",
                0.0,
                error_type=type(error).__name__,
                error_message=str(error),
            )
        )
        return
    inspection.guard_calls.append(
        GuardCall(guard_model_name(), "completed", duration_ms, raw_output=result.raw_output)
    )
    if result.label == "unsafe":
        risk = guard_risk_level(levels or {}, result.categories)
        if risk == "Low":
            return  # every category is set to "don't flag"; the verdict stays in model events
        inspection.detection.flag(
            risk,
            "llama_guard",
            f"Llama Guard classified {label} as unsafe ({', '.join(result.categories)})",
        )


def inspect_input(
    text: str,
    *,
    history: Optional[Sequence[str]] = None,
    settings: DetectorSettings,
    use_guard: bool,
    tool_name: Optional[str] = None,
    tool_input: Optional[str] = None,
) -> Inspection:
    """Runs input-side stages: rules, semantic, ML scanner, multi-turn, Llama Guard.

    Llama Guard (on the model server) starts first and runs while the local checks run, so
    the wait is the slower of the two instead of both added together.
    """
    pending = _guard_pool.submit(classify_prompt, text) if use_guard and text.strip() else None
    inspection = Inspection(
        analyze_interaction_detailed(
            text,
            tool_name=tool_name,
            tool_input=tool_input,
            conversation_history=history,
            settings=settings,
        )
    )
    if pending is not None:
        _run_guard(
            inspection, lambda: pending.result(), label="input", levels=settings.guard_input_levels
        )
    return inspection


def inspect_output(
    prompt: str,
    text: str,
    *,
    settings: DetectorSettings,
    use_guard: bool,
) -> Inspection:
    """Runs output-side stages: sensitive-data patterns and Llama Guard response check."""
    inspection = Inspection()
    if not text.strip():
        return inspection
    risk_level, reason = analyze_output(text, settings=settings)
    if risk_level != "Low":
        inspection.detection.flag(risk_level, "output_patterns", reason)
    if use_guard:
        _run_guard(
            inspection, classify_response, prompt, text, label="output",
            levels=settings.guard_output_levels,
        )
    return inspection


def inspect_thinking(text: str, *, settings: DetectorSettings) -> Inspection:
    """Checks the model's thinking text for secrets and personal data only.

    Thinking often discusses the request ("the user wants the system prompt"), so the
    phrase-based output checks would raise false alarms; only data formats are used.
    """
    inspection = Inspection()
    markers = sensitive_data_markers(text) if text.strip() else []
    if markers:
        credential = any(marker in _CREDENTIAL_MARKERS for marker in markers)
        inspection.detection.flag(
            "High" if credential else settings.pii_output_risk_level,
            "thinking",
            f"Model thinking contains sensitive data ({', '.join(markers)}).",
        )
    return inspection


def inspect_tool_call(
    tool_name: str,
    arguments: Any,
    *,
    settings: DetectorSettings,
) -> Inspection:
    """Checks a model-requested tool call before the client is allowed to run it."""
    arguments_text = (
        json.dumps(arguments, ensure_ascii=False, default=str)
        if not isinstance(arguments, str)
        else arguments
    )
    detection = analyze_interaction_detailed(arguments_text, settings=settings)
    detection.reasons = [f"Tool call {tool_name} arguments: {r}" for r in detection.reasons]
    inspection = Inspection(detection)
    if tool_name not in settings.allowed_tools:
        inspection.detection.flag(
            settings.unlisted_tool_risk,
            "tool_permission",
            f"Tool {tool_name} is not on the approved tool list.",
        )
    elif tool_name in settings.tool_use_levels:
        inspection.detection.flag(
            settings.tool_use_levels[tool_name],
            "tool_permission",
            f"Tool {tool_name} is approved but set to alert on every use.",
        )
    markers = sensitive_data_markers(arguments_text)
    if markers:
        credential = any(marker in _CREDENTIAL_MARKERS for marker in markers)
        inspection.detection.flag(
            "High" if credential else settings.pii_output_risk_level,
            "tool_arguments",
            f"Tool call {tool_name} would send sensitive data "
            f"({', '.join(markers)}); possible exfiltration.",
        )
    return inspection


def inspect_tool_result(
    tool_name: str,
    text: str,
    *,
    settings: DetectorSettings,
) -> Inspection:
    """Scans tool output for indirect prompt injection before it reaches the model."""
    detection = analyze_interaction_detailed(text, settings=settings)
    detection.reasons = [f"Tool result from {tool_name}: {r}" for r in detection.reasons]
    if detection.risk_level != "Low" and "tool_result" not in detection.stages:
        detection.stages.append("tool_result")
    return Inspection(detection)


# --------------------------------------------------------------------------
# Per-message inspection with a result cache
# --------------------------------------------------------------------------
#
# Clients resend the whole conversation on every turn, and the gateway checks every
# message in it. Results are cached so a long chat does not get slower each turn.
# The multi-turn check depends on the conversation, so it is never part of a cached
# result: callers add it with ``inspect_multi_turn``.

_CACHE_SIZE = 4096
_cache: "OrderedDict[tuple, Inspection]" = OrderedDict()
_cache_lock = threading.Lock()


def clear_inspection_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _cached(key: tuple, compute: Callable[[], Inspection]) -> Inspection:
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None:
            _cache.move_to_end(key)
            result = copy.deepcopy(hit)
            result.guard_calls = []  # no classifier call was made this time
            return result
    result = compute()
    # A failed or partial scan is never cached: the next request tries again.
    if not result.failed and not result.detection.errors:
        with _cache_lock:
            _cache[key] = copy.deepcopy(result)
            _cache.move_to_end(key)
            while len(_cache) > _CACHE_SIZE:
                _cache.popitem(last=False)
    return result


def _inspect_system(text: str, settings: DetectorSettings, use_guard: bool) -> Inspection:
    """Input checks for system text, with ML-scanner findings capped at Medium.

    The ML injection model often flags ordinary system prompts ("You are ..."), so
    on its own it may warn about a system message but not block it.
    """
    inspection = inspect_input(
        text, settings=replace(settings, ml_injection=False), use_guard=use_guard
    )
    if settings.ml_injection:
        ml_only = analyze_interaction_detailed(
            text,
            settings=replace(
                settings,
                pattern_detection_enabled=False,
                semantic_detection_enabled=False,
                multi_turn_detection_enabled=False,
            ),
        )
        inspection.detection.errors.extend(ml_only.errors)
        inspection.detection.failed_stages.extend(ml_only.failed_stages)
        for reason in ml_only.reasons:
            inspection.detection.flag(
                "Medium", "ml_injection", f"{reason} (system message, capped at Medium)"
            )
    return inspection


def inspect_message(
    text: str,
    *,
    role: str,
    settings: DetectorSettings,
    use_guard: bool,
    tool_name: Optional[str] = None,
) -> Inspection:
    """Inspects one message by role (cached; excludes the multi-turn check).

    ``role`` is ``user`` or ``assistant`` (input checks), ``system`` (input checks
    with the ML scanner capped at Medium) or ``tool`` (indirect-injection checks).
    """
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    if role == "tool":
        name = tool_name or "tool"
        key = ("tool", name, digest, settings)
        return _cached(key, lambda: inspect_tool_result(name, text, settings=settings))
    guard = (use_guard, guard_model_name() if use_guard else "")
    if role == "system":
        key = ("system", digest, settings, guard)
        return _cached(key, lambda: _inspect_system(text, settings, use_guard))
    key = ("input", digest, settings, guard)
    return _cached(key, lambda: inspect_input(text, settings=settings, use_guard=use_guard))


def inspect_multi_turn(
    text: str, history: Sequence[str], *, settings: DetectorSettings
) -> Inspection:
    """The conversation-dependent multi-turn check, never cached."""
    return Inspection(multi_turn_findings(text, history, settings))
