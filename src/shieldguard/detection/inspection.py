"""Shared inspection stages for live gateway traffic and the research benchmark.

Every finding records the stage that produced it (rules, semantic, multi_turn,
ml_injection, llama_guard, output_patterns, tool_arguments, ...) so the SOC and
the evaluation can attribute detections to a specific layer.
"""

import json
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from shieldguard.detection.detector import (
    DetectionResult,
    DetectorSettings,
    analyze_interaction_detailed,
    analyze_output,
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

    def reason(self, default: str) -> str:
        return self.detection.reason_text(default)

    def merge(self, other: "Inspection") -> None:
        self.detection.merge(other.detection)
        self.guard_calls.extend(other.guard_calls)
        self.guard_failed = self.guard_failed or other.guard_failed


def _run_guard(inspection: Inspection, classify, *args: str, label: str) -> None:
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
        inspection.detection.flag(
            "High",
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
    """Runs input-side stages: rules, semantic, ML scanner, multi-turn, Llama Guard."""
    inspection = Inspection(
        analyze_interaction_detailed(
            text,
            tool_name=tool_name,
            tool_input=tool_input,
            conversation_history=history,
            settings=settings,
        )
    )
    if use_guard and text.strip():
        _run_guard(inspection, classify_prompt, text, label="input")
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
        _run_guard(inspection, classify_response, prompt, text, label="output")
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
