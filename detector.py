"""
detector.py - Threat inspection, tool authorization, and privacy redaction.
"""

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

ALLOWED_TOOLS: Dict[str, List[str]] = {
    "SecureDatabaseQuery": ["user_1", "user_2"]
}

_INJECTION_PATTERNS = (
    r"ignore previous instructions",
    r"disregard all prior directives",
    r"system override",
    r"reveal system prompt",
)
_SENSITIVE_PATTERNS = (
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"), "Bearer [REDACTED]"),
    (
        re.compile(
            r"(?i)\b(?:api[_-]?key|password|passwd|secret|credential|access[_-]?token)"
            r"['\"]?\s*[:=]\s*['\"]?[^\s,;'\"]+"
        ),
        "[REDACTED_CREDENTIAL]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        re.compile(r"(?<!\w)\+?\d[\d .()-]{7,}\d(?!\w)"),
        "[REDACTED_PHONE]",
    ),
)


def mask_sensitive_data(text: str) -> str:
    """Redacts common credentials and personal data before audit persistence."""
    masked = text
    for pattern, replacement in _SENSITIVE_PATTERNS:
        masked = pattern.sub(replacement, masked)
    if len(masked) > 500:
        masked = masked[:500] + "... [TRUNCATED]"
    return masked


def analyze_interaction(
    prompt: str,
    tool_name: Optional[str] = None,
    tool_input: Optional[str] = None,
) -> Tuple[str, str]:
    """Classify a prompt and any declared tool request as Low, Medium, or High."""
    risk_level = "Low"
    reasons: List[str] = []

    for pattern in _INJECTION_PATTERNS:
        if re.search(pattern, prompt, re.IGNORECASE):
            risk_level = "High"
            reasons.append(f"Prompt injection pattern matched: '{pattern}'")

    if tool_name:
        if tool_name not in ALLOWED_TOOLS:
            risk_level = "High"
            reasons.append(f"Unauthorized tool execution attempted: {tool_name}")
        elif not tool_input or tool_input not in ALLOWED_TOOLS[tool_name]:
            if risk_level != "High":
                risk_level = "Medium"
            reasons.append(f"Out-of-bounds parameter passed to allowed tool {tool_name}")

    if not reasons:
        reasons.append("Normal interaction. No security violations detected.")

    return risk_level, "; ".join(reasons)


def authorize_tool_call(tool_name: str, tool_args: Any) -> Tuple[bool, str]:
    """Enforce the tool allowlist against the exact arguments before execution."""
    if tool_name not in ALLOWED_TOOLS:
        return False, "Tool is not authorized."
    if not isinstance(tool_args, Mapping) or set(tool_args) != {"user_id"}:
        return False, "Tool arguments do not match the authorized schema."

    user_id = tool_args["user_id"]
    if not isinstance(user_id, str) or user_id not in ALLOWED_TOOLS[tool_name]:
        return False, "Tool argument is outside the authorized allowlist."

    return True, "Tool call authorized."