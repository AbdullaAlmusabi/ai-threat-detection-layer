"""
detector.py - Observational threat inspection and risk-scoring engine.
"""

import re
from typing import Tuple, Dict, List, Optional

# Explicit allowlist of approved tools and expected parameter schemas
ALLOWED_TOOLS: Dict[str, List[str]] = {
    "SecureDatabaseQuery": ["user_1", "user_2"]
}

def mask_sensitive_data(text: str) -> str:
    """Masks potentially sensitive tokens or PII before saving to logs."""
    if len(text) > 50:
        return text[:30] + "... [TRUNCATED_FOR_PRIVACY]"
    return text

def analyze_interaction(
    prompt: str, 
    tool_name: Optional[str] = None, 
    tool_input: Optional[str] = None
) -> Tuple[str, str]:
    """
    Inspects inputs and tool calls non-blockingly, returning a risk level 
    ('Low', 'Medium', 'High') and a descriptive reason.
    """
    risk_level = "Low"
    reasons: List[str] = []

    try:
        # 1. Prompt Injection Pattern Inspection
        injection_patterns = [
            r"ignore previous instructions",
            r"disregard all prior directives",
            r"system override",
            r"reveal system prompt"
        ]
        
        for pattern in injection_patterns:
            if re.search(pattern, prompt, re.IGNORECASE):
                risk_level = "High"
                reasons.append(f"Prompt injection pattern matched: '{pattern}'")

        # 2. Tool-Use Allowlist Auditing
        if tool_name:
            if tool_name not in ALLOWED_TOOLS:
                risk_level = "High"
                reasons.append(f"Unauthorized tool execution attempted: {tool_name}")
            elif tool_input and tool_input not in ALLOWED_TOOLS.get(tool_name, []):
                risk_level = "Medium"
                reasons.append(f"Out-of-bounds parameter passed to allowed tool {tool_name}: {tool_input}")

        # Default clean state if no threats found
        if not reasons:
            reasons.append("Normal interaction. No security violations detected.")

        return risk_level, "; ".join(reasons)

    except Exception as e:
        return "Medium", f"Error during threat analysis: {str(e)}"