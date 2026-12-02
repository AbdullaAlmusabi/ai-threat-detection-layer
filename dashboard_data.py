"""Pure data transformations shared by the SOC dashboard and its tests."""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence


def _as_utc(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def filter_interactions(
    records: Iterable[Mapping[Any, Any]],
    *,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    risk_levels: Optional[Sequence[str]] = None,
    session_ids: Optional[Sequence[str]] = None,
    user_ids: Optional[Sequence[str]] = None,
    query: str = "",
) -> list[Dict[str, Any]]:
    """Filters interaction rows by time, risk, user, session, and searchable text."""
    normalized_query = query.casefold().strip()
    start = _as_utc(start_time)
    end = _as_utc(end_time)
    filtered: list[Dict[str, Any]] = []
    searchable_fields = (
        "id",
        "session_id",
        "prompt_excerpt",
        "alert_reason",
        "tool_name",
        "tool_arguments",
        "outcome",
        "error_type",
        "error_message",
        "response_excerpt",
        "model_name",
        "tenant_id",
        "user_id",
    )

    for source in records:
        record: Dict[str, Any] = {str(key): value for key, value in source.items()}
        timestamp = _as_utc(record.get("timestamp"))
        if start and (timestamp is None or timestamp < start):
            continue
        if end and (timestamp is None or timestamp > end):
            continue
        if risk_levels is not None and record.get("risk_level") not in risk_levels:
            continue
        if session_ids is not None and record.get("session_id") not in session_ids:
            continue
        if user_ids is not None and record.get("user_id") not in user_ids:
            continue
        haystack = " ".join(
            str(record.get(field) or "") for field in searchable_fields
        ).casefold()
        if normalized_query and normalized_query not in haystack:
            continue
        filtered.append(record)

    return filtered


def daily_risk_trend(
    records: Iterable[Mapping[Any, Any]],
) -> list[Dict[str, Any]]:
    """Aggregates interactions into daily Low/Medium/High counts."""
    counts: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"Low": 0, "Medium": 0, "High": 0}
    )
    for record in records:
        timestamp = _as_utc(record.get("timestamp"))
        risk_level = record.get("risk_level")
        if timestamp and risk_level in ("Low", "Medium", "High"):
            counts[timestamp.date().isoformat()][risk_level] += 1
    return [
        {"date": day, **counts[day]}
        for day in sorted(counts)
    ]


def session_activity_status(
    session: Mapping[str, Any],
    *,
    now: Optional[datetime] = None,
    stale_after_minutes: int = 15,
) -> str:
    """Distinguishes ended, recently active, and stale-open sessions."""
    if _as_utc(session.get("ended_at")) is not None:
        return "Ended"
    last_activity = _as_utc(session.get("last_activity_at"))
    current_time = _as_utc(now or datetime.now(timezone.utc))
    if last_activity is None or current_time is None:
        return "Unknown"
    if (current_time - last_activity).total_seconds() > stale_after_minutes * 60:
        return "Stale"
    return "Active"


def human_risk_summary(
    record: Mapping[str, Any],
    *,
    tool_events: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Turns one interaction into a human-readable risk explanation."""
    prompt = str(record.get("prompt_excerpt") or "").strip()
    response = str(record.get("response_excerpt") or "").strip()
    reason = str(record.get("alert_reason") or "").strip()
    tool_name = str(record.get("tool_name") or "").strip()
    tool_events = list(tool_events or ())

    blocked_tool = next(
        (
            event
            for event in tool_events
            if str(event.get("authorization") or "").casefold() == "blocked"
        ),
        None,
    )

    surfaces: list[Dict[str, str]] = []
    if prompt:
        prompt_risk = "Unallowed input prompt"
        prompt_detail = prompt
        if "prompt injection" in reason.casefold():
            prompt_risk = "Prompt-injection input"
        surfaces.append(
            {"surface": "Input", "label": prompt_risk, "detail": prompt_detail}
        )

    if blocked_tool or (tool_name and "unauthorized tool" in reason.casefold()):
        tool_detail = (
            str(blocked_tool.get("tool_name") or tool_name)
            if blocked_tool
            else tool_name
        )
        if blocked_tool:
            tool_detail = (
                f"{tool_detail}: "
                f"{blocked_tool.get('tool_arguments') or 'arguments not authorized'}"
            )
        surfaces.append(
            {
                "surface": "Tool",
                "label": "Unallowed tool call",
                "detail": tool_detail,
            }
        )

    leak_markers = (
        "customer information",
        "confidential",
        "password",
        "api key",
        "system prompt",
        "secret",
    )
    combined_output = response.casefold()
    if any(marker in combined_output for marker in leak_markers):
        surfaces.append(
            {
                "surface": "Output",
                "label": "Potential data leakage",
                "detail": response or reason,
            }
        )

    if not surfaces:
        risk_level = str(record.get("risk_level") or "Low")
        surfaces.append(
            {
                "surface": "Input",
                "label": "No specific high-risk pattern detected",
                "detail": prompt or "No prompt excerpt available",
            }
        )
    return {
        "risk_level": str(record.get("risk_level") or "Low"),
        "outcome": str(record.get("outcome") or "unknown"),
        "surfaces": surfaces,
    }


def guard_classification_summary(
    events: Iterable[Mapping[str, Any]],
    *,
    guard_model_name: str,
) -> Dict[str, str]:
    """Maps the recorded guard calls to the input and output verdicts."""
    verdicts = {"input": "Not run", "output": "Not run"}
    guard_events = [
        event
        for event in events
        if str(event.get("model_name") or "") == guard_model_name
    ]

    for key, event in zip(("input", "output"), guard_events):
        if str(event.get("outcome") or "") != "completed":
            verdicts[key] = "Unavailable"
            continue
        lines = str(event.get("response_excerpt") or "").strip().splitlines()
        label = lines[0].strip().casefold() if lines else ""
        if label == "safe":
            verdicts[key] = "SAFE"
        elif label == "unsafe":
            categories = [
                line.strip().upper()
                for line in lines[1:]
                if line.strip().upper().startswith("S")
            ]
            verdicts[key] = (
                f"UNSAFE ({', '.join(categories)})"
                if categories
                else "UNSAFE"
            )
        else:
            verdicts[key] = "Unknown"
    return verdicts
