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
    query: str = "",
) -> list[Dict[str, Any]]:
    """Filters interaction rows by time, risk, session, and searchable text."""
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
    if session.get("ended_at"):
        return "Ended"
    last_activity = _as_utc(session.get("last_activity_at"))
    current_time = _as_utc(now or datetime.now(timezone.utc))
    if last_activity is None or current_time is None:
        return "Unknown"
    if (current_time - last_activity).total_seconds() > stale_after_minutes * 60:
        return "Stale"
    return "Active"
