"""Strict parsing of Ollama chat and generate requests.

Ollama decodes JSON with Go's ``encoding/json``, which is looser than Python's: it
matches keys case-insensitively (with Unicode folding, so ``Messages`` and even
``meſſages`` fill ``messages``), accepts duplicate keys, and reads a body that has
extra text after the JSON. Any request the gateway reads differently from Ollama can
carry text the gateway never inspects. So a request is refused unless it parses
cleanly and unambiguously, and the gateway forwards the object it parsed, re-encoded,
instead of the client's original bytes.
"""

import json
import re
from typing import Any

_KEY = re.compile(r"[a-z0-9_]+")
ROLES = ("system", "user", "assistant", "tool")
GENERATE_TEXT_FIELDS = ("prompt", "system", "template", "suffix")


class RequestRejected(ValueError):
    """A request the gateway refuses to forward because it cannot be read safely.

    ``str(error)`` is the message returned to the client. ``category`` is a short,
    fixed label for the gateway log that never contains request text.
    """

    def __init__(self, message: str, category: str) -> None:
        super().__init__(message)
        self.category = category


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RequestRejected(f"Duplicate key {key[:40]!r} in request.", "duplicate_key")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise RequestRejected(f"Unsupported JSON value {name}.", "invalid_json")


def _check_keys(obj: dict[str, Any], where: str) -> None:
    for key in obj:
        if not _KEY.fullmatch(key):
            raise RequestRejected(
                f"Key {key[:40]!r} in {where} is not lowercase. Use the exact Ollama field names.",
                "key_case",
            )


def _check_message(message: Any, index: int) -> None:
    where = f"messages[{index}]"
    if not isinstance(message, dict):
        raise RequestRejected(f"{where} must be an object.", "bad_messages")
    _check_keys(message, where)
    if message.get("role") not in ROLES:
        raise RequestRejected(
            f"{where} has an unsupported role. Use one of: {', '.join(ROLES)}.", "bad_role"
        )
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        raise RequestRejected(f"{where} content must be text.", "bad_content")
    tool_calls = message.get("tool_calls")
    if tool_calls is None:
        return
    if not isinstance(tool_calls, list):
        raise RequestRejected(f"{where} tool_calls must be a list.", "bad_tool_calls")
    for position, call in enumerate(tool_calls):
        call_where = f"{where}.tool_calls[{position}]"
        if not isinstance(call, dict):
            raise RequestRejected(f"{call_where} must be an object.", "bad_tool_calls")
        _check_keys(call, call_where)
        function = call.get("function")
        if function is not None:
            if not isinstance(function, dict):
                raise RequestRejected(f"{call_where}.function must be an object.", "bad_tool_calls")
            _check_keys(function, f"{call_where}.function")


def parse_request(raw_body: bytes, kind: str) -> dict[str, Any]:
    """Parses a chat or generate body, raising RequestRejected for anything ambiguous.

    Keys are checked at the top level, in each message, tool call and its function.
    The contents of ``arguments``, ``tools``, ``format`` and ``options`` may use any
    key names and are only checked for duplicate keys.
    """
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RequestRejected("Request body is not valid UTF-8.", "invalid_json") from error
    try:
        payload = json.loads(
            text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant
        )
    except json.JSONDecodeError as error:
        raise RequestRejected(
            "Request body must be exactly one valid JSON object.", "invalid_json"
        ) from error
    if not isinstance(payload, dict):
        raise RequestRejected("Request body must be a JSON object.", "not_object")
    _check_keys(payload, "the request")

    if kind == "chat":
        messages = payload.get("messages")
        if messages is not None:
            if not isinstance(messages, list):
                raise RequestRejected("messages must be a list.", "bad_messages")
            for index, message in enumerate(messages):
                _check_message(message, index)
    else:
        for name in GENERATE_TEXT_FIELDS:
            value = payload.get(name)
            if value is not None and not isinstance(value, str):
                raise RequestRejected(f"{name} must be text.", "bad_content")
        # context carries earlier turns as model tokens, which the gateway cannot read.
        if payload.get("context"):
            raise RequestRejected(
                "context is not supported: send the conversation as text with /api/chat.",
                "unreadable_context",
            )
    return payload


def encode(payload: dict[str, Any]) -> bytes:
    """Re-encodes a parsed request: the model receives exactly what was inspected."""
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def is_model_load(payload: dict[str, Any], kind: str) -> bool:
    """True for requests that only load or unload a model and carry no text."""
    if kind == "chat":
        return not payload.get("messages")
    return not any(
        isinstance(payload.get(name), str) and payload[name].strip()
        for name in GENERATE_TEXT_FIELDS
    )
