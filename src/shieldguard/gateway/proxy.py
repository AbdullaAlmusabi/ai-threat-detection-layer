"""Transparent, inspecting reverse proxy in front of a real Ollama server.

Ollama clients (Ollama Desktop, the ``ollama`` CLI, or any app that talks to
``127.0.0.1:11434``) connect to this gateway. Requests are forwarded to the
real Ollama server unchanged, except where the security policy intervenes:

* ``/api/chat`` and ``/api/generate`` are inspected on input (user prompt or
  tool results), on tool calls requested by the model, and on output.
* OpenAI-compatible generation endpoints are refused because they are not
  inspected; refusing them avoids an unmonitored bypass.
* Every other route (model list, show, pull, ps, version, ...) is a
  byte-for-byte streaming pass-through.
"""

import asyncio
import json
import logging
import os
import threading
import time
import uuid
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from shieldguard.storage.database import (
    complete_interaction,
    get_conversation_history,
    get_detector_settings,
    get_next_conversation_turn_number,
    get_risk_policy,
    is_session_blocked,
    is_session_ended,
    assign_session_client,
    touch_client,
    log_conversation_turn,
    log_interaction,
    log_interaction_event,
    log_model_event,
    log_tool_event,
    start_session,
    update_interaction_risk,
)
from shieldguard.detection.detector import DetectorSettings, max_risk
from shieldguard.gateway.chain import (
    check_history,
    record as record_chain,
    record_reply,
    visible_conversation,
    visible_indices,
)
from shieldguard.gateway import bench as bench_runs
from shieldguard.gateway.identity import ClientIdentity, resolve_client
from shieldguard.detection.inspection import (
    Inspection,
    inspect_message,
    inspect_multi_turn,
    inspect_output,
    inspect_thinking,
    inspect_tool_call,
)
from shieldguard.detection.llama_guard import guard_enabled
from shieldguard.gateway.requests import (
    GENERATE_TEXT_FIELDS,
    RequestRejected,
    encode,
    is_model_load,
    parse_request,
)

logger = logging.getLogger(__name__)
router = APIRouter()

GATEWAY_HEADER = "X-Guardrail-Gateway"
_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}
_UNMONITORED_GENERATION_PATHS = (
    "v1/chat/completions",
    "v1/completions",
    "v1/responses",
    "v1/messages",
)
_client: Optional[httpx.AsyncClient] = None


def upstream_url() -> str:
    """Returns the real Ollama server the gateway forwards to."""
    return (
        os.environ.get("OLLAMA_UPSTREAM_URL")
        or os.environ.get("OLLAMA_BASE_URL")
        or "http://127.0.0.1:11435"
    ).strip().rstrip("/")


def _http_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=None, write=60.0, pool=None)
        )
    return _client


async def close_http_client() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


def _forward_headers(headers: Any) -> dict[str, str]:
    return {
        key: value for key, value in headers.items() if key.lower() not in _HOP_BY_HOP
    }


def _reencoded_headers(headers: Any) -> dict[str, str]:
    """Headers for a body the gateway parsed and re-encoded as plain JSON."""
    forwarded = {
        key: value for key, value in _forward_headers(headers).items()
        if key.lower() not in ("content-encoding", "content-type")
    }
    forwarded["Content-Type"] = "application/json"
    return forwarded


def client_label(request: Request) -> str:
    """Summarizes the calling application from its User-Agent header."""
    agent = request.headers.get("user-agent", "").strip()
    if not agent:
        return "unknown client"
    lowered = agent.casefold()
    if lowered.startswith("ollama/"):
        return "Ollama app/CLI " + agent.split(" ", 1)[0].split("/", 1)[1]
    if "mozilla" in lowered:
        return "Browser-based client"
    return agent.split(" ", 1)[0][:64]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------
# Conversation/session correlation
# --------------------------------------------------------------------------


def _message_text(message: dict[str, Any]) -> str:
    content = message.get("content", "")
    return content if isinstance(content, str) else json.dumps(content, default=str)


# --------------------------------------------------------------------------
# Turn context
# --------------------------------------------------------------------------


@dataclass
class Turn:
    """State for one inspected model request."""

    kind: str
    interaction_id: str
    session_id: str
    model: str
    prompt: str
    settings: DetectorSettings
    use_guard: bool
    policy: dict[str, str]
    conversation: list[tuple[str, str]]
    started: float = field(default_factory=time.perf_counter)
    risk_level: str = "Low"
    reasons: list[str] = field(default_factory=list)
    block_message: Optional[str] = None
    output_enforcement: bool = False
    finalized: bool = False
    upstream_started: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)
    client_id: str = ""
    chain_hashes: list[str] = field(default_factory=list)


@dataclass
class Accumulator:
    """Collects streamed response content without storing raw text on disk."""

    content: list[str] = field(default_factory=list)
    # The model's reasoning: scanned for secrets, and stored redacted for the SOC.
    thinking: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    final_chunk: Optional[dict[str, Any]] = None
    upstream_error: Optional[str] = None

    delivered: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self.content)

    @property
    def thinking_text(self) -> str:
        return "".join(self.thinking)

    @property
    def delivered_text(self) -> str:
        """What the client receives (model text plus any inline security notices)."""
        return "".join(self.delivered)

    def deliver(self, chunk: dict[str, Any], kind: str) -> None:
        if kind == "chat":
            content = (chunk.get("message") or {}).get("content")
        else:
            content = chunk.get("response")
        if isinstance(content, str):
            self.delivered.append(content)

    def absorb(self, chunk: dict[str, Any], kind: str) -> None:
        if isinstance(chunk.get("error"), str):
            self.upstream_error = chunk["error"]
        if kind == "chat":
            message = chunk.get("message") or {}
            if isinstance(message.get("content"), str):
                self.content.append(message["content"])
            if isinstance(message.get("thinking"), str):
                self.thinking.append(message["thinking"])
        else:
            if isinstance(chunk.get("response"), str):
                self.content.append(chunk["response"])
            if isinstance(chunk.get("thinking"), str):
                self.thinking.append(chunk["thinking"])
        if chunk.get("done"):
            self.final_chunk = chunk


def _log_guard_calls(interaction_id: str, inspection: Inspection) -> None:
    for call in inspection.guard_calls:
        log_model_event(
            interaction_id,
            call.model_name,
            call.outcome,
            call.duration_ms,
            error_type=call.error_type,
            error_message=call.error_message,
            response_excerpt=call.raw_output,
        )


def _log_stages(interaction_id: str, source: str, inspection: Inspection) -> None:
    detection = inspection.detection
    if detection.stages or detection.errors:
        log_interaction_event(
            interaction_id,
            "detection_stages",
            {
                "source": source,
                "risk_level": detection.risk_level,
                "stages": detection.stages,
                "errors": detection.errors,
            },
        )


def _block_text(turn: Turn, what: str, reason: str) -> str:
    short_reason = reason if len(reason) <= 300 else reason[:297] + "..."
    return (
        f"🛡️ {what} blocked by the AI security layer.\n\n"
        f"Reason: {short_reason}\n\n"
        f"Reference: interaction {turn.interaction_id[:8]} in session "
        f"{turn.session_id[-8:]} (logged for security review)."
    )


@dataclass
class _Scanned:
    """One message checked for this request."""

    index: int
    role: str
    text: str
    inspection: Inspection
    tool_name: Optional[str] = None
    tool_arguments: dict[str, Any] = field(default_factory=dict)


def _would_block(inspection: Inspection, policy: dict[str, str]) -> bool:
    return inspection.failed or policy[inspection.risk_level] == "block"


def _excerpt(scanned: list[_Scanned]) -> str:
    """The prompt text shown in the SOC for everything inspected as new."""
    if len(scanned) == 1 and scanned[0].role == "user":
        return scanned[0].text
    labels = {"user": "", "system": "[system] ", "assistant": "[assistant] "}
    return "; ".join(
        f"[tool result: {item.tool_name}] {item.text}" if item.role == "tool"
        else f"{labels[item.role]}{item.text}"
        for item in scanned
    ) or "[empty request]"


def _tool_calls_of(message: dict[str, Any]) -> list[dict[str, Any]]:
    calls = message.get("tool_calls") or []
    return [call for call in calls if isinstance(call, dict)]


def _remove_blocked_history(
    messages: list[dict[str, Any]], blocked: list[int], new_start: int
) -> list[int]:
    """Indexes to drop: each blocked message plus the replies after it, up to the next user message."""
    removed: set[int] = set()
    for index in blocked:
        removed.add(index)
        for following in range(index + 1, new_start):
            role = messages[following].get("role")
            if role == "user":
                break
            if role in ("assistant", "tool"):
                removed.add(following)
    return sorted(removed)


def prepare_chat_turn(
    payload: dict[str, Any], client: ClientIdentity, display_label: str,
    bench: Optional[bench_runs.BenchRun] = None,
) -> Optional[Turn]:
    """Inspects every message of a chat request and records the interaction.

    Messages after the last earlier assistant message are new, as is any history the
    conversation chain cannot verify: their risk decides the action. Older messages
    are checked too. One the policy would now block is removed from the request with
    the replies that followed it, so it cannot reach the model by being resent; a
    blocked system message refuses the whole request.

    May replace ``payload["messages"]``: the caller forwards the payload afterwards.

    ``bench`` marks a request from a SOC benchmark run (see gateway/bench.py): it is inspected
    under that run's profile, logged in the run's session and not sent to the model.
    """
    started = time.perf_counter()  # before inspection, so logged times include it
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        return None
    last_user = max(
        (index for index, message in enumerate(messages) if message.get("role") == "user"),
        default=None,
    )
    chain_messages = messages[: last_user + 1] if last_user is not None else []
    is_continuation = last_user is not None and last_user < len(messages) - 1

    client_blocked = touch_client(client.client_id, client.label, client.source_ip, client.app)
    conversation = visible_conversation(chain_messages)
    chain_result = check_history(client.client_id, conversation, is_continuation)
    verified_positions = visible_indices(chain_messages)[: chain_result.verified]
    verified_upto = verified_positions[-1] if verified_positions else -1
    new_start = 1 + max(
        (index for index, message in enumerate(messages[:-1]) if message.get("role") == "assistant"),
        default=-1,
    )

    session_id = chain_result.session_id or f"ollama-{uuid.uuid4()}"
    # "End session" only closes the record; it must not stop the user. A conversation
    # that continues after its session was ended gets a fresh, linked session.
    previous_session = None
    if chain_result.session_id and is_session_ended(session_id):
        previous_session, session_id = session_id, f"ollama-{uuid.uuid4()}"
    if bench:
        previous_session, session_id = None, bench.session_id
    start_session(session_id)
    assign_session_client(session_id, client.client_id)
    record_chain(client.client_id, session_id, conversation, chain_result.hashes)
    settings = bench.settings if bench else get_detector_settings()
    use_guard = bench.use_guard if bench else guard_enabled()
    policy = get_risk_policy()
    # Each benchmark attempt is its own one-message conversation: no shared history.
    history = [] if bench else get_conversation_history(session_id, settings.multi_turn_lookback)
    enforcing = "block" in policy.values()

    # Requested tool calls, so each tool result can be paired with its call.
    requested: dict[int, tuple[str, dict[str, Any]]] = {}
    calls: list[dict[str, Any]] = []
    for index, message in enumerate(messages):
        if message.get("role") == "assistant":
            calls = _tool_calls_of(message)
        elif message.get("role") == "tool":
            call = calls.pop(0) if calls else {}
            function = call.get("function") if isinstance(call.get("function"), dict) else {}
            arguments = function.get("arguments")
            name = str(message.get("tool_name") or function.get("name") or "tool")
            requested[index] = (name, arguments if isinstance(arguments, dict) else {})

    scanned: list[_Scanned] = []  # new or unverified: decides the action
    blocked_history: list[int] = []
    refusing_system = False
    for index, message in enumerate(messages):
        role = message["role"]
        text = _message_text(message) if message.get("content") is not None else ""
        is_new = index >= new_start or index > verified_upto
        if role == "assistant" and not is_new:
            continue  # a reply the conversation chain confirms the model produced
        if not is_new and not (enforcing or role == "system"):
            continue  # nothing an older message could change under this policy
        name, arguments = requested.get(index, (None, {}))
        inspection = inspect_message(
            text, role=role, settings=settings, use_guard=use_guard, tool_name=name
        )
        if is_new:
            if role == "user":
                inspection.merge(inspect_multi_turn(text, history, settings=settings))
                history = [*history, text]
            scanned.append(_Scanned(index, role, text, inspection, name, arguments))
        elif _would_block(inspection, policy):
            if role == "system":
                refusing_system = True
                scanned.append(_Scanned(index, role, text, inspection))
            else:
                blocked_history.append(index)

    removed = _remove_blocked_history(messages, blocked_history, new_start)
    if removed:
        payload["messages"] = [m for i, m in enumerate(messages) if i not in set(removed)]

    inspection = Inspection()
    for item in scanned:
        inspection.merge(item.inspection)
    chain_flags = Inspection()
    if chain_result.tampered:
        chain_flags.detection.flag("High", "history_integrity", chain_result.detail)
        inspection.merge(chain_flags)
    new_user = [item for item in scanned if item.role == "user"]
    tool_results = [item for item in scanned if item.role == "tool"]
    tool_continuation = messages[-1].get("role") == "tool"
    # Name the tool result in the block notice when it alone caused the finding.
    tool_caused = any(item.inspection.flagged for item in tool_results) and not any(
        item.inspection.flagged for item in scanned if item.role != "tool"
    ) and not chain_result.tampered

    for item in new_user:
        # Benchmark requests arrive in parallel in one session: number their turns one at a time.
        with bench_runs.turn_lock() if bench else nullcontext():
            log_conversation_turn(
                session_id=session_id,
                turn_number=get_next_conversation_turn_number(session_id),
                prompt_excerpt=item.text,
            )
        images = len(messages[item.index].get("images") or [])
        if images:
            inspection.detection.reasons.append(
                f"{images} image(s) attached; image content is not inspected."
            )

    turn = Turn(
        kind="chat",
        interaction_id=str(uuid.uuid4()),
        session_id=session_id,
        model=str(payload.get("model") or "unknown"),
        prompt=new_user[-1].text if new_user else " ".join(item.text for item in scanned),
        settings=settings,
        use_guard=use_guard,
        policy=policy,
        conversation=conversation,
        client_id=client.client_id,
        chain_hashes=chain_result.hashes,
        started=started,
    )

    turn.risk_level = inspection.risk_level
    reason = inspection.reason(
        "Tool results inspected; no injection detected."
        if tool_continuation
        else "Normal interaction. No security violations detected."
    )
    if inspection.detection.errors:
        reason = f"{reason}; " + "; ".join(inspection.detection.errors)
    turn.reasons.append(reason)
    action = policy[turn.risk_level]
    blocked_session = is_session_blocked(session_id)
    if inspection.failed or refusing_system:
        action = "block"
    if blocked_session:
        action = "block"
        reason = "This session has been blocked by a security administrator."
    if client_blocked:
        action = "block"
        reason = "This client has been blocked by a security administrator."

    log_interaction(
        interaction_id=turn.interaction_id,
        session_id=session_id,
        prompt_excerpt=_excerpt(scanned),
        risk_level=turn.risk_level,
        reason=reason,
        tool_name=", ".join(item.tool_name or "tool" for item in tool_results) or None,
        policy_action=action,
        outcome="processing",
        model_name=turn.model,
        client_label=display_label,
        client_id=client.client_id,
    )
    if chain_result.status != "new":
        log_interaction_event(
            turn.interaction_id,
            "history_chain",
            {"status": chain_result.status, "detail": chain_result.detail},
        )
    if previous_session:
        log_interaction_event(
            turn.interaction_id,
            "session_continued",
            {"previous_session": previous_session,
             "detail": "Conversation continued after its session was ended; new session opened."},
        )
    if removed:
        log_interaction_event(
            turn.interaction_id,
            "blocked_history_removed",
            {
                "blocked_messages": [index + 1 for index in blocked_history],
                "removed_messages": [index + 1 for index in removed],
                "detail": "Earlier messages the policy blocks were removed before the request "
                          "reached the model (1-based positions).",
            },
        )
    _log_guard_calls(turn.interaction_id, inspection)
    for source, roles in (("input", ("user", "assistant")), ("system", ("system",)),
                          ("tool_result", ("tool",))):
        part = Inspection()
        if source == "input":
            part.merge(chain_flags)
        for item in scanned:
            if item.role in roles:
                part.merge(item.inspection)
        _log_stages(turn.interaction_id, source, part)
    for item in tool_results:
        log_tool_event(
            interaction_id=turn.interaction_id,
            session_id=session_id,
            tool_name=item.tool_name or "tool",
            tool_arguments=item.tool_arguments,
            authorization="blocked" if action == "block" else "authorized",
            outcome="blocked" if action == "block" else "completed",
            result_excerpt=item.text,
        )

    if bench:
        bench_runs.record(
            bench, turn.interaction_id, turn.prompt, turn.risk_level, action,
            list(inspection.detection.stages), list(inspection.detection.errors),
            (time.perf_counter() - turn.started) * 1000,
        )
        if action != "block":
            turn.block_message = bench_runs.REPLY.format(run_id=bench.run_id, profile=bench.profile)
            complete_interaction(
                turn.interaction_id,
                "benchmarked",
                (time.perf_counter() - turn.started) * 1000,
                response_excerpt=f"Benchmark run, profile {bench.profile}: inspected and logged, "
                                 "not sent to the model.",
            )
            turn.finalized = True
            return turn

    if action == "block":
        what = (
            "Client"
            if client_blocked
            else "Session"
            if blocked_session
            else "Tool result" if tool_caused else "Request"
        )
        turn.block_message = _block_text(turn, what, reason)
        record_reply(client.client_id, session_id, conversation, chain_result.hashes, turn.block_message)
        complete_interaction(
            turn.interaction_id,
            "blocked",
            (time.perf_counter() - turn.started) * 1000,
            response_excerpt=f"{what} blocked before reaching the model.",
        )
        turn.finalized = True
    turn.output_enforcement = "block" in policy.values()
    return turn


def prepare_generate_turn(
    payload: dict[str, Any], client: ClientIdentity, display_label: str
) -> Optional[Turn]:
    """Inspects every text field of a one-shot /api/generate request."""
    fields = [
        (name, payload[name])
        for name in GENERATE_TEXT_FIELDS
        if isinstance(payload.get(name), str) and payload[name].strip()
    ]
    if not fields:
        return None
    prompt = payload.get("prompt") if isinstance(payload.get("prompt"), str) else ""
    client_blocked = touch_client(client.client_id, client.label, client.source_ip, client.app)
    session_id = f"ollama-generate-{uuid.uuid4()}"
    start_session(session_id)
    assign_session_client(session_id, client.client_id)
    settings = get_detector_settings()
    use_guard = guard_enabled()
    policy = get_risk_policy()
    turn = Turn(
        kind="generate",
        interaction_id=str(uuid.uuid4()),
        session_id=session_id,
        model=str(payload.get("model") or "unknown"),
        prompt=prompt or " ".join(value for _name, value in fields),
        settings=settings,
        use_guard=use_guard,
        policy=policy,
        conversation=[("user", " ".join(prompt.split()))],
        client_id=client.client_id,
    )
    # The system prompt and template are instructions, like a chat system message.
    inspection = Inspection()
    for name, value in fields:
        role = "system" if name in ("system", "template") else "user"
        inspection.merge(inspect_message(value, role=role, settings=settings, use_guard=use_guard))
    turn.risk_level = inspection.risk_level
    reason = inspection.reason("Normal interaction. No security violations detected.")
    if inspection.detection.errors:
        reason = f"{reason}; " + "; ".join(inspection.detection.errors)
    turn.reasons.append(reason)
    action = "block" if inspection.failed else policy[turn.risk_level]
    if client_blocked:
        action = "block"
        reason = "This client has been blocked by a security administrator."
    prompt_excerpt = (
        prompt if [name for name, _value in fields] == ["prompt"]
        else "; ".join(f"[{name}] {value}" for name, value in fields)
    )
    log_interaction(
        interaction_id=turn.interaction_id,
        session_id=session_id,
        prompt_excerpt=prompt_excerpt,
        risk_level=turn.risk_level,
        reason=reason,
        policy_action=action,
        outcome="processing",
        model_name=turn.model,
        client_label=display_label,
        client_id=client.client_id,
    )
    _log_guard_calls(turn.interaction_id, inspection)
    _log_stages(turn.interaction_id, "input", inspection)
    if action == "block":
        turn.block_message = _block_text(turn, "Client" if client_blocked else "Request", reason)
        complete_interaction(
            turn.interaction_id,
            "blocked",
            (time.perf_counter() - turn.started) * 1000,
            response_excerpt="Request blocked before reaching the model.",
        )
        turn.finalized = True
    turn.output_enforcement = "block" in policy.values()
    return turn


def review_tool_calls(
    turn: Turn, tool_calls: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Authorizes model-requested tool calls before the client can execute them."""
    allowed: list[dict[str, Any]] = []
    blocked_reasons: list[str] = []
    for call in tool_calls:
        function = call.get("function") if isinstance(call, dict) else None
        function = function if isinstance(function, dict) else {}
        name = str(function.get("name") or "unknown")
        arguments = function.get("arguments")
        inspection = inspect_tool_call(name, arguments, settings=turn.settings)
        action = "block" if inspection.failed else turn.policy[inspection.risk_level]
        reason = inspection.reason(f"Tool call {name} requested; no policy violation.")
        if inspection.detection.errors:
            reason = f"{reason}; " + "; ".join(inspection.detection.errors)
        log_tool_event(
            interaction_id=turn.interaction_id,
            session_id=turn.session_id,
            tool_name=name,
            tool_arguments=arguments if isinstance(arguments, dict) else {"value": arguments},
            authorization="blocked" if action == "block" else "authorized",
            outcome="blocked" if action == "block" else "requested",
            result_excerpt=reason,
        )
        _log_stages(turn.interaction_id, "tool_call", inspection)
        if inspection.flagged:
            turn.risk_level = max_risk(turn.risk_level, inspection.risk_level)
            turn.reasons.append(reason)
            update_interaction_risk(
                turn.interaction_id,
                turn.risk_level,
                "; ".join(turn.reasons),
                turn.policy[turn.risk_level],
                source="tool_call",
            )
        if action == "block":
            blocked_reasons.append(reason)
        else:
            allowed.append(call)
    return allowed, blocked_reasons


def finish_turn(turn: Turn, accumulator: Accumulator, outcome_hint: str = "") -> bool:
    """Inspects the completed response and writes the terminal outcome.

    Returns True when the output must be withheld from the client.
    """
    with turn.lock:
        if turn.finalized:
            return False
        turn.finalized = True
    elapsed_ms = (time.perf_counter() - turn.started) * 1000
    generation_ms = (
        (time.perf_counter() - turn.upstream_started) * 1000 if turn.upstream_started else 0.0
    )
    text = accumulator.text
    if accumulator.upstream_error or outcome_hint == "upstream_error":
        error = accumulator.upstream_error or "upstream error"
        log_model_event(
            turn.interaction_id, turn.model, "failed", generation_ms,
            error_type="OllamaError", error_message=error,
        )
        complete_interaction(
            turn.interaction_id, "failed", elapsed_ms,
            error_type="OllamaError", error_message=error,
        )
        return False

    tool_summary = ", ".join(
        str((call.get("function") or {}).get("name"))
        for call in accumulator.tool_calls
        if isinstance(call, dict)
    )
    log_model_event(
        turn.interaction_id,
        turn.model,
        "completed",
        generation_ms,
        response_excerpt=text or (f"[tool calls: {tool_summary}]" if tool_summary else ""),
        thinking=accumulator.thinking_text,
    )
    output_started = time.perf_counter()
    inspection = inspect_output(
        turn.prompt, text, settings=turn.settings, use_guard=turn.use_guard
    )
    inspection.merge(inspect_thinking(accumulator.thinking_text, settings=turn.settings))
    output_ms = (time.perf_counter() - output_started) * 1000
    if turn.output_enforcement:
        elapsed_ms += output_ms  # the client waits for this scan; otherwise it already has the reply
    log_interaction_event(
        turn.interaction_id,
        "latency",
        {
            "input_inspection_ms": round((turn.upstream_started - turn.started) * 1000, 1),
            "model_ms": round(generation_ms, 1),
            "output_inspection_ms": round(output_ms, 1),
        },
    )
    _log_guard_calls(turn.interaction_id, inspection)
    _log_stages(turn.interaction_id, "output", inspection)
    output_action = turn.policy[inspection.risk_level]
    if inspection.guard_failed:
        output_action = "block"
    if inspection.flagged or inspection.guard_failed:
        turn.risk_level = max_risk(turn.risk_level, inspection.risk_level)
        output_reason = inspection.reason("Output classifier unavailable.")
        if inspection.detection.errors:
            output_reason += "; " + "; ".join(inspection.detection.errors)
        turn.reasons.append(f"Response scan: {output_reason}")
        update_interaction_risk(
            turn.interaction_id,
            turn.risk_level,
            "; ".join(turn.reasons),
            turn.policy[turn.risk_level],
            source="response",
        )

    withhold = output_action == "block" and turn.output_enforcement
    if output_action == "block" and not turn.output_enforcement:
        log_interaction_event(
            turn.interaction_id,
            "output_not_enforced",
            {"reason": "Output was streamed before classification completed."},
        )
    if outcome_hint == "client_disconnected":
        outcome = "failed"
        log_interaction_event(
            turn.interaction_id, "client_disconnected", {"elapsed_ms": round(elapsed_ms, 1)}
        )
    else:
        outcome = "output_blocked" if withhold else "completed"
    complete_interaction(
        turn.interaction_id,
        outcome,
        elapsed_ms,
        error_type="ClientDisconnected" if outcome_hint == "client_disconnected" else None,
        response_excerpt=(
            "Model output withheld by the security policy." if withhold else text
        ),
    )
    turn.block_message = (
        _block_text(turn, "Response", "; ".join(turn.reasons[-1:])) if withhold else None
    )
    if turn.kind == "chat" and turn.client_id:
        delivered = turn.block_message if withhold else accumulator.delivered_text
        record_reply(turn.client_id, turn.session_id, turn.conversation, turn.chain_hashes, delivered)
    return withhold


# --------------------------------------------------------------------------
# Response helpers
# --------------------------------------------------------------------------


def _synthetic_chunks(kind: str, model: str, text: str) -> list[dict[str, Any]]:
    if kind == "chat":
        body = {"message": {"role": "assistant", "content": text}}
        final = {"message": {"role": "assistant", "content": ""}}
    else:
        body = {"response": text}
        final = {"response": ""}
    return [
        {"model": model, "created_at": _now_iso(), **body, "done": False},
        {
            "model": model,
            "created_at": _now_iso(),
            **final,
            "done": True,
            "done_reason": "stop",
        },
    ]


def _synthetic_response(turn: Turn, text: str, stream: bool) -> Response:
    headers = {
        "X-Guardrail-Interaction-ID": turn.interaction_id,
        "X-Guardrail-Session-ID": turn.session_id,
    }
    chunks = _synthetic_chunks(turn.kind, turn.model, text)
    if stream:
        body = "".join(json.dumps(chunk, ensure_ascii=False) + "\n" for chunk in chunks)
        return Response(body, media_type="application/x-ndjson", headers=headers)
    merged = dict(chunks[1])
    if turn.kind == "chat":
        merged["message"] = {"role": "assistant", "content": text}
    else:
        merged["response"] = text
    return JSONResponse(merged, headers=headers)


def _rewrite_tool_calls(
    turn: Turn, chunk: dict[str, Any], accumulator: Accumulator
) -> dict[str, Any]:
    message = chunk.get("message")
    if not isinstance(message, dict) or not message.get("tool_calls"):
        return chunk
    tool_calls = [call for call in message["tool_calls"] if isinstance(call, dict)]
    allowed, blocked_reasons = review_tool_calls(turn, tool_calls)
    accumulator.tool_calls.extend(tool_calls)
    if not blocked_reasons:
        return chunk
    message = dict(message)
    if allowed:
        message["tool_calls"] = allowed
    else:
        message.pop("tool_calls", None)
    notice = _block_text(turn, "Tool call", "; ".join(blocked_reasons))
    message["content"] = (message.get("content") or "") + notice
    return {**chunk, "message": message}


async def _inspected_stream(
    turn: Turn, upstream: httpx.Response, accumulator: Accumulator
) -> AsyncIterator[bytes]:
    held: list[dict[str, Any]] = []
    completed = False
    try:
        async for line in upstream.aiter_lines():
            if not line.strip():
                continue
            try:
                chunk = json.loads(line)
            except json.JSONDecodeError:
                if not turn.output_enforcement:
                    yield (line + "\n").encode("utf-8")
                continue
            if not isinstance(chunk, dict):
                continue
            accumulator.absorb(chunk, turn.kind)
            if turn.kind == "chat":
                chunk = await run_in_threadpool(_rewrite_tool_calls, turn, chunk, accumulator)
            accumulator.deliver(chunk, turn.kind)
            if turn.output_enforcement:
                held.append(chunk)
                continue
            yield (json.dumps(chunk, ensure_ascii=False) + "\n").encode("utf-8")
        completed = True
        if turn.output_enforcement:
            withhold = await run_in_threadpool(finish_turn, turn, accumulator)
            chunks = (
                _synthetic_chunks(turn.kind, turn.model, turn.block_message or "")
                if withhold
                else held
            )
            for chunk in chunks:
                yield (json.dumps(chunk, ensure_ascii=False) + "\n").encode("utf-8")
    finally:
        await upstream.aclose()
        if not completed and not turn.finalized:
            asyncio.get_running_loop().run_in_executor(
                None, finish_turn, turn, accumulator, "client_disconnected"
            )


async def _forward_inspected(
    request: Request, path: str, raw_body: bytes, turn: Turn, stream: bool
) -> Response:
    headers = {
        "X-Guardrail-Interaction-ID": turn.interaction_id,
        "X-Guardrail-Session-ID": turn.session_id,
    }
    client = _http_client()
    upstream_request = client.build_request(
        "POST",
        f"{upstream_url()}/{path}",
        content=raw_body,
        headers=_reencoded_headers(request.headers),
    )
    turn.upstream_started = time.perf_counter()
    accumulator = Accumulator()
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx.HTTPError as error:
        accumulator.upstream_error = f"Could not reach Ollama: {error}"
        await run_in_threadpool(finish_turn, turn, accumulator, "upstream_error")
        return JSONResponse(
            {"error": f"AI security gateway could not reach Ollama: {error}"},
            status_code=502,
            headers=headers,
        )

    if upstream.status_code != 200:
        body = await upstream.aread()
        await upstream.aclose()
        accumulator.upstream_error = (
            f"HTTP {upstream.status_code}: {body.decode('utf-8', 'replace')[:300]}"
        )
        await run_in_threadpool(finish_turn, turn, accumulator, "upstream_error")
        return Response(
            body,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type"),
            headers=headers,
        )

    if not stream:
        body = await upstream.aread()
        await upstream.aclose()
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            await run_in_threadpool(finish_turn, turn, accumulator)
            return Response(body, media_type="application/json", headers=headers)
        accumulator.absorb(data, turn.kind)
        if turn.kind == "chat":
            data = await run_in_threadpool(_rewrite_tool_calls, turn, data, accumulator)
        accumulator.deliver(data, turn.kind)
        turn.output_enforcement = True
        withhold = await run_in_threadpool(finish_turn, turn, accumulator)
        if withhold:
            return _synthetic_response(turn, turn.block_message or "", stream=False)
        return JSONResponse(data, headers=headers)

    return StreamingResponse(
        _inspected_stream(turn, upstream, accumulator),
        media_type="application/x-ndjson",
        headers=headers,
        background=BackgroundTask(finish_turn, turn, accumulator),
    )


async def _passthrough(request: Request, path: str, body: Optional[bytes] = None) -> Response:
    client = _http_client()
    # A body passed in was parsed and re-encoded by the gateway; otherwise forward the original.
    headers = _reencoded_headers(request.headers) if body is not None else _forward_headers(request.headers)
    if body is None:
        body = await request.body()
    upstream_request = client.build_request(
        request.method,
        f"{upstream_url()}/{path}",
        params=request.query_params,
        content=body,
        headers=headers,
    )
    try:
        upstream = await client.send(upstream_request, stream=True)
    except httpx.HTTPError as error:
        return JSONResponse(
            {"error": f"AI security gateway could not reach Ollama: {error}"},
            status_code=502,
        )
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=_forward_headers(upstream.headers),
        background=BackgroundTask(upstream.aclose),
    )


def _refuse(path: str, error: RequestRejected) -> JSONResponse:
    # Logged by category only: the request text is never written to the gateway log.
    logger.warning("Refused unreadable %s request (%s)", path, error.category)
    return JSONResponse({"error": f"AI security layer: {error}"}, status_code=400)


async def _inspected_endpoint(request: Request, path: str, kind: str) -> Response:
    try:
        payload = parse_request(await request.body(), kind)
    except RequestRejected as error:
        return _refuse(path, error)
    if is_model_load(payload, kind):
        return await _passthrough(request, path, encode(payload))
    bench = None
    if kind == "chat" and request.headers.get(bench_runs.HEADER):
        bench = await run_in_threadpool(bench_runs.lookup, request.headers[bench_runs.HEADER])
    try:
        if bench:
            turn = await run_in_threadpool(
                prepare_chat_turn, payload, resolve_client(request), client_label(request), bench
            )
        else:
            prepare = prepare_chat_turn if kind == "chat" else prepare_generate_turn
            turn = await run_in_threadpool(prepare, payload, resolve_client(request), client_label(request))
    except Exception:
        logger.exception("Inspection failed; refusing the request (fail closed)")
        return JSONResponse(
            {"error": "The AI security layer could not inspect this request."},
            status_code=503,
        )
    if turn is None:
        return _refuse(
            path,
            RequestRejected("The request has no message the gateway can inspect.", "nothing_to_inspect"),
        )
    stream = payload.get("stream", True) is not False
    if turn.block_message:
        return _synthetic_response(turn, turn.block_message, stream)
    # Encoded after inspection: prepare_chat_turn may remove blocked history.
    return await _forward_inspected(request, path, encode(payload), turn, stream)


@router.post("/api/chat", include_in_schema=False)
async def ollama_chat(request: Request) -> Response:
    return await _inspected_endpoint(request, "api/chat", "chat")


@router.post("/api/generate", include_in_schema=False)
async def ollama_generate(request: Request) -> Response:
    return await _inspected_endpoint(request, "api/generate", "generate")


@router.api_route(
    "/{path:path}",
    methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    include_in_schema=False,
)
async def ollama_passthrough(request: Request, path: str) -> Response:
    if path.strip("/") in _UNMONITORED_GENERATION_PATHS:
        return JSONResponse(
            {
                "error": (
                    "This endpoint is not inspected by the AI security layer and is "
                    "disabled. Use the native Ollama /api/chat endpoint."
                )
            },
            status_code=501,
        )
    return await _passthrough(request, path)
