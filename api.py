"""Guarded API gateway with a local Ollama CLI compatibility bridge."""

import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request as UrlRequest, urlopen

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.sessions import SessionMiddleware

from auth import (
    configure_authentication,
    router as auth_router,
)
from database import (
    check_database_integrity,
    end_session,
    init_db,
)
from main import MODEL_NAME, run_observational_pipeline
from ollama_guard import guard_enabled, guard_model_name


logger = logging.getLogger(__name__)
_session_secret = (
    os.environ.get("SESSION_SECRET")
    or os.environ.get("API_AUTH_TOKEN")
    or secrets.token_urlsafe(48)
)


class CompletionRequest(BaseModel):
    """Input contract for a single guarded model interaction."""

    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(min_length=1, max_length=20_000)
    session_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    tenant_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    user_id: Optional[str] = Field(default=None, min_length=1, max_length=128)


class CompletionResponse(BaseModel):
    """Guarded interaction result and correlation identifiers."""

    interaction_id: str
    session_id: str
    result: str


class OllamaChatRequest(BaseModel):
    """Ollama-compatible chat request accepted by the local guarded bridge."""

    model: str
    messages: list[dict[str, Any]]
    stream: bool = True

    model_config = ConfigDict(extra="allow")


class OllamaGenerateRequest(BaseModel):
    """Ollama-compatible generate request for load-only and one-shot CLI use."""

    model: str
    prompt: str = ""
    stream: bool = True
    context: Optional[list[int]] = None
    system: Optional[str] = None
    images: Optional[list[str]] = None

    model_config = ConfigDict(extra="allow")


class OllamaPullRequest(BaseModel):
    """Ollama-compatible pull request restricted to the configured model."""

    model: str
    stream: bool = True

    model_config = ConfigDict(extra="forbid")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_authentication()
    init_db()
    yield


app = FastAPI(
    title="AI Threat Detection Gateway",
    version="1.0.0",
    description=(
        "Provides guarded completions and an Ollama-compatible guarded chat bridge."
    ),
    lifespan=lifespan,
)
app.add_middleware(
    SessionMiddleware,
    secret_key=_session_secret,
    session_cookie=os.environ.get("SESSION_COOKIE_NAME", "guardrail_session"),
    max_age=int(os.environ.get("SESSION_MAX_AGE_SECONDS", str(8 * 60 * 60))),
    same_site="lax",
    https_only=os.environ.get(
        "SESSION_COOKIE_SECURE",
        "true" if os.environ.get("AUTH_MODE", "local").casefold() == "oidc" else "false",
    ).casefold()
    == "true",
    domain=os.environ.get("SESSION_COOKIE_DOMAIN") or None,
)
app.include_router(auth_router)
bearer_auth = HTTPBearer(auto_error=False)
_ollama_sessions: dict[str, tuple[float, str]] = {}
_ollama_sessions_lock = Lock()
_OLLAMA_SESSION_TTL_SECONDS = 30 * 60


def require_api_token(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_auth),
) -> None:
    """Reject requests unless a configured bearer token matches."""
    expected_token = os.environ.get("API_AUTH_TOKEN")
    if not expected_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured.",
        )

    if (
        credentials is None
        or credentials.scheme.casefold() != "bearer"
        or not hmac.compare_digest(credentials.credentials, expected_token)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/health/live", tags=["health"])
def liveness() -> dict[str, str]:
    """Indicates that the API process is responsive."""
    return {"status": "alive"}


@app.get("/health/ready", tags=["health"])
def readiness() -> dict[str, str]:
    """Checks database initialization and SQLite integrity."""
    try:
        init_db()
        integrity = check_database_integrity()
    except (OSError, sqlite3.Error, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The API database is not ready.",
        ) from error
    if integrity != "ok":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The API database failed its integrity check.",
        )
    return {"status": "ready"}


@app.get("/", include_in_schema=False)
def ollama_root() -> PlainTextResponse:
    """Provide the root health response expected by Ollama CLI clients."""
    return PlainTextResponse("Ollama is running")


@app.head("/", include_in_schema=False)
def ollama_head() -> Response:
    """Support the HEAD probe used by Ollama CLI clients."""
    return Response(status_code=status.HTTP_200_OK)


@app.post(
    "/v1/guarded/completions",
    response_model=CompletionResponse,
    tags=["guarded completions"],
    dependencies=[Depends(require_api_token)],
)
def create_guarded_completion(
    request: CompletionRequest,
) -> CompletionResponse:
    """Run the prompt through pre-model, tool-execution, and output guardrails."""
    if not request.prompt.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="prompt must contain non-whitespace text.",
        )
    for field_name in ("session_id", "tenant_id", "user_id"):
        value = getattr(request, field_name)
        if value is not None and not value.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"{field_name} must contain non-whitespace text.",
            )

    interaction_id = str(uuid.uuid4())
    session_id = request.session_id or str(uuid.uuid4())
    pipeline_arguments = {
        "user_prompt": request.prompt,
        "session_id": session_id,
        "tenant_id": request.tenant_id,
        "user_id": request.user_id,
        "interaction_id": interaction_id,
    }

    result = run_observational_pipeline(**pipeline_arguments)

    return CompletionResponse(
        interaction_id=interaction_id,
        session_id=session_id,
        result=result,
    )


@app.post(
    "/v1/sessions/{session_id}/close",
    tags=["sessions"],
    dependencies=[Depends(require_api_token)],
)
def close_session(session_id: str) -> dict[str, str]:
    """Mark a caller-managed session as ended."""
    end_session(session_id)
    return {"session_id": session_id, "status": "ended"}


def _proxy_ollama_metadata(path: str, payload: Optional[dict[str, Any]] = None) -> Any:
    """Forward read-only Ollama metadata requests to the configured model service."""
    base_url = (
        os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
        .strip()
        .rstrip("/")
    )
    if not base_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OLLAMA_BASE_URL is not configured.",
        )

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    upstream_request = UrlRequest(
        f"{base_url}{path}",
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method="POST" if data is not None else "GET",
    )
    try:
        with urlopen(upstream_request, timeout=10) as upstream_response:
            return json.loads(upstream_response.read().decode("utf-8"))
    except HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise HTTPException(status_code=error.code, detail=detail) from error
    except (URLError, TimeoutError) as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                "Could not reach the configured Ollama service: "
                f"{error}"
            ),
        ) from error
    except json.JSONDecodeError as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The configured Ollama service returned invalid JSON.",
        ) from error


def _proxy_ollama_request(
    path: str,
    payload: dict[str, Any],
    stream: bool,
) -> Response:
    """Forward a constrained Ollama request and preserve its response format."""
    base_url = (
        os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
        .strip()
        .rstrip("/")
    )
    if not base_url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OLLAMA_BASE_URL is not configured.",
        )

    upstream_request = UrlRequest(
        f"{base_url}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(upstream_request, timeout=600) as upstream_response:
            response_body = upstream_response.read()
            content_type = upstream_response.headers.get(
                "Content-Type",
                "application/x-ndjson" if stream else "application/json",
            )
    except HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise HTTPException(status_code=error.code, detail=detail) from error
    except (URLError, TimeoutError) as error:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Could not reach the configured Ollama service: {error}",
        ) from error

    return Response(
        content=response_body,
        media_type=content_type.split(";", 1)[0],
    )


def _ollama_session_id(
    request: Request,
    model: str,
    has_conversation_history: bool,
) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "")
    client_address = (
        forwarded_for.split(",", 1)[0].strip()
        or (request.client.host if request.client else "unknown")
    )
    key = f"{client_address}:{model}"
    now = time.monotonic()

    with _ollama_sessions_lock:
        previous = _ollama_sessions.get(key)
        can_reuse = (
            has_conversation_history
            and previous is not None
            and now - previous[0] < _OLLAMA_SESSION_TTL_SECONDS
        )
        if can_reuse and previous is not None:
            session_id = previous[1]
        else:
            if previous is not None:
                end_session(previous[1])
            session_id = str(uuid.uuid4())
        _ollama_sessions[key] = (now, session_id)
        return session_id


def _ollama_response_text(pipeline_result: str) -> str:
    marker = "Agent response: "
    if marker in pipeline_result:
        return pipeline_result.split(marker, 1)[1]
    return pipeline_result.rsplit("\n", 1)[-1]


@app.get("/api/tags", include_in_schema=False)
def ollama_tags() -> Any:
    """Expose the configured model list for Ollama CLI compatibility."""
    payload = _proxy_ollama_metadata("/api/tags")
    if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The configured Ollama service returned an invalid model list.",
        )

    configured_model = (
        os.environ.get("OLLAMA_MODEL", MODEL_NAME).strip() or MODEL_NAME
    )
    return {
        **payload,
        "models": [
            model
            for model in payload["models"]
            if isinstance(model, dict)
            and configured_model in (model.get("name"), model.get("model"))
        ],
    }


@app.get("/api/version", include_in_schema=False)
def ollama_version() -> Any:
    """Expose the configured Ollama server version."""
    return _proxy_ollama_metadata("/api/version")


@app.get("/api/ps", include_in_schema=False)
def ollama_running_models() -> Any:
    """Expose loaded model metadata for Ollama CLI compatibility."""
    return _proxy_ollama_metadata("/api/ps")


@app.post("/api/show", include_in_schema=False)
def ollama_show_model(payload: dict[str, Any]) -> Any:
    """Expose model metadata without opening the Ollama management API."""
    return _proxy_ollama_metadata("/api/show", payload)


@app.post("/api/generate", include_in_schema=False)
def ollama_generate(
    generate_request: OllamaGenerateRequest,
    request: Request,
) -> Response:
    """Handle Ollama load requests and guard one-shot text generation."""
    configured_model = (
        os.environ.get("OLLAMA_MODEL", MODEL_NAME).strip() or MODEL_NAME
    )
    is_guard_preload = (
        not generate_request.prompt.strip()
        and guard_enabled()
        and generate_request.model == guard_model_name()
    )
    if generate_request.model != configured_model and not is_guard_preload:
        logger.warning(
            "Rejected Ollama generate request for model %r; configured model is %r",
            generate_request.model[:128],
            configured_model[:128],
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "This guarded endpoint serves only the configured model "
                f"'{configured_model}'. Refresh the model list and select it."
            ),
        )
    if generate_request.images:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Image generation is not supported by the guarded Ollama bridge.",
        )
    if generate_request.context:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=(
                "Legacy token-context generation is unsupported; use Ollama's "
                "interactive chat mode for multi-turn conversations."
            ),
        )

    if not generate_request.prompt.strip():
        if generate_request.system:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="System-only generation requests are not supported.",
            )
        load_payload = {
            "model": generate_request.model,
            "prompt": "",
            "stream": generate_request.stream,
        }
        for field_name in ("keep_alive", "runner", "think"):
            field_value = getattr(generate_request, field_name, None)
            if field_value is not None:
                load_payload[field_name] = field_value
        return _proxy_ollama_request(
            "/api/generate", load_payload, generate_request.stream
        )

    if len(generate_request.prompt) > 20_000:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="prompt must not exceed 20000 characters.",
        )
    if generate_request.system:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Custom system prompts are not supported by guarded one-shot generation.",
        )

    interaction_id = str(uuid.uuid4())
    session_id = _ollama_session_id(
        request, generate_request.model, False
    )
    pipeline_result = run_observational_pipeline(
        user_prompt=generate_request.prompt,
        session_id=session_id,
        interaction_id=interaction_id,
        enable_tools=False,
    )
    response_payload = {
        "model": generate_request.model,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "response": _ollama_response_text(pipeline_result),
        "done": True,
        "context": [],
    }
    headers = {
        "X-Guardrail-Interaction-ID": interaction_id,
        "X-Guardrail-Session-ID": session_id,
    }
    if generate_request.stream:
        return Response(
            content=json.dumps(response_payload, ensure_ascii=False) + "\n",
            media_type="application/x-ndjson",
            headers=headers,
        )
    return JSONResponse(content=response_payload, headers=headers)


@app.post("/api/pull", include_in_schema=False)
def ollama_pull(pull_request: OllamaPullRequest) -> Response:
    """Allow Ollama clients to pull only the configured generation model."""
    configured_model = (
        os.environ.get("OLLAMA_MODEL", MODEL_NAME).strip() or MODEL_NAME
    )
    if pull_request.model != configured_model:
        logger.warning(
            "Rejected Ollama pull request for model %r; configured model is %r",
            pull_request.model[:128],
            configured_model[:128],
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "This guarded endpoint serves only the configured model "
                f"'{configured_model}'."
            ),
        )

    payload = {
        "model": pull_request.model,
        "stream": pull_request.stream,
    }
    return _proxy_ollama_request("/api/pull", payload, pull_request.stream)


@app.post("/api/chat", include_in_schema=False)
def ollama_chat(
    chat_request: OllamaChatRequest,
    request: Request,
) -> Response:
    """Inspect an Ollama chat turn, run it through policy, and return Ollama JSON."""
    configured_model = (
        os.environ.get("OLLAMA_MODEL", MODEL_NAME).strip() or MODEL_NAME
    )
    if chat_request.model != configured_model:
        logger.warning(
            "Rejected Ollama chat request for model %r; configured model is %r",
            chat_request.model[:128],
            configured_model[:128],
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "This guarded endpoint serves only the configured model "
                f"'{configured_model}'. Refresh the model list and select it."
            ),
        )
    if not chat_request.messages:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="messages must contain at least one message.",
        )
    if getattr(chat_request, "tools", None):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=(
                "Ollama tool execution is unavailable until a real server-side "
                "tool connector is configured."
            ),
        )

    current_index = None
    for index in range(len(chat_request.messages) - 1, -1, -1):
        if chat_request.messages[index].get("role") == "user":
            current_index = index
            break
    if current_index is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="messages must include a user message.",
        )

    current_message = chat_request.messages[current_index]
    prompt = current_message.get("content")
    if not isinstance(prompt, str) or not prompt.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="The latest user message must contain non-empty text.",
        )
    if len(prompt) > 20_000:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="The latest user message must not exceed 20000 characters.",
        )
    for message in chat_request.messages:
        if message.get("images"):
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="Image messages are not supported by the guarded Ollama bridge.",
            )
        if not isinstance(message.get("content", ""), str):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Chat message content must be text.",
            )

    model_history = []
    for message in chat_request.messages[:current_index]:
        role = message.get("role")
        content = message.get("content", "")
        if role == "user" and content:
            model_history.append(("human", content))
        elif role == "assistant" and content:
            model_history.append(("ai", content))
        elif role == "tool" and content:
            model_history.append(("human", f"Tool result: {content}"))

    interaction_id = str(uuid.uuid4())
    has_conversation_history = any(
        message.get("role") in {"user", "assistant"}
        for message in chat_request.messages[:current_index]
    )
    session_id = _ollama_session_id(
        request,
        chat_request.model,
        has_conversation_history,
    )
    pipeline_result = run_observational_pipeline(
        user_prompt=prompt,
        session_id=session_id,
        interaction_id=interaction_id,
        model_history=model_history,
        enable_tools=False,
    )
    response_payload = {
        "model": chat_request.model,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "message": {
            "role": "assistant",
            "content": _ollama_response_text(pipeline_result),
        },
        "done": True,
    }
    headers = {
        "X-Guardrail-Interaction-ID": interaction_id,
        "X-Guardrail-Session-ID": session_id,
    }
    if chat_request.stream:
        return Response(
            content=json.dumps(response_payload, ensure_ascii=False) + "\n",
            media_type="application/x-ndjson",
            headers=headers,
        )
    return JSONResponse(content=response_payload, headers=headers)
