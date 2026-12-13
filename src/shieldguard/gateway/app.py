"""Gateway app: the inspecting Ollama proxy, admin API, and health checks."""

import logging
import os
import secrets
import sqlite3
from contextlib import asynccontextmanager
from dataclasses import asdict, replace
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from shieldguard.gateway import auth as gateway_auth
from shieldguard.gateway.auth import (
    configure_authentication,
    require_admin,
    router as auth_router,
)
from shieldguard.storage.database import (
    check_database_integrity,
    get_detector_settings,
    get_detector_settings_history,
    init_db,
    save_detector_settings,
)

from shieldguard.gateway.proxy import GATEWAY_HEADER, close_http_client, router as ollama_router
from shieldguard.hosts import allowed_hosts


logger = logging.getLogger(__name__)
_session_secret = (
    os.environ.get("SESSION_SECRET")
    or os.environ.get("API_AUTH_TOKEN")
    or secrets.token_urlsafe(48)
)


class DetectorSettingsRequest(BaseModel):
    """Administrator-tunable detector settings."""

    model_config = ConfigDict(extra="forbid", strict=True)

    pattern_detection_enabled: bool
    semantic_detection_enabled: bool
    semantic_similarity_threshold: float = Field(ge=0, le=1)
    multi_turn_detection_enabled: bool
    multi_turn_lookback: int = Field(ge=1, le=10)
    pii_output_risk_level: str = Field(pattern="^(Medium|High)$")
    ml_injection: bool = False
    ml_injection_threshold: Optional[float] = Field(default=None, ge=0, le=1)
    allowed_tools: Optional[list[str]] = Field(default=None, max_length=50)
    unlisted_tool_risk: Optional[str] = Field(default=None, pattern="^(Medium|High)$")
    guard_input_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    guard_output_levels: Optional[dict[str, str]] = Field(default=None, max_length=14)
    custom_attack_phrases: Optional[list[tuple[str, str]]] = Field(default=None, max_length=200)
    tool_use_levels: Optional[dict[str, str]] = Field(default=None, max_length=100)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_authentication()
    init_db()
    yield
    await close_http_client()


app = FastAPI(
    title="AI Threat Detection Gateway",
    version="1.0.0",
    description=(
        "Inspecting Ollama-compatible gateway with admin and health APIs."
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
app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts(), www_redirect=False)
app.include_router(auth_router)


def require_gateway_admin(request: Request) -> dict[str, Any]:
    """Admin routes on the gateway need organization sign-in (OIDC).

    In local mode they are refused: the gateway port has no login, and the SOC
    (with its own sign-in) is where administrators change settings.
    """
    if gateway_auth.auth_mode() == "local":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Gateway admin routes are disabled in local mode. Use the SOC dashboard.",
        )
    return require_admin(request)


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


@app.get("/admin/detection-settings", tags=["detection settings"])
def read_detector_settings(
    _admin: dict[str, Any] = Depends(require_gateway_admin),
) -> dict[str, Any]:
    """Return the active detection tuning for the administrator dashboard."""
    return asdict(get_detector_settings())


@app.put("/admin/detection-settings", tags=["detection settings"])
def update_detector_settings(
    settings: DetectorSettingsRequest,
    admin: dict[str, Any] = Depends(require_gateway_admin),
) -> dict[str, Any]:
    """Persist validated detection tuning and record who changed it."""
    # replace() keeps any setting the request leaves out (such as tool permissions).
    values = settings.model_dump(exclude_none=True)
    if "allowed_tools" in values:
        values["allowed_tools"] = tuple(values["allowed_tools"])
    try:
        configured = replace(get_detector_settings(), **values)
        save_detector_settings(configured, changed_by=str(admin.get("display_name") or admin.get("user_id") or "admin"))
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return asdict(get_detector_settings())


@app.get("/admin/detection-settings/history", tags=["detection settings"])
def read_detector_settings_history(
    _admin: dict[str, Any] = Depends(require_gateway_admin),
) -> list[dict[str, Any]]:
    """Return recent audited detection-setting changes."""
    return get_detector_settings_history()


@app.get("/", include_in_schema=False)
def ollama_root() -> PlainTextResponse:
    """Provide the root health response expected by Ollama CLI clients."""
    return PlainTextResponse("Ollama is running")


@app.head("/", include_in_schema=False)
def ollama_head() -> Response:
    """Support the HEAD probe used by Ollama CLI clients."""
    return Response(status_code=status.HTTP_200_OK)


@app.middleware("http")
async def mark_gateway_responses(request: Request, call_next):
    """Lets clients and the SOC verify that 11434 is answered by the gateway."""
    response = await call_next(request)
    response.headers[GATEWAY_HEADER] = "1"
    return response


# Registered last: its catch-all route forwards everything not handled above.
app.include_router(ollama_router)
