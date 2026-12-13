"""Removed from src/shieldguard/gateway/app.py (archived 13 Dec 2026).

The /v1/guarded/completions route ran a prompt through the old LangChain agent
(archive/pipeline/orchestrator.py); /v1/sessions/{id}/close ended one of its sessions.
Both needed the API_AUTH_TOKEN bearer token. Ollama clients use the proxy in gateway/proxy.py instead.
"""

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


bearer_auth = HTTPBearer(auto_error=False)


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

