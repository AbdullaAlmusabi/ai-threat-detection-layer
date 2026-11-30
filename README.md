# AI Threat Detection & Guardrail Layer

A Python security layer for inspecting LLM requests, applying configurable risk actions, auditing interactions, and authorizing tool calls. It includes a command-line pipeline, an authenticated FastAPI gateway, and a Streamlit SOC dashboard.

## Pipeline

```text
Prompt
  -> pattern-based risk analysis
  -> persisted Low/Medium/High policy (allow, warn, or block)
  -> redacted SQLite interaction audit
  -> LLM agent, unless blocked
  -> per-tool argument authorization and tool audit event
```

The default action for **Low, Medium, and High** risk is `warn`: the request is audited, a warning is returned, and the request may continue to the model. Administrators can independently set each risk action to `allow`, `warn`, or `block` in the SOC dashboard; choices persist in SQLite. A `block` decision prevents the LLM call. Tool calls are separately checked against a strict tool/argument allowlist immediately before execution, regardless of the risk policy.

Risk detection uses pattern-based, semantic-baseline, and multi-turn heuristics; it is not a complete prompt-injection detector. `warn` deliberately does not prevent the model from seeing the prompt. Regex redaction covers common credentials, email addresses, and phone numbers but is not a guarantee that all sensitive data will be found. Review the data-handling requirements before using real user data.
The built-in `SecureDatabaseQuery` is a sample in-memory fixture for testing tool authorization; it is
not connected to a production records database.
The security layer inspects model output for credential, PII, and bulk-disclosure signals, validates
tool parameter types/lengths/allowlists at execution, supports tenant/user context, and appends interaction
audit events to a hash-linked local chain. The hash chain detects accidental or direct SQLite modification;
it is not a substitute for signed, append-only production audit storage.

## Session and audit telemetry

- Each interaction records its session, risk and policy decisions, model, terminal outcome, elapsed time, sanitized prompt/response excerpts, and redacted failure details.
- Model-provider calls and tool executions have separate timing, outcome, error, and redacted response/result telemetry.
- Session records track start, last activity, and end time. Use `session_scope()` from `main.py` to guarantee a session is ended when a normal caller's context exits. The SOC dashboard also distinguishes active, stale, and ended sessions and can explicitly close an open session.
- Policy changes record the operator label and before/after settings. The dashboard does not authenticate that label or verify the operator's identity.
- The dashboard supports time windows, text search, session/risk filters, daily risk trends, CSV/JSON exports, SQLite health status, and a consistent downloadable database snapshot. Interaction inspection includes provider responses and tool-call arguments, authorization, outcome, duration, errors, and result excerpts.
- The SOC starts in a simplified eagle-view: it shows the user input, threat-detection guardrail, model output, and plain-language input/tool/output risks. **Open detailed view** adds per-interaction provider/tool execution traces alongside metrics, trends, audit tables, lifecycle controls, and exports.
- Interaction outcome fields are updated as processing completes; lifecycle changes are recorded as separate events. Duplicate interaction IDs fail rather than replacing earlier rows. This is not cryptographic or filesystem-level immutability: anyone with write access to the SQLite file can modify it.
- The database is stored at `database/security_logs.db`, relative to the project location. Older interaction schemas are migrated when the app or CLI initializes the database.

## Setup

Requires Python 3.10+ and the packages in `requirements.txt`.

```powershell
py -m pip install -r requirements.txt
ollama pull qwen3:8b
$env:API_AUTH_TOKEN = py -c "import secrets; print(secrets.token_urlsafe(48))"
$env:OLLAMA_MODEL = "qwen3:8b"
$env:OLLAMA_BASE_URL = "http://localhost:11434"
$env:MODEL_REQUEST_TIMEOUT_SECONDS = "600"
```

For a local Python deployment, install and start [Ollama](https://ollama.com/download), then pull the configured Qwen3 tag. Qwen3 runs without a hosted-provider key or per-request credits. The default `qwen3:8b` download is about 5.2 GB; choose `qwen3:4b` in `OLLAMA_MODEL` if you need a smaller model, and pull that same tag. Docker Compose uses a separate Ollama container and model volume, so follow its model-pull step instead of pulling into the host Ollama installation.

The FastAPI gateway exposes the guarded path as an HTTP integration boundary. Requests are authenticated
with a bearer token; prompts pass through the same input policy and audited pipeline, model output is
inspected before it is returned, and model-requested tools are checked immediately before execution.
This is a project-specific contract: the request contains a single `prompt`, and the configured model
and server-registered tools are controlled by this service.

For interactive use with Docker Compose, submit messages in Ollama's own terminal client. The CLI's native
chat requests are routed through the local guarded gateway to the configured Ollama model; the SOC dashboard
shows the resulting audited interactions. The CLI bridge supports text chat only and does not execute
client-supplied tools; the in-memory `SecureDatabaseQuery` fixture is not a real data integration.

Start the API locally after Ollama is running and the model has been pulled:

```powershell
py -m uvicorn api:app --host 127.0.0.1 --port 8000
```

API authentication uses `API_AUTH_TOKEN`. `OLLAMA_BASE_URL` selects the local Ollama server,
`OLLAMA_MODEL` selects the model tag, and `MODEL_REQUEST_TIMEOUT_SECONDS` controls the model-call timeout.
If Ollama or the selected model is unavailable, the request is audited as failed and the API returns an
error instead of silently skipping inference. `GET /health/live` is the process liveness check,
`GET /health/ready` checks SQLite, and FastAPI publishes the contract at `/docs` and `/openapi.json`.

Example request (the response contains the audited interaction and session IDs):

```powershell
$env:API_AUTH_TOKEN = "replace-with-a-long-random-token"
$env:OLLAMA_MODEL = "qwen3:8b"
$env:OLLAMA_BASE_URL = "http://localhost:11434"
py -m uvicorn api:app --host 127.0.0.1 --port 8000
```

In another terminal:

```powershell
curl.exe -X POST http://127.0.0.1:8000/v1/guarded/completions `
  -H "Authorization: Bearer $env:API_AUTH_TOKEN" `
  -H "Content-Type: application/json" `
  -d '{"prompt":"Summarize this support request.","tenant_id":"tenant-123","user_id":"operator-456"}'
```

Use the returned `session_id` for subsequent turns and `POST /v1/sessions/{session_id}/close` when finished.
The API token authenticates access to the gateway; tenant/user fields are audit labels supplied by the caller,
not independently verified identities.

Callers that create multiple turns should keep the turns inside a session scope:

```python
from main import run_observational_pipeline, session_scope

with session_scope() as session_id:
    print(run_observational_pipeline("First request", session_id))
    print(run_observational_pipeline("Follow-up request", session_id))
```

## Run and verify

Run the tests:

```powershell
py -m unittest discover -s tests -v
```

Start the SOC dashboard:

```powershell
py -m streamlit run app.py
```

The dashboard currently has no authentication. Keep it local or put it behind an authenticated administrative boundary before exposing it to a network.

## Container deployment and operations

Docker Compose runs Ollama, the API, Caddy reverse proxy, and SOC dashboard. The API is reachable through the proxy
at `http://127.0.0.1:8080`; the dashboard is bound to `http://127.0.0.1:8501`. Both host ports are loopback-only.
The API token is required for `/v1` application requests; the health endpoints and native Ollama bridge
are unauthenticated. The Ollama bridge is intended for local use only and is reachable through the
loopback-bound port.
The SOC dashboard remains unauthenticated, so do not change its bind address or expose it to an untrusted
network without adding an authenticated administrative boundary.

1. Copy `.env.example` to `.env` (`Copy-Item .env.example .env` in PowerShell) and set a long random
   `API_AUTH_TOKEN`. Set `OLLAMA_MODEL=qwen3:8b` (or a smaller supported Qwen3 tag if needed).
   No cloud model credentials are required.
2. Start the stack with `docker compose up --build -d`.
3. Pull the model into the persistent Ollama volume with `docker compose exec ollama ollama pull qwen3:8b`.
   If `OLLAMA_MODEL` was changed, pull that exact tag instead.
4. Check `docker compose ps` and `docker compose logs ollama api proxy soc`. Confirm `GET /health/ready` returns
   `{"status":"ready"}` through `http://127.0.0.1:8080/health/ready`.
5. In a PowerShell terminal, point the Ollama CLI at the guarded loopback proxy and start Qwen:

   ```powershell
   $env:OLLAMA_HOST = "http://127.0.0.1:8080"
   ollama list
   ollama run qwen3:8b
   ```

   Type your own messages at Ollama's `>>>` prompt. The model response appears in that terminal; the
   prompt, response, risk decision, and provider trace appear in the SOC at `http://127.0.0.1:8501`.
   Keep this terminal's `OLLAMA_HOST` setting for the duration of the session. The published gateway
   port is loopback-only; do not bind it to a network interface without adding authentication.
6. To use the authenticated project-specific API instead, send requests to `/v1/guarded/completions`
   with the bearer token and inspect the resulting interaction in the SOC.
7. Stop the stack with `docker compose down`; the `telemetry` and `ollama_models` volumes are retained.
   **Do not** use `docker compose down -v` unless you intend to delete the audit database and downloaded models.

The database path is configurable with `DATABASE_PATH`; Compose mounts the named `telemetry` volume at
`/data` and points both API and SOC at `/data/security_logs.db`. The dashboard can create a consistent SQLite
snapshot from **Database status and backup**. Store that backup outside the running container/volume. To restore,
stop the stack, preserve a copy of the current database, replace the database file in the volume with the
verified backup, then start the stack and confirm `/health/ready` and the audit history. Backups and recovery
should be tested in the target environment before production use.

The `ollama_models` volume retains locally downloaded model weights across container restarts. The Ollama
service is only exposed on the internal Compose network; API clients should continue to use the authenticated
gateway rather than calling Ollama directly.

The Caddy service reverse-proxies requests to the private API container; Caddy does not replace gateway
authentication. Configure TLS, firewall policy, secret management, and authenticated SOC access at the
deployment boundary before exposing this stack beyond a trusted local environment.

## Project Workflow

Use this workflow for each sprint item so the README remains the project's working plan:

1. **Define the outcome:** describe the user/admin need, expected behavior, and acceptance check before implementation.
2. **Implement one WBS item:** keep changes scoped to the listed deliverable and update related code and documentation together.
3. **Verify behavior:** add or update focused automated tests, run the full test command, and manually exercise UI or provider-dependent flows when relevant.
4. **Review the result:** inspect the diff, confirm telemetry is useful to an administrator, check that no secrets or local database contents are included, and note limitations.
5. **Close the item:** mark `[x]` only after implementation and its acceptance check are complete; otherwise leave `[ ]` and record the blocker/next step.
6. **Sprint exit:** demonstrate the sprint's end-to-end workflow, review outstanding items, then commit the reviewed code and documentation.

Sprint dependencies: Sprint 1 supplies the detection, policy, agent, and persistence foundations used by Sprint 2. Sprint 3 extends those guardrails; Sprint 4 packages and exposes the system for deployment and integration.

## Work Breakdown Structure and Sprint Checklist

### [x] Sprint 1: Core Security Engine & Programmatic Harness

- [x] **1.1 Threat inspection:** implement pattern-based prompt risk classification and tool-input checks in `detector.py`.
- [x] **1.2 Privacy-aware audit data:** redact common credential and personal-data patterns before persisting prompt, response, error, and tool excerpts.
- [x] **1.3 Audit persistence:** create/migrate SQLite schemas for interactions, sessions, policy settings, provider/tool events, and lifecycle events.
- [x] **1.4 Risk policy enforcement:** support Low/Medium/High risk actions (`allow`, `warn`, `block`), persist settings, and stop model calls when policy blocks.
- [x] **1.5 Agent/tool workflow:** call the configured local LangChain/Ollama model and authorize tool name/arguments immediately before tool execution.
- [x] **1.6 CLI harness:** demonstrate a multi-turn session and record outcomes and telemetry.
- [x] **1.7 Regression coverage:** test detection, policy decisions, redaction, database migration/audit behavior, session handling, and mocked provider outcomes.
- [x] **Sprint 1 acceptance:** CLI pipeline and automated tests run; blocked requests do not call the model, while other terminal outcomes are auditable.

### [x] Sprint 2: Live Monitoring Interface & Dashboard

- [x] **2.1 SOC console:** build the Streamlit dashboard over the SQLite telemetry store.
- [x] **2.2 Request monitoring:** show risk/policy/outcome metrics and allow time-window, risk-level, session, and text-search filtering.
- [x] **2.3 Investigation views:** provide daily risk trends, session lifecycle summaries, and per-interaction prompt/risk/provider/tool/event details, including provider response and tool arguments, authorization, result, and outcome.
- [x] **2.4 Operational telemetry:** record and display model/tool outcomes, elapsed time, errors, and redacted excerpts in the interaction execution trace.
- [x] **2.5 Admin policy visibility:** allow risk-action changes in the dashboard and preserve before/after policy history with an operator label.
- [x] **2.6 Data management:** export filtered interactions as CSV/JSON, show SQLite health/status, and download a consistent database snapshot.
- [x] **2.7 Dashboard data verification:** test search/filter, time-window, trend aggregation, and active/stale/ended session classification.
- [x] **2.8 Live environment walkthrough:** install `requirements.txt`, launch Streamlit, and manually verify dashboard controls and exports against a running application.
- [x] **Sprint 2 acceptance:** complete the live walkthrough and confirm a sample interaction can be followed from session summary through interaction/provider/tool details and export.

### [x] Sprint 3: Advanced Guardrails & Enterprise Hardening

- [x] **3.1 Semantic anomaly detection:** add a small local word/bigram cosine-similarity baseline for prompts that resemble benign or adversarial examples.
- [x] **3.2 Multi-turn jailbreak heuristics:** persist recent redacted prompt turns and include relevant session context in risk analysis.
- [x] **3.3 Tool sandboxing:** define exact per-tool parameter schemas and allowed values, enforced immediately before tool execution.
- [x] **3.4 Evaluation corpus:** include benign, injection, tool-boundary, and multi-turn cases with precision/recall/F1 reporting.
- [x] **3.5 Security regression:** add tests for semantic, multi-turn, persisted context, and tool-policy behavior and run them with existing pipeline tests.
- [x] **Sprint 3 acceptance:** the repeatable evaluation corpus currently reports 4 true positives, 3 true negatives, 0 false positives, 0 false negatives, precision 1.0, recall 1.0, and F1 1.0. These values cover a small evaluation corpus, not production-wide detection quality.

### [ ] Sprint 4: Production Deployment & Scalability

Container/proxy acceptance is in progress: the local Compose stack has started and an authenticated API request has been verified through Caddy. Persistent-volume restart and backup/recovery validation remain open.

- [x] **4.1 API integration:** expose the guarded prompt/model/tool pipeline through an authenticated FastAPI endpoint and document the request/response contract with OpenAPI.
- [ ] **4.2 Reverse-proxy workflow:** define deployment topology and verify requests, policy decisions, and telemetry pass through the proxy.
- [ ] **4.3 Containerization:** build Docker images and a Docker Compose setup for the application and its required services.
- [ ] **4.4 Persistent storage:** configure and verify persistent database storage appropriate to the deployment environment.
- [x] **4.5 Operations:** add API health checks, configuration/secrets guidance, backup/restore steps, and an operational runbook.
- [ ] **4.6 Deployment validation:** exercise startup, API, persistence, backup, and recovery workflows in a clean environment.
- [ ] **Sprint 4 acceptance:** deploy from documented instructions and verify the API, monitoring, and persistent telemetry end to end.

## Repository structure

```text
agent.py                    LangChain agent and pre-execution tool authorization
api.py                      Authenticated FastAPI gateway and health endpoints
app.py                      Streamlit SOC policy controls and telemetry views
database.py                 SQLite schema, migrations, policy, and audit persistence
detector.py                 Risk classification, tool allowlist, and redaction
main.py                     Pipeline orchestration and CLI demonstration
dashboard_data.py           Time/search filtering, daily risk aggregation, session status
tests/test_security_pipeline.py  Regression tests for pipeline, policy, telemetry, and dashboard data
tests/test_api.py                 Authenticated HTTP, policy, output, and tool-boundary tests
requirements.txt            Runtime dependencies
Dockerfile / docker-compose.yml  API, reverse proxy, SOC, and persistent volume
Caddyfile                   Reverse-proxy routing
database/security_logs.db   Local persistent telemetry database
```

## Next steps

- **Current priority:** validate Sprint 4's Caddy and Docker Compose deployment in an environment with Docker, including persistent-volume restart and backup/restore.
- Sprint 2's live HTTP and dashboard walkthrough is complete; Sprint 3 guardrails and regression coverage are complete.
- Keep the limits of the heuristic-based similarity and detection rules explicit until a broader evaluated detector replaces or extends them.
- Before remote deployment, add authenticated admin access and verified operator identity; evaluate detection quality, retention, and audit-integrity requirements as part of the later hardening work.
