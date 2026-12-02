# AI Threat Detection & Guardrail Layer

A Python security layer for inspecting LLM requests, applying configurable risk actions, auditing interactions, and authorizing tool calls. It includes a command-line pipeline, an authenticated FastAPI gateway, and a Streamlit SOC dashboard.

## Quick start: Docker demo on Windows

The recommended demo deployment uses Docker for Ollama inference, Llama Guard, the guarded API, and the SOC dashboard. Python and a host Ollama installation are not required for this deployment. Ollama Desktop is an optional chat client.

Prerequisites: Docker Desktop installed and running, PowerShell, internet access for the first image/model downloads, and enough disk space for the configured models. From a fresh clone:

```powershell
git clone https://github.com/AbdullaAlmusabi/ai-threat-detection-layer.git
Set-Location ai-threat-detection-layer
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start-demo.ps1
```

The launcher creates an ignored `.env` with a random local API token, builds and starts the Compose services, downloads configured models only if they are missing, and waits for the guarded API to become ready. It then preloads the configured generation and Guard models without sending a chat prompt. Ollama is configured to keep up to two models resident and process one request at a time; the `qwen3:4b` default is chosen so both can fit on the project's 8 GB GPU. Existing `.env` model selections are preserved. If both an NVIDIA host driver and Docker's NVIDIA runtime are detected, it enables GPU access for Ollama; otherwise it runs on CPU and reports that choice. The first run downloads several gigabytes and can take a while. Model weights and telemetry are kept in Docker volumes, not in the clone.

Use Ollama Desktop with the Ollama-compatible endpoint `http://127.0.0.1:11434`; the SOC dashboard is `http://127.0.0.1:8501`. The launcher starts in **local development mode** for single-machine testing. Ollama Desktop remains the chat interface; the SOC is an administrator-only, read-only investigation console for sessions and interaction traces. The bridge does not receive a verified person identity from Ollama Desktop, so it cannot reliably attribute or block an individual. Do not expose the Ollama-compatible endpoints to multi-user networks until a trusted identity integration is implemented. The gateway advertises only the configured model (`OLLAMA_MODEL`, default `qwen3:4b`); Llama Guard remains internal to the guard checks. No Desktop settings are changed by the script. If a local Ollama server already owns port 11434, the launcher identifies its exact server process (and Desktop app process, when applicable) and asks before stopping them. It refuses to stop an unrecognized process.

### Multi-user identity and administrator access

Configure organization OIDC authentication to protect the SOC administrator interface:

1. Register a confidential OIDC web application and add the exact callback URI from `OIDC_REDIRECT_URI` (for example, `https://guard.example.com/auth/callback`).
2. Set `AUTH_MODE=oidc`, `OIDC_ISSUER_URL` (for Entra ID, `https://login.microsoftonline.com/<tenant-id>/v2.0`), `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URI` in the protected `.env`.
3. Assign the `SOC.Admin` application role only to administrators, or set `OIDC_ADMIN_ROLE` to the role configured in the identity provider. The role gates access to the SOC; it does not authenticate Ollama Desktop requests.
4. Keep `SESSION_COOKIE_SECURE=true`, use HTTPS at the public deployment boundary, and keep `SESSION_SECRET` stable and at least 32 characters. The Windows launcher generates a local secret if one is missing. If the API and SOC use separate subdomains, set `SESSION_COOKIE_DOMAIN` to their shared parent domain.
5. Set `OIDC_PUBLIC_BASE_URL` to the externally reachable API origin used to start sign-in, and `SOC_PUBLIC_URL` to the administrator dashboard URL to return to after authentication. Ollama Desktop stays the end-user chat client. The bridge groups sessions by source address and model; people behind a shared address can be combined. It cannot reliably identify individuals, so do not treat a recorded `user_id` as verified or use it for person-level access decisions.

Conversation text shown to administrators consists of redacted audit excerpts; raw prompts and responses are not stored. Do not treat `AUTH_MODE=local`, the loopback demo ports, or the shared `API_AUTH_TOKEN` as a multi-user identity system. The public deployment must terminate TLS and preserve the OIDC callback and cookie settings. The Ollama-compatible bridge is not protected by the `/v1` bearer-token requirement and must remain on trusted local networking until per-user authentication is designed.
Desktop model-pull requests are forwarded only for the configured generation model; the gateway does not expose arbitrary model downloads.

Stop the containers without deleting downloaded models or telemetry:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\stop-demo.ps1
```

If the launcher stopped Ollama Desktop's local server, reopen Desktop after stopping the Compose stack to return to its normal local-server mode.

## Pipeline

```text
Prompt
  -> regex, semantic, and session-aware risk analysis
  -> Llama Guard 3 input classification
  -> persisted Low/Medium/High policy (allow, warn, or block)
  -> redacted SQLite interaction audit
  -> LLM agent, unless blocked
  -> Llama Guard 3 and PII/SPII output inspection
  -> per-tool argument authorization and tool audit event
```

The default action for **Low, Medium, and High** risk is `warn`: the request is audited, a warning is returned, and the request may continue to the model. Administrators can independently set each risk action to `allow`, `warn`, or `block` in the SOC dashboard; choices persist in SQLite. A `block` decision prevents the LLM call. Llama Guard 3 classifies both user prompts and model responses through the local Ollama server; unsafe classifications raise the corresponding risk to High and are handled by the persisted policy. If the enabled guard cannot classify, the request or response is blocked (fail closed). Tool calls are separately checked against a strict tool/argument allowlist immediately before execution, regardless of the risk policy.

Risk detection combines pattern-based, semantic-baseline, multi-turn heuristics, and Llama Guard 3; it is not a guarantee against prompt injection or sensitive-data leakage. `warn` deliberately does not prevent the model from seeing the prompt or returning its response. Regex redaction covers common credentials, PII, and SPII patterns but cannot identify every kind of sensitive data. Review the data-handling requirements before using real user data.
The built-in `SecureDatabaseQuery` is a sample in-memory fixture for testing tool authorization; it is
not connected to a production records database.
The security layer inspects model output for credential, PII, and bulk-disclosure signals, validates
tool parameter types/lengths/allowlists at execution, supports tenant/user context, and appends interaction
audit events to a hash-linked local chain. The hash chain detects accidental or direct SQLite modification;
it is not a substitute for signed, append-only production audit storage.

## Session and audit telemetry

- Each interaction records its session, risk and policy decisions, model, terminal outcome, elapsed time, sanitized prompt/response excerpts, and redacted failure details.
- Generation-model calls, Llama Guard classifications, and tool executions have separate timing, outcome, error, and redacted response/result telemetry.
- Session records track start, last activity, and end time. Use `session_scope()` from `main.py` to guarantee a session is ended when a normal caller's context exits. The SOC dashboard also distinguishes active, stale, and ended sessions and can explicitly close an open session.
- Policy changes record the operator label and before/after settings. The dashboard does not authenticate that label or verify the operator's identity.
- The dashboard supports time windows, text search, session/risk filters, daily risk trends, CSV/JSON exports, SQLite health status, and a consistent downloadable database snapshot. Interaction inspection includes provider responses and tool-call arguments, authorization, outcome, duration, errors, and result excerpts.
- The SOC opens in the admin workspace with session investigation, risk metrics, trends, audit tables, lifecycle controls, and model/guard/tool execution traces. Administrators can close the workspace to focus on the simplified request-flow overview.
- Interaction outcome fields are updated as processing completes; lifecycle changes are recorded as separate events. Duplicate interaction IDs fail rather than replacing earlier rows. This is not cryptographic or filesystem-level immutability: anyone with write access to the SQLite file can modify it.
- The database is stored at `database/security_logs.db`, relative to the project location. Older interaction schemas are migrated when the app or CLI initializes the database.

## Setup

The Python-hosted deployment requires Python 3.10+ and the packages in `requirements.txt`. The Docker demo above does not require a host Python installation.

```powershell
py -m pip install -r requirements.txt
ollama pull qwen3:4b
$env:API_AUTH_TOKEN = py -c "import secrets; print(secrets.token_urlsafe(48))"
$env:OLLAMA_MODEL = "qwen3:4b"
$env:OLLAMA_BASE_URL = "http://localhost:11434"
$env:MODEL_REQUEST_TIMEOUT_SECONDS = "600"
$env:LLAMA_GUARD_ENABLED = "true"
$env:LLAMA_GUARD_MODEL = "llama-guard3:1b"
$env:LLAMA_GUARD_TIMEOUT_SECONDS = "120"
```

For a local Python deployment, install and start [Ollama](https://ollama.com/download), then pull both configured models:

```powershell
ollama pull qwen3:4b
ollama pull llama-guard3:1b
```

Qwen3 runs without a hosted-provider key or per-request credits. The default `qwen3:4b` is selected to reduce inference latency and leave enough VRAM for Llama Guard on an 8 GB GPU. `qwen3:8b` remains configurable, but on an 8 GB GPU it can force Ollama to evict the Guard model, adding cold-load delays. Llama Guard 3 is a separate safety-classification model; `llama-guard3:1b` is the default. Set `LLAMA_GUARD_ENABLED=false` only when intentionally running without this classifier. Docker Compose uses a separate Ollama container and model volume; pull both models into that service rather than the host Ollama installation.

The FastAPI gateway exposes the guarded path as an HTTP integration boundary. Requests are authenticated
with a bearer token; prompts pass through the same input policy and audited pipeline, model output is
inspected before it is returned, and model-requested tools are checked immediately before execution.
This is a project-specific contract: the request contains a single `prompt`, and the configured model
and server-registered tools are controlled by this service.

For interactive use with Docker Compose, configure Ollama Desktop to use `http://127.0.0.1:11434`; open
the SOC separately at `http://127.0.0.1:8501`. OIDC protects SOC administrator access only. The Ollama
bridge supports text chat only and does not execute client-supplied tools; the in-memory
`SecureDatabaseQuery` fixture is not a real data integration.

Start the API locally after Ollama is running and the model has been pulled:

```powershell
py -m uvicorn api:app --host 127.0.0.1 --port 8000
```

API authentication uses `API_AUTH_TOKEN`. `OLLAMA_BASE_URL` selects the local Ollama server,
`OLLAMA_MODEL` selects the generation model, `MODEL_REQUEST_TIMEOUT_SECONDS` controls its timeout,
`LLAMA_GUARD_MODEL` selects the classifier, and `LLAMA_GUARD_TIMEOUT_SECONDS` controls its timeout.
Guard input/output classifications appear as separate model events in the SOC execution trace.
If the generation model is unavailable, the request is audited as failed and the API returns an
error instead of silently skipping inference. If the enabled Llama Guard model is unavailable, the
interaction is audited and blocked rather than silently bypassing classification.
`GET /health/live` is the process liveness check,
`GET /health/ready` checks SQLite, and FastAPI publishes the contract at `/docs` and `/openapi.json`.

Example request (the response contains the audited interaction and session IDs):

```powershell
$env:API_AUTH_TOKEN = "replace-with-a-long-random-token"
$env:OLLAMA_MODEL = "qwen3:4b"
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

The standalone local dashboard uses local-development access. For multi-user use, run the API and SOC in `AUTH_MODE=oidc`; the SOC verifies the signed organization session and configured administrator role before reading telemetry.

## Container deployment and operations

Docker Compose runs Ollama, the API, Caddy reverse proxy, and SOC dashboard. The API is reachable through the proxy
at `http://127.0.0.1:8080` and through the Ollama-compatible endpoint at `http://127.0.0.1:11434`; the dashboard is bound to `http://127.0.0.1:8501`. All published host ports are loopback-only.
The API token is required for `/v1` application requests. Health checks and read-only Ollama metadata
remain unauthenticated for local compatibility. In `AUTH_MODE=oidc`, chat-producing endpoints require a
verified organization session and the SOC requires the configured administrator role. Keep the default
loopback port bindings for local development; any public deployment must add HTTPS and preserve the OIDC
session cookie across the chat and SOC origins.

1. For the standard Windows demo, use `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start-demo.ps1` as described above. For manual CPU-only Compose
   operation, copy `.env.example` to `.env`, set a long random `API_AUTH_TOKEN`, then run
   `docker compose up --build -d`. To enable NVIDIA GPU access manually, add
   `-f docker-compose.gpu.yml` to each Compose command. No cloud model credentials are required.
2. Pull both models into the persistent Ollama volume with `docker compose exec ollama ollama pull qwen3:4b`
   and `docker compose exec ollama ollama pull llama-guard3:1b`. If either model variable was changed,
   pull the corresponding configured tag instead.
3. Check `docker compose ps` and `docker compose logs ollama api proxy soc`. Confirm `GET /health/ready` returns
   `{"status":"ready"}` through `http://127.0.0.1:11434/health/ready`.
4. Configure Ollama Desktop or the Ollama CLI to use the local endpoint:

   ```powershell
   ollama list
   ollama run qwen3:4b
   ```

   Messages sent through the gateway are audited and shown in the SOC at `http://127.0.0.1:8501`.
   Port 11434 must be available to the gateway and remain on trusted local networking; the bridge does not
   authenticate individual Ollama Desktop users.
5. To use the authenticated project-specific API instead, send requests to `/v1/guarded/completions`
   with the bearer token and inspect the resulting interaction in the SOC.
6. Stop the stack with `docker compose down` or `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\stop-demo.ps1`; the `telemetry` and `ollama_models` volumes are retained.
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
ollama_guard.py             Local Ollama/Llama Guard 3 input and output classification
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
