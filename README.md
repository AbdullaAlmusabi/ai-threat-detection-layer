# AI Threat Detection & Guardrail Layer

A Python prototype for inspecting LLM requests, applying configurable risk actions, auditing interactions, and authorizing tool calls. The project includes a command-line pipeline and a Streamlit SOC dashboard.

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

Risk detection is a small pattern-based prototype, not a complete prompt-injection detector. `warn` deliberately does not prevent the model from seeing the prompt. Regex redaction covers common credentials, email addresses, and phone numbers but is not a guarantee that all sensitive data will be found. Review the data-handling requirements before using real user data.

## Session and audit telemetry

- Each interaction records its session, risk and policy decisions, model, terminal outcome, elapsed time, sanitized prompt/response excerpts, and redacted failure details.
- Model-provider calls and tool executions have separate timing, outcome, error, and redacted response/result telemetry.
- Session records track start, last activity, and end time. Use `session_scope()` from `main.py` to guarantee a session is ended when a normal caller's context exits. The SOC dashboard also distinguishes active, stale, and ended sessions and can explicitly close an open session.
- Policy changes record the operator label and before/after settings. The dashboard does not authenticate that label or verify the operator's identity.
- The dashboard supports time windows, text search, session/risk filters, daily risk trends, detailed interaction/provider/tool events, CSV/JSON exports, SQLite health status, and a consistent downloadable database snapshot.
- Interaction outcome fields are updated as processing completes; lifecycle changes are recorded as separate events. Duplicate interaction IDs fail rather than replacing earlier rows. This is not cryptographic or filesystem-level immutability: anyone with write access to the SQLite file can modify it.
- The database is stored at `database/security_logs.db`, relative to the project location. Older interaction schemas are migrated when the app or CLI initializes the database.

## Setup

Requires Python 3.10+ and the packages in `requirements.txt`.

```powershell
py -m pip install -r requirements.txt
$env:OPENAI_API_KEY="your-api-key"
```

The API key is optional for testing the security pipeline. If it is not configured, interactions are still analyzed and audited, but the model call is skipped with an explicit message.

Callers that create multiple turns should keep the turns inside a session scope:

```python
from main import run_observational_pipeline, session_scope

with session_scope() as session_id:
    print(run_observational_pipeline("First request", session_id))
    print(run_observational_pipeline("Follow-up request", session_id))
```

## Run and verify

Run the CLI demonstration:

```powershell
py main.py
```

Run the tests:

```powershell
py -m unittest discover -s tests -v
```

Start the SOC dashboard:

```powershell
py -m streamlit run app.py
```

The dashboard currently has no authentication. Keep it local or put it behind an authenticated administrative boundary before exposing it to a network.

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
- [x] **1.5 Agent/tool workflow:** call the configured LangChain/OpenAI model and authorize tool name/arguments immediately before tool execution.
- [x] **1.6 CLI harness:** demonstrate a multi-turn session and record outcomes and telemetry.
- [x] **1.7 Regression coverage:** test detection, policy decisions, redaction, database migration/audit behavior, session handling, and mocked provider outcomes.
- [x] **Sprint 1 acceptance:** CLI pipeline and automated tests run; blocked requests do not call the model, while other terminal outcomes are auditable.

### [ ] Sprint 2: Live Monitoring Interface & Dashboard

- [x] **2.1 SOC console:** build the Streamlit dashboard over the SQLite telemetry store.
- [x] **2.2 Request monitoring:** show risk/policy/outcome metrics and allow time-window, risk-level, session, and text-search filtering.
- [x] **2.3 Investigation views:** provide daily risk trends, session lifecycle summaries, and per-interaction prompt/risk/provider/tool/event details.
- [x] **2.4 Operational telemetry:** record and display model/tool outcomes, elapsed time, errors, and redacted excerpts.
- [x] **2.5 Admin policy visibility:** allow risk-action changes in the dashboard and preserve before/after policy history with an operator label.
- [x] **2.6 Data management:** export filtered interactions as CSV/JSON, show SQLite health/status, and download a consistent database snapshot.
- [x] **2.7 Dashboard data verification:** test search/filter, time-window, trend aggregation, and active/stale/ended session classification.
- [ ] **2.8 Live environment walkthrough:** install `requirements.txt`, launch Streamlit, and manually verify dashboard controls and exports against a running application. (Not verified in the current development environment.)
- [ ] **Sprint 2 acceptance:** complete the live walkthrough and confirm a sample interaction can be followed from session summary through interaction/provider/tool details and export.

### [ ] Sprint 3: Advanced Guardrails & Enterprise Hardening

- [ ] **3.1 Semantic anomaly detection:** choose an embedding/model approach, build a baseline, and classify anomalous interactions beyond fixed phrase patterns.
- [ ] **3.2 Multi-turn jailbreak heuristics:** track relevant conversation context and detect suspicious behavior across turns in a session.
- [ ] **3.3 Tool sandboxing:** define per-tool schemas, parameter boundaries, and authorization policy; enforce them at the execution boundary.
- [ ] **3.4 Evaluation corpus:** create benign and adversarial test cases, measure false positives/negatives, and document detection limitations.
- [ ] **3.5 Security regression:** add tests for semantic, multi-turn, and tool-policy behavior and run them with existing pipeline tests.
- [ ] **Sprint 3 acceptance:** demonstrate evaluated detection and enforcement behavior with repeatable tests and documented results.

### [ ] Sprint 4: Production Deployment & Scalability

- [ ] **4.1 API integration:** expose the pipeline through FastAPI middleware/endpoints and document request/response contracts with OpenAPI.
- [ ] **4.2 Reverse-proxy workflow:** define deployment topology and verify requests, policy decisions, and telemetry pass through the proxy.
- [ ] **4.3 Containerization:** build Docker images and a Docker Compose setup for the application and its required services.
- [ ] **4.4 Persistent storage:** configure and verify persistent database storage appropriate to the deployment environment.
- [ ] **4.5 Operations:** add health checks, configuration/secrets guidance, backup/restore steps, and operational runbooks.
- [ ] **4.6 Deployment validation:** exercise startup, API, persistence, backup, and recovery workflows in a clean environment.
- [ ] **Sprint 4 acceptance:** deploy from documented instructions and verify the API, monitoring, and persistent telemetry end to end.

## Repository structure

```text
agent.py                    LangChain agent and pre-execution tool authorization
app.py                      Streamlit SOC policy controls and telemetry views
database.py                 SQLite schema, migrations, policy, and audit persistence
detector.py                 Risk classification, tool allowlist, and redaction
main.py                     Pipeline orchestration and CLI demonstration
dashboard_data.py           Time/search filtering, daily risk aggregation, session status
tests/test_security_pipeline.py  Regression tests for pipeline, policy, telemetry, and dashboard data
requirements.txt            Runtime dependencies
database/security_logs.db   Local persistent telemetry database
```

## Next steps

- **Current priority:** complete Sprint 2 item 2.8 by installing dependencies, launching the dashboard, and manually verifying filters, session lifecycle controls, policy updates, exports, and database snapshot download.
- After that walkthrough passes, mark Sprint 2 complete and commit the reviewed Sprint 1/2 changes.
- Keep Sprints 3 and 4 in the roadmap until their guardrail and deployment work is implemented and verified.
- Before remote deployment, add authenticated admin access and verified operator identity; evaluate detection quality, retention, and audit-integrity requirements as part of the later hardening work.
