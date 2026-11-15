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

## Repository structure

```text
agent.py                    LangChain agent and pre-execution tool authorization
app.py                      Streamlit SOC policy controls and telemetry views
database.py                 SQLite schema, migrations, policy, and audit persistence
detector.py                 Risk classification, tool allowlist, and redaction
main.py                     Pipeline orchestration and CLI demonstration
tests/test_security_pipeline.py
                            Regression tests for policies, privacy, audit, and sessions
dashboard_data.py          Time/search filtering, daily risk aggregation, session status
requirements.txt            Runtime dependencies
database/security_logs.db   Local persistent telemetry database
```

## Next steps

- Add authenticated admin access and verified operator identity before remote deployment.
- Expand detection coverage and evaluate false positives/negatives against a maintained test corpus.
- Add retention controls and cryptographic integrity verification if audit tamper evidence is required.
- Add provider-independent integration tests and deployment configuration before production use.
