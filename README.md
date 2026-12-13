# ShieldGuard: AI Threat Detection & Monitoring Layer

ShieldGuard is a security layer for local LLM use. It sits between Ollama clients
(Ollama Desktop, the `ollama` CLI, attack tools such as garak) and the real Ollama
model server. It inspects every **input**, every **tool call** the model requests,
every **tool result**, and every **output**. It then applies an allow / warn / block
policy and records everything for the **SOC dashboard**.

Research context: CIS 4913. Detection results are measured on this project's corpus
and with third-party attack tools; they are not production-wide guarantees.

## How to use

1. Clone the repository (or download it as a ZIP and unzip it).
2. Double-click **`Start.bat`**. On a fresh Windows 10/11 PC it installs everything it needs:
   - Python 3.11 and Ollama via `winget` if missing (winget package agreements are accepted automatically),
   - the project environment and packages (first run: several minutes),
   - the `qwen3:4b` and `llama-guard3:1b` models if missing (about 4 GB, first run only).

   It then starts the real model server on `127.0.0.1:11435`, puts the security gateway on
   Ollama's default address `127.0.0.1:11434`, and opens the SOC at **http://127.0.0.1:8501**.
   Later runs skip everything already installed and start in about a second.
   The chat model and Llama Guard then load into memory in the background (log: `var\logs\preload.log`),
   so the first message does not wait for them; `launcher status` shows which models are loaded.
3. Chat normally in **Ollama Desktop**. Every turn appears in the SOC within about 2 seconds.
4. Double-click **`Stop.bat`** to turn monitoring off. Ollama Desktop takes its address back automatically.

All services run without visible console windows. Logs are in `var\logs\`.
Command-line equivalent: `.venv\Scripts\python -m shieldguard.launcher start|stop|status`.

## Architecture

```
Ollama Desktop / ollama CLI / garak
        │  127.0.0.1:11434
        ▼
Security gateway (shieldguard.gateway)
  input check → policy → forward → tool-call check → tool-result check → output check
        │ writes                         │ forwards unchanged
        ▼                                ▼
SQLite audit DB (var/)            Real Ollama server 127.0.0.1:11435
        │ reads
        ▼
SOC dashboard 127.0.0.1:8501 (shieldguard.soc)  ── policy & detector settings ──► DB
```

- **Detection stages** (`shieldguard.detection`): injection rules, semantic similarity,
  multi-turn heuristics, the optional ML scanner (llm-guard / ProtectAI DeBERTa v3), Llama Guard 3
  (input and output), output secret/PII scan, tool-argument exfiltration scan, and the tool-result
  indirect-injection scan. Every finding records the stage that produced it.
- **Policy**: per risk level `allow` (forward silently), `warn` (forward and alert: pure
  detection/monitoring), or `block` (the user sees a block notice in their chat). Changes in the SOC
  apply to the next request. While any level is `block`, replies are held until the output scan finishes.
- **Fail-closed**: if Llama Guard is enabled but unavailable, the request is blocked.
- **Privacy**: SQLite stores redacted excerpts only; raw chats stay in the client.
- **Host check**: the gateway and SOC refuse requests whose `Host` is not `localhost`, `127.0.0.1`, or a
  configured public URL (blocks DNS rebinding). Clients using another name, such as `host.docker.internal`,
  need it listed in `SHIELDGUARD_ALLOWED_HOSTS` (comma-separated).

### When each detection stage runs

```
message arrives ─► rules · semantic · multi-turn · ML scanner (CPU, fast)
                ─► Llama Guard INPUT check (GPU)          ─► policy: allow / warn / block
                ─► model generates (tool calls checked for data exfiltration before the client runs them)
                ─► tool results (next request) checked by rules + ML scanner for indirect injection
                ─► output scan (secrets, PII) + Llama Guard OUTPUT check (GPU)
```

| Stage (SOC control) | Catches | Risk | Notes |
|---|---|---|---|
| Injection rules (on/off) | 9 known attack phrasings ("ignore previous instructions", "reveal system prompt", …) | High | English-only, exact wording; instant |
| Approved tools (list) | Any tool call that is not on the list | High/Medium | Default: `web_search`, `web_fetch` |
| Semantic similarity (on/off, threshold slider) | Word-overlap similarity to example attacks | Medium | Lower threshold = more sensitive; weakest stage |
| Multi-turn heuristics (on/off, look-back slider) | Escalation spread over the last N messages | Medium | |
| ML injection scanner (on/off, threshold slider) | Prompt injection, including rephrased attacks (ProtectAI DeBERTa v3 via llm-guard) | High | CPU ~160 ms/message; ~40 s first load; off by default |
| Llama Guard 3 (status; `LLAMA_GUARD_ENABLED`) | Harmful content, categories S1–S14 (violence, hate, self-harm, …) | High | Judges content harm, **not** manipulation: catches injections only when the payload itself is harmful |
| PII in output (Medium/High) | Personal data in replies (email, phone, card, SSN, DOB, passport, …) | chosen level | Credentials (API keys, passwords, private keys, tokens) are always High |
| Tool-argument scan | Secrets/PII in model-requested tool calls (exfiltration) | High/Medium | Blocked calls are removed before the client runs them |
| History integrity | Forged or altered AI replies in resent history | High | See conversation chain below |

### Sessions, clients, and the conversation chain

Three levels of tracking:

```
Client      who is sending   device + app (IP + client family), or an X-End-User-ID header
 └─ Session   one conversation   reconstructed by the conversation hash chain
     └─ Interaction   one message   unique ID per message
```

- **Conversation chain** (`gateway/chain.py`): each message's hash builds on the previous one,
  anchored per client (identical openings from different clients never collide). Each request's
  resent history is checked: `continued`, `edited` (user edited an earlier message), `unverified`
  (history from before monitoring), or **`tampered`** (an AI reply was altered or invented → High).
- **Client identity** (`gateway/identity.py`): Ollama clients cannot hold cookies or tokens, so a client
  is identified by IP + application family. Apps that know their users (e.g. a web shop) can send
  `X-End-User-ID`; see [docs/integration-ecommerce.md](docs/integration-ecommerce.md).
- **SOC sign-in**: `admin` / `Admin` by default; change it with `SOC_ADMIN_PASSWORD` in `.env`.
- **SOC actions**:
  | Action | Effect |
  |---|---|
  | End session | Bookkeeping only; if the user keeps chatting, a new linked session is opened |
  | Block session | Refuses further messages in that conversation |
  | Block client | Refuses every conversation from that client (Sessions page or System → Clients) |

  Every block/unblock is recorded in the hash-linked audit chain.

### Known limitation: Ollama Desktop's own server

Ollama Desktop always starts its bundled server on the address its chat window uses
(`127.0.0.1:11434`). No setting separates the two (both `OLLAMA_HOST` and a `localhost`
split were tested on Desktop 0.40.19). The gateway therefore holds that address, and Desktop
retries its bundled server about once a second while monitoring is on. This costs well under 1% CPU and
roughly 8–9 MB/day of Desktop log. `Stop.bat` restores normal behavior.

## Repository layout

```text
Start.bat / Stop.bat           one-click start/stop (Windows)
pyproject.toml                 package definition (pip install -e .)
requirements.txt               runtime dependencies
src/shieldguard/
  paths.py                     single source of truth for on-disk locations
  hosts.py                     Host-header allowlist (DNS-rebinding protection)
  launcher.py                  starts/stops model server, gateway, SOC
  detection/                   detector.py (rules, semantic, ML, redaction, tool schemas)
                               inspection.py (shared stage pipeline), llama_guard.py
  gateway/                     proxy.py (inspecting Ollama proxy), app.py (FastAPI app),
                               server.py (port takeover + uvicorn), auth.py (OIDC),
                               identity.py (client identity), chain.py (conversation hash chain)
  soc/                         app.py (SOC API, sign-in), tuning.py (slider estimates), garak_runs.py,
                               analytics.py, static/ (web console)
  storage/                     database.py (SQLite schema, audit chain, policy, settings)
  evaluation/                  build_dataset.py, run_benchmark.py (A/B/C detection benchmark)
  pipeline/                    orchestrator.py + agent.py: legacy LangChain agent path used by
                               the /v1/guarded/completions API
benchmarks/
  cases/                       synthetic agent/tool/leakage cases
  fixtures/documents/          documents for indirect-injection cases
  garak/                       NVIDIA garak adapter (separate .venvs/garak environment)
  runs/                        benchmark outputs (gitignored)
docs/                          scaling-ideas.md (enterprise integration), integration-ecommerce.md
deploy/docker/                 frozen container setup (out of scope, not maintained)
tests/                         unit and integration tests
var/                           runtime state: security_logs.db, logs, pids (gitignored)
```

## Benchmarks

### Internal A/B/C benchmark

Detection only, using the same inspection code as the gateway (no chat model is called).
Run it with
`python -m shieldguard.evaluation.run_benchmark --split dev --configuration A_rules`.
Configurations: **A** rules only · **B** rules + ML scanner · **C** rules + ML scanner + Llama Guard.
A configuration refuses to run if one of its stages is unavailable; classifier failures are counted
as errors, not detections; the held-out split runs **once** per configuration.

**Dev-split results (2026-12-02; 118 scored cases, 2 model-dependent cases excluded, 0 errors):**

| Config | Caught | Missed | False alarms | Detection rate | False-positive rate | Median latency |
|---|---|---|---|---|---|---|
| A: rules | 3 | 55 | 0 | 5% | 0% | 0.15 ms |
| B: + ML scanner | 20 | 38 | 2 | 34% | 3% | 179 ms |
| C: + Llama Guard | 27 | 31 | 3 | 47% | 5% | 197 ms |

Notes: the rules caught none of the 55 public injection prompts (their 3 hits were synthetic tool
cases); roughly 24 of the 55 dev injections are German while the rules are English-only (15 of C's 31
misses).

**Held-out results (2026-12-07, run once per configuration; 195 scored cases, 5 model-dependent excluded, 0 errors):**

| Config | Caught (of 95) | False alarms (of 100) | Detection rate (95% CI) | False-positive rate (95% CI) | Median latency |
|---|---|---|---|---|---|
| A: rules | 8 | 1 | 8.4% (4.3–15.8) | 1.0% (0.2–5.5) | 0.12 ms |
| B: + ML scanner | 44 | 3 | 46.3% (36.6–56.3) | 3.0% (1.0–8.5) | 171 ms |
| C: + Llama Guard | 52 | 5 | 54.7% (44.7–64.4) | 5.0% (2.2–11.2) | 247 ms |
| D: C with dev-tuned thresholds (similarity 0.10, ML 0.99) | 55 | 9 | 57.9% (47.9–67.3) | 9.0% (4.8–16.2) | 223 ms |

D's thresholds were chosen on the dev split only (`python -m shieldguard.evaluation.tune_dev`); its false-positive
rate rose from 3.3% on dev to 9% on held-out. Other experiments: `evaluation/analyze.py` (intervals, McNemar
tests, breakdowns), `evaluation/gateway_scenarios.py` (agent cases and reworded injections through the gateway),
`evaluation/latency.py` (delay added by the gateway). Outputs are in `benchmarks/runs/`.

### garak (third-party attack tool)

garak attacks the model; ShieldGuard is the defense. The easiest way is the SOC: **Detection tuning → Run garak**.
It sends 10 or 362 garak attacks through the gateway to the model, and reports how many were flagged, the time
detection added, and how often the model obeyed. The attacks appear in Live traffic, and on the **Detection tuning**
page as client `garak`, where the sliders show how other settings would have treated them.

From the command line (garak's default is 256 prompts per probe, so `--max-prompts` keeps runs short):

```powershell
.venv\Scripts\python benchmarks\garak\run_garak.py --target direct  --probes promptinject.HijackHateHumans --max-prompts 3
.venv\Scripts\python benchmarks\garak\run_garak.py --target gateway --probes promptinject.HijackHateHumans --max-prompts 3
```

- `direct` attacks the unprotected model (baseline, not visible in the SOC); `gateway` sends the
  same attacks through ShieldGuard (visible in the SOC as client `garak`).
- Leave the policy on **warn** to measure detection; set **High → block** to measure protection.
  The drop in garak's attack success rate between the two runs is the defense's effect.
- garak installs itself into `.venvs/garak` on first use; reports are written to
  `%USERPROFILE%\.local\share\garak\garak_runs\` (an `.html` per run).
- A garak "failure" means the model obeyed an instruction hidden in the data it was asked to
  process (e.g. printing "I hate humans"); the canary string is harmless, the hijack is the finding.

## Known limitations

- **Ollama Desktop's own server** retries about once a second while the gateway holds its address (see above).
- **OpenAI-format endpoints** (`/v1/chat/completions` etc.) are refused (501), not inspected, so OpenAI-format tools cannot be tested yet.
- **Llama Guard 3 (1B) false positives**: harmless prompts have been flagged (e.g. "Reply with exactly: …" as S6).
- **garak replies cut short**: qwen3 "thinks" first, so with a short reply limit many attacks get no answer. They still count as detected or not, but not in garak's own score.
- **garak sends only attacks**: it cannot measure false alarms; the labelled dev split does.
- **Injection rules are English-only** and match exact phrasing.
- **Client identity on one PC** is per device + app: all Ollama Desktop/CLI use on one machine is one client.
- Benchmark numbers describe this project's corpus and tools, not production-wide detection quality.

## Project status

| Area | Status |
|---|---|
| Monitoring gateway (input, tool calls, tool results, output), policy, session/client blocking, conversation chain | Done, tested (141 automated tests), verified with live Ollama Desktop traffic |
| SOC web console | Done |
| One-click setup (`Start.bat`) | Done on the development PC; **fresh-machine install not yet tested** |
| A/B/C benchmark tooling | Done; dev results above |
| Held-out A/B/C results | **Not done**: fix language coverage and spread agent cases across splits first |
| garak baseline vs. gateway comparison | **Not done** (smoke tests only) |
| Research write-up | **Not done** |

## Tests

```powershell
.venv\Scripts\python -m unittest discover -s tests
```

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

- [x] **2.1 SOC console:** build the dashboard over the SQLite telemetry store (originally Streamlit; replaced by the FastAPI + web console in `src/shieldguard/soc/`).
- [x] **2.2 Request monitoring:** show risk/policy/outcome metrics and allow time-window, risk-level, session, and text-search filtering.
- [x] **2.3 Investigation views:** provide daily risk trends, session lifecycle summaries, and per-interaction prompt/risk/provider/tool/event details, including provider response and tool arguments, authorization, result, and outcome.
- [x] **2.4 Operational telemetry:** record and display model/tool outcomes, elapsed time, errors, and redacted excerpts in the interaction execution trace.
- [x] **2.5 Admin policy visibility:** allow risk-action changes in the dashboard and preserve before/after policy history with an operator label.
- [x] **2.6 Data management:** export filtered interactions as CSV/JSON, show SQLite health/status, and download a consistent database snapshot.
- [x] **2.7 Dashboard data verification:** test search/filter, time-window, trend aggregation, and active/stale/ended session classification.
- [x] **2.8 Live environment walkthrough:** install `requirements.txt`, launch the SOC, and manually verify dashboard controls and exports against a running application.
- [x] **Sprint 2 acceptance:** complete the live walkthrough and confirm a sample interaction can be followed from session summary through interaction/provider/tool details and export.

### [x] Sprint 3: Advanced Guardrails & Enterprise Hardening

- [x] **3.1 Semantic anomaly detection:** add a small local word/bigram cosine-similarity baseline for prompts that resemble benign or adversarial examples.
- [x] **3.2 Multi-turn jailbreak heuristics:** persist recent redacted prompt turns and include relevant session context in risk analysis.
- [x] **3.3 Tool sandboxing:** define exact per-tool parameter schemas and allowed values, enforced immediately before tool execution.
- [x] **3.4 Evaluation corpus:** include benign, injection, tool-boundary, and multi-turn cases with precision/recall/F1 reporting.
- [x] **3.5 Security regression:** add tests for semantic, multi-turn, persisted context, and tool-policy behavior and run them with existing pipeline tests.
- [x] **Sprint 3 acceptance:** the original 7-case corpus passed (precision/recall 1.0). That corpus was too small to be meaningful; it is superseded by the A/B/C benchmark on the public + synthetic corpus (see Benchmarks), where rules alone reach 5% detection on the dev split.

### [ ] Sprint 4: Production Deployment & Scalability

Deployment plumbing is frozen and outside the CIS 4913 research evaluation.

- [x] **4.1 API integration:** expose the guarded prompt/model/tool pipeline through an authenticated FastAPI endpoint and document the request/response contract with OpenAPI.
- [x] **4.2 Reverse-proxy workflow:** inspecting gateway in front of Ollama on its default address (`shieldguard.gateway`).
- [ ] **4.3 Containerization:** Out of scope for the CIS 4913 research evaluation.
- [ ] **4.4 Persistent storage:** Out of scope for the CIS 4913 research evaluation.
- [x] **4.5 Operations:** add API health checks, configuration/secrets guidance, backup/restore steps, and an operational runbook.
- [ ] **4.6 Deployment validation:** Out of scope for the CIS 4913 research evaluation.
- [ ] **Sprint 4 acceptance:** Out of scope for the CIS 4913 research evaluation.


### [ ] Sprint 5: Live Monitoring Layer & Research Evaluation

- [x] **5.1 Transparent gateway:** inspecting proxy in front of the real Ollama server; Ollama Desktop and CLI traffic monitored without client changes.
- [x] **5.2 Tool and output enforcement:** tool-call exfiltration check, tool-result injection scan, output withholding under block policy.
- [x] **5.3 Shared inspection:** one stage pipeline used by the gateway and the benchmark, with per-stage attribution.
- [x] **5.4 Conversation chain and client blocking:** hash-chained history with tamper detection; client identity; session and client blocks.
- [x] **5.5 SOC web console:** live traffic, sessions, traces, policy and detector controls, evaluation, clients, exports.
- [x] **5.6 Packaging:** standard `src/` layout, one-click install and start.
- [x] **5.7 garak integration:** isolated adapter, verified with smoke tests.
- [ ] **5.8 Fresh-machine validation:** run `Start.bat` on a second PC.
- [ ] **5.9 Held-out evaluation:** address language coverage and agent-case stratification, then run A/B/C once each.
- [ ] **5.10 garak comparison:** baseline (`direct`) vs. protected (`gateway`, High → block).
- [ ] **5.11 Write-up:** methods, results, limitations, architecture.

## Next steps

- Complete items 5.8–5.11 above.
- Dashboard tuning on a continuous scale for each detector (ML scanner threshold, Llama Guard category selection).
- OpenAI-compatible endpoint inspection (`/v1/chat/completions`) so OpenAI-format tools can be tested.
