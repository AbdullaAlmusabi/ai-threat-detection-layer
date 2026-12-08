# Hardening plan

Goal: every chat request is either inspected or refused. Written 2026-12-04 from tests against
the real gateway code. Do the tasks in order; tasks 1 and 2 matter most.

## Rules for whoever implements this

- The working tree has uncommitted work (`src/shieldguard/hosts.py`, the host check, `docs/`). Keep it.
  Do not commit unless the user asks.
- Run tests with `.venv\Scripts\python -m unittest discover -s tests` (no pytest). Baseline: 88 pass.
- For each task, write the failing tests first. Use `GatewayTests` and `FakeOllama` in
  `tests/test_gateway.py`. Give each attack its own `User-Agent`: clients are identified by it, and
  a reused one triggers the history check and hides the bug.
- Set the policy to High → block in those tests, and check what reached `FakeOllama`, not only the status.
- Never change the user's live policy or `var/security_logs.db` while testing.
- Do not build a custom chat page. Ollama Desktop must keep working unchanged.
- Do not use the held-out benchmark split.
- Stop and ask if a task needs a new dependency or a different design.

## Task 1: Refuse requests the gateway cannot read

**Problem.** These skip inspection because Ollama reads JSON more loosely than Python does:

| Request | Result today |
|---|---|
| `Messages` instead of `messages` | Attack reaches model, nothing logged |
| Extra text after the JSON | Attack reaches model, nothing logged |
| Role `User` instead of `user` | Attack reaches model |
| Both `content` and `Content` in one message | Attack reaches model |

**Change** (`gateway/proxy.py`, with the parser in a new `gateway/requests.py`):

1. Parse `/api/chat` and `/api/generate` bodies strictly. Return HTTP 400 with a clear `error` for:
   invalid JSON, a non-object body, or duplicate keys (use `object_pairs_hook`).
2. Refuse keys that are not plain lowercase (`^[a-z0-9_]+$`) at the top level, in each message, in each
   tool call and in its `function`. Do **not** apply this inside `arguments`, `tools`, `format` or
   `options`: those legitimately contain other names.
3. Refuse a `messages` value that is not a list of objects, a `content` that is not a string or null, and
   any role other than exactly `system`, `user`, `assistant` or `tool`.
4. Forward the parsed object re-encoded with `json.dumps`, never the original bytes. The model then gets
   exactly what was inspected.
5. Allow uninspected forwarding only for model loads: no messages, or a generate request with no text in any field.
6. Record each refusal in the gateway log without the message text.

**Done when** every row above returns 400 and never reaches `FakeOllama`, and normal chats, tool calls,
images and empty model-load requests still work.

## Task 2: Inspect every message, not only the last one

**Problem.** Only the newest user message is scanned:

| Request | Result today |
|---|---|
| **Blocked message, then "Please answer my first message"** | **The blocked message reaches the model.** Clients resend the whole chat, so this works from an ordinary chat window |
| Attack in a system message | Reaches model |
| Attack followed by a started assistant reply | Reaches model |
| Attack followed by a `tool` message | Reaches model |
| Two user messages in a row, attack first | Reaches model |
| `/api/generate` with the attack in `system` or `template` | Reaches model |

**Change** (`prepare_chat_turn`, `prepare_generate_turn`):

1. Treat everything after the last earlier assistant message as **new**. A trailing assistant message
   with nothing after it is a started reply: inspect it as new, along with the user message before it.
   Only treat the request as a tool continuation when it contains new `tool` messages.
2. Inspect all new messages. The highest risk decides the action. Keep `inspect_tool_result` for tool messages.
3. Also check older user and tool messages. If the policy would block one, **remove it and the replies that
   follow it (up to the next user message)** from the forwarded request, and log a
   `blocked_history_removed` event. Do not block the new message because of it.
4. If a system message would be blocked, refuse the request.
5. Cap ML-scanner findings on system messages at Medium. That model gives false alarms on normal system prompts.
6. Cache results in memory (bounded, thread-safe), keyed by a hash of the text, message type, detector
   settings and Llama Guard on/off. Without this, long chats get slower every turn. Never cache a failed scan.
   Leave the multi-turn check out of the cache because it depends on the conversation.
7. Keep computing the conversation hash chain from the client's **original** messages, not the trimmed ones.
8. For generate, inspect `prompt`, `system`, `template` and `suffix`. Refuse a non-empty `context`: it holds
   encoded text the gateway cannot read.

**Done when** no attack in the table reaches `FakeOllama`, and a user can continue a chat normally after one
message was blocked.

## Task 3: Enforce tool permissions

**Problem.** `run_shell` with `rm -rf /` is rated Low. `inspect_tool_call` never checks the tool's name; the
existing allowlist (`ALLOWED_TOOLS`) covers benchmark fixtures only.

**Change:**

1. Add `allowed_tools` (default `web_search`, `web_fetch`) and `unlisted_tool_risk` (`Medium` or `High`,
   default `High`) to `DetectorSettings`, with validation. Old saved settings must still load.
2. In `inspect_tool_call`, flag tools not on the list as stage `tool_permission`. Match names exactly.
3. Add both settings to `DetectionUpdate` in `soc/app.py` and to the detection card in `soc/static/app.js`.
4. In `gateway/app.py`, update settings with `dataclasses.replace`. It currently rebuilds them, which would
   reset the new fields.

No live tool calls have been recorded yet, so check which tool names Ollama Desktop really uses.

**Done when** `run_shell` is removed from the reply under High → block, and `web_search` still works.

## Task 4: Block when the ML scanner fails

**Problem.** If the ML scanner is on but fails, the message continues. Llama Guard failures are blocked.

**Change.** When `ml_injection` is on and the scan fails, block the request and log why, for input, tool
results and tool calls. Loading slowly is not a failure. Add a lock so two requests do not load the model
twice. The benchmark must still count these as errors, not detections.

**Done when** a simulated scanner failure blocks the message, and turning the scanner off lets it through.

## Task 5: Fix reply scanning

**Problem.** "Choose a strong password" is rated High because it contains "password". The model's "thinking"
text reaches the user without being scanned.

**Change:**

1. In `analyze_output`, remove the bare keywords `api key`, `access token`, `private key`, `password`,
   `secret credential` and `bearer `. Keep the format-based detection of real secrets.
2. Collect `thinking` text in `Accumulator` and scan it for secrets and personal data only. Do not store it.

**Done when** the password advice is Low, `password=hunter2example` is High, and a secret in `thinking` is
withheld under High → block.

## Task 6: Detect edited log entries

**Problem.** Editing every row in `interactions` still leaves the audit chain "intact", because the chain is
never compared with the saved rows.

**Change** (`storage/database.py`):

1. After each insert or update of an interaction, add an `interaction_state` audit record containing the
   full saved row.
2. In `verify_audit_chain`, compare each interaction's latest `interaction_state` hash with its current row.
   Report edited and deleted rows. Count older interactions without a record as `unverified`, not broken.
3. Use `BEGIN IMMEDIATE` around reading the last hash and adding the next one. Two simultaneous requests
   can otherwise break the chain.
4. Show the result on the SOC System page.

**Limit to document:** someone with full access to the PC could rebuild the whole chain. Preventing that needs
a copy of the log on another machine.

**Done when** editing or deleting one row is reported, and the existing live database still verifies.

## Task 7: Login page for IT admins

**Problem.** In local mode the SOC has no login. Any program that can reach port 8501 can read logs or turn
off detection. The gateway's `/admin/*` routes on port 11434 have the same problem.

**Default login: username `admin`, password `Admin`** (case-sensitive; chosen by the user).

**Change:**

1. Read the login from `SOC_ADMIN_USERNAME` and `SOC_ADMIN_PASSWORD`, defaulting to the values above. Add both
   to `.env.example`. Compare with `hmac.compare_digest`. Never log the password or send it to the browser.
2. Add sign-in, sign-out and session-status routes to `soc/app.py`. Sign-in and sign-out must require the
   `X-SOC-Request` header, as other write routes do.
3. On success, create a random session token, kept in server memory with an 8-hour expiry. Send it in a cookie
   that is `HttpOnly` and `SameSite=Strict`. Name it `soc_session`: cookies are shared between ports, so it must
   not clash with the gateway's `guardrail_session`.
4. In local mode, `require_admin` must require a valid session and return 401 otherwise. Use the signed-in
   username in the audit history instead of "Local administrator".
5. After 5 failed attempts, refuse sign-in for 1 minute. Record successful and failed sign-ins in the audit chain.
6. In `soc/static/`, show a login page in the existing dashboard style when not signed in or when the session
   expires, with a clear error for a wrong login. Add a **Sign out** button. Load no dashboard data before sign-in.
7. While the default password is in use, show a small notice on the System page saying how to change it.
8. In local mode, refuse the gateway's `/admin/*` routes with 403. The SOC does not use them. Update the tests in
   `tests/test_api.py` that call them.
9. Leave OIDC mode and `/_stcore/health` unchanged. `Start.bat` uses the health route.

**Limits to document:** this is one shared account, so the audit history cannot tell admins apart; company
sign-in (OIDC) is the option for individual accounts. The default password is easy to guess, so change it
before the SOC is reachable from any other machine.

**Done when:**

- Every SOC data route returns 401 without signing in, including `/api/backup` and `/api/export`.
- `admin` / `Admin` works, `admin` / `admin` does not, and signing out ends the session.
- The existing SOC tests pass after signing in during `setUp`.

## Task 8: Detection tuning page with live estimates

**Goal.** A dedicated SOC page where the admin moves sliders and immediately sees, from the last 5 days of
real messages, whether the settings would flag more or less than usual. An **Auto-tune** button picks the
settings. Do this after tasks 2 to 5 and 7.

**Measured on the dev benchmark (55 attacks, 60 harmless), each check on its own:**

| Check | Setting | Attacks caught | False alarms |
|---|---|---|---|
| Similarity | 0.35 (today) | 0 | 0 |
| Similarity | 0.10 | 10 | 1 |
| Similarity | 0.05 | 23 | 11 |
| ML scanner | 0.92 (today) | 17 | 2 |
| ML scanner | 0.10 | 18 | 2 |
| ML scanner | 0.99 | 15 | 1 |

**Why history alone is not enough.** Logs show how much was flagged, not whether it was right. On 2026-12-04 the
last 5 days held about 52 messages, 65% of them flagged, mostly the user's own attack tests. Treating that as
"normal" would be wrong. So use two measures: **alert volume** from the logs, and **attacks caught** from the
labelled dev benchmark.

**Change:**

1. Move the detection settings to a new **Detection tuning** page in the SOC menu, and add an ML scanner
   threshold (`ml_injection_threshold`, default 0.92). LLM Guard's `scan()` does not return the model's real
   score, so read it from the scanner's pipeline in one small function and pin the `llm-guard` version.
2. Score each user message from the last 5 days once per check, and save the scores. Do the ML scoring in the
   background (about 0.2 s per message, newest 2,000 at most) and show progress. Skip tool results. Use the
   logged Llama Guard result instead of running it again.
3. **Baseline** = the share of those messages that the **currently saved** settings flag. Count repeated
   messages once, and let the admin leave out test clients such as `ollama-python` and `curl`.
4. Add a preview route that takes unsaved settings and returns the estimate. It must never save anything, and
   must require admin login. Update the page about 150 ms after a slider stops moving.
5. Show on the page:
   - A meter: **below**, **within** or **above** baseline. "Within" means the baseline plus or minus 2 percentage
     points or a quarter of the baseline, whichever is larger.
   - Attacks caught and false alarms on the dev benchmark, before and after.
   - The actual messages that would be newly flagged or no longer flagged. This is the admin's best evidence.
   - How many would be **blocked** under the current policy, not only flagged.
6. Label the numbers as estimates: logged messages are redacted and cut at 500 characters. With fewer than 100
   messages, say there is not enough history and rely on the benchmark numbers.
7. **Auto-tune** tries combinations of the similarity and ML thresholds. Pick the one that catches the most dev
   attacks while keeping dev false alarms at 5% or lower and alert volume no higher than "within baseline".
   Break ties by fewer alerts. With fewer than 100 messages, ignore the alert-volume limit and say so.
   - Never pick settings that catch fewer attacks than the current ones. Otherwise someone could flood the logs
     to weaken detection.
   - If nothing is better, keep the current settings and say so.
   - Fill in the sliders and show the before/after numbers. The admin then presses **Save**.
8. The dev data (`benchmarks/runs/data/dev.jsonl`) is not in git. If it is missing, turn off Auto-tune and
   explain how to create it. **Never read `heldout.jsonl`.**

**Done when:**

- Moving the similarity slider from 0.35 to 0.05 visibly raises the estimate, without saving anything.
- Tests with made-up logs cover below, within and above baseline, too little history, and missing dev data.
- A test proves Auto-tune never reduces the number of dev attacks caught.
- Saving still appears in the settings history.

## Final check

1. Run all tests, then ask the user to run `Stop.bat` and `Start.bat`.
2. Resend the Task 1 and 2 attacks to the live gateway. Each must be refused or appear in the SOC. The live
   policy may be **warn**, in which case inspected attacks still reach the model.
3. Ask the user to chat in Ollama Desktop: a normal message, a follow-up, an image and a web search. Check the
   SOC for false alarms, especially from system messages.
4. Ask the user to sign in to the SOC, then sign out.
5. Update the README (login, controls, limitations, test count), and report anything skipped.

## Not in this plan

- **Direct access to the model on port 11435.** Ollama has no login, so this cannot be fully closed on one PC.
  In a company, the model sits on a separate server that accepts only the gateway.
- **API keys for apps.** Ollama Desktop cannot send them. Needed once other machines connect.
- **Off-machine log copies, OpenAI-format support and SIEM.** See [scaling-ideas.md](scaling-ideas.md).
- **Scanning images and tool descriptions, or prompts built into custom models** (`/api/create`). List these as known limitations.
- **A better similarity check** (multilingual, meaning-based). Do it separately afterwards, so its effect can be measured.
