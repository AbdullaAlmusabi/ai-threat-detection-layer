# Hardening progress

**8 of 8 tasks done.** Next: the final check, which needs you.

Details of each task are in [hardening-plan.md](hardening-plan.md).

| # | Task | Status | Tests | Notes |
|---|---|---|---|---|
| 1 | Refuse requests the gateway cannot read | Done | 93 pass | Strict parser in `gateway/requests.py`. Requests with messages but no user message are refused for now; Task 2 inspects them instead. |
| 2 | Inspect every message | Done | 101 pass | Also inspects assistant messages the conversation chain cannot verify (made-up history), which the plan did not list. Older messages are rechecked only when some risk level is set to block. |
| 3 | Enforce tool permissions | Done | 105 pass | Default list: `web_search`, `web_fetch`. Ollama Desktop's real tool names are still unconfirmed: no tool calls are in the live logs, so the final check includes a web search. |
| 4 | Block when the ML scanner fails | Done | 109 pass | Failures block but do not raise the risk level, so the benchmark still counts them as errors. |
| 5 | Fix reply scanning | Done | 112 pass | Thinking is checked for data formats only (keys, tokens, personal data), not phrases, to avoid false alarms. |
| 6 | Detect edited log entries | Done | 115 pass | A copy of the live database still verifies; its 72 existing rows show as "logged before this check existed". |
| 7 | Login page for IT admins | Done | 121 pass | Login `admin` / `Admin` (change with `SOC_ADMIN_PASSWORD` in `.env`). Checked on a test server; the look of the page still needs a check in your browser. |
| 8 | Detection tuning page | Done | 134 pass | Benchmark numbers match the plan's table. On the dev split Auto-tune suggests similarity 0.10 and ML 0.90: 26 of 55 attacks caught (now 17), 3 false alarms (now 2). The estimates leave out PII and tool checks, which no slider changes. |
| - | Final check with the user | Needs you | | |

Status is one of: To do, In progress, Done, Needs you.

## Needs you

The final check needs you at the keyboard:

1. Run Stop.bat, then Start.bat, so the new code is running.
2. Open the SOC (http://127.0.0.1:8501) and sign in with `admin` / `Admin`. Check that the login page looks right, then sign out and back in.
3. In Ollama Desktop, send a normal message, a follow-up, an image, and a web search. Then check that all four show in Live traffic. The web search shows Ollama Desktop's real tool names; if they are not `web_search` / `web_fetch`, add them under Approved tools on Detection tuning.
4. Open Detection tuning and move the similarity slider. With the ML scanner on, the first visit scores past messages in the background, which takes about 0.2 s per message.

## Log

- 2026-12-04: Plan written. Host check already finished; 88 tests pass.
- 2026-12-04: Task 1 done. Odd key case, duplicate keys, extra text after the JSON and bad roles now get HTTP 400; the model receives the re-encoded request. 93 tests pass.
- 2026-12-04: Task 2 done. Every new or unverified message is inspected; blocked earlier messages are removed before forwarding; system prompts, prefills, tool messages and all generate fields are checked; results are cached. 101 tests pass.
- 2026-12-04: Task 3 done. Tool calls not on the approved list are flagged (High by default) and removed under block; the list and risk level are editable in the SOC. 105 tests pass.
- 2026-12-04: Task 4 done. An ML scanner failure now blocks input, tool results and tool calls; the model loads once even under concurrent requests. 109 tests pass.
- 2026-12-04: Task 5 done. Words like "password" alone no longer flag replies; secrets in the model's thinking are withheld under block and never stored. 112 tests pass.
- 2026-12-04: Task 6 done. Each interaction write seals the saved row in the audit chain in the same transaction; the System page reports edited and deleted entries. 115 tests pass.
- 2026-12-04: Task 7 done. The SOC needs a sign-in (5 wrong tries lock it for a minute); sign-ins are audited; the gateway's /admin routes are refused in local mode. 121 tests pass.
- 2026-12-04: Task 8 done. New Detection tuning page with live estimates, a below/within/above meter, before/after benchmark numbers, example messages and Auto-tune. ML threshold setting added; llm-guard pinned to 0.3.15. 134 tests pass. Final check is waiting for the user.
- 2026-12-04: Added "Run garak" to the Evaluation page (attacks go through the gateway to the model). Fixed: logged times left out input inspection; new traffic reset unsaved sliders. A 363-attack test run worked. 139 tests pass. README updated.
- 2026-12-04: The SOC now keeps full prompts and answers (redacted, up to 20,000 characters) and the model's reasoning, at the user's request; this replaces the Task 5 rule not to store reasoning. Fixed: the leak check only read the first 500 characters of an answer. Needs fixing by the user: an earlier test run set the live approved tools to `custom_tool`. 141 tests pass.
- 2026-12-04: Removed the Evaluation page. The garak box on Detection tuning now shows garak's terminal output and links to garak's own report. 141 tests pass.
