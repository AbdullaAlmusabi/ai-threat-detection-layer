# ShieldGuard

## Current work: the hardening plan

- Plan: `docs/hardening-plan.md`. Progress: `docs/hardening-progress.md`.
- The user wants this plan carried out without being asked for each task. When they say "continue" or "start",
  or a `/loop` runs, read both files and work through the remaining tasks in order.
- For any other request, do that request first, then mention the next unfinished task in one line.

For each task:

1. Set it to **In progress** in the progress file.
2. Follow the plan, including its rules and "Done when" list.
3. Run all tests: `.venv\Scripts\python -m unittest discover -s tests`
4. Set it to **Done** only when the whole "Done when" list is met and all tests pass. Record the test count,
   anything skipped, the "x of 8" line and a short log entry.
5. Go straight to the next task. Do not stop to ask whether to continue.

If a task was left **In progress**, check `git status` and `git diff` first, then finish it.

Stop only when a task needs the user, tests fail and cannot be fixed, or everything is done. Set the task to
**Needs you**, and write what is needed under "Needs you" in the progress file. If a `/loop` is running, end it.

Do not commit, or stop or restart the user's running services, unless the user asks.

When all tasks and the final check are done, remove this section.
