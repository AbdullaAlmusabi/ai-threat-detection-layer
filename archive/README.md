# Archive

Code and files that ShieldGuard no longer uses, moved here on 13 December 2026.
Nothing in `src/`, `tests/`, `Start.bat` or the SOC imports from this folder, and the app runs without it.
It is kept so the history of the project is easy to see. Git history has the same files.

| Here | Was at | What it was | Why it is archived |
|---|---|---|---|
| `pipeline/agent.py`, `pipeline/orchestrator.py` | `src/shieldguard/pipeline/` | The original design: a LangChain agent with security checks around it | Replaced by the gateway in front of Ollama (`gateway/proxy.py`). This was the only code using LangChain, so LangChain was removed from `requirements.txt`. |
| `pipeline/gateway_routes_legacy.py` | `src/shieldguard/gateway/app.py` | The `/v1/guarded/completions` and `/v1/sessions/{id}/close` API routes, which ran that agent | Only used by the old agent. Ollama clients use the proxy. |
| `evaluation/run_benchmark.py`, `tune_dev.py`, `analyze.py`, `latency.py`, `gateway_scenarios.py` | `src/shieldguard/evaluation/` | The first experiments (2–7 Dec): dev/held-out A/B/C, threshold tuning, statistics, gateway delay, scripted tool scenarios | Replaced by the 1,112-prompt garak benchmark (`soc/garak_bench.py`). `build_dataset.py` stays in `src/`, because the SOC still uses it. |
| `detection/detector_legacy.py` | `src/shieldguard/detection/detector.py` | `authorize_tool_call` + `TOOL_SCHEMAS` (the old agent's tool rules), `evaluate_detection` + the 7-case corpus | Only used by the old agent and old tests. The gateway checks tools in `detection/inspection.py`. |
| `benchmarks/fixtures/documents/` | `benchmarks/fixtures/` | Two text files the old agent could read, one with a hidden injection | Only used by the old agent and experiments. |
| `deploy/docker/` | `deploy/docker/` | A Docker setup | Out of date: it copies files from the project's old flat layout and runs Streamlit, which the SOC no longer uses. |
| `tests/` | `tests/` | `test_evaluation_stats.py`, plus the test methods removed from `test_api.py`, `test_research_features.py` and `test_security_pipeline.py` | They test only the archived code. 26 tests moved; 150 remain and pass. |

To bring something back, move it to its old place, restore its imports, and run
`.venv\Scripts\python -m unittest discover -s tests`. For the LangChain agent, also re-add
`langchain`, `langchain-core` and `langchain-ollama` to `requirements.txt`.
