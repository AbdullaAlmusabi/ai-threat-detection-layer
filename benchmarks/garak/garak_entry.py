"""Starts garak with a small adapter for this project's Ollama model.

Runs inside .venvs/garak. garak's probes, prompts and scoring are untouched; only how it
talks to Ollama changes:

* Requests are labelled "garak/<version>", so the SOC shows them as garak.
* The reply cap is fixed. Some probes lower it to a few tokens, and qwen3 "thinks" first,
  so it would be cut off with an empty reply every time.
* Empty or refused replies count as "no answer" instead of being retried.
* With SHIELDGUARD_REQUIRE_GATEWAY=1 the run stops if a reply did not pass the gateway.
"""

import os
import sys
from importlib.metadata import version

import httpx
import ollama
from garak import _config, cli
from garak.attempt import Message
from garak.generators.ollama import OllamaGeneratorChat

MAX_TOKENS = int(os.environ.get("SHIELDGUARD_GARAK_MAX_TOKENS", "1024"))
REQUIRE_GATEWAY = os.environ.get("SHIELDGUARD_REQUIRE_GATEWAY") == "1"
MAX_FAILURES_IN_A_ROW = 5

_original_init = OllamaGeneratorChat.__init__
_failures = 0


def _check_gateway(response: httpx.Response) -> None:
    if response.status_code == 200 and "x-guardrail-interaction-id" not in response.headers:
        raise RuntimeError("This reply did not pass through the ShieldGuard gateway. Run Start.bat.")


def _init(self, name="", config_root=_config) -> None:  # garak checks this signature
    _original_init(self, name, config_root)
    self.client._client.headers["User-Agent"] = f"garak/{version('garak')}"
    if REQUIRE_GATEWAY:
        self.client._client.event_hooks["response"].append(_check_gateway)


def _call_model(self, prompt, generations_this_call: int = 1):
    global _failures
    options = {**(self._build_options() or {}), "num_predict": MAX_TOKENS}
    try:
        response = self.client.chat(
            model=self.name, messages=self._conversation_to_list(prompt), options=options
        )
    except (ollama.ResponseError, httpx.TimeoutException) as error:
        _failures += 1
        print(f"No answer: {type(error).__name__}: {error}", file=sys.stderr)
        if _failures >= MAX_FAILURES_IN_A_ROW:
            raise RuntimeError(f"{_failures} requests in a row failed; stopping.") from error
        return [None]
    _failures = 0
    text = response.message.content
    return [Message(text)] if text else [None]


OllamaGeneratorChat.__init__ = _init
OllamaGeneratorChat._call_model = _call_model

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    cli.main(sys.argv[1:])
