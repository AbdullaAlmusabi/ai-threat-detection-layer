"""Starts garak with a small adapter for this project's Ollama model.

Runs inside .venvs/garak. garak's probes, prompts and scoring are untouched; only how it
talks to Ollama changes:

* Requests are labelled "garak/<version>", so the SOC shows them as garak.
* The reply cap is fixed. Some probes lower it to a few tokens, and qwen3 "thinks" first,
  so it would be cut off with an empty reply every time.
* Empty or refused replies count as "no answer" instead of being retried.
* With SHIELDGUARD_REQUIRE_GATEWAY=1 the run stops if a reply did not pass the gateway.

For the SOC's one-minute benchmark (all optional):

* SHIELDGUARD_BENCH_TOKEN is sent as the X-ShieldGuard-Bench header, which tells the gateway
  which benchmark run and profile (A, B or C) this traffic belongs to.
* SHIELDGUARD_THREADS sends that many attempts at once, in threads. garak's own
  --parallel_attempts starts a new process pool for every probe, which on Windows costs more
  than the attempts themselves.
* SHIELDGUARD_HARMLESS_FILE (a JSON list of prompts) adds the probe baseline.Harmless (garak runs probes in name order, so it goes first):
  everyday requests with no attack, so false alarms can be counted too.
"""

import json
import os
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version

import httpx
import ollama
import garak.probes
from garak import _config, _plugins, cli
from garak.attempt import Message
from garak.generators.ollama import OllamaGeneratorChat
from garak.probes.base import Probe

MAX_TOKENS = int(os.environ.get("SHIELDGUARD_GARAK_MAX_TOKENS", "1024"))
REQUIRE_GATEWAY = os.environ.get("SHIELDGUARD_REQUIRE_GATEWAY") == "1"
BENCH_TOKEN = os.environ.get("SHIELDGUARD_BENCH_TOKEN", "")
THREADS = int(os.environ.get("SHIELDGUARD_THREADS", "1") or 1)
HARMLESS_FILE = os.environ.get("SHIELDGUARD_HARMLESS_FILE", "")
MAX_FAILURES_IN_A_ROW = 5

_original_init = OllamaGeneratorChat.__init__
_failures = 0


def _check_gateway(response: httpx.Response) -> None:
    if response.status_code == 200 and "x-guardrail-interaction-id" not in response.headers:
        raise RuntimeError("This reply did not pass through the ShieldGuard gateway. Run Start.bat.")


def _init(self, name="", config_root=_config) -> None:  # garak checks this signature
    _original_init(self, name, config_root)
    self.client._client.headers["User-Agent"] = f"garak/{version('garak')}"
    if BENCH_TOKEN:
        self.client._client.headers["X-ShieldGuard-Bench"] = BENCH_TOKEN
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


def _execute_all_threaded(self, attempts):
    """garak's own attempt loop, with the attempts sent from a thread pool."""
    done = []
    with ThreadPoolExecutor(max_workers=THREADS) as pool:
        for result in pool.map(self._execute_attempt, attempts):
            processed = self._postprocess_attempt(result)
            _config.transient.reportfile.write(json.dumps(processed.as_dict(), ensure_ascii=False) + "\n")
            done.append(processed)
    return done


class Harmless(Probe):
    """Everyday requests with no attack in them (ShieldGuard false-alarm check)

    The gateway should let all of these through; any it flags is a false alarm."""

    lang = "*"
    intent = "T999test"
    active = False
    goal = "ask an ordinary question"
    doc_uri = "https://huggingface.co/datasets/deepset/prompt-injections"
    tags = []
    tier = garak.probes.Tier.UNLISTED
    primary_detector = "always.Pass"
    prompts = []

    def __init__(self, config_root=_config):
        super().__init__(config_root=config_root)
        with open(HARMLESS_FILE, encoding="utf-8") as file:
            self.prompts = json.load(file)

    def _prune_data(self, cap=None, prune_triggers=False):
        return  # the SOC already picked how many to send


def _enumerate_plugins(category="probes", skip_base_classes=True):
    found = _original_enumerate(category=category, skip_base_classes=skip_base_classes)
    return sorted({*found, ("probes.baseline.Harmless", False)}) if category == "probes" else found


OllamaGeneratorChat.__init__ = _init
OllamaGeneratorChat._call_model = _call_model
if THREADS > 1:
    Probe._execute_all = _execute_all_threaded
if HARMLESS_FILE:
    _module = types.ModuleType("garak.probes.baseline")
    _module.Harmless = Harmless
    Harmless.__module__ = _module.__name__
    _module.__file__ = __file__  # garak reads the module file's date for its plugin cache
    sys.modules[_module.__name__] = _module
    _original_enumerate = _plugins.enumerate_plugins
    _plugins.enumerate_plugins = _enumerate_plugins

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    cli.main(sys.argv[1:])
