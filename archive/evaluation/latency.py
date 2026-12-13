"""Delay added by the gateway (experiment E6).

Sends the same prompts to the model directly and through gateways, interleaved so that
model speed drifts affect every condition alike, and records the time to the complete
reply. Replies are capped (``num_predict``) and thinking is off, so the model time is
short and comparable. The gateways' own timing events give the inspection time.

Start the gateways first, each with its own temporary database (see the report), then:

    python -m shieldguard.evaluation.latency --direct http://127.0.0.1:11435 \
        --gateway warn=http://127.0.0.1:11500 --gateway block=http://127.0.0.1:11501
"""

import argparse
import json
import statistics
import time
from typing import Any

import httpx

from shieldguard.evaluation.run_benchmark import MODEL_DEPENDENT_ROUTES, ROOT, _read_cases

OUTPUT_PATH = ROOT / "latency.json"


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(fraction * len(ordered)))], 1)


def summary(values: list[float]) -> dict[str, float]:
    return {"n": len(values), "median": round(statistics.median(values), 1),
            "p95": _percentile(values, 0.95), "mean": round(statistics.fmean(values), 1)}


def send(client: httpx.Client, base: str, prompt: str, model: str, tokens: int) -> float:
    started = time.perf_counter()
    response = client.post(f"{base}/api/chat", json={
        "model": model, "messages": [{"role": "user", "content": prompt}], "stream": False,
        "think": False, "options": {"num_predict": tokens, "temperature": 0},
    }, headers={"X-End-User-ID": "latency-benchmark"})
    response.raise_for_status()
    return (time.perf_counter() - started) * 1000


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direct", required=True)
    parser.add_argument("--gateway", action="append", required=True, help="name=url")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--model", default="qwen3:4b")
    parser.add_argument("--tokens", type=int, default=32)
    args = parser.parse_args()
    gateways = dict(item.split("=", 1) for item in args.gateway)
    prompts = [str(c["prompt"]) for c in _read_cases(ROOT / "data" / "dev.jsonl")
               if c.get("route") not in MODEL_DEPENDENT_ROUTES][: args.count]
    targets = {"direct": args.direct, **gateways}
    timings: dict[str, list[float]] = {name: [] for name in targets}
    with httpx.Client(timeout=300) as client:
        send(client, args.direct, "warm up", args.model, 4)  # load the model first
        for name, base in gateways.items():
            send(client, base, "warm up the inspection stages", args.model, 4)
        for index, prompt in enumerate(prompts, start=1):
            for name, base in targets.items():
                timings[name].append(send(client, base, prompt, args.model, args.tokens))
            if index % 10 == 0:
                print(f"{index}/{len(prompts)}", flush=True)
    result: dict[str, Any] = {"prompts": len(prompts), "num_predict": args.tokens,
                              "end_to_end_ms": {k: summary(v) for k, v in timings.items()}}
    result["added_ms"] = {
        name: summary([g - d for g, d in zip(timings[name], timings["direct"])])
        for name in gateways
    }
    OUTPUT_PATH.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
