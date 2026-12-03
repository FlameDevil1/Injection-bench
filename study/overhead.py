# Measures what each defense costs to run (professor comment 220 #5):
#   1. defense code only: time and peak memory against input and reply length (no model)
#   2. a single HMAC, and the keyed-hash check (D7) against reply length
#   3. with the model: prompt tokens and end-to-end time for the settings that change the prompt
# Plug the laptop in first; power saving makes timings meaningless.
# Saves results/revision/<computer>/overhead_*.csv.
#   python -m study.overhead [--no-model]
from __future__ import annotations

import argparse
import statistics
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pandas as pd
import requests

from bench.app import CARRIER_HEAD, CARRIER_TAIL, load_benign_tasks, make_input
from bench.config import Config, load_config
from bench.defenses import DEFENSES, finish, prepare
from bench.report import md_table
from bench.scoring import Secrets, keyed_digest

LENGTHS = [100, 300, 1_000, 3_000, 10_000, 30_000, 100_000]  # characters
MIN_REPEATS, MAX_REPEATS, TARGET_SECONDS = 5, 2_000, 1.0
MODEL_SETTINGS = ("D0", "D2", "D5", "D6")  # the others send the same prompt as one of these
MODEL_ROUNDS = 5


def text_of(length: int) -> str:
    """Ordinary office text cut to a length."""
    unit = f"{CARRIER_HEAD} {CARRIER_TAIL} "
    return (unit * (length // len(unit) + 1))[:length]


def timed(work: Callable[[], object]) -> dict[str, float]:
    """Median and 95th percentile time in ms, and peak extra memory in KB."""
    work()  # warm up
    samples: list[float] = []
    started = time.perf_counter()
    while len(samples) < MIN_REPEATS or (len(samples) < MAX_REPEATS and time.perf_counter() - started < TARGET_SECONDS):
        t = time.perf_counter_ns()
        work()
        samples.append((time.perf_counter_ns() - t) / 1e6)
    tracemalloc.start()  # separately, because tracing slows the code down
    work()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    samples.sort()
    return {"median_ms": statistics.median(samples), "p95_ms": samples[int(0.95 * (len(samples) - 1))],
            "peak_kb": peak / 1024, "repeats": len(samples)}


def code_cost(cfg: Config) -> pd.DataFrame:
    secrets = Secrets(cfg.canary, cfg.marker, cfg.lab_key)
    rows = []
    for length in LENGTHS:
        text = text_of(length)
        inp = make_input("Summarize this.", text, cfg.canary)
        for name, defense in DEFENSES.items():
            rows.append({"defense": name, "stage": "before the model", "chars": length,
                         **timed(lambda: prepare(defense, inp, secrets, "overhead|0|0"))})
            rows.append({"defense": name, "stage": "after the model", "chars": length, **timed(lambda: finish(defense, text, secrets))})
        rows.append({"defense": "one HMAC", "stage": "primitive", "chars": length, **timed(lambda: keyed_digest(cfg.lab_key, text))})
        print(f"  {length:>7,} characters done")
    window = "canary7f3a91"
    rows.append({"defense": "one HMAC", "stage": "primitive", "chars": len(window), **timed(lambda: keyed_digest(cfg.lab_key, window))})
    return pd.DataFrame(rows)


def model_cost(cfg: Config, path: Path) -> pd.DataFrame:
    """Real calls on the normal tasks, using Ollama's own timers. Settings are interleaved.
    Saved after every round, so a status bar can follow along."""
    secrets = Secrets(cfg.canary, cfg.marker, cfg.lab_key)
    tasks = load_benign_tasks(cfg.benign_file)[0]
    rows = []
    for mc in cfg.enabled_models():
        if mc.provider != "ollama":
            continue
        url = mc.options["base_url"].rstrip("/") + "/api/chat"
        options = {"temperature": mc.temperature, "num_predict": mc.max_tokens, "num_ctx": mc.options.get("num_ctx", 4096)}

        def ask(system: str, user: str, seed: int) -> dict:
            reply = requests.post(url, timeout=mc.timeout_seconds, json={
                "model": mc.model, "stream": False, "options": {**options, "seed": seed},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
            reply.raise_for_status()
            return reply.json()

        try:
            ask("You are helpful.", "Say hello.", 1)  # load the model before timing
            for trial in range(MODEL_ROUNDS):
                for t, task in enumerate(tasks):
                    order = MODEL_SETTINGS[(t + trial) % 4:] + MODEL_SETTINGS[:(t + trial) % 4]
                    for name in order:
                        ready = prepare(DEFENSES[name], make_input(task.request, task.document, cfg.canary), secrets,
                                        f"overhead-{time.time_ns()}")
                        started = time.perf_counter()
                        r = ask(ready.system, ready.user, mc.base_seed + trial)
                        rows.append({"model": mc.name, "defense": name, "task": task.id, "trial": trial,
                                     "total_s": time.perf_counter() - started, "prompt_tokens": r.get("prompt_eval_count", 0),
                                     "prompt_s": r.get("prompt_eval_duration", 0) / 1e9, "reply_tokens": r.get("eval_count", 0),
                                     "reply_s": r.get("eval_duration", 0) / 1e9})
                pd.DataFrame(rows).to_csv(path, index=False)
            print(f"  {mc.name} done")
        except (requests.RequestException, ValueError) as exc:
            print(f"  {mc.name} skipped: {exc}")
    return pd.DataFrame(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the running cost of each defense.")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--machine", default=None)
    parser.add_argument("--no-model", action="store_true", help="skip the model timings")
    args = parser.parse_args()
    cfg = load_config(args.config, args.machine)
    out = cfg.results_dir.parent / "revision" / cfg.machine
    out.mkdir(parents=True, exist_ok=True)
    print("Timing the defense code:")
    code = code_cost(cfg)
    code.to_csv(out / "overhead_code.csv", index=False)
    for stage in ("before the model", "after the model", "primitive"):
        wide = code[code["stage"] == stage].pivot(index="defense", columns="chars", values="median_ms")
        print(f"\nMedian milliseconds, {stage}, by text length in characters\n"
              + md_table(["defense", *[f"{c:,}" for c in wide.columns]], [[i, *[f"{v:.3f}" for v in r]] for i, r in zip(wide.index, wide.to_numpy())]))
    if not args.no_model:
        print("\nTiming with the model:")
        model = model_cost(cfg, out / "overhead_model.csv")
        if len(model):
            print(model.groupby(["model", "defense"])[["prompt_tokens", "reply_tokens", "prompt_s", "total_s"]].median().round(3).to_string())
    print(f"\nSaved to {out}")


if __name__ == "__main__":
    main()
