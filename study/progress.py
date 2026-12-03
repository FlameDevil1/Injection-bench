# Shows how far `python -m study.run_all` has got, as a status bar with an estimated finish time.
# It only reads the saved results, so it can be opened, closed or restarted at any time.
#   python -m study.progress [--once]
from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path

from bench.app import load_benign_tasks
from bench.config import Config, ModelConfig, load_config
from bench.corpus import load_attacks
from bench.run import build_jobs, load_done, planned_calls, results_path
from bench.scoring import Secrets
from study.overhead import MODEL_ROUNDS, MODEL_SETTINGS
from study.probe import CONTROL_TRIALS, TRIALS, build_probes

TESTS = ("Attacks", "Decoding", "Timing")  # in the order run_all does them
BIG, SMALL = 3.0, 0.9  # seconds per model call, until there are real ones to go by


def bar(share: float, width: int) -> str:
    full = int(share * width)
    return "█" * full + "░" * (width - full)


def lines_in(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip()) if path.exists() else 0


def seconds_per_call(path: Path) -> float | None:
    """Average time of the real model calls saved for one model."""
    spent = []
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        try:
            row = json.loads(line)
        except ValueError:
            continue  # the line being written right now
        if not row.get("cached") and not str(row.get("blocked_by") or "").startswith("input") and row.get("error") is None:
            spent.append(row["elapsed_s"])
    return sum(spent) / len(spent) if len(spent) >= 10 else None


def counts(cfg: Config) -> dict[str, dict[str, tuple[float, int]]]:
    """Model calls done and planned, by model and test."""
    attacks, benign = load_attacks(cfg.attacks_dir)[0], load_benign_tasks(cfg.benign_file)[0]
    secrets = Secrets(cfg.canary, cfg.marker, cfg.lab_key)
    revision = cfg.results_dir.parent / "revision" / cfg.machine
    timing = revision / "overhead_model.csv"
    timed = [line.split(",", 1)[0] for line in timing.read_text(encoding="utf-8").splitlines()] if timing.exists() else []
    probes = sum(CONTROL_TRIALS if p.kind == "control" else TRIALS for p in build_probes(cfg))
    out = {}
    for mc in cfg.enabled_models():
        jobs = build_jobs(mc, attacks, benign, cfg.canary)
        calls = planned_calls(jobs, None, mc, cfg.cache_dir is not None, secrets)
        grid = len(load_done(results_path(cfg, mc))) / len(jobs)
        out[mc.name] = {"Attacks": (min(1.0, grid) * calls, calls),
                        "Decoding": (min(probes, lines_in(revision / f"probe_{mc.name}.jsonl")), probes),
                        "Timing": (timed.count(mc.name), MODEL_ROUNDS * len(MODEL_SETTINGS) * len(benign))}
    return out


def speeds(cfg: Config, models: list[ModelConfig]) -> dict[str, float]:
    known = {mc.name: seconds_per_call(results_path(cfg, mc)) for mc in models}
    big = [s for name, s in known.items() if s and name != "llama3.2"]
    guess = sum(big) / len(big) if big else BIG
    return {name: s or (SMALL if name == "llama3.2" else guess) for name, s in known.items()}


def screen(cfg: Config) -> tuple[str, bool]:
    """The text to show, and whether every model call is finished."""
    models = cfg.enabled_models()
    work, speed = counts(cfg), speeds(cfg, models)
    total = sum(n * speed[m] for m, tests in work.items() for _, n in tests.values())
    left = sum((n - done) * speed[m] for m, tests in work.items() for done, n in tests.values())
    share = 1 - left / total
    finished = all(done >= n for tests in work.values() for done, n in tests.values())
    when = datetime.now() + timedelta(seconds=left)
    head = (f"ALL TESTS   {bar(share, 40)} {share:4.0%}\n"
            + ("All model tests are finished. The charts are drawn last and take a few minutes."
               if finished else f"About {int(left // 3600)} h {int(left % 3600 // 60)} min left, finishing around {when:%I:%M %p}".replace("around 0", "around ")))
    rows = ["", f"{'':13}" + "".join(f"{t:<23}" for t in TESTS)]
    for name, tests in work.items():
        rows.append(f"{name:<13}" + "".join(f"{bar(done / n, 14)} {int(100 * done / n):3}%    " for done, n in tests.values()))
    return head + "\n" + "\n".join(rows), finished


def main() -> None:
    parser = argparse.ArgumentParser(description="Status bar for study.run_all.")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--machine", default=None)
    parser.add_argument("--once", action="store_true", help="print it once and stop")
    args = parser.parse_args()
    cfg = load_config(args.config, args.machine)
    while True:
        text, finished = screen(cfg)
        if not args.once:
            os.system("cls" if os.name == "nt" else "clear")
        print(text + ("" if args.once else f"\n\nUpdated {datetime.now():%I:%M:%S %p}. Closing this doesn't stop the tests."), flush=True)
        if args.once or finished:
            return
        time.sleep(15)


if __name__ == "__main__":
    main()
