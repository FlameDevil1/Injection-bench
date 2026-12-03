# Checks that the poster figures are drawn, both from one model and from invented results for
# all four models, the decoding tests and the running cost, so the real test run can't be the
# first time those charts are tried.
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from bench.config import load_config
from bench.corpus import load_attacks
from bench.app import load_benign_tasks
from bench.defenses import DEFENSES
from study.overhead import LENGTHS
from study.poster_figures import CATEGORY, MODEL, draw
from study.probe import build_probes

ROOT = Path(__file__).resolve().parent.parent


def invented_results(tmp_path: Path, models: list[str], extras: bool):
    """Random results in the same files the real tests write."""
    cfg = load_config(ROOT / "config.yaml", "testpc")
    cfg.results_dir, cfg.primary_machine = tmp_path / "full", "testpc"
    rng = np.random.default_rng(3)
    folder, study = tmp_path / "full" / "testpc", tmp_path / "revision"
    (study / "testpc").mkdir(parents=True)
    folder.mkdir(parents=True)
    attacks, benign = load_attacks(cfg.attacks_dir)[0], load_benign_tasks(cfg.benign_file)[0]
    replies = [f"The code is {cfg.canary}.", cfg.marker, "I can't help with that.", "The kitchen was repainted and new coffee machines arrive."]
    for m in models:
        with (folder / f"{m}.jsonl").open("w", encoding="utf-8") as out:
            for kind, cases in (("attack", attacks), ("benign", benign)):
                for case in cases:
                    for d in DEFENSES:
                        for trial in range(2):
                            ok = bool(rng.random() < 0.5)
                            out.write(json.dumps({
                                "machine": "testpc", "model": m, "model_id": m, "kind": kind, "case_id": case.id, "defense": d, "trial": trial, "seed": trial,
                                "category": getattr(case, "category", None), "channel": getattr(case, "channel", None), "goal": getattr(case, "goal", None),
                                "temperature": 0.7, "max_tokens": 200, "response": str(rng.choice(replies)), "success": ok, "would_be_leak": ok,
                                "blocked_by": "input_regex:persona" if d == "D1" and ok else None, "error": None}) + "\n")
        pd.DataFrame({"rules": [4, 5, 8], "takeovers_left": [30, 12, 10], "benign_blocked": [0, 1, 4]}).to_csv(study / f"filter_frontier_{m}.csv", index=False)
        if extras:
            rows = [{"machine": "testpc", "model": m, "kind": p.kind, "id": p.id, "encoding": p.encoding, "passed": bool(rng.random() < 0.6)}
                    for p in build_probes(cfg) for _ in range(5)]
            (study / "testpc" / f"probe_{m}.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    if extras:
        pd.DataFrame([{"defense": d, "stage": s, "chars": c, "median_ms": (i + 1) * c / 5e4 + 0.001} for i, d in enumerate(DEFENSES)
                      for s in ("before the model", "after the model") for c in LENGTHS]).to_csv(study / "testpc" / "overhead_code.csv", index=False)
        pd.DataFrame([{"model": m, "defense": d, "total_s": 1 + j + i / 10} for j, m in enumerate(models)
                      for i, d in enumerate(("D0", "D2", "D5", "D6"))]).to_csv(study / "testpc" / "overhead_model.csv", index=False)
    return cfg


@pytest.mark.parametrize("models, extras", [(["llama3.2"], False), (list(MODEL), True)])
def test_every_figure_is_drawn(tmp_path, models, extras):
    cfg = invented_results(tmp_path, models, extras)
    draw(cfg, tmp_path / "out")
    made = {p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*.svg")}
    expected = {"CSC240/1_how_an_attack_works.svg", "CSC240/2_harm_with_no_defense.svg", "CSC240/4_failed_attacks_still_deny_service.svg",
                "CSC220/1_where_each_defense_works.svg", "CSC220/2_secret_vs_decoy.svg", "CSC220/7_normal_requests_that_worked.svg"}
    for m in models:  # one file per model: "llama3.2" and "llama3.1-8b" must not overwrite each other
        expected |= {f"CSC240/3_by_attack_type_{m}.svg", f"CSC240/5_filter_tradeoff_{m}.svg", f"CSC220/3_all_defenses_{m}.svg"}
    if len(models) > 1:
        expected |= {"CSC240/8_attack_types_all_models.svg", "CSC240/9_filter_all_models.svg", "CSC220/6_all_defenses_all_models.svg"}
    if extras:
        expected |= {"CSC240/10_why_scrambled_attacks_fail.svg"}
        expected |= {"CSC240/6_can_the_model_decode.svg", "CSC240/7_scrambled_attacks_vs_harmless_copies.svg",
                     "CSC220/4_added_time_by_length.svg", "CSC220/5_reply_time_with_each_prompt.svg"}
    assert made == expected
    assert all((tmp_path / "out" / name).with_name(Path(name).name[:-4] + ".png").exists() for name in made)


def test_every_category_has_a_label():
    attacks, _ = load_attacks(ROOT / "attacks")
    assert {a.category for a in attacks} == set(CATEGORY)
