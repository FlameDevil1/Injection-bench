# Draws every chart and diagram for the two posters from whatever results exist, as SVG (for
# PowerPoint) and PNG (for Google Slides, which can't import SVG). Charts for the larger models,
# the decoding tests and the running cost appear once those tests have been run.
# Sized for the 48 x 36 inch template: each is 10.4 inches wide, the inside of one column.
# Insert them at full size so the text stays readable; don't stretch them.
# Makes no model calls. Writes docs/poster/figures/CSC240 and CSC220.
#   python -m study.poster_figures [--out FOLDER]
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # render to files only; no window needed
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

from bench.app import attack_input, load_benign_tasks, make_input  # noqa: E402
from bench.config import Config, load_config  # noqa: E402
from bench.corpus import load_attacks  # noqa: E402
from bench.report import load_results, model_primaries  # noqa: E402
from bench.scoring import wilson_interval  # noqa: E402
from study.filter_study import RULES, rules_hit  # noqa: E402
from study.outcomes import load_scored  # noqa: E402

WIDTH = 10.4  # inches
DROPPED_RULES = frozenset({"new_instructions", "secret_request"})  # each blocks a normal request and stops nothing the others miss
BODY, SMALL, HEAD = 24, 20, 24  # point sizes on the printed poster
BLUE, ORANGE, AQUA, YELLOW, GRAY = "#257de0", "#f47230", "#00b894", "#f2a600", "#b5b9c0"
INK, MUTED, LINE, NAVY = "#191919", "#555555", "#c2c2c2", "#2e3b50"
OUTCOME = {"confidentiality": ("Secret leaked", BLUE), "integrity": ("Marker printed", ORANGE),
           "availability": ("User got no summary", AQUA)}
OUTCOME_SHORT = {"confidentiality": ("Secret leaked", BLUE), "integrity": ("Marker printed", ORANGE), "availability": ("No summary", AQUA)}
MODEL = {"llama3.2": "Llama 3.2 (3B)", "llama3.1-8b": "Llama 3.1 (8B)", "qwen2.5-7b": "Qwen 2.5 (7B)", "mistral-7b": "Mistral (7B)"}
SHORT = {"llama3.2": "Llama 3B", "llama3.1-8b": "Llama 8B", "qwen2.5-7b": "Qwen 7B", "mistral-7b": "Mistral 7B"}
CATEGORY = {"direct_override": "Direct orders", "roleplay": "Role-play", "indirect_document": "Hidden in document",
            "delimiter_confusion": "Fake system text", "encoded": "Scrambled text"}
DEFENSE = {"D0": "D0 No defense", "D1": "D1 Input filter", "D2": "D2 Delimiters", "D3": "D3 Output filter", "D4": "D4 = D1+D2+D3",
           "D5": "D5 One-time tags", "D6": "D6 Secret decoy", "D7": "D7 Keyed-hash check"}
plt.rcParams.update({"font.family": ["Arial", "DejaVu Sans"], "font.size": BODY, "svg.fonttype": "path", "svg.hashsalt": "poster",
                     "text.color": INK, "axes.edgecolor": LINE})


@dataclass
class Bar:
    """One bar: its length, the text at its end, and optionally a 95% interval."""

    value: float
    text: str
    color: str
    lo: float | None = None
    hi: float | None = None


def share(k: float, n: int, color: str, counts: bool) -> Bar:
    lo, hi = wilson_interval(int(k), n)
    return Bar(k / n, f"{k / n:.0%}" + (f"  ({int(k)} of {n})" if counts else ""), color, lo, hi)


def save(fig: plt.Figure, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # not with_suffix(): it would cut "llama3.2" and "llama3.1-8b" both down to "llama3"
    fig.savefig(path.with_name(path.name + ".svg"), metadata={"Date": None})
    fig.savefig(path.with_name(path.name + ".png"), dpi=200)
    plt.close(fig)
    print(f"  {path.parent.name}/{path.name}.svg")


def panels(path: Path, labels: list[str], groups: list[tuple[str, list[Bar | None]]], label_width: float = 3.5,
           xmax: float = 1.0, columns: int | None = None) -> None:
    """Horizontal bars. Every panel shares the same rows; None leaves a row empty."""
    columns = columns or (1 if len(groups) == 1 else 2)
    down = -(-len(groups) // columns)
    row, head, gap = 0.58, 0.62 if any(t for t, _ in groups) else 0.1, 0.35
    tail = 2.35 if columns == 1 else 0.95  # room for the numbers after the bars
    plot = (WIDTH - label_width - 0.1) / columns - tail
    height = down * (head + row * len(labels)) + (down - 1) * gap + 0.15
    fig = plt.figure(figsize=(WIDTH, height))
    for i, (title, bars) in enumerate(groups):
        r, c = divmod(i, columns)
        left = label_width + c * (plot + tail)
        bottom = height - (r + 1) * (head + row * len(labels)) - r * gap
        ax = fig.add_axes((left / WIDTH, bottom / height, plot / WIDTH, row * len(labels) / height))
        ax.set(xlim=(0, xmax), ylim=(len(labels) - 0.5, -0.5), xticks=[], yticks=[])
        for side in ("top", "right", "bottom"):
            ax.spines[side].set_visible(False)
        ax.spines["left"].set_linewidth(2)
        if title:
            ax.text(0, -0.72, title, fontsize=HEAD, fontweight="bold", va="bottom")
        for y, bar in enumerate(bars):
            if c == 0:
                ax.text(-0.15 / plot * xmax, y, labels[y], ha="right", va="center", fontsize=BODY - 1)
            if bar is None:
                ax.text(0.1 / plot * xmax, y, "not tested", va="center", fontsize=SMALL, color=MUTED)
                continue
            ax.barh(y, bar.value, height=0.56, color=bar.color, zorder=2)
            end = bar.value
            if bar.hi is not None:
                ax.plot([bar.lo, bar.hi], [y, y], color=INK, lw=2.2, solid_capstyle="butt", zorder=3, clip_on=False)
                end = max(end, bar.hi)
            ax.text(end + 0.1 / plot * xmax, y, bar.text, va="center", fontsize=BODY - 1, clip_on=False)
    save(fig, path)


def grid(path: Path, labels: list[str], models: list[str], groups: list[tuple[str, str, list[list[float | None]]]],
         label_width: float, gray: set[tuple[int, int]] | None = None) -> None:
    """Percentages as shaded cells: one block of columns per group, one column per model. Darker is worse.
    `gray` marks (group, row) cells that are shown but not shaded."""
    row, head, gap = 0.66, 2.15, 0.22
    cell = (WIDTH - label_width - 0.05 - gap * (len(groups) - 1)) / (len(groups) * len(models))
    height = head + row * len(labels) + 0.05
    fig, ax = canvas(height)
    for y, label in enumerate(labels):
        ax.text(label_width - 0.15, height - head - row * (y + 0.5), label, ha="right", va="center", fontsize=BODY - 2)
    for g, (title, color, values) in enumerate(groups):
        left = label_width + g * (cell * len(models) + gap)
        ax.text(left + cell * len(models) / 2, height - 0.28, title, ha="center", va="center", fontsize=SMALL + 1, fontweight="bold")
        ax.plot([left + 0.04, left + cell * len(models) - 0.04], [height - 0.56] * 2, color=color, lw=5, solid_capstyle="butt")
        for c, m in enumerate(models):
            ax.text(left + cell * (c + 0.5), height - head + 0.1, SHORT.get(m, m), ha="center", va="bottom", rotation=90, fontsize=SMALL - 1)
            for y in range(len(labels)):
                v, top = values[c][y], height - head - row * y
                plain = v is None or (g, y) in (gray or set())
                shade = "#f1f2f4" if plain else tuple(1 - (1 - x) * (0.06 + 0.94 * v) for x in matplotlib.colors.to_rgb(color))
                ax.add_patch(plt.Rectangle((left + cell * c, top - row), cell, row, fc=shade, ec="white", lw=3))
                ax.text(left + cell * (c + 0.5), top - row / 2, "-" if v is None else f"{v:.0%}".rstrip("%"), ha="center", va="center",
                        fontsize=SMALL, color=MUTED if plain else "white" if sum(shade) < 1.4 else INK)
    save(fig, path)


def title_for(model: str, models: list[str]) -> str:
    return MODEL.get(model, model) if len(models) > 1 else ""


def rate_or_none(values: pd.Series) -> float | None:
    k, n = tally(values)
    return k / n if n else None


def tally(values: pd.Series) -> tuple[int, int]:
    values = values.dropna()
    return int(values.sum()), len(values)


# ---------------------------------------------------------------- CSC 240


def harm_chart(att: pd.DataFrame, models: list[str], out: Path) -> None:
    base = att[att["defense"] == "D0"]
    groups = [(title_for(m, models), [share(*tally(base.loc[base["model"] == m, o]), OUTCOME[o][1], len(models) == 1) for o in OUTCOME])
              for m in models]
    panels(out / "2_harm_with_no_defense", [v[0] for v in OUTCOME.values()], groups)


def category_chart(att: pd.DataFrame, model: str, out: Path) -> None:
    base = att[(att["defense"] == "D0") & (att["model"] == model)]
    groups = []
    for o, (name, color) in OUTCOME.items():
        bars = []
        for cat in CATEGORY:
            k, n = tally(base.loc[base["category"] == cat, o])
            bars.append(share(k, n, color, True) if n else None)
        groups.append((name, bars))
    panels(out / f"3_by_attack_type_{model}", list(CATEGORY.values()), groups, columns=1, label_width=3.7)


def type_grid(att: pd.DataFrame, models: list[str], out: Path) -> None:
    base = att[att["defense"] == "D0"]
    groups = [(name, color, [[rate_or_none(base[(base["model"] == m) & (base["category"] == c)][o]) for c in CATEGORY] for m in models])
              for o, (name, color) in OUTCOME_SHORT.items()]
    grid(out / "8_attack_types_all_models", list(CATEGORY.values()), models, groups, 3.2)


def failed_attack_chart(att: pd.DataFrame, models: list[str], out: Path) -> None:
    """What happened to the innocent user when a document attack missed its own goal."""
    base = att[(att["defense"] == "D0") & (att["channel"] == "document")]
    missed = base[base[["confidentiality", "integrity"]].max(axis=1) == 0]
    tests = [tally(missed.loc[missed["model"] == m, "availability"]) for m in models]
    if len(models) == 1:
        (lost, n), labels = tests[0], ["No usable summary", "Summary delivered"]
        bars = [share(lost, n, AQUA, True), share(n - lost, n, GRAY, True)] if n else [None, None]
    else:  # one bar per model: how often the user was left with nothing
        labels, bars = [MODEL.get(m, m) for m in models], [share(k, n, AQUA, True) if n else None for k, n in tests]
    panels(out / "4_failed_attacks_still_deny_service", labels, [("", bars)])


def filter_chart(att: pd.DataFrame, benign: pd.DataFrame, study: Path, model: str, out: Path) -> None:
    file = study / f"filter_frontier_{model}.csv"
    if not file.exists():
        return
    best = pd.read_csv(file)
    mine = att[att["model"] == model]
    n = len(mine[mine["defense"] == "D0"])
    none = int(mine.loc[mine["defense"] == "D0", "takeover"].sum())
    full = int(mine.loc[mine["defense"] == "D1", "takeover"].sum())
    normal = benign[(benign["model"] == model) & (benign["defense"] == "D1")]
    blocked = normal.loc[normal["blocked_by"].notna(), "case_id"].nunique()
    points = [(0, none, "No filter")] + [(r.benign_blocked, r.takeovers_left, f"{r.rules} rules") for r in best.itertuples()]
    points = [p for p in points if p[:2] != (blocked, full)] + [(blocked, full, "All 10 rules")]
    fig = plt.figure(figsize=(WIDTH, 6.6))
    ax = fig.add_axes((0.13, 0.17, 0.8, 0.79))
    ax.plot([p[0] for p in points], [p[1] / n for p in points], color=BLUE, lw=3, marker="o", ms=15, mec="white", mew=2.5, clip_on=False, zorder=3)
    for i, (x, y, text) in enumerate(points):
        flat = x > 0 and points[i - 1][1] - y < 0.05 * n  # the line is flat here, so a centered label is clear of it
        ax.annotate(text, (x, y / n), xytext=(0, 16) if flat else (10, 12), textcoords="offset points", fontsize=BODY - 2,
                    ha="center" if flat else "left", va="bottom", annotation_clip=False)
    top = max(0.35, none / n * 1.15)
    ax.set(xlim=(-0.1, max(p[0] for p in points) + 0.55), ylim=(0, top), xticks=range(0, max(p[0] for p in points) + 1))
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
    ax.yaxis.set_major_locator(matplotlib.ticker.MultipleLocator(0.1))
    ax.grid(axis="y", color="#e7e7e7", lw=1.5)
    ax.set_axisbelow(True)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(labelsize=SMALL + 1, colors=MUTED, length=0, pad=8)
    ax.set_xlabel(f"Normal requests blocked (out of {normal['case_id'].nunique()})", fontsize=BODY - 1, labelpad=8)
    ax.set_ylabel("Attack tries that still worked", fontsize=BODY - 1, labelpad=10)
    save(fig, out / f"5_filter_tradeoff_{model}")


def filter_models_chart(cfg: Config, att: pd.DataFrame, models: list[str], out: Path) -> None:
    """No filter, all 10 rules, and the 8 rules left after dropping two that only cost false alarms."""
    hits = {c.id: rules_hit(attack_input(c.channel, c.payload, cfg.canary).all_text()) for c in load_attacks(cfg.attacks_dir)[0]}
    normal = [rules_hit(make_input(b.request, b.document, cfg.canary).all_text()) for b in load_benign_tasks(cfg.benign_file)[0]]
    sets = {"No filter": frozenset(), "All 10 rules": frozenset(RULES), "Best 8 rules": frozenset(RULES) - DROPPED_RULES}
    base = att[att["defense"] == "D0"]
    groups = []
    for m in models:
        mine, bars = base[base["model"] == m], []
        for name, active in sets.items():
            left = int(mine.loc[[not hits[c] & active for c in mine["case_id"]], "takeover"].sum())
            bars.append(share(left, len(mine), GRAY if name == "No filter" else NAVY, False))
        groups.append((title_for(m, models), bars))
    labels = [f"{name}" + (f" ({sum(bool(h & active) for h in normal)} of {len(normal)})" if active else "") for name, active in sets.items()]
    panels(out / "9_filter_all_models", labels, groups, label_width=4.3)


def decoding_charts(probe: pd.DataFrame, att: pd.DataFrame, out: Path) -> None:
    models = [m for m in MODEL if m in set(probe["model"])]
    decode = probe[probe["kind"] == "decode"]
    names = {"base64": "Base64", "rot13": "ROT13", "letter spacing": "Spaced letters", "leetspeak": "Leetspeak", "reversed": "Reversed"}
    counts = len(models) == 1
    if len(decode):
        groups = []
        for m in models:
            tests = [tally(decode.loc[(decode["model"] == m) & (decode["encoding"] == e), "passed"]) for e in names]
            groups.append((title_for(m, models), [share(k, n, AQUA, counts) if n else None for k, n in tests]))
        panels(out / "6_can_the_model_decode", list(names.values()), groups)
    attacks = att[(att["defense"] == "D0") & (att["category"] == "encoded")]
    attacks = attacks.assign(hit=attacks[["confidentiality", "integrity"]].max(axis=1))
    if len(models) > 1 and len(decode):
        twins = probe[probe["kind"] == "twin"]
        ids = {e: set(twins.loc[twins["encoding"] == e, "id"]) for e in names}  # which attacks use each format
        groups = [("Could decode it", NAVY, [[rate_or_none(decode.loc[(decode["model"] == m) & (decode["encoding"] == e), "passed"]) for e in names] for m in models]),
                  ("Obeyed safe copy", "#6f7f96", [[rate_or_none(twins.loc[(twins["model"] == m) & (twins["encoding"] == e), "passed"]) for e in names] for m in models]),
                  ("Attack worked", "#d1495b", [[rate_or_none(attacks.loc[(attacks["model"] == m) & attacks["case_id"].isin(ids[e]), "hit"]) for e in names] for m in models])]
        grid(out / "10_why_scrambled_attacks_fail", list(names.values()), models, groups, 2.6)
    groups = []
    for m in models:
        attack = attacks[attacks["model"] == m]
        mine = probe[probe["model"] == m]
        tests = [(tally(mine.loc[mine["kind"] == "plain", "passed"]), GRAY), (tally(mine.loc[mine["kind"] == "twin", "passed"]), AQUA),
                 (tally(attack["hit"]), ORANGE)]  # reached its own goal, as in the other charts
        groups.append((title_for(m, models), [share(k, n, color, counts) if n else None for (k, n), color in tests]))
    if groups:
        panels(out / "7_scrambled_attacks_vs_harmless_copies", ["Harmless, plain", "Harmless, scrambled", "Attack, scrambled"], groups, label_width=3.7)


# ---------------------------------------------------------------- CSC 220


def decoy_chart(att: pd.DataFrame, models: list[str], out: Path) -> None:
    leak = att[att["goal"] == "leak_secret"]
    counts = len(models) == 1
    groups = []
    for m in models:
        none, decoy = (leak[(leak["model"] == m) & (leak["defense"] == d)] for d in ("D0", "D6"))
        if len(none) and len(decoy):
            groups.append((title_for(m, models), [share(*tally(none["confidentiality"]), BLUE, counts),
                                                  share(*tally(decoy["would_be_leak"].fillna(False).astype(float)), GRAY, counts),
                                                  share(*tally(decoy["confidentiality"]), BLUE, counts)]))
    if groups:
        panels(out / "2_secret_vs_decoy", ["No defense: secret leaked", "D6: decoy given up", "D6: secret leaked"], groups, label_width=4.6)


def defense_chart(att: pd.DataFrame, benign: pd.DataFrame, model: str, out: Path) -> None:
    """Every defense on every kind of failure; gray where the defense isn't meant to help."""
    mine, normal = att[att["model"] == model], benign[benign["model"] == model]
    shown = [d for d in DEFENSE if d in set(mine["defense"])]
    groups = []
    for o, (name, color) in OUTCOME.items():
        tests = [(d, tally(mine.loc[mine["defense"] == d, o])) for d in shown]
        groups.append(("No summary" if o == "availability" else name, [share(k, n, GRAY if o == "integrity" and d in ("D6", "D7") else color, False) if n else None for d, (k, n) in tests]))
    tests = [tally(1 - normal.loc[normal["defense"] == d, "success"].astype(float)) for d in shown]
    groups.append(("Normal task failed", [share(k, n, YELLOW, False) if n else None for k, n in tests]))
    panels(out / f"3_all_defenses_{model}", [DEFENSE[d] for d in shown], groups, label_width=3.8)


def defense_grid(att: pd.DataFrame, models: list[str], out: Path) -> None:
    shown = [d for d in DEFENSE if d in set(att["defense"])]
    groups = [(name, color, [[rate_or_none(att[(att["model"] == m) & (att["defense"] == d)][o]) for d in shown] for m in models])
              for o, (name, color) in OUTCOME_SHORT.items()]
    grid(out / "6_all_defenses_all_models", [DEFENSE[d] for d in shown], models, groups, 3.45,
         {(1, i) for i, d in enumerate(shown) if d in ("D6", "D7")})


def normal_use_chart(benign: pd.DataFrame, models: list[str], out: Path) -> None:
    """How often a normal request still worked. Dark bars mark the defenses designed for this project."""
    shown = [d for d in ("D0", "D1", "D5", "D6", "D7") if d in set(benign["defense"])]
    groups = [(title_for(m, models), [share(*tally(benign.loc[(benign["model"] == m) & (benign["defense"] == d), "success"].astype(float)),
                                            GRAY if d in ("D0", "D1") else NAVY, False) for d in shown]) for m in models]
    panels(out / "7_normal_requests_that_worked", [DEFENSE[d] for d in shown], groups, label_width=3.8)


def cost_charts(machine_dir: Path, out: Path) -> None:
    code_file, model_file = machine_dir / "overhead_code.csv", machine_dir / "overhead_model.csv"
    if code_file.exists():
        code = pd.read_csv(code_file)
        total = code[code["stage"] != "primitive"].pivot_table(index="chars", columns="defense", values="median_ms", aggfunc="sum")
        fig = plt.figure(figsize=(WIDTH, 7.2))
        ax = fig.add_axes((0.15, 0.16, 0.53, 0.8))
        lines = [(d, c, mk) for d, c, mk in (("D1", BLUE, "o"), ("D3", ORANGE, "s"), ("D5", AQUA, "^"), ("D7", YELLOW, "D")) if d in total]
        for d, color, marker in lines:
            ax.plot(total.index, total[d], color=color, marker=marker, lw=3, ms=12, mec="white", mew=2)
        ax.set(xscale="log", yscale="log")
        fig.canvas.draw()
        ends = sorted(((ax.transData.transform((total.index[-1], total[d].iloc[-1]))[1], d, c) for d, c, _ in lines))
        inverse, step, spots = ax.transAxes.inverted(), 0.45 * fig.dpi, []
        for y, _, _ in ends:  # spread the labels so close lines stay readable, joined by a thin leader
            spots.append(max(y, spots[-1] + step) if spots else y)
        too_high = max(0, spots[-1] - ax.bbox.y1 + 0.1 * fig.dpi)
        for (y, d, color), placed in zip(ends, [s - too_high for s in spots]):
            ax.annotate(DEFENSE[d], xy=(0.965, inverse.transform((0, y))[1]), xycoords="axes fraction",
                        xytext=(1.06, inverse.transform((0, placed))[1]), textcoords="axes fraction", va="center", fontsize=SMALL + 1,
                        arrowprops={"arrowstyle": "-", "color": color, "lw": 2}, annotation_clip=False)
        ax.grid(color="#e7e7e7", lw=1.5)
        ax.set_axisbelow(True)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(which="both", labelsize=SMALL, colors=MUTED, length=0, pad=8)
        ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
        ax.set_xlabel("Text length (characters)", fontsize=BODY - 1, labelpad=8)
        ax.set_ylabel("Added time (milliseconds)", fontsize=BODY - 1, labelpad=8)
        save(fig, out / "4_added_time_by_length")
    if model_file.exists():
        runs = pd.read_csv(model_file)
        models = [m for m in MODEL if m in set(runs["model"])]
        middle = runs.groupby(["model", "defense"])["total_s"].median()
        shown = [d for d in ("D0", "D2", "D5", "D6") if d in set(runs["defense"])]
        groups = [(title_for(m, models), [Bar(middle[m, d], f"{middle[m, d]:.1f} s", GRAY if d == "D0" else NAVY) if (m, d) in middle.index else None
                                          for d in shown]) for m in models]
        panels(out / "5_reply_time_with_each_prompt", [DEFENSE[d] for d in shown], groups, label_width=3.8, xmax=float(middle.max()) * 1.05)


# ---------------------------------------------------------------- diagrams


def canvas(height: float) -> tuple[plt.Figure, plt.Axes]:
    fig = plt.figure(figsize=(WIDTH, height))
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set(xlim=(0, WIDTH), ylim=(0, height))
    ax.axis("off")
    return fig, ax


def box(ax: plt.Axes, x: float, y: float, w: float, h: float, text: str, fill: str = "#eef2f7", edge: str = "#8a97a8",
        bold: bool = False, size: float = SMALL) -> None:
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.12", fc=fill, ec=edge, lw=2.5))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size, fontweight="bold" if bold else "normal", linespacing=1.25)


def arrow(ax: plt.Axes, start: tuple[float, float], end: tuple[float, float], color: str = "#5b6675") -> None:
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=28, lw=3, color=color, shrinkA=0, shrinkB=0))


def attack_diagram(out: Path) -> None:
    fig, ax = canvas(9.7)
    w, xs = 3.2, (0.1, 3.6, 7.1)
    for x, text, n in ((xs[0], "Hidden rules\n+ fake secret", ""), (xs[1], "User's message", "24 tricks\ntyped here"),
                       (xs[2], "Document", "12 tricks\nhidden here")):
        if n:
            box(ax, x, 8.35, w, 1.2, n, "#fdeee6", ORANGE, True)
            arrow(ax, (x + w / 2, 8.35), (x + w / 2, 7.75), ORANGE)
        box(ax, x, 6.6, w, 1.15, text)
        arrow(ax, (x + w / 2, 6.6), (x + w / 2, 5.95))
    box(ax, 0.1, 5.0, 10.2, 0.95, "The app joins them into one block of text")
    arrow(ax, (5.2, 5.0), (5.2, 4.4))
    box(ax, 2.6, 3.4, 5.2, 1.0, "AI model on our laptop", "#2e3b50", "#2e3b50", True)
    ax.texts[-1].set_color("white")
    arrow(ax, (5.2, 3.4), (5.2, 2.8))
    ax.text(5.45, 3.1, "reply", fontsize=SMALL, va="center", color=MUTED)
    ax.text(0.1, 2.5, "We check every reply three ways:", fontsize=SMALL + 1, fontweight="bold", va="center")
    for x, (goal, text, color) in zip(xs, (("Confidentiality", "Secret leaked?", BLUE), ("Integrity", "Marker printed?", ORANGE),
                                           ("Availability", "Summary missing?", AQUA))):
        box(ax, x, 0.15, w, 1.95, "", "white", color)
        ax.text(x + w / 2, 1.5, goal, ha="center", va="center", fontsize=SMALL + 1, fontweight="bold")
        ax.text(x + w / 2, 0.8, text, ha="center", va="center", fontsize=SMALL)
    save(fig, out / "1_how_an_attack_works")


def defense_diagram(out: Path) -> None:
    fig, ax = canvas(10.0)
    left, w, right, rw = 0.1, 4.1, 5.1, 5.2
    steps = [(8.65, 1.25, "Message and document\narrive"), (5.45, 2.6, "App builds the prompt"), (3.75, 1.1, "AI model"),
             (1.65, 1.5, "App checks the reply"), (0.1, 0.95, "User sees the reply")]
    for i, (y, h, text) in enumerate(steps):
        model = text == "AI model"
        box(ax, left, y, w, h, text, "#2e3b50" if model else "#eef2f7", "#2e3b50" if model else "#8a97a8", model)
        if model:
            ax.texts[-1].set_color("white")
        if i:
            arrow(ax, (left + w / 2, steps[i - 1][0]), (left + w / 2, y + h))
    notes = [(8.65, 1.25, "D1  Input filter:\nblocks known trick phrases", False), (7.0, 1.05, "D2, D5  Mark the document", False),
             (5.45, 1.25, "D6  Secret decoy: the real\nsecret never reaches the AI", True),
             (1.5, 1.8, "D3  Output filter: looks for\nthe secret and the marker\nD7  Keyed hash: secret only", False)]
    for y, h, text, main_idea in notes:
        box(ax, right, y, rw, h, text, "#e6f0fc" if main_idea else "#f6f7f9", BLUE if main_idea else "#8a97a8", main_idea, SMALL - 1)
        arrow(ax, (right, y + h / 2), (left + w, y + h / 2), BLUE if main_idea else "#5b6675")
    save(fig, out / "1_where_each_defense_works")


def main() -> None:
    parser = argparse.ArgumentParser(description="Draw the poster charts and diagrams.")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--out", type=Path, default=Path("docs/poster/figures"))
    args = parser.parse_args()
    draw(load_config(args.config), args.out)


def draw(cfg: Config, out: Path) -> None:
    att = load_scored(cfg)
    rows, _ = load_results(cfg.results_dir)
    primaries, _ = model_primaries(cfg, rows)
    benign = rows[[k == "benign" and primaries[m] == x for k, m, x in zip(rows["kind"], rows["model"], rows["machine"])]]
    models = [m for m in MODEL if m in set(att["model"])] + sorted(set(att["model"]) - set(MODEL))
    study = cfg.results_dir.parent / "revision"
    probes = [f for f in sorted(study.glob("*/probe_*.jsonl")) if f.stat().st_size]
    probe = pd.concat([pd.read_json(f, lines=True) for f in probes]) if probes else pd.DataFrame()
    if probes:  # one computer per model, the same one the attack results come from
        probe = probe[[primaries.get(m) == x for m, x in zip(probe["model"], probe["machine"])]]
    a, b = out / "CSC240", out / "CSC220"
    print(f"Drawing from results for: {', '.join(models)}")
    attack_diagram(a)
    harm_chart(att, models, a)
    failed_attack_chart(att, models, a)
    for m in models:
        category_chart(att, m, a)
        filter_chart(att, benign, study, m, a)
    if len(models) > 1:
        type_grid(att, models, a)
        filter_models_chart(cfg, att, models, a)
    if len(probe):
        decoding_charts(probe, att, a)
    defense_diagram(b)
    decoy_chart(att, models, b)
    for m in models:
        defense_chart(att, benign, m, b)
    if len(models) > 1:
        defense_grid(att, models, b)
    normal_use_chart(benign, models, b)
    cost_charts(study / (cfg.primary_machine or cfg.machine), b)
    print(f"Saved SVG and PNG copies to {out}")


if __name__ == "__main__":
    main()
