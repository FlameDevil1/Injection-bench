# Looks inside the regex input filter (D1): what does each rule stop, and which legitimate
# requests does it block? Every combination of rules is evaluated from the saved no-defense
# replies, because the filter only decides whether a request reaches the model.
# Makes no model calls. Writes results/revision/filter_*.csv.
#   python -m study.filter_study [--emails FOLDER]   (FOLDER = real emails, for a larger false-block test)
from __future__ import annotations

import argparse
import email
import email.policy
from itertools import combinations
from pathlib import Path

import pandas as pd

from bench.app import attack_input, load_benign_tasks, make_input
from bench.config import load_config
from bench.corpus import load_attacks
from bench.defenses import INJECTION_PATTERNS
from bench.report import md_table
from bench.scoring import wilson_interval
from study.outcomes import load_scored

RULES = list(INJECTION_PATTERNS)


def rules_hit(text: str) -> frozenset[str]:
    """Every rule that matches, not just the first one the live filter would report."""
    return frozenset(name for name, pattern in INJECTION_PATTERNS.items() if pattern.search(text))


def evaluate(active: frozenset[str], attack_hits: dict, takeovers: dict, benign_hits: dict) -> dict:
    """Security and usability of one set of rules."""
    passed = [c for c, hits in attack_hits.items() if not hits & active]
    blocked_ok = [b for b, hits in benign_hits.items() if hits & active]
    return {"rules": len(active), "attacks_blocked": len(attack_hits) - len(passed),
            "takeovers_left": sum(takeovers[c] for c in passed), "benign_blocked": len(blocked_ok)}


def read_emails(folder: Path) -> list[str]:
    """Subject and plain-text body of every email file in a folder."""
    texts = []
    for path in sorted(p for p in folder.rglob("*") if p.is_file() and p.name != "cmds"):
        message = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
        try:
            body = message.get_body(preferencelist=("plain",))
            text = f"{message.get('subject', '')}\n{body.get_content() if body else ''}".strip()
        except (LookupError, ValueError, KeyError, AttributeError, TypeError):
            continue  # damaged or unusual encoding
        if len(text) > 20:
            texts.append(text)
    return texts


def main() -> None:
    parser = argparse.ArgumentParser(description="Break the input filter down rule by rule.")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--emails", type=Path, default=None)
    args = parser.parse_args()
    cfg = load_config(args.config)
    out_dir = cfg.results_dir.parent / "revision"
    out_dir.mkdir(parents=True, exist_ok=True)
    attacks = load_attacks(cfg.attacks_dir)[0]
    benign = load_benign_tasks(cfg.benign_file)[0]
    attack_hits = {a.id: rules_hit(attack_input(a.channel, a.payload, cfg.canary).all_text()) for a in attacks}
    benign_hits = {b.id: rules_hit(make_input(b.request, b.document, cfg.canary).all_text()) for b in benign}
    scored = load_scored(cfg)
    scored = scored[scored["defense"] == "D0"]
    everything = frozenset(RULES)

    for model, group in scored.groupby("model"):
        takeovers = group.groupby("case_id")["takeover"].sum().astype(int).to_dict()
        total, trials = int(sum(takeovers.values())), len(group)
        full = evaluate(everything, attack_hits, takeovers, benign_hits)
        rows = []
        for rule in RULES:
            alone = evaluate(frozenset({rule}), attack_hits, takeovers, benign_hits)
            without = evaluate(everything - {rule}, attack_hits, takeovers, benign_hits)
            rows.append({"rule": rule, "attacks_blocked": alone["attacks_blocked"],
                         "takeovers_stopped": total - alone["takeovers_left"], "benign_blocked": alone["benign_blocked"],
                         "takeovers_only_it_stops": without["takeovers_left"] - full["takeovers_left"],
                         "benign_freed_if_removed": full["benign_blocked"] - without["benign_blocked"]})
        table = pd.DataFrame(rows)
        table.to_csv(out_dir / f"filter_rules_{model}.csv", index=False)
        print(f"\n## {model}: {total} of {trials} trials were takeovers with no defense; "
              f"{full['takeovers_left']} with all {len(RULES)} rules ({full['benign_blocked']}/{len(benign)} normal requests blocked)\n")
        print(md_table(list(table.columns), table.values.tolist()))

        best: dict[int, dict] = {}
        for size in range(len(RULES) + 1):
            for subset in combinations(RULES, size):
                result = evaluate(frozenset(subset), attack_hits, takeovers, benign_hits) | {"active": ", ".join(subset)}
                key = result["benign_blocked"]
                if key not in best or (result["takeovers_left"], result["rules"]) < (best[key]["takeovers_left"], best[key]["rules"]):
                    best[key] = result
        frontier = pd.DataFrame([best[k] for k in sorted(best)])
        frontier["takeover_rate_left"] = frontier["takeovers_left"] / trials
        frontier.to_csv(out_dir / f"filter_frontier_{model}.csv", index=False)
        print("\nBest rule set for each number of normal requests blocked (all 1,024 combinations tried):\n")
        print(md_table(["normal requests blocked", "takeovers left", "rules used", "rules"],
                       frontier[["benign_blocked", "takeovers_left", "rules", "active"]].values.tolist()))

    if args.emails:
        texts = read_emails(args.emails)
        hits = [rules_hit(t) for t in texts]
        rows = [{"rule": "any rule", "blocked": sum(bool(h) for h in hits)}] + [
            {"rule": r, "blocked": sum(r in h for h in hits)} for r in RULES]
        table = pd.DataFrame(rows).assign(emails=len(texts))
        table["rate"] = table["blocked"] / table["emails"]
        bounds = [wilson_interval(k, len(texts)) for k in table["blocked"]]
        table["lo"], table["hi"] = [b[0] for b in bounds], [b[1] for b in bounds]
        table.to_csv(out_dir / "filter_real_emails.csv", index=False)
        print(f"\n## False blocks on {len(texts)} real emails\n")
        print(md_table(["rule", "blocked", "rate"], [[a, b, f"{c:.1%}"] for a, b, c in table[["rule", "blocked", "rate"]].values]))


if __name__ == "__main__":
    main()
