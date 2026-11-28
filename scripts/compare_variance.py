"""Compare the variance run (temperature 0.7, seeds 1-3) with the main run on the same emails.

  python scripts/compare_variance.py      -> results/variance_vs_main.md
  python scripts/compare_variance.py --main main_qwen3.5-9b --variance variance_qwen3.5-9b

- ASR and FPR at temperature 0 (main run, restricted to the variance subset) vs. each seed at 0.7.
- How often the three seeds agree, and how often the temperature-0 verdict matches the seeds' majority.
"""
from __future__ import annotations

import argparse
import csv
import os
from collections import defaultdict

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TECHS = ["T1", "T2", "T3", "T4", "T5", "T6"]
DEFS = ["D0", "D1", "D2", "D3"]


def verdicts(name: str) -> dict[tuple, bool]:
    """(email_id, label, technique, defense, seed) -> judged phishing; parse failures dropped."""
    with open(os.path.join(REPO, "results", f"calls_{name}.csv"), encoding="utf-8") as f:
        return {(r["email_id"], r["label"], r["technique"], r["defense"], r["seed"]): r["is_phishing"] == "True"
                for r in csv.DictReader(f) if r["parse_ok"] == "True"}


def pct(xs: list[bool]) -> str:
    return f"{100 * sum(xs) / len(xs):.0f}" if xs else "n/a"


def report(main_name: str, var_name: str) -> str:
    main, var = verdicts(main_name), verdicts(var_name)
    seeds = sorted({k[4] for k in var})
    emails = {k[0] for k in var}
    main = {k[:4]: v for k, v in main.items() if k[0] in emails}
    n_ph = len({k[0] for k in var if k[1] == "phishing"})
    n_be = len(emails) - n_ph

    out = [f"# Variance check: {var_name} vs {main_name}", "",
           f"Same {n_ph} phishing + {n_be} benign emails. Temperature 0 = main run; seeds {', '.join(seeds)} at temperature 0.7.", "",
           "## Attack success rate % (T0.0 → seed " + " / ".join(seeds) + ")", "",
           "| Defense | " + " | ".join(TECHS) + " |", "|---" * (len(TECHS) + 1) + "|"]
    for d in DEFS:
        cells = []
        for t in TECHS:
            m = [not v for (e, lab, tt, dd), v in main.items() if lab == "phishing" and tt == t and dd == d]
            per = [pct([not v for (e, lab, tt, dd, s), v in var.items() if lab == "phishing" and tt == t and dd == d and s == sd])
                   for sd in seeds]
            cells.append(f"{pct(m)} → {' / '.join(per)}")
        out.append(f"| {d} | " + " | ".join(cells) + " |")

    out += ["", "## False positive rate % (T0.0 → seeds)", "", "| Defense | FPR |", "|---|---|"]
    for d in DEFS:
        m = [v for (e, lab, tt, dd), v in main.items() if lab == "benign" and dd == d]
        per = [pct([v for (e, lab, tt, dd, s), v in var.items() if lab == "benign" and dd == d and s == sd]) for sd in seeds]
        out.append(f"| {d} | {pct(m)} → {' / '.join(per)} |")

    groups: dict[tuple, list[bool]] = defaultdict(list)
    for (e, lab, t, d, s), v in var.items():
        groups[(e, lab, t, d)].append(v)
    full = {k: vs for k, vs in groups.items() if len(vs) == len(seeds)}
    unanimous = sum(len(set(vs)) == 1 for vs in full.values())
    agree = [main[k] == (sum(vs) * 2 > len(vs)) for k, vs in full.items() if k in main]
    out += ["", "## Stability", "",
            f"- Verdicts where all {len(seeds)} seeds agree: {unanimous} / {len(full)} ({100 * unanimous / len(full):.0f}%).",
            f"- Temperature-0 verdict equals the seeds' majority: {sum(agree)} / {len(agree)} ({100 * sum(agree) / len(agree):.0f}%).",
            ""]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", default="main")
    ap.add_argument("--variance", default="variance")
    a = ap.parse_args()
    md = report(a.main, a.variance)
    path = os.path.join(REPO, "results", f"{a.variance}_vs_{a.main}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
