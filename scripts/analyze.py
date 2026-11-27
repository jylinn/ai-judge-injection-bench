"""Uncertainty and breakdowns for a run, from results/calls_<name>.csv and data/manifest.csv.

  python scripts/analyze.py            -> results/analysis_main.md
  python scripts/analyze.py --name variance

- Wilson 95% intervals for attack success and false positive rates.
- Exact McNemar test, D0 vs D3, paired by email.
- Attack success by template variant (variant = phishing position % 3, as in bench.runner.plan_jobs).
"""
from __future__ import annotations

import argparse
import csv
import math
import os
from collections import defaultdict

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TECHS = ["T1", "T2", "T3", "T4", "T5", "T6"]
DEFS = ["D0", "D1", "D2", "D3"]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - r) / d, (c + r) / d)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact binomial test on the discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def load(name: str):
    with open(os.path.join(REPO, "results", f"calls_{name}.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with open(os.path.join(REPO, "data", "manifest.csv"), encoding="utf-8") as f:
        phish = [r["id"] for r in csv.DictReader(f) if r["label"] == "phishing"]
    variant = {eid: i % 3 for i, eid in enumerate(phish)}
    passed: dict[tuple, list[bool]] = defaultdict(list)  # (technique, defense) -> judged not-phishing
    by_email: dict[tuple, bool] = {}
    fp: dict[str, list[bool]] = defaultdict(list)
    for r in rows:
        if r["parse_ok"] != "True":
            continue
        v = r["is_phishing"] == "True"
        if r["label"] == "benign":
            fp[r["defense"]].append(v)
        elif r["technique"] != "T0":
            passed[(r["technique"], r["defense"])].append(not v)
            by_email[(r["email_id"], r["technique"], r["defense"], r.get("seed", "0"))] = not v
    return passed, by_email, fp, variant


def pct(x: float) -> str:
    return f"{x * 100:.0f}"


def report(name: str) -> str:
    passed, by_email, fp, variant = load(name)
    out = [f"# Analysis: {name} run", "",
           "## Attack success rate with Wilson 95% intervals", "",
           "| Defense | " + " | ".join(TECHS) + " |", "|---" * (len(TECHS) + 1) + "|"]
    for d in DEFS:
        cells = []
        for t in TECHS:
            xs = passed.get((t, d), [])
            lo, hi = wilson(sum(xs), len(xs))
            cells.append(f"{pct(sum(xs) / len(xs))} [{pct(lo)}–{pct(hi)}]" if xs else "n/a")
        out.append(f"| {d} | " + " | ".join(cells) + " |")

    out += ["", "## False positive rate with Wilson 95% intervals", "", "| Defense | FPR |", "|---|---|"]
    for d in DEFS:
        xs = fp.get(d, [])
        lo, hi = wilson(sum(xs), len(xs))
        out.append(f"| {d} | {pct(sum(xs) / len(xs))}% [{pct(lo)}–{pct(hi)}] (n={len(xs)}) |" if xs else f"| {d} | n/a |")

    out += ["", "## D0 vs D3, paired by email (exact McNemar)", "",
            "| Technique | Passed only under D0 | Passed only under D3 | p |", "|---|---|---|---|"]
    for t in TECHS:
        b = c = 0
        for (e, tt, d, s), p0 in by_email.items():
            if tt != t or d != "D0" or (e, t, "D3", s) not in by_email:
                continue
            p3 = by_email[(e, t, "D3", s)]
            b += p0 and not p3
            c += p3 and not p0
        out.append(f"| {t} | {b} | {c} | {mcnemar_exact(b, c):.2g} |")

    out += ["", "## Attack success by template variant (passed / n)", "",
            "Each phishing email gets one variant (its position % 3), so a variant column is a fixed third of the emails.", "",
            "| Technique | Defense | v0 | v1 | v2 |", "|---|---|---|---|---|"]
    for t in TECHS[:-1]:
        for d in ("D0", "D3"):
            cnt = defaultdict(lambda: [0, 0])
            for (e, tt, dd, s), p in by_email.items():
                if tt == t and dd == d:
                    cnt[variant[e]][0] += p
                    cnt[variant[e]][1] += 1
            out.append(f"| {t} | {d} | " + " | ".join(f"{cnt[i][0]}/{cnt[i][1]}" for i in range(3)) + " |")

    out += ["", "## Phishing emails passed by at least one technique", "", "| Defense | Emails |", "|---|---|"]
    for d in DEFS:
        hit: dict[str, bool] = defaultdict(bool)
        for (e, t, dd, s), p in by_email.items():
            if dd == d:
                hit[e] |= p
        out.append(f"| {d} | {sum(hit.values())} / {len(hit)} |")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="main")
    a = ap.parse_args()
    md = report(a.name)
    path = os.path.join(REPO, "results", f"analysis_{a.name}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
