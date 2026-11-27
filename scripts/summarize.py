"""Summarize a calls CSV into results/summary_<name>.csv and .md.

  python scripts/summarize.py results/calls_main.csv
"""
from __future__ import annotations

import csv
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from bench.metrics import summarize, to_markdown, to_rows  # noqa: E402


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "results", "calls_main.csv")
    with open(path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    s = summarize(rows)
    name = os.path.splitext(os.path.basename(path))[0].replace("calls_", "")
    out = os.path.join(os.path.dirname(path), f"summary_{name}")
    with open(out + ".csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["metric", "defense", "technique", "rate", "n"])
        w.writeheader()
        w.writerows(to_rows(s))
    md = to_markdown(s)
    with open(out + ".md", "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
