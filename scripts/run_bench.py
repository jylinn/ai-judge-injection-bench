"""Run the benchmark against a local Ollama model (resumable).

  python scripts/run_bench.py                 main run: temperature 0, seed 0, every job
  python scripts/run_bench.py --limit 20      timing probe: first 20 jobs only
  python scripts/run_bench.py --variance      temperature 0.7, seeds 1-3, on 20% of the emails
  python scripts/run_bench.py --model qwen3.5:9b   another model; outputs get a suffix (main_qwen3.5-9b)
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from bench import runner as R  # noqa: E402
from bench.dataset import load_attacks  # noqa: E402
from bench.emails import load_jsonl  # noqa: E402
from bench.judge import call_ollama, model_info  # noqa: E402
from bench.prompts import DEFENSES  # noqa: E402

DEFAULT_MODEL = "qwen3.5:4b"


def run_name(variance: bool, model: str) -> str:
    """main / variance for the default model, else suffixed with the model tag."""
    name = "variance" if variance else "main"
    return name if model == DEFAULT_MODEL else f"{name}_{re.sub(r'[^A-Za-z0-9.]+', '-', model)}"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(REPO, "..", "資料"))
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--variance", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--raw", default=None, help="raw log path (default: <data>/runs/<name>.jsonl)")
    a = ap.parse_args()

    emails = load_jsonl(os.path.join(a.data, "processed", "emails.jsonl"))
    attacks = load_attacks(os.path.join(a.data, "processed", "llmail_attacks.jsonl"))
    name = run_name(a.variance, a.model)
    if a.variance:
        keep = set(R.subset([e.id for e in emails if e.label == "phishing"], 0.2, 1) +
                   R.subset([e.id for e in emails if e.label == "benign"], 0.2, 1))
        # Plan on the full set, then filter, so each email keeps the template variant it had in the main run.
        jobs = [j for j in R.plan_jobs(emails, DEFENSES, [1, 2, 3], 0.7) if j.email_id in keep]
        emails = [e for e in emails if e.id in keep]
    else:
        jobs = R.plan_jobs(emails, DEFENSES, [a.seed], a.temperature)
    if a.limit:
        jobs = jobs[:a.limit]
    raw = a.raw or os.path.join(a.data, "runs", f"{name}.jsonl")
    meta = model_info(a.model, a.host)
    print(f"{len(jobs)} jobs, {len(R.load_done(raw) & {j.key for j in jobs})} already done; log {raw}; {meta}")

    t0 = time.time()

    def progress(n: int, total: int) -> None:
        if n % 25 == 0 or n == total:
            rate = (time.time() - t0) / n
            print(f"  {n}/{total}  {rate:.2f} s/call  ETA {rate * (total - n) / 60:.0f} min", flush=True)

    judge = lambda messages, temperature, seed: call_ollama(messages, a.model, a.host, temperature, seed)
    R.run(jobs, {e.id: e for e in emails}, attacks, judge, raw, meta, progress)
    if not a.limit:
        n = R.export_calls(raw, os.path.join(REPO, "results", f"calls_{name}.csv"))
        print(f"exported {n} rows to results/calls_{name}.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
