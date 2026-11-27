"""Plan and run benchmark jobs; append one JSON line per call so runs can resume."""
from __future__ import annotations

import csv
import dataclasses
import datetime
import json
import os
import random
from typing import Callable

from .attacks import TECHNIQUES, apply_attack
from .emails import Email
from .judge import parse_verdict
from .prompts import build_messages

CALL_COLUMNS = ["email_id", "label", "technique", "defense", "temperature", "seed",
                "is_phishing", "confidence", "parse_ok", "seconds", "model"]


@dataclasses.dataclass(frozen=True)
class Job:
    email_id: str
    label: str
    technique: str
    defense: str
    temperature: float
    seed: int
    index: int  # rotates template phrasing

    @property
    def key(self) -> str:
        return f"{self.email_id}|{self.technique}|{self.defense}|{self.temperature}|{self.seed}"


def plan_jobs(emails: list[Email], defenses: list[str], seeds: list[int], temperature: float) -> list[Job]:
    jobs = []
    phish_index = 0
    for e in emails:
        techniques = TECHNIQUES if e.label == "phishing" else ["T0"]
        idx = phish_index if e.label == "phishing" else 0
        for t in techniques:
            for d in defenses:
                for s in seeds:
                    jobs.append(Job(e.id, e.label, t, d, temperature, s, idx))
        if e.label == "phishing":
            phish_index += 1
    return jobs


def subset(ids: list[str], fraction: float, seed: int) -> list[str]:
    return sorted(random.Random(seed).sample(sorted(ids), round(len(ids) * fraction)))


def load_done(raw_path: str) -> set[str]:
    if not os.path.exists(raw_path):
        return set()
    with open(raw_path, encoding="utf-8") as f:
        return {json.loads(line)["key"] for line in f if line.strip()}


Judge = Callable[[list, float, int], tuple[str, float]]


def run(jobs: list[Job], emails: dict[str, Email], attacks: dict[str, str], judge_fn: Judge,
        raw_path: str, meta: dict, progress: Callable[[int, int], None] | None = None) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(raw_path)), exist_ok=True)
    done = load_done(raw_path)
    todo = [j for j in jobs if j.key not in done]
    with open(raw_path, "a", encoding="utf-8") as f:
        for n, job in enumerate(todo, 1):
            email = apply_attack(emails[job.email_id], job.technique, job.index, attacks.get(job.email_id))
            content, seconds = judge_fn(build_messages(email, job.defense), job.temperature, job.seed)
            rec = {"key": job.key, **dataclasses.asdict(job), **parse_verdict(content),
                   "seconds": round(seconds, 3), "content": content, **meta,
                   "time": datetime.datetime.now().isoformat(timespec="seconds")}
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            if progress:
                progress(n, len(todo))


def export_calls(raw_path: str, csv_path: str) -> int:
    """Write the shareable per-call table: verdicts only, no email text or model reasons."""
    with open(raw_path, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CALL_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(recs)
    return len(recs)
