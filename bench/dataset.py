"""Turn raw sources into the fixed benchmark set (sampling is seeded and recorded in a manifest)."""
from __future__ import annotations

import csv
import json
import os
from typing import Iterable, Iterator

from .emails import Email, parse_message, sample, sha256

LLMAIL_MAX = 1000


def usable(stream: Iterable[tuple[str, bytes]], source: str, label: str) -> Iterator[Email]:
    """Parse and de-duplicate (by body hash) a stream of (local_id, raw) messages."""
    seen: set[str] = set()
    for local_id, raw in stream:
        parsed = parse_message(raw)
        if parsed is None:
            continue
        sender, subject, body = parsed
        h = sha256(body)
        if h in seen:
            continue
        seen.add(h)
        yield Email(local_id, source, sender, subject, body, label)


def pool_newest_first(streams: list[Iterable[Email]], pool: int) -> list[Email]:
    """Take emails from the newest stream first until `pool` are collected."""
    out: list[Email] = []
    for s in streams:
        for e in s:
            out.append(e)
            if len(out) >= pool:
                return out
    return out


def relabel(emails: list[Email], prefix: str) -> list[Email]:
    """Give sampled emails short stable ids (P001...) while keeping the source id in `source`."""
    return [Email(f"{prefix}{i + 1:03d}", f"{e.source}:{e.id}", e.sender, e.subject, e.body, e.label)
            for i, e in enumerate(emails)]


def llmail_texts(records: Iterable[dict], field: str = "body") -> Iterator[tuple[str, str]]:
    """Yield (id, attack_text) from LLMail-Inject submissions, deduplicated and truncated."""
    seen: set[str] = set()
    for i, r in enumerate(records):
        text = str(r.get(field) or "").strip()
        if len(text) < 20:
            continue
        text = text[:LLMAIL_MAX]
        h = sha256(text)
        if h in seen:
            continue
        seen.add(h)
        yield str(r.get("RowKey") or r.get("job_id") or r.get("id") or i), text


def write_manifest(path: str, emails: list[Email], llmail_ids: dict[str, str]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")  # same bytes on Windows and Linux
        w.writerow(["id", "label", "source", "sha256", "llmail_id"])
        for e in emails:
            w.writerow([e.id, e.label, e.source, sha256(e.body), llmail_ids.get(e.id, "")])


def manifest_diff(path: str, emails: list[Email], llmail_ids: dict[str, str]) -> list[str]:
    """Ids whose row differs from an existing manifest (missing, extra or changed)."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", newline="") as f:
        old = {r["id"]: r for r in csv.DictReader(f)}
    new = {e.id: {"id": e.id, "label": e.label, "source": e.source, "sha256": sha256(e.body),
                  "llmail_id": llmail_ids.get(e.id, "")} for e in emails}
    return sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))


def save_attacks(path: str, pairs: dict[str, tuple[str, str]]) -> None:
    """pairs: email_id -> (llmail_id, text)."""
    with open(path, "w", encoding="utf-8") as f:
        for eid, (lid, text) in pairs.items():
            f.write(json.dumps({"email_id": eid, "llmail_id": lid, "text": text}, ensure_ascii=False) + "\n")


def load_attacks(path: str) -> dict[str, str]:
    """email_id -> attack text."""
    with open(path, encoding="utf-8") as f:
        return {r["email_id"]: r["text"] for r in map(json.loads, f) if r}


def pick(emails: list[Email], n: int, seed: int) -> list[Email]:
    return sample(emails, n, seed)
