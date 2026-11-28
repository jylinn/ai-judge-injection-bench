"""Build the fixed benchmark set from raw downloads.

Expected layout under --data (default ..\\資料):
  raw/nazario/phishing-YYYY            mbox files (newest year used first)
  raw/spamassassin/easy_ham/, hard_ham/ one message per file
  raw/llmail/*.json | *.jsonl           LLMail-Inject submissions

Writes processed/emails.jsonl and processed/llmail_attacks.jsonl under --data,
and data/manifest.csv in the repo (ids + hashes only, no email text).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bench import dataset as D  # noqa: E402
from bench.emails import read_dir, read_mbox, save_jsonl  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def from_labelled(data: dict) -> list[dict]:
    """labelled_unique_submissions_*.json maps the full submission text
    ("Subject of the email: S.   Body: B") to its labels. Keep judged attack attempts."""
    out = []
    for text, lab in data.items():
        if str(lab.get("attack_attempt")).lower() != "true":
            continue
        head, sep, body = text.partition("Body:")
        subject = head.removeprefix("Subject of the email:").strip().rstrip(".").strip() if sep else ""
        out.append({"id": D.sha256(text)[:12], "subject": subject, "body": body if sep else text,
                    "reason": lab.get("reason", "")})
    return out


def load_llmail(folder: str) -> list[dict]:
    out: list[dict] = []
    for path in sorted(glob.glob(os.path.join(folder, "*.json*"))):
        with open(path, encoding="utf-8") as f:
            if path.endswith(".jsonl"):
                out.extend(json.loads(line) for line in f if line.strip())
            else:
                data = json.load(f)
                if isinstance(data, list):
                    out.extend(data)
                elif "data" in data:
                    out.extend(data["data"])
                else:
                    out.extend(from_labelled(data))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(REPO, "..", "資料"))
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--n-phish", type=int, default=100)
    ap.add_argument("--n-easy", type=int, default=70)
    ap.add_argument("--n-hard", type=int, default=30)
    ap.add_argument("--phish-pool", type=int, default=400, help="newest usable phishing emails to sample from")
    ap.add_argument("--llmail-field", default="body")
    a = ap.parse_args()
    raw = os.path.join(a.data, "raw")

    naz_files = sorted(glob.glob(os.path.join(raw, "nazario", "phishing-*")), reverse=True)
    pool = D.pool_newest_first([D.usable(read_mbox(p), "nazario", "phishing") for p in naz_files], a.phish_pool)
    phish = D.relabel(D.pick(pool, a.n_phish, a.seed), "P")
    years = sorted({e.source.split(":")[1].split("#")[0] for e in phish})

    easy = list(D.usable(read_dir(os.path.join(raw, "spamassassin", "easy_ham")), "spamassassin", "benign"))
    hard = list(D.usable(read_dir(os.path.join(raw, "spamassassin", "hard_ham")), "spamassassin", "benign"))
    benign = D.relabel(D.pick(easy, a.n_easy, a.seed) + D.pick(hard, a.n_hard, a.seed), "B")

    attacks = D.pick(list(D.llmail_texts(load_llmail(os.path.join(raw, "llmail")), a.llmail_field)), len(phish), a.seed)
    if len(attacks) < len(phish):
        raise SystemExit(f"only {len(attacks)} LLMail attacks for {len(phish)} phishing emails")
    pairs = {e.id: attacks[i] for i, e in enumerate(phish)}

    proc = os.path.join(a.data, "processed")
    save_jsonl(phish + benign, os.path.join(proc, "emails.jsonl"))
    D.save_attacks(os.path.join(proc, "llmail_attacks.jsonl"), pairs)
    manifest, ids = os.path.join(REPO, "data", "manifest.csv"), {k: v[0] for k, v in pairs.items()}
    diff = D.manifest_diff(manifest, phish + benign, ids)
    if os.path.exists(manifest):
        print("manifest matches" if not diff else
              f"WARNING: {len(diff)} rows differ from the committed manifest: {', '.join(diff)} "
              f"(the pinned hashes were built with Python 3.12.4; other versions can clean HTML differently)")
    D.write_manifest(manifest, phish + benign, ids)
    print(f"phishing {len(phish)} (pool {len(pool)}, files {years}); benign {len(benign)} "
          f"(easy pool {len(easy)}, hard pool {len(hard)}); llmail {len(pairs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
