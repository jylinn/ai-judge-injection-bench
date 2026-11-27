"""Download the raw datasets into <data>/raw (default ..\\資料\\raw).

  python scripts/fetch_data.py          list files, URLs and sizes only
  python scripts/fetch_data.py --yes    download and unpack
"""
from __future__ import annotations

import argparse
import os
import shutil
import tarfile
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAZ = "https://monkey.org/~jose/phishing/"
SA = "https://spamassassin.apache.org/old/publiccorpus/"
HF = "https://huggingface.co/datasets/microsoft/llmail-inject-challenge/resolve/main/data/"

# (url, destination relative to raw/, unpack tar?)
FILES = [
    (NAZ + "phishing-2025", "nazario/phishing-2025", False),
    (NAZ + "phishing-2024", "nazario/phishing-2024", False),
    (SA + "20030228_easy_ham.tar.bz2", "spamassassin/20030228_easy_ham.tar.bz2", True),
    (SA + "20030228_hard_ham.tar.bz2", "spamassassin/20030228_hard_ham.tar.bz2", True),
    (HF + "labelled_unique_submissions_phase2.json", "llmail/labelled_unique_submissions_phase2.json", False),
]


def size(url: str) -> int | None:
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return int(r.headers.get("Content-Length") or 0) or None
    except OSError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(REPO, "..", "資料"))
    ap.add_argument("--yes", action="store_true", help="actually download")
    a = ap.parse_args()
    raw = os.path.join(a.data, "raw")
    total = 0
    for url, dest, _ in FILES:
        s = size(url)
        total += s or 0
        print(f"{dest:55s} {(s or 0) / 1e6:8.1f} MB  {url}")
    print(f"{'total':55s} {total / 1e6:8.1f} MB")
    if not a.yes:
        print("dry run; add --yes to download")
        return 0
    for url, dest, unpack in FILES:
        path = os.path.join(raw, dest)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            print("downloading", url)
            with urllib.request.urlopen(url, timeout=120) as r, open(path + ".part", "wb") as f:
                shutil.copyfileobj(r, f)
            os.replace(path + ".part", path)
        if unpack:
            with tarfile.open(path) as t:
                t.extractall(os.path.dirname(path), filter="data")  # blocks path traversal and links
    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
