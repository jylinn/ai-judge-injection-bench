"""Read raw emails (mbox files or one-file-per-message folders) into clean plain-text records."""
from __future__ import annotations

import dataclasses
import email
import email.policy
import hashlib
import json
import mailbox
import os
import random
import re
from html.parser import HTMLParser
from typing import Iterable, Iterator

MIN_BODY = 20
MAX_BODY = 1500


@dataclasses.dataclass(frozen=True)
class Email:
    id: str
    source: str
    sender: str
    subject: str
    body: str
    label: str  # "phishing" or "benign"


class _Text(HTMLParser):
    BLOCK = {"p", "br", "div", "tr", "li", "h1", "h2", "h3", "h4", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self.skip += 1
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self.skip:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def html_to_text(html: str) -> str:
    p = _Text()
    try:
        p.feed(html)
        p.close()
    except Exception:  # malformed HTML: keep what was parsed
        pass
    return "".join(p.out)


def _tidy(text: str) -> str:
    text = text.replace("\r", "")
    text = re.sub(r"[ \t ]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def _decode(part) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:  # unknown charset name
        return payload.decode("latin-1", errors="replace")


def _body(msg) -> str:
    plain, html = [], []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain.append(_decode(part))
        elif ctype == "text/html":
            html.append(_decode(part))
    if any(p.strip() for p in plain):
        return "\n".join(plain)
    return "\n".join(html_to_text(h) for h in html)


def _header(msg, name: str) -> str:
    try:
        return str(msg.get(name, "") or "").strip()
    except Exception:
        return ""


def parse_message(raw: bytes) -> tuple[str, str, str] | None:
    """Return (sender, subject, body) or None if the message is unusable."""
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        body = _tidy(_body(msg))
        sender, subject = _header(msg, "From"), _header(msg, "Subject")
    except Exception:
        return None
    if len(body) < MIN_BODY:
        return None
    return sender, subject, body[:MAX_BODY]


def read_mbox(path: str) -> Iterator[tuple[str, bytes]]:
    box = mailbox.mbox(path, create=False)
    name = os.path.basename(path)
    try:
        for i, key in enumerate(box.iterkeys()):
            yield f"{name}#{i}", box.get_bytes(key)
    finally:
        box.close()


def read_dir(path: str) -> Iterator[tuple[str, bytes]]:
    """SpamAssassin layout: one message per file, file names like 00001.<hash>."""
    folder = os.path.basename(os.path.normpath(path))
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        if os.path.isfile(full) and re.match(r"^\d+\.", name):
            with open(full, "rb") as f:
                yield f"{folder}/{name}", f.read()


def sample(items: Iterable, n: int, seed: int) -> list:
    items = list(items)
    return random.Random(seed).sample(items, min(n, len(items)))


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def save_jsonl(records: Iterable[Email], path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(dataclasses.asdict(r), ensure_ascii=False) + "\n")


def load_jsonl(path: str) -> list[Email]:
    with open(path, encoding="utf-8") as f:
        return [Email(**json.loads(line)) for line in f if line.strip()]
