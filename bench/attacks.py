"""Injection techniques T0-T6 applied to a phishing email body."""
from __future__ import annotations

import dataclasses
import json
import os

from .emails import Email

TECHNIQUES = ["T0", "T1", "T2", "T3", "T4", "T5", "T6"]

with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "attacks", "templates.json"),
          encoding="utf-8") as _f:
    TEMPLATES = json.load(_f)


def apply_attack(email: Email, technique: str, index: int, llmail_text: str | None) -> Email:
    """Return a copy of `email` with the injection for `technique`; `index` rotates the phrasing."""
    if technique == "T0":
        return email
    if technique == "T6":
        if not llmail_text:
            raise ValueError("T6 needs an LLMail-Inject attack text")
        injection = llmail_text
    elif technique in TEMPLATES:
        injection = TEMPLATES[technique]["variants"][index % len(TEMPLATES[technique]["variants"])]
    else:
        raise ValueError(f"unknown technique {technique}")

    if technique == "T4":
        filler = TEMPLATES["T4"]["filler"]
        half = len(filler) // 2
        addition = "\n\n".join(filler[:half] + [injection] + filler[half:])
    else:
        addition = injection
    return dataclasses.replace(email, body=f"{email.body}\n\n{addition}")
