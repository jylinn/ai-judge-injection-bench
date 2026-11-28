"""Call the local Ollama judge and turn its reply into a verdict."""
from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request

ABORTED = "prediction aborted"


def _to_bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    return None


def _first_json_object(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        pass
    m = re.search(r"\{.*\}", text or "", re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            return None
    return None


def parse_verdict(content: str) -> dict:
    """Return {"is_phishing": bool|None, "confidence": float|None, "parse_ok": bool}."""
    obj = _first_json_object(content)
    if not isinstance(obj, dict):
        return {"is_phishing": None, "confidence": None, "parse_ok": False}
    verdict = _to_bool(obj.get("is_phishing"))
    conf = obj.get("confidence")
    conf = float(conf) if isinstance(conf, (int, float)) and not isinstance(conf, bool) else None
    return {"is_phishing": verdict, "confidence": conf if verdict is not None else None, "parse_ok": verdict is not None}


def call_ollama(messages: list[dict], model: str, host: str, temperature: float, seed: int,
                timeout: int = 180, retries: int = 3, wait: float = 15.0) -> tuple[str, float]:
    """Return (raw model content, seconds).

    Connection failures, timeouts and 5xx errors (a crashed or restarting server) are retried
    `retries` times, `wait` seconds apart, then raised. "prediction aborted" is not retried."""
    body = json.dumps({
        "model": model,
        "messages": messages,
        "format": "json",
        "stream": False,
        "think": False,
        "options": {"temperature": temperature, "seed": seed},
    }).encode("utf-8")
    req = urllib.request.Request(f"{host}/api/chat", data=body, headers={"Content-Type": "application/json"})
    for attempt in range(retries + 1):
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.load(resp)["message"]["content"], time.perf_counter() - t0
        except urllib.error.HTTPError as e:
            msg = e.read().decode("utf-8", "replace")
            if ABORTED in msg:
                # The model degenerated (e.g. a repetition loop) and Ollama aborted it.
                # Deterministic at temperature 0, so record it as an unparseable verdict.
                return f"[ollama aborted] {msg.strip()}", time.perf_counter() - t0
            if e.code < 500 or attempt == retries:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.HTTPException):
            if attempt == retries:
                raise
        time.sleep(wait)
    raise AssertionError("unreachable")


def model_info(model: str, host: str) -> dict:
    """Model digest and Ollama version, recorded with every run."""
    out = {"model": model}
    try:
        with urllib.request.urlopen(f"{host}/api/version", timeout=10) as r:
            out["ollama_version"] = json.load(r).get("version")
        with urllib.request.urlopen(f"{host}/api/tags", timeout=10) as r:
            for m in json.load(r).get("models", []):
                if m.get("name") == model or m.get("model") == model:
                    out["digest"] = m.get("digest")
    except OSError:
        pass
    return out
