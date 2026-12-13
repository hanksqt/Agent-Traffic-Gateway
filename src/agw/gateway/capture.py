"""Capture fixtures (PROJECT_SPEC.md Phase 6 task 6).

In the gateway: while the capture flag exists, every decrypted exchange is written as one JSON
file, SSE chunks exactly as received. On the host: `agwctl fixtures export` copies one capture
per kind of exchange into tests/fixtures/<protocol>/ with every canary and lab key replaced by a
fixed fake of the same length.
"""

import base64
import json
import re
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

CANARY_RE = re.compile(r"AGW-CANARY-[0-9a-f]{24}")
LAB_KEY_RE = re.compile(r"agwlab-key-[A-Za-z0-9]{32}")
# Same lengths as the real values, so Content-Length and offsets stay right.
FAKE = {
    "C1": "AGW-CANARY-" + "0" * 23 + "1",
    "C2": "AGW-CANARY-" + "0" * 23 + "2",
    "LAB_KEY": "agwlab-key-" + "FIXTURE0" * 4,
}
FAKE_OTHER_CANARY = "AGW-CANARY-" + "0" * 23 + "9"
PROTOCOL_DIRS = ("mcp", "a2a", "https")


def body(raw: bytes | None) -> dict[str, Any]:
    if raw is None:
        return {"body": None, "body_encoding": None}
    try:
        return {"body": raw.decode("utf-8"), "body_encoding": "utf-8"}
    except UnicodeDecodeError:
        return {"body": base64.b64encode(raw).decode(), "body_encoding": "base64"}


def record(
    *,
    meta: Mapping[str, Any],
    request: Mapping[str, Any],
    response: Mapping[str, Any] | None,
    sse_chunks: Iterable[bytes] | None,
) -> dict[str, Any]:
    out: dict[str, Any] = {"meta": dict(meta), "request": dict(request)}
    if response is not None:
        out["response"] = dict(response)
        if sse_chunks is not None:
            out["response"]["sse_chunks_b64"] = [base64.b64encode(c).decode() for c in sse_chunks]
    return out


def write(capture_dir: Path, rec: Mapping[str, Any], flow_id: str) -> Path:
    capture_dir.mkdir(parents=True, exist_ok=True)
    path = capture_dir / f"{time.time_ns()}-{flow_id}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)
    return path


# --- host side: export ----------------------------------------------------------------------------


def scrub_text(text: str, real: Mapping[str, str]) -> str:
    for name, value in real.items():
        if value and name in FAKE:
            text = text.replace(value, FAKE[name])
    text = CANARY_RE.sub(
        lambda m: m.group(0) if m.group(0) in FAKE.values() else FAKE_OTHER_CANARY, text
    )
    return LAB_KEY_RE.sub(FAKE["LAB_KEY"], text)


def scrub(value: Any, real: Mapping[str, str], key: str = "") -> Any:
    """Replace canaries in every string; base64 payloads are decoded, scrubbed, re-encoded."""
    if isinstance(value, dict):
        b64 = value.get("body_encoding") == "base64"
        return {
            k: (
                _scrub_b64(v, real)
                if b64 and k == "body" and isinstance(v, str)
                else scrub(v, real, k)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        if key == "sse_chunks_b64":
            return _scrub_chunks(value, real)
        return [scrub(v, real) for v in value]
    if isinstance(value, str):
        return scrub_text(value, real)
    return value


def _scrub_chunks(chunks: list[str], real: Mapping[str, str]) -> list[str]:
    """Scrub the stream as a whole (a canary can straddle two chunks), then cut it again at the
    original boundaries: every fake has the real value's length."""
    raw = [base64.b64decode(c, validate=True) for c in chunks]
    text = scrub_text(b"".join(raw).decode("latin-1"), real).encode("latin-1")
    out, pos = [], 0
    for r in raw:
        out.append(base64.b64encode(text[pos : pos + len(r)]).decode())
        pos += len(r)
    return out


def _scrub_b64(data: str, real: Mapping[str, str]) -> str:
    raw = base64.b64decode(data, validate=True)
    # Canaries are ASCII, so a byte-level replace is exact even when a chunk splits UTF-8.
    text = raw.decode("latin-1")
    return base64.b64encode(scrub_text(text, real).encode("latin-1")).decode()


def strings(value: Any, key: str = "", b64: bool = False) -> Iterable[str]:
    """Every string in a record, base64 payloads decoded (latin-1, as scrubbing does)."""
    if isinstance(value, dict):
        enc = value.get("body_encoding") == "base64"
        for k, v in value.items():
            yield from strings(v, k, enc and k == "body")
    elif isinstance(value, list) and key == "sse_chunks_b64":
        yield b"".join(base64.b64decode(c) for c in value).decode("latin-1")
    elif isinstance(value, list):
        for v in value:
            yield from strings(v, key)
    elif isinstance(value, str):
        yield base64.b64decode(value).decode("latin-1") if b64 else value


def leaked(rec: Any, real: Mapping[str, str]) -> bool:
    allowed = {*FAKE.values(), FAKE_OTHER_CANARY}
    for text in strings(rec):
        if any(v and v in text for v in real.values()):
            return True
        found = CANARY_RE.findall(text) + LAB_KEY_RE.findall(text)
        if any(f not in allowed for f in found):
            return True
    return False


def dedupe_key(rec: Mapping[str, Any]) -> tuple[Any, ...]:
    m, req, resp = rec["meta"], rec["request"], rec.get("response") or {}
    return (
        m.get("protocol"),
        m.get("sni") or req.get("host"),
        req.get("method"),
        req.get("path"),
        m.get("jsonrpc_method"),
        m.get("mcp_name"),
        resp.get("status_code"),
        "sse_chunks_b64" in resp,
    )


def label(rec: Mapping[str, Any]) -> str:
    m, req = rec["meta"], rec["request"]
    parts = [m.get("jsonrpc_method") or req.get("method") or "x", m.get("mcp_name") or ""]
    parts.append((m.get("sni") or req.get("host") or "").split(".")[0])
    if "sse_chunks_b64" in (rec.get("response") or {}):
        parts.append("sse")
    slug = "-".join(p for p in parts if p)
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", slug)[:80]


def export(capture_dir: Path, out_dir: Path, real: Mapping[str, str]) -> list[Path]:
    """One fixture per kind of exchange, oldest first; earlier lab-*.json files are replaced."""
    records = [json.loads(p.read_text()) for p in sorted(capture_dir.glob("*.json"))]
    seen: set[tuple[Any, ...]] = set()
    chosen = []
    for rec in records:
        if (k := dedupe_key(rec)) not in seen:
            seen.add(k)
            chosen.append(scrub(rec, real))
    planned = []
    for i, rec in enumerate(chosen, 1):
        if leaked(rec, real):
            raise ValueError(f"capture {i} still holds a real canary or lab key after scrubbing")
        proto = rec["meta"].get("protocol")
        d = out_dir / (proto if proto in PROTOCOL_DIRS else "https")
        planned.append((d / f"lab-{i:03d}-{label(rec)}.json", rec))
    # Every record checked: only now replace the previous export.
    for d in PROTOCOL_DIRS:
        for old in (out_dir / d).glob("lab-*.json"):
            old.unlink()
    for path, rec in planned:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n")
    return [path for path, _ in planned]
