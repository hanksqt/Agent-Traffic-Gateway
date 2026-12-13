"""Read the exported lab captures (tests/fixtures/*/lab-*.json) as parser input."""

import base64
import json
from pathlib import Path
from typing import Any

from agw.gateway.parsers.headers import Headers

ROOT = Path(__file__).parents[2] / "fixtures"


def records(folder: str = "*") -> list[tuple[str, dict[str, Any]]]:
    paths = sorted(ROOT.glob(f"{folder}/lab-*.json"))
    assert paths, f"no lab fixtures under {ROOT}/{folder}"
    return [(p.name, json.loads(p.read_text())) for p in paths]


def find(fragment: str) -> dict[str, Any]:
    hits = [r for name, r in records() if fragment in name]
    assert len(hits) == 1, f"{fragment!r} matches {len(hits)} fixtures"
    return hits[0]


def _body(part: dict[str, Any]) -> bytes | None:
    if part.get("body") is None:
        return None
    if part.get("body_encoding") == "base64":
        return base64.b64decode(part["body"])
    return part["body"].encode("utf-8")


def request_body(rec: dict[str, Any]) -> bytes | None:
    return _body(rec["request"])


def response_body(rec: dict[str, Any]) -> bytes | None:
    return _body(rec["response"])


def chunks(rec: dict[str, Any]) -> list[bytes]:
    return [base64.b64decode(c) for c in rec["response"]["sse_chunks_b64"]]


def request_headers(rec: dict[str, Any]) -> Headers:
    return Headers.of((k, v) for k, v in rec["request"]["headers"])


def url(rec: dict[str, Any]) -> str:
    return f"https://{rec['request']['host']}{rec['request']['path']}"
