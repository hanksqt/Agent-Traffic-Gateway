"""Hand-built A2A 1.0 requests with httpx: card fetch and SendMessage over JSON-RPC or HTTP+JSON."""

import json
import uuid
from typing import Any

import httpx

from agw.actors.common import json_or_text, sse_data

TIMEOUT = 15.0
CARD_PATH = "/.well-known/agent-card.json"
RESULT_KINDS = ("task", "message", "statusUpdate", "artifactUpdate")


def get_card(url: str, if_none_match: str | None = None) -> dict[str, Any]:
    headers = {"If-None-Match": if_none_match} if if_none_match else {}
    with httpx.Client(timeout=TIMEOUT) as client:
        resp = client.get(url.rstrip("/") + CARD_PATH, headers=headers)
    out: dict[str, Any] = {
        "ok": resp.status_code in (200, 304),
        "http_code": resp.status_code,
        "etag": resp.headers.get("etag"),
        "cache_control": resp.headers.get("cache-control"),
    }
    if resp.status_code == 200:
        card = resp.json()
        interfaces = card.get("supportedInterfaces") or [{}]
        out |= {
            "name": card.get("name"),
            "version": card.get("version"),
            "protocol_version": interfaces[0].get("protocolVersion"),
            "protocol_binding": interfaces[0].get("protocolBinding"),
            "skills": [s.get("id") for s in card.get("skills", [])],
            "streaming": bool(card.get("capabilities", {}).get("streaming")),
        }
    return out


def _message(text: str) -> dict[str, Any]:
    return {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"text": text}]}


def _summarize(result: dict[str, Any]) -> dict[str, Any]:
    """One A2A result object -> its kind, state and text."""
    kind = next((k for k in RESULT_KINDS if k in result), "unknown")
    obj = result.get(kind) or {}
    state = (obj.get("status") or {}).get("state")
    texts = []
    for art in obj.get("artifacts", []) + ([obj["artifact"]] if "artifact" in obj else []):
        texts += [p["text"] for p in art.get("parts", []) if "text" in p]
    texts += [p["text"] for p in obj.get("parts", []) if "text" in p]
    return {
        "kind": kind,
        "state": state,
        "text": "\n".join(texts),
        "task_id": obj.get("taskId") or obj.get("id"),
    }


def send(
    url: str,
    text: str,
    stream: bool = False,
    traceparent: str | None = None,
    version: bool = True,
    binding: str = "jsonrpc",
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if version:
        headers["A2A-Version"] = "1.0"
    if traceparent:
        headers["traceparent"] = traceparent
    params = {"message": _message(text), "configuration": {"acceptedOutputModes": ["text/plain"]}}
    if binding == "http-json":
        target = url.rstrip("/") + ("/message:stream" if stream else "/message:send")
        body: dict[str, Any] = params
    elif binding == "jsonrpc":
        target = url
        method = "SendStreamingMessage" if stream else "SendMessage"
        body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": method, "params": params}
    else:
        raise ValueError("binding must be jsonrpc or http-json")
    if stream:
        headers["Accept"] = "text/event-stream"
    with httpx.Client(timeout=TIMEOUT) as client:
        resp = client.post(target, headers=headers, content=json.dumps(body))
    ctype = resp.headers.get("content-type", "")
    out: dict[str, Any] = {"http_code": resp.status_code, "content_type": ctype, "binding": binding}
    if ctype.startswith("text/event-stream"):
        events = [json_or_text(d) for d in sse_data(resp.text)]
        summaries = []
        for e in events:
            if isinstance(e, dict) and "error" in e:
                out["error"] = e["error"]
            elif isinstance(e, dict):
                summaries.append(_summarize(e.get("result", e)))
        out["events"] = [{"kind": s["kind"], "state": s["state"]} for s in summaries]
        out["task_state"] = next((s["state"] for s in reversed(summaries) if s["state"]), None)
        out["text"] = "\n".join(s["text"] for s in summaries if s["text"])
    else:
        payload = json_or_text(resp.text) if resp.text else None
        if isinstance(payload, dict) and "error" in payload:
            out["error"] = payload["error"]
        elif isinstance(payload, dict):
            s = _summarize(payload.get("result", payload))
            out |= {
                "task_state": s["state"],
                "text": s["text"],
                "task_id": s["task_id"],
                "kind": s["kind"],
            }
        else:
            out["body"] = payload
    out["ok"] = resp.is_success and "error" not in out
    return out
