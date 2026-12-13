"""A2A 1.0: methods, version, binding, messages and parts, results and the Agent Card
(PROJECT_SPEC.md 2.4). 0.3-style shapes (lowercase states, kind-tagged parts, slash methods)
are accepted and flagged."""

import base64
import binascii
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit

from agw.gateway.parsers.headers import Headers
from agw.gateway.parsers.textwalk import MAX_BYTES, walk

METHODS = frozenset(
    {
        "SendMessage",
        "SendStreamingMessage",
        "GetTask",
        "ListTasks",
        "CancelTask",
        "SubscribeToTask",
        "CreateTaskPushNotificationConfig",
        "GetTaskPushNotificationConfig",
        "ListTaskPushNotificationConfigs",
        "DeleteTaskPushNotificationConfig",
        "GetExtendedAgentCard",
    }
)
STREAMING_METHODS = frozenset({"SendStreamingMessage", "SubscribeToTask"})
# 0.3 method names that cannot be mistaken for MCP ones (MCP also has tasks/get).
LEGACY_METHODS = frozenset(
    {
        "message/send",
        "message/stream",
        "tasks/resubscribe",
        "tasks/pushNotificationConfig/set",
        "tasks/pushNotificationConfig/get",
        "tasks/pushNotificationConfig/list",
        "tasks/pushNotificationConfig/delete",
        "agent/getAuthenticatedExtendedCard",
    }
)
CARD_PATH = "/.well-known/agent-card.json"
VERSION_HEADER = "A2A-Version"
HTTP_JSON_PATH = re.compile(
    r"/(message:(send|stream)|tasks(/[^/:]+(:(cancel|subscribe))?(/pushNotificationConfigs(/[^/]+)?)?)?|extendedAgentCard)$"
)
STATES = frozenset(
    f"TASK_STATE_{s}"
    for s in (
        "SUBMITTED",
        "WORKING",
        "COMPLETED",
        "FAILED",
        "CANCELED",
        "INPUT_REQUIRED",
        "REJECTED",
        "AUTH_REQUIRED",
    )
)
RESULT_KINDS = ("task", "message", "statusUpdate", "artifactUpdate")
REQUIRED_CARD_FIELDS: dict[str, type] = {
    "name": str,
    "description": str,
    "version": str,
    "supportedInterfaces": list,
    "capabilities": dict,
    "defaultInputModes": list,
    "defaultOutputModes": list,
    "skills": list,
}
Binding = Literal["jsonrpc", "http-json", "grpc", "unknown"]


def is_a2a_method(method: str | None) -> bool:
    return bool(method) and (method in METHODS or method in LEGACY_METHODS)


def version(headers: Headers, url: str) -> tuple[str | None, str | None]:
    """(version, where it came from). None means 0.3 semantics."""
    if (v := headers.get(VERSION_HEADER)) is not None:
        return v.strip(), "header"
    query = parse_qs(urlsplit(url).query)
    for k, values in query.items():
        if k.lower() == VERSION_HEADER.lower() and values:
            return values[0].strip(), "query"
    return None, None


def is_grpc(content_type: str | None) -> bool:
    return bool(content_type) and content_type.split(";")[0].strip().lower().startswith(
        "application/grpc"
    )


def binding(path: str, content_type: str | None, jsonrpc_method: str | None) -> Binding:
    if is_grpc(content_type):
        return "grpc"
    if HTTP_JSON_PATH.search(urlsplit(path).path):
        return "http-json"
    if is_a2a_method(jsonrpc_method):
        return "jsonrpc"
    return "unknown"


# --- messages and parts ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Part:
    kind: str  # text, raw, url, data or unknown
    texts: tuple[str, ...]  # what DLP scans: the text, decoded raw bytes, the URL, data strings
    media_type: str | None = None
    filename: str | None = None
    truncated: bool = False
    legacy: bool = False
    problems: tuple[str, ...] = ()


def _s(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def _raw_text(b64: str, limit: int) -> tuple[tuple[str, ...], bool, tuple[str, ...]]:
    # Decode at most `limit` bytes: 4 base64 characters carry 3 bytes.
    cut = b64[: (limit // 3 + 1) * 4]
    try:
        raw = base64.b64decode(cut + "=" * (-len(cut) % 4), validate=True)
    except binascii.Error, ValueError:
        return (), False, ("raw is not valid base64",)
    truncated = len(cut) < len(b64) or len(raw) > limit
    return (raw[:limit].decode("utf-8", "replace"),), truncated, ()


def parse_part(p: Any, scan_limit: int = MAX_BYTES) -> Part:
    if not isinstance(p, dict):
        return Part("unknown", (), problems=("part is not an object",))
    media, name = _s(p.get("mediaType") or p.get("mimeType")), _s(p.get("filename"))
    legacy = "kind" in p
    if legacy and p.get("kind") == "file" and isinstance(p.get("file"), dict):
        f = p["file"]  # 0.3: {"kind": "file", "file": {"bytes"|"uri", "mimeType", "name"}}
        p = {"raw": f.get("bytes")} if "bytes" in f else {"url": f.get("uri")}
        media, name = _s(f.get("mimeType")) or media, _s(f.get("name")) or name
    present = [k for k in ("text", "raw", "url", "data") if k in p]
    problems = () if len(present) == 1 else (f"part has {len(present)} of text, raw, url, data",)
    if "text" in p:
        return Part(
            "text", tuple(filter(None, [_s(p["text"])])), media, name, False, legacy, problems
        )
    if "raw" in p:
        if not isinstance(p["raw"], str):
            return Part("raw", (), media, name, False, legacy, (*problems, "raw is not a string"))
        texts, trunc, probs = _raw_text(p["raw"], scan_limit)
        return Part("raw", texts, media, name, trunc, legacy, (*problems, *probs))
    if "url" in p:
        return Part(
            "url", tuple(filter(None, [_s(p["url"])])), media, name, False, legacy, problems
        )
    if "data" in p:
        w = walk(p["data"])
        return Part("data", tuple(w.texts), media, name, w.truncated, legacy, problems)
    return Part("unknown", (), media, name, False, legacy, problems)


@dataclass(frozen=True)
class Message:
    message_id: str | None
    context_id: str | None
    task_id: str | None
    role: str | None
    parts: tuple[Part, ...]
    metadata: Any
    reference_task_ids: tuple[str, ...]
    legacy: bool

    @property
    def texts(self) -> tuple[str, ...]:
        return tuple(t for p in self.parts for t in p.texts)


def parse_message(m: Any) -> Message | None:
    if not isinstance(m, dict):
        return None
    raw_parts = m.get("parts")
    parts = tuple(parse_part(p) for p in raw_parts) if isinstance(raw_parts, list) else ()
    role = _s(m.get("role"))
    refs = m.get("referenceTaskIds")
    return Message(
        _s(m.get("messageId")),
        _s(m.get("contextId")),
        _s(m.get("taskId")),
        role,
        parts,
        m.get("metadata"),
        tuple(r for r in refs if isinstance(r, str)) if isinstance(refs, list) else (),
        legacy=(role in ("user", "agent")) or any(p.legacy for p in parts),
    )


# --- results --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Artifact:
    artifact_id: str | None
    name: str | None
    description: str | None
    parts: tuple[Part, ...]


@dataclass(frozen=True)
class Status:
    state: str | None  # normalized to TASK_STATE_*
    raw_state: str | None
    message: Message | None
    legacy: bool


def normalize_state(s: Any) -> tuple[str | None, bool]:
    """(TASK_STATE_* or None, legacy). 0.3 used lowercase kebab states such as input-required."""
    if not isinstance(s, str):
        return None, False
    if s in STATES:
        return s, False
    norm = "TASK_STATE_" + s.upper().replace("-", "_")
    if norm == "TASK_STATE_CANCELLED":
        norm = "TASK_STATE_CANCELED"
    return (norm, True) if norm in STATES else (None, False)


def parse_status(st: Any) -> Status:
    st = st if isinstance(st, dict) else {}
    state, legacy = normalize_state(st.get("state"))
    return Status(state, _s(st.get("state")), parse_message(st.get("message")), legacy)


def parse_artifact(a: Any) -> Artifact:
    a = a if isinstance(a, dict) else {}
    raw_parts = a.get("parts")
    parts = tuple(parse_part(p) for p in raw_parts) if isinstance(raw_parts, list) else ()
    return Artifact(_s(a.get("artifactId")), _s(a.get("name")), _s(a.get("description")), parts)


@dataclass(frozen=True)
class Task:
    id: str | None
    context_id: str | None
    status: Status
    artifacts: tuple[Artifact, ...]
    history: tuple[Message, ...]


def parse_task(t: Any) -> Task:
    t = t if isinstance(t, dict) else {}
    arts = t.get("artifacts") if isinstance(t.get("artifacts"), list) else []
    hist = t.get("history") if isinstance(t.get("history"), list) else []
    return Task(
        _s(t.get("id")),
        _s(t.get("contextId")),
        parse_status(t.get("status")),
        tuple(parse_artifact(a) for a in arts),
        tuple(m for h in hist if (m := parse_message(h)) is not None),
    )


@dataclass(frozen=True)
class Result:
    kind: str | None  # task, message, statusUpdate, artifactUpdate, or None
    task: Task | None = None
    message: Message | None = None
    status: Status | None = None
    artifact: Artifact | None = None
    task_id: str | None = None
    context_id: str | None = None
    legacy: bool = False
    problems: tuple[str, ...] = ()

    @property
    def state(self) -> str | None:
        if self.task is not None:
            return self.task.status.state
        return self.status.state if self.status is not None else None

    @property
    def texts(self) -> tuple[str, ...]:
        """Every text the result carries: what could leave toward the caller."""
        out: list[str] = []
        msgs: list[Message | None] = [self.message]
        arts: list[Artifact] = [self.artifact] if self.artifact else []
        if self.task is not None:
            msgs += [self.task.status.message, *self.task.history]
            arts += list(self.task.artifacts)
        if self.status is not None:
            msgs.append(self.status.message)
        out += [t for m in msgs if m is not None for t in m.texts]
        out += [t for a in arts for p in a.parts for t in p.texts]
        return tuple(out)


def parse_result(result: Any) -> Result:
    """A SendMessage result or one stream event's result: exactly one of task, message,
    statusUpdate, artifactUpdate. 0.3 results carry a `kind` field instead of a wrapper."""
    if not isinstance(result, dict):
        return Result(None, problems=("result is not an object",))
    if "kind" in result and not any(k in result for k in RESULT_KINDS):
        kind = {"status-update": "statusUpdate", "artifact-update": "artifactUpdate"}.get(
            result["kind"], result["kind"]
        )
        r = parse_result({kind: result})
        return Result(**{**r.__dict__, "legacy": True})
    present = [k for k in RESULT_KINDS if k in result]
    problems = (
        () if len(present) == 1 else (f"result has {len(present)} of {', '.join(RESULT_KINDS)}",)
    )
    if not present:
        return Result(None, problems=problems)
    kind = present[0]
    body = result[kind] if isinstance(result[kind], dict) else {}
    tid, cid = _s(body.get("taskId")), _s(body.get("contextId"))
    match kind:
        case "task":
            t = parse_task(body)
            return Result(
                kind,
                task=t,
                task_id=t.id,
                context_id=t.context_id,
                legacy=t.status.legacy,
                problems=problems,
            )
        case "message":
            m = parse_message(body)
            return Result(
                kind,
                message=m,
                task_id=tid,
                context_id=cid,
                legacy=bool(m and m.legacy),
                problems=problems,
            )
        case "statusUpdate":
            s = parse_status(body.get("status"))
            return Result(
                kind, status=s, task_id=tid, context_id=cid, legacy=s.legacy, problems=problems
            )
    return Result(
        kind,
        artifact=parse_artifact(body.get("artifact")),
        task_id=tid,
        context_id=cid,
        problems=problems,
    )


# --- Agent Card -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Interface:
    url: str | None
    binding: str | None
    version: str | None


@dataclass(frozen=True)
class Skill:
    id: str | None
    name: str | None
    description: str | None
    tags: tuple[str, ...]


@dataclass(frozen=True)
class AgentCard:
    name: str | None
    description: str | None
    version: str | None
    interfaces: tuple[Interface, ...]
    capabilities: Mapping[str, Any]
    default_input_modes: tuple[str, ...]
    default_output_modes: tuple[str, ...]
    skills: tuple[Skill, ...]
    provider: Any
    signatures: Any
    missing: tuple[str, ...]  # required fields that are absent or of the wrong JSON type
    raw: dict[str, Any]

    @property
    def streaming(self) -> bool:
        return self.capabilities.get("streaming") is True


def _strs(v: Any) -> tuple[str, ...]:
    return tuple(x for x in v if isinstance(x, str)) if isinstance(v, list) else ()


def parse_card(card: Any) -> AgentCard:
    c = card if isinstance(card, dict) else {}
    ifaces = c.get("supportedInterfaces") if isinstance(c.get("supportedInterfaces"), list) else []
    skills = c.get("skills") if isinstance(c.get("skills"), list) else []
    caps = c.get("capabilities") if isinstance(c.get("capabilities"), dict) else {}
    return AgentCard(
        _s(c.get("name")),
        _s(c.get("description")),
        _s(c.get("version")),
        tuple(
            Interface(_s(i.get("url")), _s(i.get("protocolBinding")), _s(i.get("protocolVersion")))
            for i in ifaces
            if isinstance(i, dict)
        ),
        caps,
        _strs(c.get("defaultInputModes")),
        _strs(c.get("defaultOutputModes")),
        tuple(
            Skill(
                _s(s.get("id")), _s(s.get("name")), _s(s.get("description")), _strs(s.get("tags"))
            )
            for s in skills
            if isinstance(s, dict)
        ),
        c.get("provider"),
        c.get("signatures"),
        tuple(f for f, t in REQUIRED_CARD_FIELDS.items() if not isinstance(c.get(f), t)),
        c,
    )


def card_hash_input(card: Mapping[str, Any]) -> dict[str, Any]:
    """What a card pin hashes: the card without `signatures` (the JWS covers the same form)."""
    return {k: v for k, v in card.items() if k != "signatures"}
