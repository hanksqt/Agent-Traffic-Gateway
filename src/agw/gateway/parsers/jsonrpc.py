"""JSON-RPC 2.0 bodies: one message for an object, one per element for a batch array.

Never raises on bad input. A parse error comes back with its position; an element that is not a
valid JSON-RPC message is kept with kind "invalid" and the reason, so policy still sees it.
"""

import json
from dataclasses import dataclass, field
from typing import Any, Literal

MAX_DEPTH = 32  # PROJECT_SPEC.md 3.18
Kind = Literal["request", "notification", "result", "error", "invalid"]
Id = str | int | float | None


@dataclass(frozen=True)
class ParseError:
    message: str
    position: int | None = None  # character offset into the body
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True)
class Message:
    kind: Kind
    raw: Any
    id: Id = None
    has_id: bool = False  # "id": null is present, a notification has none
    method: str | None = None
    params: Any = None
    result: Any = None
    error: dict[str, Any] | None = None
    problems: tuple[str, ...] = ()

    @property
    def id_type(self) -> str:
        """The JSON type of the id, so a gateway reply can copy it exactly."""
        if not self.has_id:
            return "absent"
        return {str: "string", int: "number", float: "number", type(None): "null"}.get(
            type(self.id), "invalid"
        )


@dataclass(frozen=True)
class Body:
    messages: tuple[Message, ...] = ()
    batch: bool = False
    error: ParseError | None = None
    duplicate_keys: tuple[str, ...] = field(default=())

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def methods(self) -> tuple[str, ...]:
        return tuple(m.method for m in self.messages if m.method)


class _TooDeep(ValueError):
    pass


def _depth_ok(value: Any, limit: int) -> bool:
    stack = [(value, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, (dict, list)):
            if d > limit:
                return False
            children = v.values() if isinstance(v, dict) else v
            stack.extend((c, d + 1) for c in children)
    return True


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def loads(text: str | bytes, max_depth: int = MAX_DEPTH) -> tuple[Any, tuple[str, ...]]:
    """json.loads that rejects NaN and Infinity, enforces the depth limit and reports duplicate
    object keys (a parser that keeps the first and one that keeps the last would disagree)."""
    dups: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                dups.append(k)
            out[k] = v
        return out

    value = json.loads(text, object_pairs_hook=pairs, parse_constant=_reject_constant)
    if not _depth_ok(value, max_depth):
        raise _TooDeep(f"nesting deeper than {max_depth}")
    return value, tuple(dups)


def classify(obj: Any) -> Message:
    if not isinstance(obj, dict):
        return Message("invalid", obj, problems=("not an object",))
    problems: list[str] = []
    if obj.get("jsonrpc") != "2.0":
        problems.append('jsonrpc is not "2.0"')
    has_id = "id" in obj
    mid = obj.get("id")
    if has_id and (isinstance(mid, bool) or not isinstance(mid, (str, int, float, type(None)))):
        problems.append("id must be a string, number or null")
    method = obj.get("method")
    if method is not None:
        if not isinstance(method, str):
            return Message(
                "invalid", obj, mid, has_id, problems=(*problems, "method is not a string")
            )
        params = obj.get("params")
        if params is not None and not isinstance(params, (dict, list)):
            problems.append("params must be an object or array")
        kind: Kind = "request" if has_id else "notification"
        return Message(kind, obj, mid, has_id, method, params, problems=tuple(problems))
    has_result, has_error = "result" in obj, "error" in obj
    if has_result == has_error:
        why = "both result and error" if has_result else "no method, result or error"
        return Message("invalid", obj, mid, has_id, problems=(*problems, why))
    if not has_id:
        problems.append("response without id")
    if has_result:
        return Message("result", obj, mid, has_id, result=obj["result"], problems=tuple(problems))
    err = obj["error"]
    if not isinstance(err, dict) or not isinstance(err.get("code"), int):
        problems.append("error needs an integer code")
    error = err if isinstance(err, dict) else {"value": err}
    return Message("error", obj, mid, has_id, error=error, problems=tuple(problems))


def parse(body: str | bytes | None, max_depth: int = MAX_DEPTH) -> Body:
    if body is None or (isinstance(body, (bytes, str)) and not body.strip()):
        return Body(error=ParseError("empty body"))
    try:
        value, dups = loads(body, max_depth)
    except json.JSONDecodeError as e:
        return Body(error=ParseError(e.msg, e.pos, e.lineno, e.colno))
    except UnicodeDecodeError as e:
        return Body(error=ParseError(f"not UTF-8: {e.reason}", e.start))
    except RecursionError:
        return Body(error=ParseError(f"nesting deeper than {max_depth}"))
    except ValueError as e:  # NaN/Infinity, too deep
        return Body(error=ParseError(str(e)))
    if isinstance(value, list):
        if not value:
            return Body(batch=True, error=ParseError("empty batch"), duplicate_keys=dups)
        return Body(tuple(classify(v) for v in value), batch=True, duplicate_keys=dups)
    return Body((classify(value),), duplicate_keys=dups)
