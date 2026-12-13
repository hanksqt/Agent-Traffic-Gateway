"""HTTP headers for MCP: case-insensitive names, case-sensitive values, base64 sentinels.

Values that are not header-safe ASCII travel as =?base64?<base64 of UTF-8>?= (PROJECT_SPEC.md
2.3). Compare header and body values only after decoding.
"""

import base64
import binascii
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

SENTINEL = re.compile(r"=\?base64\?([A-Za-z0-9+/]*={0,2})\?=")
PARAM_PREFIX = "mcp-param-"


class HeaderDecodeError(ValueError):
    pass


def decode_sentinel(value: str) -> str:
    """Decode a =?base64?...?= value; any other value is returned as it is."""
    if not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    m = SENTINEL.fullmatch(value)
    if m is None:
        raise HeaderDecodeError("malformed base64 sentinel")
    try:
        raw = base64.b64decode(m.group(1), validate=True)
    except (binascii.Error, ValueError) as e:
        raise HeaderDecodeError(f"bad base64: {e}") from e
    # validate=True still accepts non-zero trailing bits; an encoder only emits the canonical form,
    # and two spellings of one value would let a header and a log disagree.
    if base64.b64encode(raw).decode("ascii") != m.group(1):
        raise HeaderDecodeError("non-canonical base64")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise HeaderDecodeError("base64 payload is not UTF-8") from e


@dataclass(frozen=True)
class Headers:
    """An ordered multi-map. Build from a dict, from (name, value) pairs or from mitmproxy's
    Headers.items(multi=True)."""

    fields: tuple[tuple[str, str], ...]

    @classmethod
    def of(cls, source: Mapping[str, str] | Iterable[tuple[str, str]]) -> Headers:
        items = source.items() if isinstance(source, Mapping) else source
        return cls(tuple((str(k), str(v)) for k, v in items))

    def get_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.fields if k.lower() == n]

    def get(self, name: str) -> str | None:
        values = self.get_all(name)
        return values[0] if values else None

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and bool(self.get_all(name))

    def decoded(self, name: str) -> str | None:
        """First value with a base64 sentinel decoded. Raises HeaderDecodeError on garbage."""
        v = self.get(name)
        return None if v is None else decode_sentinel(v)

    def mcp_params(self) -> dict[str, list[str]]:
        """Mcp-Param-{Name} headers: lowercased Name -> raw values, in order."""
        out: dict[str, list[str]] = {}
        for k, v in self.fields:
            if k.lower().startswith(PARAM_PREFIX) and len(k) > len(PARAM_PREFIX):
                out.setdefault(k[len(PARAM_PREFIX) :].lower(), []).append(v)
        return out
