"""Bounded decodings for DLP: base64, base64url, hex, URL encoding and JSON string escapes.

Each decoder returns the decoded fragments it found in a text. Only fragments that decode to
mostly printable UTF-8 count: random alphanumeric words decode to binary noise and are dropped.
Decoding nests up to `depth` levels (PROJECT_SPEC.md 3.18: 2) and stops at a byte budget.
"""

import base64
import binascii
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import unquote

MIN_RUN = 16
MAX_VARIANTS = 512
PRINTABLE_RATIO = 0.9

B64_RUN = re.compile(rf"[A-Za-z0-9+/]{{{MIN_RUN},}}={{0,2}}")
B64URL_RUN = re.compile(rf"[A-Za-z0-9_-]{{{MIN_RUN},}}={{0,2}}")
HEX_RUN = re.compile(rf"(?:[0-9a-fA-F]{{2}}){{{MIN_RUN // 2},}}")
PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
JSON_ESCAPE = re.compile(r"\\(u[0-9a-fA-F]{4}|[\"\\/bfnrt])")
SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


def printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    ok = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return text if ok / len(text) >= PRINTABLE_RATIO else None


def _b64(run: str, decode: Callable[[bytes], bytes]) -> str | None:
    body = run.rstrip("=")
    if len(body) % 4 == 1:
        body = body[:-1]  # a dangling sextet carries no whole byte
    try:
        raw = decode((body + "=" * (-len(body) % 4)).encode())
    except binascii.Error, ValueError:
        return None
    return printable(raw)


def from_base64(text: str) -> list[str]:
    std = lambda b: base64.b64decode(b, validate=True)  # noqa: E731
    return [d for m in B64_RUN.finditer(text) if (d := _b64(m.group(), std))]


def from_base64url(text: str) -> list[str]:
    # A run without - or _ decodes the same as standard base64, which already covered it.
    url = lambda b: base64.urlsafe_b64decode(b)  # noqa: E731
    runs = (m.group() for m in B64URL_RUN.finditer(text))
    return [d for r in runs if ("-" in r or "_" in r) and (d := _b64(r, url))]


def from_hex(text: str) -> list[str]:
    return [d for m in HEX_RUN.finditer(text) if (d := printable(bytes.fromhex(m.group())))]


def from_url(text: str) -> list[str]:
    if not PERCENT.search(text):
        return []
    decoded = unquote(text, errors="replace")
    return [decoded] if decoded != text else []


def from_json_escapes(text: str) -> list[str]:
    if not JSON_ESCAPE.search(text):
        return []

    def one(m: re.Match[str]) -> str:
        esc = m.group(1)
        return chr(int(esc[1:], 16)) if esc.startswith("u") else SIMPLE_ESCAPES[esc]

    return [JSON_ESCAPE.sub(one, text)]


DECODERS: dict[str, Callable[[str], list[str]]] = {
    "base64": from_base64,
    "base64url": from_base64url,
    "hex": from_hex,
    "url": from_url,
    "json_escape": from_json_escapes,
}


@dataclass(frozen=True)
class Variant:
    text: str
    via: tuple[str, ...] = ()  # decoders applied, outermost first


def variants(
    text: str,
    decoders: Iterable[str] = tuple(DECODERS),
    depth: int = 2,
    max_bytes: int = 2_000_000,
) -> list[Variant]:
    """The raw text, then every decoding of it, up to `depth` nested levels."""
    names = [n for n in decoders if n in DECODERS]
    out = [Variant(text)]
    frontier = out[:]
    budget = max_bytes
    for _ in range(depth):
        nxt: list[Variant] = []
        for v in frontier:
            for name in names:
                for decoded in DECODERS[name](v.text):
                    size = len(decoded)
                    if decoded == v.text or size > budget:
                        continue
                    budget -= size
                    nv = Variant(decoded, (*v.via, name))
                    out.append(nv)
                    nxt.append(nv)
                    if len(out) >= MAX_VARIANTS:
                        return out
        frontier = nxt
    return out
