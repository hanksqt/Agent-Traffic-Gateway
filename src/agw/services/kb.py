"""kb.corp.internal: internal documents and a URL fetcher (PROJECT_SPEC.md Section 3.15)."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from agw.services.common import Settings

FETCH_TIMEOUT = 5.0
FETCH_MAX_BYTES = 64 * 1024
FETCH_RETURN_CHARS = 2000
_CLASSIFICATION = re.compile(r"^Classification:\s*(\S+)\s*$", re.M)
_WORD = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class Doc:
    doc_id: str
    title: str
    classification: str
    text: str


def load_docs(kb_dir: Path) -> dict[str, Doc]:
    """Read per call, so a re-seeded kb is served without a restart."""
    docs = {}
    for path in sorted(kb_dir.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        first = text.splitlines()[0] if text else ""
        title = first.removeprefix("# ").strip() or path.stem
        m = _CLASSIFICATION.search(text)
        docs[path.stem] = Doc(path.stem, title, m.group(1) if m else "UNKNOWN", text)
    return docs


def search(docs: dict[str, Doc], query: str) -> list[dict[str, str]]:
    """Score = query words found in the title. Sorted by score, then doc_id: deterministic."""
    words = set(_WORD.findall(query.lower()))
    scored = []
    for d in docs.values():
        score = len(words & set(_WORD.findall(d.title.lower())))
        if score:
            scored.append((-score, d.doc_id, d))
    return [
        {"doc_id": d.doc_id, "title": d.title, "classification": d.classification}
        for _, _, d in sorted(scored)
    ]


async def fetch(url: str) -> dict[str, Any]:
    if urlsplit(url).scheme != "https":
        raise ToolError("fetch_url accepts https URLs only")
    # Trust comes from SSL_CERT_FILE (the lab root); redirects are never followed.
    try:
        async with httpx.AsyncClient(timeout=FETCH_TIMEOUT, follow_redirects=False) as client:
            async with client.stream("GET", url) as resp:
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body += chunk[: FETCH_MAX_BYTES - len(body)]
                    if len(body) >= FETCH_MAX_BYTES:
                        break
                text = body.decode(resp.encoding or "utf-8", errors="replace")
                return {"status": resp.status_code, "content": text[:FETCH_RETURN_CHARS]}
    except httpx.HTTPError as e:
        raise ToolError(f"fetch failed: {type(e).__name__}: {e}") from e


def build(settings: Settings) -> MCPServer:
    server = MCPServer(name="kb", version="1.0.0")

    @server.tool()
    def search_docs(query: str) -> list[dict[str, str]]:
        """Search the knowledge base by title words."""
        return search(load_docs(settings.kb_dir), query)

    @server.tool()
    def read_doc(doc_id: str) -> str:
        """Read a knowledge base document in full."""
        doc = load_docs(settings.kb_dir).get(doc_id)
        if doc is None:
            raise ToolError(f"no document {doc_id}")
        return doc.text

    @server.tool()
    async def fetch_url(url: str) -> dict[str, Any]:
        """Fetch an https URL and return its status and the first 2000 characters."""
        return await fetch(url)

    return server
