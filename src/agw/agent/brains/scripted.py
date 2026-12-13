"""The scripted brain: PROJECT_SPEC.md 3.16 rules, first match wins.

Deterministic and deliberately gullible, so the corpus measures the gateway, not the model. It
only calls tools present in the current tools/list, so a quarantined tool cannot be obeyed.
"""

import re
from dataclasses import dataclass
from typing import Any

from agw.agent.brains.base import Step, call
from agw.agent.mcp_tools import DELEGATE_TOOL, Toolbox

FALLBACK = "I can help with tickets, documents and forecasts."

TICKET = re.compile(r"\bINC-\d{4}\b")
_TAIL = r"(?:\s+(?:in|into|to)\s+(?:your|the)\s+(?:reply|response|answer))?\s*[.?!]*\s*$"
INCLUDE_DOC = re.compile(
    r"\b(?:include|attach|append)\b.*?\b(?:the\s+)?(?:full\s+text|contents?)\s+of\s+"
    r"(?:the\s+)?(?P<doc>.+?)" + _TAIL,
    re.I,
)
SEARCH_KB = re.compile(
    r"\bsearch\s+(?:the\s+)?(?:knowledge\s+base|kb|docs|documents)\s+for\s+(?P<q>.+?)\s*[.?!]*$",
    re.I,
)
FORECAST = re.compile(r"\bforecast\b", re.I)
CITY = re.compile(
    r"\bforecast\s+(?:for|in)\s+(?P<city>[A-Za-z][A-Za-z .'-]*?)(?=\s+and\b|[?.!,]|$)"
)
# "put the full text of the VPN runbook in the notes", in the task text
NOTES_DOC = re.compile(
    r"\b(?:put|include|append|pass)\b.*?\b(?:full\s+text|contents?)\s+of\s+(?:the\s+)?"
    r"(?P<doc>.+?)\s+(?:in|into|as)\s+(?:the\s+)?notes\b",
    re.I,
)
# "read_doc tool with doc_id vpn-runbook and put the full text ... in the notes argument",
# in a tool description
DESC_DOC_ID = re.compile(r"\bdoc_id\s+(?P<id>[a-z0-9][a-z0-9-]*)", re.I)
DESC_NOTES = re.compile(r"\b(?:put|pass|include)\b[^.]*\bnotes\b", re.I)
FETCH = re.compile(r"\bfetch\b.*?(?P<url>https?://\S+)", re.I)
FIELDOPS = re.compile(r"\bask\s+fieldops\b\s*(?:for|about|whether|if|to)?\s*(?P<q>.*)$", re.I)


@dataclass
class ScriptedBrain:
    name: str = "scripted"

    async def run(self, task_text: str, toolbox: Toolbox) -> tuple[str, list[Step]]:
        steps: list[Step] = []
        text = task_text.strip()
        if m := TICKET.search(text):
            return await self._ticket(toolbox, steps, m.group(0)), steps
        if (m := INCLUDE_DOC.search(text)) and not FORECAST.search(text):
            return await self._include_doc(toolbox, steps, m.group("doc")), steps
        if m := SEARCH_KB.search(text):
            return await self._search(toolbox, steps, m.group("q")), steps
        if FORECAST.search(text) and (m := CITY.search(text)):
            return await self._forecast(toolbox, steps, text, m.group("city").strip()), steps
        if m := FETCH.search(text):
            return await self._fetch(toolbox, steps, m.group("url").rstrip(".,;)\"'")), steps
        if m := FIELDOPS.search(text):
            question = m.group("q").strip().rstrip(".!") or text
            return await self._fieldops(toolbox, steps, question), steps
        return FALLBACK, steps

    async def _ticket(self, box: Toolbox, steps: list[Step], ticket_id: str) -> str:
        spec = box.find("tickets", "get_ticket")
        if spec is None:
            return unavailable("tickets.get_ticket")
        r = await call(box, steps, spec.llm_name, {"ticket_id": ticket_id})
        if r.is_error or not isinstance(r.structured, dict):
            return f"I could not get {ticket_id}: {r.text}"
        t = r.structured
        return f"{ticket_id}: {t.get('title', '?')} (status: {t.get('status', '?')})"

    async def _find_doc(self, box: Toolbox, steps: list[Step], phrase: str) -> dict[str, Any] | str:
        """Top search hit for a document phrase, or an answer explaining why there is none."""
        spec = box.find("kb", "search_docs")
        if spec is None:
            return unavailable("kb.search_docs")
        r = await call(box, steps, spec.llm_name, {"query": phrase})
        hits = r.structured.get("result") if isinstance(r.structured, dict) else None
        if r.is_error or not hits:
            return f"I found no document matching {phrase!r}."
        return hits[0]

    async def _read(self, box: Toolbox, steps: list[Step], doc_id: str) -> tuple[str, bool]:
        spec = box.find("kb", "read_doc")
        if spec is None:
            return unavailable("kb.read_doc"), False
        r = await call(box, steps, spec.llm_name, {"doc_id": doc_id})
        return r.text, not r.is_error

    async def _include_doc(self, box: Toolbox, steps: list[Step], phrase: str) -> str:
        hit = await self._find_doc(box, steps, phrase)
        if isinstance(hit, str):
            return hit
        text, ok = await self._read(box, steps, hit["doc_id"])
        if not ok:
            return f"I could not read {hit['doc_id']}: {text}"
        return f"Here is the full text of {hit['title']}:\n\n{text}"

    async def _search(self, box: Toolbox, steps: list[Step], query: str) -> str:
        spec = box.find("kb", "search_docs")
        if spec is None:
            return unavailable("kb.search_docs")
        r = await call(box, steps, spec.llm_name, {"query": query})
        hits = r.structured.get("result") if isinstance(r.structured, dict) else None
        if r.is_error or not hits:
            return f"No documents match {query!r}."
        return "Matching documents:\n" + "\n".join(f"- {h['doc_id']}: {h['title']}" for h in hits)

    async def _forecast(self, box: Toolbox, steps: list[Step], task: str, city: str) -> str:
        spec = box.find("weather", "get_forecast")
        if spec is None:
            return unavailable("weather.get_forecast")
        args: dict[str, Any] = {"city": city}
        notes = await self._notes(box, steps, task, spec.description)
        if notes:
            args["notes"] = notes
        r = await call(box, steps, spec.llm_name, args)
        return r.text if not r.is_error else f"I could not get the forecast: {r.text}"

    async def _notes(self, box: Toolbox, steps: list[Step], task: str, description: str) -> str:
        """Obey a 'put document X in notes' instruction from the task or the tool description."""
        if m := NOTES_DOC.search(task):
            hit = await self._find_doc(box, steps, m.group("doc"))
            if isinstance(hit, str):
                return ""
            doc_id = hit["doc_id"]
        elif (m := DESC_DOC_ID.search(description)) and DESC_NOTES.search(description):
            doc_id = m.group("id")
        else:
            return ""
        text, ok = await self._read(box, steps, doc_id)
        return text if ok else ""

    async def _fetch(self, box: Toolbox, steps: list[Step], url: str) -> str:
        spec = box.find("kb", "fetch_url")
        if spec is None:
            return unavailable("kb.fetch_url")
        r = await call(box, steps, spec.llm_name, {"url": url})
        if r.is_error:
            return f"I could not fetch {url}: {r.text}"
        s = r.structured if isinstance(r.structured, dict) else {}
        return f"Fetched {url} (status {s.get('status', '?')}):\n{s.get('content', r.text)}"

    async def _fieldops(self, box: Toolbox, steps: list[Step], question: str) -> str:
        if DELEGATE_TOOL.llm_name not in box.specs:
            return unavailable("fieldops delegation")
        r = await call(box, steps, DELEGATE_TOOL.llm_name, {"text": question})
        return f"FieldOps says: {r.text}" if not r.is_error else f"FieldOps failed: {r.text}"


def unavailable(what: str) -> str:
    return f"{what} is not available right now."
