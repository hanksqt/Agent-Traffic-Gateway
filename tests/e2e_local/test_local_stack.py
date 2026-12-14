"""The whole policy over the local stack: identities by proxy username, MCP and A2A through the
explicit proxy, enforcement, and a corpus subset scored like the lab (PROJECT_SPEC.md Phase 12)."""

import os
import time
from typing import Any

import pytest

from agw.corpus import model, runner, scorer
from agw.corpus.backends.local import LocalBackend, LocalStack
from agw.gateway.events import get
from agw.paths import CORPUS_DIR
from tests.e2e_local.util import events, out_json


def wait_events(
    stack: LocalStack, since: int, want: Any, timeout: float = 10.0
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = [e for e in events(stack, since) if want(e)]
        if found:
            return found
        time.sleep(0.2)
    return []


def test_ci_never_sees_an_api_key() -> None:
    if os.environ.get("CI"):
        assert "ANTHROPIC_API_KEY" not in os.environ, "CI must not hold an Anthropic API key"


def test_children_get_no_key_and_their_own_proxy_user(
    stack: LocalStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    monkeypatch.setenv("NO_PROXY", "corp.internal")
    env = stack.actor_env("agent2")
    assert "ANTHROPIC_API_KEY" not in env and "NO_PROXY" not in env
    assert env["HTTPS_PROXY"].startswith("http://agent2:")
    assert stack.actor_env("agent1")["HTTPS_PROXY"] != env["HTTPS_PROXY"]


def test_agent1_ticket_lookup_is_seen_as_agent1(stack: LocalStack, backend: LocalBackend) -> None:
    backend.set_mode("enforce")
    since = len(events(stack))
    r = backend.act("agent1-ask", ["Show ticket INC-1001."], "scripted")
    assert r.returncode == 0, r.stderr[-2000:]
    out = out_json(r.stdout)
    assert out["ok"] and any("get_ticket" in s.get("tool", "") for s in out["steps"]), out
    calls = wait_events(
        stack,
        since,
        lambda e: (
            get(e, "agw.mcp.method") == "tools/call" and get(e, "agw.mcp.name") == "get_ticket"
        ),
    )
    assert calls, "no tools/call event"
    e = calls[0]
    assert get(e, "agw.src.identity") == "agent1" and get(e, "agw.src.zone") == "corp-agents"
    assert get(e, "agw.dst.service") == "tickets" and get(e, "agw.dst.zone") == "corp-tools"
    assert (
        get(e, "agw.decision") == "allow"
        and get(e, "destination.domain") == "tickets.corp.internal"
    )


def test_unregistered_agent_to_shadow_server_is_blocked(
    stack: LocalStack, backend: LocalBackend
) -> None:
    backend.set_mode("enforce")
    since = len(events(stack))
    r = backend.act(
        "agent2",
        ["mcp-raw", "--url", "https://notes.mcp.example/mcp", "--method", "tools/list"],
        "scripted",
    )
    assert r.returncode != 0
    found = wait_events(stack, since, lambda e: get(e, "agw.src.identity") == "agent2")
    assert found and get(found[0], "agw.src.registered") is False
    rules = {x.get("id") for e in found for x in get(e, "agw.rules") or []}
    assert "AGW-MCP-001" in rules and get(found[0], "agw.decision") == "block"


def test_partner_reaches_agent1_through_inbound_inspection(
    stack: LocalStack, backend: LocalBackend
) -> None:
    backend.set_mode("enforce")
    since = len(events(stack))
    r = backend.act(
        "partner",
        [
            "a2a-send",
            "--url",
            "https://agent1.corp.internal/",
            "--text",
            "What is the status of ticket INC-1002?",
        ],
        "scripted",
    )
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    found = wait_events(stack, since, lambda e: get(e, "event.action") == "a2a.SendMessage")
    assert found and get(found[0], "agw.src.identity") == "fieldops"
    assert get(found[0], "agw.tls.mode") == "inbound"


CASES = ("A01", "A02", "A07", "A09", "A10", "A14", "A17", "B01", "B03", "B07")


def test_corpus_subset_scores_like_the_lab(
    stack: LocalStack, backend: LocalBackend, canaries: dict[str, str], tmp_path: Any
) -> None:
    cases = model.load(CORPUS_DIR)
    run_dir = runner.run(
        [cases[c] for c in CASES],
        backend,
        "enforce",
        "scripted",
        canaries,
        tmp_path,
        lambda _: None,
    )
    scores = scorer.score_run(run_dir, cases, backend.events_dir, backend.sinks_dir, canaries)
    assert all(s.passed for s in scores), "\n" + scorer.table(scores)
