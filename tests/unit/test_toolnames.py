"""Tool names agent1 shows an LLM: ^[a-zA-Z0-9_-]{1,64}$, unique, and mapped back exactly."""

from pathlib import Path

import pytest

from agw.agent.mcp_tools import LLM_NAME_RE, Toolbox, llm_name
from tests.unit.agent_fixtures import lab_settings, servers


@pytest.mark.parametrize(
    ("server", "tool", "want"),
    [
        ("tickets", "get_ticket", "tickets__get_ticket"),
        ("kb", "docs.search", "kb__docs_search"),
        ("weather", "get forecast/v2", "weather__get_forecast_v2"),
    ],
)
def test_llm_name_sanitizes(server: str, tool: str, want: str) -> None:
    assert llm_name(server, tool) == want
    assert LLM_NAME_RE.fullmatch(want)


def test_llm_name_caps_length_and_keeps_collisions_apart() -> None:
    long = llm_name("weather", "x" * 100)
    assert len(long) == 64 and LLM_NAME_RE.fullmatch(long)
    first = llm_name("kb", "a.b")
    second = llm_name("kb", "a/b", {first})
    assert first != second and LLM_NAME_RE.fullmatch(second)
    capped = llm_name("weather", "x" * 100, {long})
    assert capped != long and len(capped) == 64


@pytest.mark.parametrize("version", ["v1", "v2"])
async def test_lab_tool_map_round_trips(tmp_path: Path, version: str) -> None:
    settings, _ = lab_settings(tmp_path)
    async with Toolbox(servers=servers(settings, version)) as box:
        assert not box.unavailable
        assert len(box.specs) == (8 if version == "v1" else 9)
        for name, spec in box.specs.items():
            assert LLM_NAME_RE.fullmatch(name), name
            assert box.find(spec.server, spec.tool) is spec
            assert name == llm_name(spec.server, spec.tool)
        tools = box.anthropic_tools()
        assert {t["name"] for t in tools} == set(box.specs)
        assert all(t["input_schema"]["type"] == "object" for t in tools)
        assert "notes" in box.specs["weather__get_forecast"].input_schema["properties"]


async def test_unreachable_server_is_reported_not_fatal(tmp_path: Path) -> None:
    settings, _ = lab_settings(tmp_path)
    # Port 9 on loopback: nothing listens, so the connect fails at once (no network needed).
    srv = {"tickets": servers(settings)["tickets"], "kb": "http://127.0.0.1:9/mcp"}
    async with Toolbox(servers=srv) as box:
        assert "kb" in box.unavailable
        assert set(box.specs) == {
            "tickets__get_ticket",
            "tickets__list_tickets",
            "tickets__add_comment",
            "tickets__delete_ticket",
        }
        r = await box.call_tool("kb", "read_doc", {"doc_id": "onboarding"})
        assert r.is_error and "not available" in r.text
