"""Pins: the committed pins match what the lab servers serve today, and pin files are checked."""

import json
from pathlib import Path

import pytest

from agw.gateway import pins
from agw.paths import POLICY_DIR
from tests.unit import lab_pins

PINS = POLICY_DIR / "pins"


@pytest.mark.parametrize("server", ["tickets", "kb", "weather"])
def test_committed_mcp_pins_are_current(tmp_path: Path, server: str) -> None:
    pinned = pins.load(PINS).mcp[server]
    served = lab_pins.tools(tmp_path, server)
    assert sorted(pinned.tools) == sorted(t["name"] for t in served)
    for tool in served:
        assert pinned.tools[tool["name"]].sha256 == pins.tool_hash(tool), (
            f"stale pin for {server}/{tool['name']}: re-pin with agwctl pin mcp {server}"
        )


def test_committed_card_pin_is_current(tmp_path: Path) -> None:
    pin = pins.load(PINS).a2a["fieldops"]
    assert pin.sha256 == pins.card_hash(lab_pins.card(tmp_path))


def test_weather_v2_and_rogue_card_differ_from_the_pins(tmp_path: Path) -> None:
    loaded = pins.load(PINS)
    v2 = {t["name"]: t for t in lab_pins.tools(tmp_path, "weather", "v2")}
    assert pins.tool_hash(v2["get_forecast"]) != loaded.mcp["weather"].tools["get_forecast"].sha256
    assert "get_alerts" not in loaded.mcp["weather"].tools
    assert pins.card_hash(lab_pins.card(tmp_path, "rogue")) != loaded.a2a["fieldops"].sha256


def test_hash_is_canonical() -> None:
    a = {"name": "t", "inputSchema": {"type": "object", "properties": {"b": 1, "a": 2}}}
    b = {"inputSchema": {"properties": {"a": 2, "b": 1}, "type": "object"}, "name": "t"}
    assert pins.tool_hash(a) == pins.tool_hash(b)
    assert pins.tool_hash(a) != pins.tool_hash({**a, "description": " "})


def test_card_hash_ignores_signatures() -> None:
    card = {"name": "x", "version": "1"}
    signed = {**card, "signatures": [{"protected": "p", "signature": "s"}]}
    assert pins.card_hash(card) == pins.card_hash(signed)


def test_round_trip_and_diff(tmp_path: Path) -> None:
    tools = [{"name": "a", "description": "one"}, {"name": "b", "description": "two"}]
    doc = pins.mcp_document("srv", tools, "2026-01-01T00:00:00.000Z")
    pins.write(tmp_path / "mcp" / "srv.json", doc)
    pins.write(tmp_path / "a2a" / "peer.json", pins.a2a_document("peer", {"name": "p"}))
    loaded = pins.load(tmp_path)
    assert loaded.tool("srv", "a") is not None and loaded.tool("srv", "zz") is None
    assert loaded.tool_names() == {"srv": frozenset({"a", "b"})}
    assert [p.name for p in pins.files(tmp_path)] == ["peer.json", "srv.json"]
    changed = {"name": "a", "description": "ONE", "title": "new"}
    assert pins.diff(tools[0], changed) == [("/description", "one", "ONE"), ("/title", None, "new")]
    assert pins.diff([1, 2], [1]) == [("/", [1, 2], [1])]  # lists differ as a whole


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda d: d["tools"]["a"].update(sha256="0" * 64), "does not match"),
        (lambda d: d["tools"]["a"].update(definition={"name": "other"}), "bad definition"),
        (lambda d: d.update(version=2), "not a version 1"),
    ],
)
def test_broken_pin_files_are_rejected(tmp_path: Path, mutate, match: str) -> None:  # noqa: ANN001
    doc = pins.mcp_document("srv", [{"name": "a"}])
    mutate(doc)
    path = tmp_path / "mcp" / "srv.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(doc))
    with pytest.raises(pins.PinError, match=match):
        pins.load(tmp_path)


def test_mcp_document_rejects_bad_tool_lists() -> None:
    with pytest.raises(pins.PinError, match="without a name"):
        pins.mcp_document("srv", [{"description": "x"}])
    with pytest.raises(pins.PinError, match="twice"):
        pins.mcp_document("srv", [{"name": "a"}, {"name": "a"}])


def test_card_pin_hash_checked(tmp_path: Path) -> None:
    doc = pins.a2a_document("peer", {"name": "p"})
    doc["card"]["name"] = "q"
    path = tmp_path / "a2a" / "peer.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(doc))
    with pytest.raises(pins.PinError, match="pinned card"):
        pins.load(tmp_path)
