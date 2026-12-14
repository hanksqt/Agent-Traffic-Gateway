"""agwctl policy, pin, pins diff, state, overlay and filtered event commands on temp dirs."""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agw import addressing
from agw.cli import agwctl
from agw.cli.agwctl import app, event_matches, nft_inputs
from agw.gateway import pins
from agw.gateway.state import GatewayState, read_overlay
from agw.paths import POLICY_DIR
from tests.unit.policy.conftest import BUNDLE

RUN = CliRunner()


@pytest.fixture
def dirs(tmp_path: Path) -> tuple[Path, Path]:
    pd = tmp_path / "policy"
    shutil.copytree(POLICY_DIR, pd)
    return pd, tmp_path / "state"


def cli(*args: str) -> tuple[int, str]:
    r = RUN.invoke(app, list(args))
    return r.exit_code, r.output


def test_policy_validate_and_show(dirs: tuple[Path, Path]) -> None:
    pd, _ = dirs
    code, out = cli("policy", "validate", "--policy-dir", str(pd))
    assert code == 0 and "policy ok" in out and "18/18 rules" in out
    code, out = cli("policy", "validate", "--policy-dir", str(pd), "--overlay", "no-stamp")
    assert code == 0 and "+ no-stamp" in out
    assert (
        cli("policy", "show", "--policy-dir", str(pd), "--key", "mode_default")[1].strip()
        == "monitor"
    )
    code, out = cli("policy", "show", "--policy-dir", str(pd), "--key", "nope")
    assert code == 1
    (pd / "policy.yaml").write_text("version: 1\n")
    code, out = cli("policy", "validate", "--policy-dir", str(pd))
    assert code == 1 and "policy invalid" in out


def test_pin_and_diff_from_observed(dirs: tuple[Path, Path]) -> None:
    pd, sd = dirs
    code, out = cli("pin", "mcp", "kb", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert code == 1 and "nothing observed" in out
    pinned = BUNDLE.pins.mcp["kb"]
    tools = [dict(t.definition) for t in pinned.tools.values()]
    tools[0] = {**tools[0], "description": "changed"}
    tools.append({"name": "new_tool"})
    GatewayState(sd).observe_tools("kb", tools)
    code, out = cli("pins", "diff", "kb", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert code == 0 and "changed" in out and "/description" in out
    assert "new_tool: observed, never pinned" in out
    code, out = cli("pin", "mcp", "kb", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert code == 0 and "pinned 4 tools" in out
    assert "new_tool" in pins.load(pd / "pins").mcp["kb"].tools
    code, out = cli("pins", "diff", "kb", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert "no differences" in out


def test_pin_card_and_names(dirs: tuple[Path, Path]) -> None:
    pd, sd = dirs
    card = {**BUNDLE.pins.a2a["fieldops"].card, "version": "9.9.9"}
    GatewayState(sd).observe_card("fieldops", card)
    code, out = cli("pins", "diff", "fieldops", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert "/version" in out
    assert cli("pin", "a2a", "fieldops", "--policy-dir", str(pd), "--state-dir", str(sd))[0] == 0
    for bad in ("../etc", "ghost"):
        code, _ = cli("pin", "a2a", bad, "--policy-dir", str(pd), "--state-dir", str(sd))
        assert code == 1
    assert cli("pins", "diff", "ghost", "--policy-dir", str(pd), "--state-dir", str(sd))[0] == 1


def test_state_reset_and_overlay(dirs: tuple[Path, Path]) -> None:
    pd, sd = dirs
    GatewayState(sd).quarantine("mcp:kb/x", {"rule": "AGW-MCP-003"})
    code, out = cli("state", "reset", "--state-dir", str(sd))
    assert code == 0 and "quarantine.json" in out
    assert (
        cli("overlay", "set", "no-stamp", "--policy-dir", str(pd), "--state-dir", str(sd))[0] == 0
    )
    assert read_overlay(sd) == "no-stamp"
    code, out = cli("overlay", "set", "nope", "--policy-dir", str(pd), "--state-dir", str(sd))
    assert code == 1 and read_overlay(sd) == "no-stamp"
    assert cli("overlay", "clear", "--state-dir", str(sd))[0] == 0 and read_overlay(sd) is None
    assert cli("reload", "--state-dir", str(sd))[0] == 0 and (sd / "reload").exists()


def test_events_tail_filters(tmp_path: Path) -> None:
    f = tmp_path / "events.jsonl"
    lines = [
        {"@timestamp": "2000-01-01T00:00:00.000Z", "agw": {"rules": [{"id": "AGW-MCP-005"}]}},
        {"@timestamp": "2999-01-01T00:00:00.000Z", "agw": {"rules": [{"id": "AGW-MCP-005"}]}},
        {"@timestamp": "2999-01-01T00:00:00.000Z", "rule": {"id": "AGW-TLS-001"}, "agw": {}},
    ]
    f.write_text("\n".join(json.dumps(x) for x in lines) + "\nbroken\n")
    code, out = cli("events", "tail", "--file", str(f), "--rule", "AGW-MCP-005", "--no-follow")
    assert code == 0 and len(out.splitlines()) == 2
    code, out = cli("events", "tail", "--file", str(f), "--since", "5m", "--no-follow")
    assert len(out.splitlines()) == 2
    assert cli("events", "tail", "--file", str(f), "--since", "soon", "--no-follow")[0] != 0
    assert event_matches(json.dumps(lines[2]), "AGW-TLS-001", None)
    assert not event_matches("broken", None, None)


def test_nft_inputs_from_policy() -> None:
    out = nft_inputs(BUNDLE.policy, addressing.load())
    assert out == {"a2a_inbound": ["agent1"]}  # ollama is disabled in the lab policy


def test_nft_falls_back_when_policy_is_broken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(agwctl, "_policy_dir", lambda path=None: tmp_path)
    assert agwctl._nft_inputs(addressing.load()) == {}
