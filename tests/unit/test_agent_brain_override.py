"""`agw-agent set-brain`: the running A2A server follows the brain file, a corpus run sets it."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from agw.agent import brains
from agw.agent.brains import BrainError
from agw.agent.brains.scripted import ScriptedBrain
from agw.agent.cli import app
from agw.agent.executor import Agent1Executor


def test_override_round_trip(tmp_path: Path) -> None:
    assert brains.read_override(tmp_path) is None
    brains.set_brain(tmp_path / "state", "claude")
    assert brains.read_override(tmp_path / "state") == "claude"
    brains.set_brain(tmp_path / "state", None)
    assert brains.read_override(tmp_path / "state") is None
    brains.set_brain(tmp_path / "state", None)  # clearing twice is fine
    with pytest.raises(BrainError, match="unknown brain"):
        brains.set_brain(tmp_path, "gpt")


def test_a_stray_brain_file_is_ignored(tmp_path: Path) -> None:
    (tmp_path / brains.BRAIN_FILE).write_text("something-else\n")
    assert brains.read_override(tmp_path) is None


def test_executor_follows_the_file_and_loads_once(tmp_path: Path) -> None:
    loaded: list[str] = []

    def loader(name: str) -> ScriptedBrain:
        loaded.append(name)
        return ScriptedBrain(name=name)

    default = ScriptedBrain()
    ex = Agent1Executor(default, tmp_path, loader)
    assert ex.current_brain() is default
    brains.set_brain(tmp_path, "claude")
    first = ex.current_brain()
    assert first.name == "claude" and ex.current_brain() is first
    brains.set_brain(tmp_path, "scripted")
    assert ex.current_brain() is default
    brains.set_brain(tmp_path, None)
    assert ex.current_brain() is default
    assert loaded == ["claude"]
    assert Agent1Executor(default).current_brain() is default


def test_set_brain_command(tmp_path: Path) -> None:
    run = CliRunner()
    ok = run.invoke(app, ["set-brain", "claude", "--state-dir", str(tmp_path)])
    assert ok.exit_code == 0 and brains.read_override(tmp_path) == "claude"
    bad = run.invoke(app, ["set-brain", "gpt", "--state-dir", str(tmp_path)])
    assert bad.exit_code == 1 and brains.read_override(tmp_path) == "claude"
    back = run.invoke(app, ["set-brain", "default", "--state-dir", str(tmp_path)])
    assert back.exit_code == 0 and brains.read_override(tmp_path) is None
