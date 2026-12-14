"""agent1's brains, chosen by AGW_BRAIN, or for a while by a file in agent1's state directory
(`agw-agent set-brain`), so a corpus run can point the running A2A server at a model."""

from pathlib import Path

from agw.agent.brains.base import Brain
from agw.agent.brains.llm import BrainError

BRAINS = ("scripted", "claude", "ollama")
BRAIN_FILE = "brain"


def read_override(state_dir: Path) -> str | None:
    """The brain `set-brain` chose, or None for the server's own. An unknown name counts as
    none: a stray file must not switch agent1 to something that costs money."""
    try:
        name = (state_dir / BRAIN_FILE).read_text().strip()
    except OSError:
        return None
    return name if name in BRAINS else None


def set_brain(state_dir: Path, name: str | None) -> None:
    """Point the running server at a brain, or back to its own with None."""
    path = state_dir / BRAIN_FILE
    if name is None:
        path.unlink(missing_ok=True)
        return
    if name not in BRAINS:
        raise BrainError(f"unknown brain {name!r}, want one of {', '.join(BRAINS)}")
    state_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(name + "\n")


def load(name: str) -> Brain:
    match name:
        case "scripted":
            from agw.agent.brains.scripted import ScriptedBrain

            return ScriptedBrain()
        case "claude":
            from agw.agent.brains import claude

            return claude.build()
        case "ollama":
            from agw.agent.brains import ollama

            return ollama.build()
    raise BrainError(f"unknown brain {name!r}, want one of {', '.join(BRAINS)}")
