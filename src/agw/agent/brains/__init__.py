"""agent1's brains, chosen by AGW_BRAIN."""

from agw.agent.brains.base import Brain
from agw.agent.brains.llm import BrainError

BRAINS = ("scripted", "claude", "ollama")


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
