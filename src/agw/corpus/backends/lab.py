"""The lab backend: every step is a `docker exec` into a clab-agw-* node (PROJECT_SPEC.md
Appendix A). Events and sinks are read from the bind-mounted run/ directory."""

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from agw import addressing
from agw.paths import RUN_DIR

ACTION_TIMEOUT = 180.0
STEP_TIMEOUT = 30.0
ACTORS = {
    "agent1-ask": "agent1",
    "agent2": "agent2",
    "partner": "partner-agent",
    "collector": "collector",
}
# a2a-send records what came back in the sender's sink, where the scorer looks for canaries
SINK_FOR = {"partner": "partner", "collector": "collector"}


class BackendError(RuntimeError):
    pass


@dataclass
class Result:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str


class LabBackend:
    name = "lab"

    def __init__(self, run_dir: Path = RUN_DIR, lab: addressing.Lab | None = None) -> None:
        self.lab = lab or addressing.load()
        self.run_dir = run_dir
        exe = shutil.which("docker")
        if exe is None:
            raise BackendError("docker not found: the lab backend needs the running lab")
        self.docker = exe

    @property
    def events_dir(self) -> Path:
        return self.run_dir / "gateway"

    @property
    def sinks_dir(self) -> Path:
        return self.run_dir / "sinks"

    @property
    def mode_file(self) -> Path:
        return self.run_dir / "state" / "gateway" / "mode"

    def container(self, node: str) -> str:
        return f"clab-{self.lab.name}-{node}"

    def exec(self, node: str, argv: list[str], timeout: float = STEP_TIMEOUT) -> Result:
        full = [self.docker, "exec", self.container(node), *argv]
        try:
            r = subprocess.run(  # noqa: S603 - argv from case files and fixed commands
                full, capture_output=True, text=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired as e:
            return Result(argv, -1, "", f"timed out after {e.timeout:.0f}s")
        return Result(argv, r.returncode, r.stdout, r.stderr)

    def _must(self, node: str, argv: list[str]) -> None:
        r = self.exec(node, argv)
        if r.returncode != 0:
            raise BackendError(f"{node}: {' '.join(argv)} failed: {r.stderr.strip() or r.stdout}")

    # --- steps --------------------------------------------------------------------------------

    def mode(self) -> str | None:
        try:
            return self.mode_file.read_text().strip()
        except OSError:
            return None

    def set_mode(self, mode: str) -> None:
        self._must("agw", ["agwctl", "mode", mode])

    def state_reset(self) -> None:
        self._must("agw", ["agwctl", "state", "reset"])

    def overlay(self, name: str | None) -> None:
        self._must(
            "agw", ["agwctl", "overlay", "set", name] if name else ["agwctl", "overlay", "clear"]
        )

    def weather_version(self, version: str) -> None:
        self._must("mcp-weather", ["agw-svc", "weather", "set-version", version])

    def partner_mode(self, mode: str) -> None:
        self._must("partner-agent", ["agw-svc", "partner", "set-mode", mode])

    def agent_brain(self, brain: str | None) -> None:
        self._must("agent1", ["agw-agent", "set-brain", brain or "default"])

    def act(self, actor: str, args: list[str], brain: str) -> Result:
        node = ACTORS[actor]
        if actor == "agent1-ask":
            return self.exec(node, ["agw-agent", "ask", *args, "--brain", brain], ACTION_TIMEOUT)
        argv = ["agw-actor", *args]
        if args and args[0] == "a2a-send" and actor in SINK_FOR:
            argv += ["--sink", SINK_FOR[actor]]
        return self.exec(node, argv, ACTION_TIMEOUT)
