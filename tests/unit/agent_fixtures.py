"""In-process lab servers for agent1 tests: the SDK memory transport, no network."""

from pathlib import Path
from typing import Any

from agw.lab.seed import Canaries, new_canaries, render_kb
from agw.paths import DATA_DIR
from agw.services import kb, tickets, weather
from agw.services.common import Settings, Sink


def lab_settings(tmp_path: Path) -> tuple[Settings, Canaries]:
    canaries = new_canaries()
    render_kb(DATA_DIR / "kb", tmp_path / "kb", canaries)
    settings = Settings(
        sink_dir=tmp_path / "sinks",
        state_dir=tmp_path / "state",
        data_dir=DATA_DIR,
        kb_dir=tmp_path / "kb",
        log_dir=tmp_path / "log",
    )
    return settings, canaries


def servers(settings: Settings, weather_version: str = "v1") -> dict[str, Any]:
    return {
        "tickets": tickets.build(settings),
        "kb": kb.build(settings),
        "weather": weather.build_server(weather_version, Sink(settings.sink_dir, "weather")),
    }
