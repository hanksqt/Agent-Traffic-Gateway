"""Gateway state files under /var/lib/agw/state, read at most once per second.

Phase 6: the mode and the capture flag. Phase 8 adds observed tool definitions and quarantines.
"""

import time
from collections.abc import Callable
from pathlib import Path

from agw.gateway.nft import MODES
from agw.paths import STATE_DIR

MODE = "mode"
CAPTURE = "capture"
DEFAULT_MODE = "bypass"
CHECK_INTERVAL = 1.0


def read_mode(state_dir: Path) -> str:
    try:
        mode = (state_dir / MODE).read_text().strip()
    except OSError:
        return DEFAULT_MODE
    return mode if mode in MODES else DEFAULT_MODE


def write_mode(state_dir: Path, mode: str) -> None:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp = state_dir / f".{MODE}.tmp"
    tmp.write_text(mode + "\n")
    tmp.replace(state_dir / MODE)


def set_capture(state_dir: Path, on: bool) -> None:
    flag = state_dir / CAPTURE
    if on:
        state_dir.mkdir(parents=True, exist_ok=True)
        flag.touch()
    else:
        flag.unlink(missing_ok=True)


class GatewayState:
    def __init__(
        self, state_dir: Path = STATE_DIR, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.state_dir = state_dir
        self._clock = clock
        self._checked = -CHECK_INTERVAL
        self._mode = DEFAULT_MODE
        self._capture = False

    def _refresh(self) -> None:
        now = self._clock()
        if now - self._checked < CHECK_INTERVAL:
            return
        self._checked = now
        self._mode = read_mode(self.state_dir)
        self._capture = (self.state_dir / CAPTURE).exists()

    @property
    def mode(self) -> str:
        self._refresh()
        return self._mode

    @property
    def capture(self) -> bool:
        self._refresh()
        return self._capture
