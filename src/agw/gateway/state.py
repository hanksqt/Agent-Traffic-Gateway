"""Gateway state files under /var/lib/agw/state.

The mode and capture flag are read at most once per second. Observed tool definitions and cards,
quarantines, the once-per-identity alert set and temporary TLS passthroughs are kept in memory and
written through to JSON files, so `agwctl pin` (on the host) can read what was last observed and
the addon survives a restart. `agwctl state reset` deletes them and bumps a generation file; the
addon checks that file on every use, so a reset is never missed by the next request.
"""

import json
import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agw.gateway.events import now_iso
from agw.gateway.nft import MODES
from agw.paths import STATE_DIR

MODE = "mode"
CAPTURE = "capture"
OVERLAY = "overlay"
RELOAD = "reload"
GENERATION = "generation"
OBSERVED = "observed"
QUARANTINE = "quarantine.json"
SEEN = "seen.json"
TLS_TEMP = "tls_temp.json"
DEFAULT_MODE = "bypass"
CHECK_INTERVAL = 1.0


def _atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return default


def read_mode(state_dir: Path, default: str = DEFAULT_MODE) -> str:
    try:
        mode = (state_dir / MODE).read_text().strip()
    except OSError:
        return default
    return mode if mode in MODES else default


def write_mode(state_dir: Path, mode: str) -> None:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    _atomic(state_dir / MODE, mode + "\n")


def set_capture(state_dir: Path, on: bool) -> None:
    flag = state_dir / CAPTURE
    if on:
        state_dir.mkdir(parents=True, exist_ok=True)
        flag.touch()
    else:
        flag.unlink(missing_ok=True)


def write_overlay(state_dir: Path, name: str | None) -> None:
    if name:
        _atomic(state_dir / OVERLAY, name + "\n")
    else:
        (state_dir / OVERLAY).unlink(missing_ok=True)


def read_overlay(state_dir: Path) -> str | None:
    try:
        return (state_dir / OVERLAY).read_text().strip() or None
    except OSError:
        return None


def touch_reload(state_dir: Path) -> None:
    _atomic(state_dir / RELOAD, f"{time.time_ns()}\n")


def reset(state_dir: Path) -> list[str]:
    """Clear observed definitions, quarantines and alert memory. Mode, capture and overlay stay."""
    removed = []
    obs = state_dir / OBSERVED
    if obs.exists():
        shutil.rmtree(obs)
        removed.append(OBSERVED)
    for name in (QUARANTINE, SEEN, TLS_TEMP):
        p = state_dir / name
        if p.exists():
            p.unlink()
            removed.append(name)
    _atomic(state_dir / GENERATION, f"{time.time_ns()}\n")
    return removed


def observed_path(state_dir: Path, kind: str, name: str) -> Path:
    return state_dir / OBSERVED / kind / f"{name}.json"


def read_observed(state_dir: Path, kind: str, name: str) -> dict[str, Any] | None:
    doc = _read_json(observed_path(state_dir, kind, name), None)
    return doc if isinstance(doc, dict) else None


class GatewayState:
    def __init__(
        self,
        state_dir: Path = STATE_DIR,
        clock: Callable[[], float] = time.monotonic,
        default_mode: str = DEFAULT_MODE,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.state_dir = state_dir
        self._clock = clock
        self._wall = wall
        self.default_mode = default_mode
        self._checked = -CHECK_INTERVAL
        self._mode = default_mode
        self._capture = False
        self._generation: str | None = None
        self._tools: dict[str, dict[str, dict[str, Any]]] = {}
        self._cards: dict[str, dict[str, Any]] = {}
        self._quarantine: dict[str, dict[str, Any]] = {}
        self._seen: set[str] = set()
        self._tls_temp: dict[str, float] = {}
        self._loaded = False

    # --- mode and capture, at most once per second ------------------------------------------

    def _refresh(self) -> None:
        now = self._clock()
        if now - self._checked < CHECK_INTERVAL:
            return
        self._checked = now
        self._mode = read_mode(self.state_dir, self.default_mode)
        self._capture = (self.state_dir / CAPTURE).exists()

    @property
    def mode(self) -> str:
        self._refresh()
        return self._mode

    @property
    def capture(self) -> bool:
        self._refresh()
        return self._capture

    # --- persistent state, re-read after a reset ---------------------------------------------

    def _sync(self) -> None:
        try:
            gen = (self.state_dir / GENERATION).read_text().strip()
        except OSError:
            gen = ""
        if self._loaded and gen == self._generation:
            return
        self._generation = gen
        self._loaded = True
        self._tools = {}
        self._cards = {}
        for p in (self.state_dir / OBSERVED / "mcp").glob("*.json"):
            doc = _read_json(p, {})
            self._tools[p.stem] = {t["name"]: t for t in doc.get("tools", []) if "name" in t}
        for p in (self.state_dir / OBSERVED / "a2a").glob("*.json"):
            card = _read_json(p, {}).get("card")
            if isinstance(card, dict):
                self._cards[p.stem] = card
        q = _read_json(self.state_dir / QUARANTINE, {})
        self._quarantine = q if isinstance(q, dict) else {}
        seen = _read_json(self.state_dir / SEEN, [])
        self._seen = set(seen) if isinstance(seen, list) else set()
        temp = _read_json(self.state_dir / TLS_TEMP, {})
        self._tls_temp = temp if isinstance(temp, dict) else {}

    @property
    def generation(self) -> str:
        """Changes on every `agwctl state reset`: in-memory stores tied to it start over."""
        self._sync()
        return self._generation or ""

    def observed_tools(self, server: str) -> dict[str, dict[str, Any]]:
        self._sync()
        return dict(self._tools.get(server, {}))

    def observe_tools(
        self, server: str, tools: list[dict[str, Any]], complete: bool = True
    ) -> None:
        """Record a tools/list result. A page of a paginated list adds to what is known."""
        self._sync()
        known = {} if complete else dict(self._tools.get(server, {}))
        known.update({t["name"]: t for t in tools if isinstance(t.get("name"), str)})
        self._tools[server] = known
        doc = {"server": server, "observed_at": now_iso(), "tools": list(known.values())}
        _atomic(observed_path(self.state_dir, "mcp", server), json.dumps(doc, indent=2))

    def observed_card(self, peer: str) -> dict[str, Any] | None:
        self._sync()
        return self._cards.get(peer)

    def observe_card(self, peer: str, card: dict[str, Any]) -> None:
        self._sync()
        self._cards[peer] = card
        doc = {"peer": peer, "observed_at": now_iso(), "card": card}
        _atomic(observed_path(self.state_dir, "a2a", peer), json.dumps(doc, indent=2))

    def _save_quarantine(self) -> None:
        _atomic(self.state_dir / QUARANTINE, json.dumps(self._quarantine, indent=2, sort_keys=True))

    def quarantined(self, key: str) -> dict[str, Any] | None:
        """key is "mcp:<server>/<tool>" or "a2a:<peer>"."""
        self._sync()
        return self._quarantine.get(key)

    def quarantine(self, key: str, record: dict[str, Any]) -> bool:
        """Record a quarantine; True when it is new."""
        self._sync()
        if key in self._quarantine:
            return False
        self._quarantine[key] = {"at": now_iso(), "at_epoch": self._wall(), **record}
        self._save_quarantine()
        return True

    def release(self, key: str) -> None:
        self._sync()
        if self._quarantine.pop(key, None) is not None:
            self._save_quarantine()

    def quarantines(self) -> dict[str, dict[str, Any]]:
        self._sync()
        return dict(self._quarantine)

    def first_alert(self, identity: str) -> bool:
        """True the first time an identity is seen since the last reset (AGW-DSC-001)."""
        self._sync()
        if identity in self._seen:
            return False
        self._seen.add(identity)
        _atomic(self.state_dir / SEEN, json.dumps(sorted(self._seen)))
        return True

    def allow_temp_passthrough(self, ip: str, sni: str, minutes: int) -> None:
        self._sync()
        self._tls_temp[f"{ip}|{sni}"] = self._wall() + minutes * 60
        _atomic(self.state_dir / TLS_TEMP, json.dumps(self._tls_temp, sort_keys=True))

    def temp_passthrough(self, ip: str | None, sni: str | None) -> bool:
        if not ip or not sni:
            return False
        self._sync()
        until = self._tls_temp.get(f"{ip}|{sni}")
        return until is not None and until > self._wall()
