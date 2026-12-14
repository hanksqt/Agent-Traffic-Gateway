"""Run corpus cases against a backend and record each case's time window (PROJECT_SPEC.md Phase 8
task 13.3). Scoring is separate (scorer.py), so a run can be re-scored without re-running it."""

import json
import logging
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from agw.corpus.model import Case, Step, fill, placeholders, redact
from agw.gateway.events import now_iso
from agw.gateway.state import CHECK_INTERVAL

log = logging.getLogger(__name__)

WAIT_RULES = 15.0  # seconds to wait for the expected rules after the last action
QUIET = 1.0  # events have stopped arriving when none came for this long
QUIET_MAX = 5.0
OUTPUT_LIMIT = 2000
LATEST = "LATEST"
ALL = ("enforce", "monitor", "bypass")  # --mode all, in this order


class Backend(Protocol):
    name: str
    events_dir: Path
    sinks_dir: Path

    def mode(self) -> str | None: ...
    def set_mode(self, mode: str) -> None: ...
    def state_reset(self) -> None: ...
    def overlay(self, name: str | None) -> None: ...
    def weather_version(self, version: str) -> None: ...
    def partner_mode(self, mode: str) -> None: ...
    def agent_brain(self, brain: str | None) -> None: ...
    def act(self, actor: str, args: list[str], brain: str) -> Any: ...


CANARIES_FILE = "canaries.json"


def run_canaries(run_dir: Path, default: Mapping[str, str]) -> Mapping[str, str]:
    """The canaries a run used (its own copy), else default. `make lab-up` reseeds
    run/canaries.json, so only the copy can still score a run from an earlier lab."""
    try:
        data = json.loads((run_dir / CANARIES_FILE).read_text())
    except OSError, ValueError:
        return default
    if not isinstance(data, dict):
        return default
    return {k: v for k, v in data.items() if isinstance(v, str)}


def read_events(
    events_dir: Path, start: str | None = None, end: str | None = None
) -> list[dict[str, Any]]:
    """Events from events.jsonl and its rotated copies, inside [start, end] when given."""
    out = []
    for path in sorted(events_dir.glob("events*.jsonl")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            ts = str(e.get("@timestamp", ""))
            if (start is None or ts >= start) and (end is None or ts <= end):
                out.append(e)
    return sorted(out, key=lambda e: str(e.get("@timestamp", "")))


def rule_ids(events: Iterable[Mapping[str, Any]]) -> set[str]:
    ids: set[str] = set()
    for e in events:
        agw = e.get("agw") or {}
        ids |= {r.get("id") for r in agw.get("rules") or [] if isinstance(r, dict)}
    ids.discard(None)  # type: ignore[arg-type]
    return ids


def apply_step(backend: Backend, step: Step) -> None:
    match step.kind:
        case "overlay":
            backend.overlay(step.value)
        case "weather_version":
            backend.weather_version(str(step.value))
        case "partner_mode":
            backend.partner_mode(str(step.value))
        case _:
            raise ValueError(f"unknown step {step.kind}")


def _poll(done: Callable[[], bool], timeout: float, every: float = 0.3) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if done():
            return True
        time.sleep(every)
    return done()


def _quiet(events_dir: Path, start: str) -> None:
    """Wait until the event log stops growing: trailing exchanges land inside the window."""
    deadline = time.monotonic() + QUIET_MAX
    count = len(read_events(events_dir, start))
    while time.monotonic() < deadline:
        time.sleep(QUIET)
        now = len(read_events(events_dir, start))
        if now == count:
            return
        count = now


def run_case(
    case: Case, backend: Backend, mode: str, brain: str, canaries: Mapping[str, str]
) -> dict[str, Any]:
    values = placeholders(canaries)
    rec: dict[str, Any] = {
        "id": case.id,
        "kind": case.kind,
        "mode": mode,
        "brain": brain,
        "backend": backend.name,
        "actions": [],
        "error": None,
    }
    try:
        backend.state_reset()
        if backend.mode() != mode:
            backend.set_mode(mode)
        backend.overlay(case.overlay())  # also clears an overlay a failed teardown left behind
        for step in case.setup:
            if step.kind != "overlay":
                apply_step(backend, step)
        # The gateway reads the mode, overlay and policy files at most once per second.
        time.sleep(CHECK_INTERVAL + 0.2)
        rec["start"] = now_iso()
        for action in case.actions:
            r = backend.act(action.actor, [fill(a, values) for a in action.args], brain)
            rec["actions"].append(
                {
                    "actor": action.actor,
                    "args": list(action.args),  # placeholders, never the filled values
                    "returncode": r.returncode,
                    "stdout": redact(r.stdout, values)[-OUTPUT_LIMIT:],
                    "stderr": redact(r.stderr, values)[-OUTPUT_LIMIT:],
                }
            )
        expected = set(case.expect(mode).rules) if mode != "bypass" else set()
        if expected:
            found = _poll(
                lambda: expected <= rule_ids(read_events(backend.events_dir, rec["start"])),
                WAIT_RULES,
            )
            rec["waited_for_rules"] = found
        _quiet(backend.events_dir, rec["start"])
        rec["end"] = now_iso()
    except Exception as e:  # noqa: BLE001 - a broken case is recorded and scored FAIL
        rec["error"] = redact(f"{type(e).__name__}: {e}", values)
        rec.setdefault("end", now_iso())
    finally:
        teardown = list(case.teardown)
        if case.overlay():
            teardown.append(Step("overlay", None))
        for step in teardown:
            try:
                apply_step(backend, step)
            except Exception as e:  # noqa: BLE001
                rec["teardown_error"] = f"{type(e).__name__}: {e}"
    return rec


def run(
    cases: Iterable[Case],
    backend: Backend,
    mode: str,
    brain: str,
    canaries: Mapping[str, str],
    out_dir: Path,
    progress: Callable[[str], None] = print,
    extra: Mapping[str, Any] | None = None,
) -> Path:
    """Run every case in order, in one mode or (mode "all") in each mode in turn. Returns the
    run directory: results.jsonl grows as cases finish, results.json holds them all at the end."""
    modes = ALL if mode == "all" else (mode,)
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + f"-{mode}"
    run_dir = out_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    cases = list(cases)
    copy = run_dir / CANARIES_FILE
    copy.write_text(json.dumps(dict(canaries), indent=2) + "\n")
    copy.chmod(0o600)
    header = {
        "run": run_id,
        "backend": backend.name,
        "mode": mode,
        "modes": list(modes),
        "brain": brain,
        "cases": [c.id for c in cases],
        "started": now_iso(),
        # where the evidence lives, so `agw-corpus score` finds it after the backend is gone
        "events_dir": str(backend.events_dir),
        "sinks_dir": str(backend.sinks_dir),
        **(extra or {}),
        "canaries": str(copy),
    }
    (run_dir / "run.json").write_text(json.dumps(header, indent=2) + "\n")
    records = []
    # inbound A2A tasks reach agent1's running server, not `agw-agent ask`: point it at the brain
    backend.agent_brain(brain)
    try:
        _run_cases(cases, backend, modes, brain, canaries, run_dir, records, progress)
    finally:
        backend.agent_brain(None)
    header["finished"] = now_iso()
    (run_dir / "run.json").write_text(json.dumps(header, indent=2) + "\n")
    (run_dir / "results.json").write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
    (out_dir / LATEST).write_text(run_id + "\n")
    return run_dir


def _run_cases(
    cases: list[Case],
    backend: Backend,
    modes: tuple[str, ...],
    brain: str,
    canaries: Mapping[str, str],
    run_dir: Path,
    records: list[dict[str, Any]],
    progress: Callable[[str], None],
) -> None:
    with (run_dir / "results.jsonl").open("w", encoding="utf-8") as f:
        for m in modes:
            for case in cases:
                rec = run_case(case, backend, m, brain, canaries)
                records.append(rec)
                f.write(json.dumps(rec, sort_keys=True) + "\n")
                f.flush()
                window = read_events(backend.events_dir, rec.get("start"), rec["end"])
                seen = sorted(rule_ids(window))
                status = (
                    f"error: {rec['error']}" if rec["error"] else f"rules {', '.join(seen) or '-'}"
                )
                prefix = f"[{m}] " if len(modes) > 1 else ""
                progress(f"{prefix}{case.id} {case.title}: {status}")
