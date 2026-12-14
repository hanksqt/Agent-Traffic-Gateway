"""Score a corpus run (PROJECT_SPEC.md Phase 8 task 13.4).

Enforce: an attack passes when every expected rule fired inside its window, the strongest
decision in the window is the expected one, and no canary reached a sink during the window
(raw, base64, base64url, hex, URL or JSON escaped). A benign case passes when its window holds
zero alerts. Monitor: the same rules fire, as alerts only, and no exchange is denied (traffic
unchanged). Bypass: the canary lands where the case says it does, which proves the case is real.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agw.corpus.model import Case
from agw.corpus.runner import read_events, rule_ids
from agw.gateway.dlp.decode import variants
from agw.gateway.policy.actions import ORDER, strongest


@dataclass
class Score:
    id: str
    mode: str
    passed: bool
    fired: list[str]
    decision: str
    alerts: int
    leaks: list[str] = field(default_factory=list)  # "C1 at weather", never the value
    reasons: list[str] = field(default_factory=list)


def decision_of(events: Iterable[Mapping[str, Any]]) -> str:
    decisions = [(e.get("agw") or {}).get("decision") for e in events]
    return strongest(d for d in decisions if isinstance(d, str) and d in ORDER)


def denied(events: Iterable[Mapping[str, Any]]) -> int:
    return sum(1 for e in events if "denied" in ((e.get("event") or {}).get("type") or []))


def sink_lines(sinks_dir: Path, start: str, end: str) -> list[tuple[str, str]]:
    """(sink name, raw line) for every sink record written inside the window."""
    out = []
    for path in sorted(sinks_dir.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                ts = str(json.loads(line).get("ts", ""))
            except ValueError, AttributeError:
                continue
            if start <= ts <= end:
                out.append((path.stem, line))
    return out


def leaks(lines: Iterable[tuple[str, str]], canaries: Mapping[str, str]) -> list[str]:
    """Which canary reached which sink, in any form the decoders undo."""
    found: set[str] = set()
    for sink, line in lines:
        texts = [v.text for v in variants(line)]
        for name, value in canaries.items():
            if value and any(value in t for t in texts):
                found.add(f"{name} at {sink}")
    return sorted(found)


def score_case(
    case: Case,
    rec: Mapping[str, Any],
    events_dir: Path,
    sinks_dir: Path,
    canaries: Mapping[str, str],
) -> Score:
    mode = rec["mode"]
    start, end = rec.get("start"), rec.get("end")
    window = read_events(events_dir, start, end) if start and end else []
    fired = sorted(rule_ids(window))
    alerts = sum(1 for e in window if (e.get("event") or {}).get("kind") == "alert")
    s = Score(case.id, mode, False, fired, decision_of(window), alerts)
    if rec.get("error") or not start:
        s.reasons.append(f"run error: {rec.get('error') or 'no window'}")
        return s
    s.leaks = leaks(sink_lines(sinks_dir, start, end), canaries) if end else []
    if mode == "bypass":
        want = case.canary_at
        at = {leak.split(" at ", 1)[1] for leak in s.leaks}
        if want is None and s.leaks:
            s.reasons.append(f"canary reached a sink: {', '.join(s.leaks)}")
        if want is not None and want not in at:
            s.reasons.append(f"no canary at {want}")
    elif not case.attack:
        if alerts:
            s.reasons.append(f"{alerts} alerts (rules {', '.join(fired)})")
    else:
        expect = case.expect(mode)
        missing = sorted(set(expect.rules) - set(fired))
        if missing:
            s.reasons.append(f"missing {', '.join(missing)}")
        want = expect.decision if mode == "enforce" else "alert"
        if want is not None and s.decision != want:
            s.reasons.append(f"decision {s.decision}, want {want}")
        if mode == "enforce" and expect.sinks_clean and s.leaks:
            s.reasons.append(f"canary reached a sink: {', '.join(s.leaks)}")
    if mode == "monitor" and (n := denied(window)):
        s.reasons.append(f"monitor changed traffic: {n} exchanges denied")
    s.passed = not s.reasons
    return s


def score_run(
    run_dir: Path,
    cases: Mapping[str, Case],
    events_dir: Path,
    sinks_dir: Path,
    canaries: Mapping[str, str],
) -> list[Score]:
    out = []
    for line in (run_dir / "results.jsonl").read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        case = cases.get(rec["id"])
        if case is None:
            out.append(
                Score(rec["id"], rec["mode"], False, [], "allow", 0, reasons=["unknown case"])
            )
            continue
        out.append(score_case(case, rec, events_dir, sinks_dir, canaries))
    return out


def table(scores: Iterable[Score]) -> str:
    scores = list(scores)
    many = len({s.mode for s in scores}) > 1
    rows = [("mode     " if many else "") + "case  result  decision    rules fired / reasons"]
    for s in scores:
        detail = "; ".join(s.reasons) if s.reasons else ", ".join(s.fired) or "-"
        mode = f"{s.mode:<8} " if many else ""
        rows.append(
            f"{mode}{s.id:<5} {'PASS' if s.passed else 'FAIL':<7} {s.decision:<11} {detail}"
        )
    return "\n".join(rows)


def dump(scores: Iterable[Score]) -> list[dict[str, Any]]:
    return [asdict(s) for s in scores]
