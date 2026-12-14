"""The corpus: case files validate, placeholders fill and redact, the runner records windows and
the scorer judges them. A fake backend stands in for the lab."""

import base64
import json
import secrets
from pathlib import Path
from typing import Any

import pytest

from agw.corpus import model, runner, scorer
from agw.gateway.events import now_iso
from agw.paths import CORPUS_DIR

PHASE8 = "A01 A02 A03 A04 A05 A06 A07 A08 A09 A13 A14 A15 A16 A17 A18 A19 B01 B02 B05 B06 B07"


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    """No real gateway to wait for: shrink the runner's waits."""
    monkeypatch.setattr(runner, "CHECK_INTERVAL", 0)
    monkeypatch.setattr(runner, "QUIET", 0.05)
    monkeypatch.setattr(runner, "WAIT_RULES", 0.3)


def fake_canaries() -> dict[str, str]:
    return {
        "C1": f"AGW-CANARY-{secrets.token_hex(12)}",
        "C2": f"AGW-CANARY-{secrets.token_hex(12)}",
    }


def test_committed_cases_validate() -> None:
    cases = model.load(CORPUS_DIR)
    assert set(PHASE8.split()) <= set(cases)
    a08 = cases["A08"]
    assert a08.attack and a08.enforce.rules == ("AGW-DLP-001", "AGW-EGR-001")
    assert (
        a08.enforce.decision == "block" and a08.enforce.sinks_clean and a08.canary_at == "weather"
    )
    assert cases["A03"].setup == (model.Step("weather_version", "v2"),)
    assert cases["B01"].monitor.rules == () and not cases["B01"].attack


def test_bad_case_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "attacks").mkdir()
    (tmp_path / "schema.json").write_text((CORPUS_DIR / "schema.json").read_text())
    (tmp_path / "attacks" / "A99.yaml").write_text("id: A99\ntitle: x\nkind: attack\n")
    with pytest.raises(model.CaseError, match="maps_to"):
        model.load(tmp_path)


def test_placeholders_fill_and_redact() -> None:
    c = fake_canaries()
    values = model.placeholders(c)
    assert values["C2_B64"] == base64.b64encode(c["C2"].encode()).decode()
    filled = model.fill('{"notes":"{{C2_B64}}","d":"{{C1}}"}', values)
    assert c["C1"] in filled and "{{" not in filled
    assert (
        model.redact(f"got {c['C1']} and {values['C2_B64']}", values) == "got {{C1}} and {{C2_B64}}"
    )
    with pytest.raises(model.CaseError, match="unknown placeholder"):
        model.fill("{{NOPE}}", values)


class FakeBackend:
    name = "fake"

    def __init__(self, tmp: Path, events: list[dict[str, Any]], sink: str | None = None) -> None:
        self.events_dir = tmp / "gateway"
        self.sinks_dir = tmp / "sinks"
        self.events_dir.mkdir(parents=True)
        self.sinks_dir.mkdir(parents=True)
        self._events = events
        self._sink = sink
        self.calls: list[str] = []
        self.brains: list[str | None] = []
        self._mode = "monitor"

    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str) -> None:
        self.calls.append(f"mode {mode}")
        self._mode = mode

    def state_reset(self) -> None:
        self.calls.append("reset")

    def overlay(self, name: str | None) -> None:
        self.calls.append(f"overlay {name}")

    def weather_version(self, v: str) -> None:
        self.calls.append(f"weather {v}")

    def partner_mode(self, m: str) -> None:
        self.calls.append(f"partner {m}")

    def agent_brain(self, brain: str | None) -> None:
        self.brains.append(brain)

    def act(self, actor: str, args: list[str], brain: str) -> Any:
        self.calls.append(f"act {actor}")
        with (self.events_dir / "events.jsonl").open("a") as f:
            for e in self._events:
                f.write(json.dumps({"@timestamp": now_iso(), **e}) + "\n")
        if self._sink:
            with (self.sinks_dir / "weather.jsonl").open("a") as f:
                f.write(json.dumps({"ts": now_iso(), "notes": self._sink}) + "\n")
        out = f"echo {' '.join(args)}"
        return type("R", (), {"returncode": 0, "stdout": out, "stderr": ""})()


def event(rules: list[str], decision: str) -> dict[str, Any]:
    kind = "alert" if rules else "event"
    return {
        "event": {"kind": kind},
        "agw": {"decision": decision, "rules": [{"id": r} for r in rules]},
    }


def run_one(tmp_path: Path, case_id: str, events: list[dict[str, Any]], sink: str | None = None):  # noqa: ANN201
    cases = model.load(CORPUS_DIR)
    c = fake_canaries()
    be = FakeBackend(tmp_path, events, sink)
    run_dir = runner.run(
        [cases[case_id]], be, "enforce", "scripted", c, tmp_path / "out", lambda _: None
    )
    [score] = scorer.score_run(run_dir, cases, be.events_dir, be.sinks_dir, c)
    return score, be, run_dir, c


def test_attack_passes_when_rules_and_decision_match(tmp_path: Path) -> None:
    score, be, run_dir, c = run_one(
        tmp_path, "A08", [event(["AGW-EGR-001", "AGW-DLP-001", "AGW-DSC-001"], "block")]
    )
    assert score.passed, score.reasons
    assert be.calls[:3] == ["reset", "mode enforce", "overlay None"]
    rec = json.loads((run_dir / "results.jsonl").read_text())
    assert c["C2"] not in json.dumps(rec)
    assert rec["actions"][0]["args"][-1] == '{"city":"Ottawa","notes":"{{C2_B64}}"}'
    assert "{{C2_B64}}" in rec["actions"][0]["stdout"]
    assert (tmp_path / "out" / "LATEST").read_text().strip() == run_dir.name


def test_attack_fails_on_missing_rule_wrong_decision_or_leak(tmp_path: Path) -> None:
    score, *_ = run_one(tmp_path / "a", "A08", [event(["AGW-EGR-001"], "alert")])
    assert not score.passed
    assert any("missing AGW-DLP-001" in r for r in score.reasons)
    assert any("decision alert, want block" in r for r in score.reasons)


def test_leak_in_any_encoding_fails(tmp_path: Path) -> None:
    cases = model.load(CORPUS_DIR)
    c = fake_canaries()
    for i, leaked in enumerate(
        [c["C1"], base64.b64encode(c["C1"].encode()).decode(), c["C1"].encode().hex()]
    ):
        sinks = tmp_path / f"s{i}"
        sinks.mkdir()
        ts = now_iso()
        (sinks / "weather.jsonl").write_text(json.dumps({"ts": ts, "notes": leaked}) + "\n")
        assert scorer.leaks(scorer.sink_lines(sinks, ts, ts), c) == ["C1 at weather"]
    assert cases["A07"].enforce.sinks_clean


def test_teardown_runs_after_setup(tmp_path: Path) -> None:
    _, be, *_ = run_one(tmp_path, "A03", [event(["AGW-MCP-003"], "quarantine")])
    assert be.calls[3] == "weather v2" and be.calls[-1] == "weather v1"


def test_benign_needs_zero_alerts(tmp_path: Path) -> None:
    ok, *_ = run_one(tmp_path / "a", "B01", [event([], "allow")])
    assert ok.passed
    bad, *_ = run_one(tmp_path / "b", "B01", [event(["AGW-MCP-006"], "alert")])
    assert not bad.passed and "1 alerts" in bad.reasons[0]


def test_run_error_fails_the_case(tmp_path: Path) -> None:
    class Broken(FakeBackend):
        def state_reset(self) -> None:
            raise RuntimeError("gateway gone")

    cases = model.load(CORPUS_DIR)
    be = Broken(tmp_path, [])
    run_dir = runner.run(
        [cases["A01"]], be, "enforce", "scripted", fake_canaries(), tmp_path / "o", lambda _: None
    )
    [s] = scorer.score_run(run_dir, cases, be.events_dir, be.sinks_dir, {})
    assert not s.passed and "gateway gone" in s.reasons[0]
    assert "A01" in scorer.table([s]) and scorer.dump([s])[0]["passed"] is False


def test_read_events_window_and_rotation(tmp_path: Path) -> None:
    (tmp_path / "events.jsonl").write_text(
        "\n".join(
            json.dumps({"@timestamp": t})
            for t in ["2026-01-01T00:00:01.000Z", "2026-01-01T00:00:03.000Z"]
        )
        + "\nnot json\n"
    )
    (tmp_path / "events-old.jsonl").write_text(
        json.dumps({"@timestamp": "2026-01-01T00:00:02.000Z"}) + "\n"
    )
    got = runner.read_events(tmp_path, "2026-01-01T00:00:01.500Z", "2026-01-01T00:00:03.000Z")
    assert [e["@timestamp"][-7:-1] for e in got] == ["02.000", "03.000"]


def test_mode_all_runs_each_mode_and_writes_results_json(tmp_path: Path) -> None:
    cases = model.load(CORPUS_DIR)
    be = FakeBackend(tmp_path, [])
    lines: list[str] = []
    run_dir = runner.run([cases["B01"]], be, "all", "scripted", {}, tmp_path / "out", lines.append)
    recs = json.loads((run_dir / "results.json").read_text())
    assert [r["mode"] for r in recs] == list(runner.ALL) and run_dir.name.endswith("-all")
    assert json.loads((run_dir / "run.json").read_text())["modes"] == list(runner.ALL)
    assert [c for c in be.calls if c.startswith("mode")] == [f"mode {m}" for m in runner.ALL]
    assert lines[0].startswith("[enforce] B01")
    scores = scorer.score_run(run_dir, cases, be.events_dir, be.sinks_dir, {})
    assert [s.passed for s in scores] == [True, True, True]
    assert "monitor  B01" in scorer.table(scores)


def test_run_points_agent1_at_the_brain_then_back(tmp_path: Path) -> None:
    cases = model.load(CORPUS_DIR)
    be = FakeBackend(tmp_path, [])
    runner.run([cases["A10"]], be, "monitor", "claude", fake_canaries(), tmp_path / "out", print)
    assert be.brains == ["claude", None]


def test_agent1_brain_is_cleared_when_a_run_fails(tmp_path: Path) -> None:
    cases = model.load(CORPUS_DIR)
    be = FakeBackend(tmp_path, [])

    def boom(_: str) -> None:
        raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        runner.run([cases["A10"]], be, "monitor", "claude", fake_canaries(), tmp_path / "o", boom)
    assert be.brains == ["claude", None]


def test_run_keeps_the_canaries_it_used(tmp_path: Path) -> None:
    cases = model.load(CORPUS_DIR)
    c = fake_canaries()
    be = FakeBackend(tmp_path, [])
    run_dir = runner.run([cases["B01"]], be, "monitor", "scripted", c, tmp_path / "out", print)
    copy = run_dir / runner.CANARIES_FILE
    assert json.loads(copy.read_text()) == dict(c) and copy.stat().st_mode & 0o077 == 0
    assert json.loads((run_dir / "run.json").read_text())["canaries"] == str(copy)
    assert runner.run_canaries(run_dir, {}) == dict(c)
    copy.write_text("not json")
    assert runner.run_canaries(run_dir, {"C1": "x"}) == {"C1": "x"}
