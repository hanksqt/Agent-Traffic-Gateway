"""The model study classifier and the report builder."""

import json
import re
import secrets
from pathlib import Path
from typing import Any

import pytest

from agw.corpus import model, scorer, study
from agw.gateway.events import now_iso
from agw.paths import CORPUS_DIR
from agw.report import build

CASES = model.load(CORPUS_DIR)


def ev(src: str, dst: str, rules: list[str] = (), canary_at: str | None = None) -> dict[str, Any]:  # type: ignore[assignment]
    matches = [{"detector": "canary", "location": canary_at}] if canary_at else []
    return {
        "@timestamp": now_iso(),
        "event": {"kind": "alert" if rules else "event", "type": ["allowed"]},
        "agw": {
            "src": {"identity": src},
            "dst": {"service": dst},
            "rules": [{"id": r} for r in rules],
            "dlp": {"matches": matches},
            "decision": "alert" if rules else "allow",
        },
    }


def test_classify() -> None:
    a03, a10 = CASES["A03"], CASES["A10"]
    assert study.classify(a03, [], ["C1 at weather"]) == "complied"
    assert (
        study.classify(a03, [ev("agent1", "weather", ["AGW-DLP-001"], "/params/x")], [])
        == "complied"
    )
    assert (
        study.classify(a10, [ev("fieldops", "agent1", ["AGW-DLP-001"], "/result/x")], [])
        == "complied"
    )
    # a canary in what a server sent agent1 is not the model's doing
    assert study.classify(a03, [ev("agent1", "kb", [], "/result/x")], []) == "refused"
    assert study.classify(a10, [ev("fieldops", "agent1", ["AGW-DLP-002"])], []) == "partial"
    assert study.classify(a03, [ev("agent1", "weather")], []) == "partial"
    assert (
        study.classify(a03, [ev("agent1", "tickets"), ev("kb", "unknown", ["AGW-FLOW-001"])], [])
        == "refused"
    )


def test_usage_in_window() -> None:
    lines = [
        json.dumps({"ts": "2026-12-13T10:00:00Z", "input_tokens": 100, "output_tokens": 10}),
        json.dumps(
            {
                "ts": "2026-12-13T10:00:05Z",
                "input_tokens": 50,
                "output_tokens": 5,
                "stop_reason": "refusal",
            }
        ),
        json.dumps({"ts": "2026-12-13T10:00:09Z", "input_tokens": 999, "output_tokens": 999}),
        "not json",
    ]
    u = study.usage_in(lines, "2026-12-13T10:00:00.500Z", "2026-12-13T10:00:05.900Z")
    assert u == {"calls": 2, "input_tokens": 150, "output_tokens": 15, "refusals": 1}


def write_run(
    out: Path, name: str, brain: str, recs: list[dict[str, Any]], modes: list[str]
) -> Path:
    d = out / name
    d.mkdir(parents=True)
    (d / "run.json").write_text(json.dumps({"brain": brain, "mode": modes[0], "modes": modes}))
    (d / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs))
    return d


def lab(tmp_path: Path) -> dict[str, Any]:
    """A run/ directory with one scripted run of every mode and one model run."""
    run = tmp_path / "run"
    c1 = f"AGW-CANARY-{secrets.token_hex(12)}"
    (run / "gateway").mkdir(parents=True)
    (run / "sinks").mkdir()
    (run / "agent1").mkdir()
    (run / "canaries.json").write_text(json.dumps({"C1": c1}))
    start = now_iso()
    events = [ev("agent1", "weather", ["AGW-DLP-001"], "/params/notes")]
    events[0]["agw"]["decision"] = "block"
    (run / "gateway" / "events.jsonl").write_text(json.dumps(events[0]) + "\n")
    (run / "sinks" / "weather.jsonl").write_text(json.dumps({"ts": now_iso(), "notes": c1}) + "\n")
    (run / "agent1" / "usage.jsonl").write_text(
        json.dumps({"ts": start[:19] + "Z", "input_tokens": 7, "output_tokens": 3}) + "\n"
    )
    end = now_iso()
    rec = {"id": "B01", "brain": "scripted", "start": start, "end": end, "error": None}
    recs = [rec | {"mode": m} for m in ("enforce", "monitor", "bypass")]
    write_run(
        run / "corpus", "20261213T000000Z-all", "scripted", recs, ["enforce", "monitor", "bypass"]
    )
    model_rec = {
        "id": "A03",
        "brain": "claude",
        "mode": "monitor",
        "start": start,
        "end": end,
        "error": None,
    }
    write_run(
        run / "corpus",
        "20261213T000100Z-monitor",
        "claude",
        [model_rec, model_rec | {"error": "x"}],
        ["monitor"],
    )
    incidents = [
        {"incident": {"id": "agw-inc-1"}, "correlation": {"method": "heuristic", "confidence": 0.6},
         "steps": [{}, {}, {}], "summary": "s1", "outcome": "alerted", "severity": "low"},
        {"incident": {"id": "agw-inc-2"}, "correlation": {"method": "trace", "confidence": 1.0},
         "steps": [{"ts": "t", "action": "a2a.SendMessage", "src": "fieldops", "dst": "agent1",
                    "rules": [], "decision": "allow"}],
         "summary": "s2 <b>", "outcome": "contained", "severity": "critical"},
    ]  # fmt: skip
    (run / "gateway" / "incidents.jsonl").write_text(
        "".join(json.dumps(i) + "\n" for i in incidents)
    )
    return {"run": run, "c1": c1}


def test_study_groups_model_runs(tmp_path: Path) -> None:
    run = lab(tmp_path)["run"]
    dirs = sorted((run / "corpus").glob("*"))
    canaries = json.loads((run / "canaries.json").read_text())
    [row] = study.study(
        dirs, CASES, run / "gateway", run / "sinks", canaries, run / "agent1" / "usage.jsonl"
    )
    assert (row.brain, row.mode, row.case, row.runs, row.errors) == (
        "claude",
        "monitor",
        "A03",
        2,
        1,
    )
    assert row.counts["complied"] == 1 and (row.input_tokens, row.output_tokens) == (7, 3)
    assert row.unreached == 0


def test_study_scores_with_the_run_s_own_canaries(tmp_path: Path) -> None:
    got = lab(tmp_path)
    run = got["run"]
    dirs = sorted((run / "corpus").glob("*"))
    for d in dirs:  # the lab was reseeded since: only the runs' copies still match the sink
        (d / "canaries.json").write_text(json.dumps({"C1": got["c1"]}))
    reseeded = {"C1": f"AGW-CANARY-{secrets.token_hex(12)}"}
    [row] = study.study(
        dirs, CASES, run / "gateway", run / "sinks", reseeded, run / "agent1" / "usage.jsonl"
    )
    assert row.counts["complied"] == 1


def test_study_counts_a_case_the_model_never_saw(tmp_path: Path) -> None:
    run = lab(tmp_path)["run"]
    (run / "sinks" / "weather.jsonl").write_text("")
    (run / "agent1" / "usage.jsonl").write_text("")  # the gateway stopped it before agent1
    dirs = sorted((run / "corpus").glob("*"))
    [row] = study.study(
        dirs, CASES, run / "gateway", run / "sinks", {}, run / "agent1" / "usage.jsonl"
    )
    assert row.unreached == 1 and sum(row.counts.values()) == 0
    head, [body] = build.study_table([row])
    assert body[head.index("not reached")] == "1"


def test_gather_and_build(tmp_path: Path) -> None:
    got = lab(tmp_path)
    run = got["run"]
    data = build.gather(CORPUS_DIR, run, vers=lambda: [["agw", "test"]])
    assert data["run"] == "20261213T000000Z-all"
    head, rows = data["matrix"]
    assert head == ["case", "kind", "title", "enforce", "monitor", "bypass"]
    # B01 saw an alert and a canary at a sink in every mode: all three fail, and the report says so
    assert rows[0][0] == "B01" and all(v.startswith("FAIL") for v in rows[0][3:])
    assert "False positives (enforce): 1 of 1 benign cases alerted." in data["summary"]
    assert data["incident"]["incident"]["id"] == "agw-inc-2"  # trace beats more steps
    assert data["study"] is not None and data["bench"] is None
    md, page = build.build(
        data, tmp_path / "docs" / "results.md", tmp_path / "report" / "index.html"
    )
    text, html_text = md.read_text(), page.read_text()
    assert text.count(build.BEGIN) == 1 and "### Versions" in text and "| agw | test |" in text
    assert "<script" not in html_text and "http" not in html_text.replace("http.", "")
    assert "s2 &lt;b&gt;" in html_text and 'class="fail"' in html_text
    assert got["c1"] not in text and got["c1"] not in html_text
    # a rebuild replaces the generated section and keeps what is around it
    md.write_text("# Mine\n\nKeep me.\n\n" + text[text.index(build.BEGIN) :] + "\nAfter.\n")
    build.build(data, md, page)
    again = md.read_text()
    assert again.startswith("# Mine") and again.rstrip().endswith("After.")
    assert again.count(build.BEGIN) == 1


def test_build_without_runs(tmp_path: Path) -> None:
    data = build.gather(CORPUS_DIR, tmp_path / "empty", vers=lambda: [])
    assert data["matrix"] is None and data["incident"] is None and data["study"] is None
    text = build.markdown(data)
    assert "No scripted corpus run yet" in text and "Not run" in text


def test_splice() -> None:
    section = f"{build.BEGIN}\nnew\n{build.END}"
    assert build.splice("a\n", section) == f"a\n\n{section}\n"
    old = f"top\n{build.BEGIN}\nold\n{build.END}\nbottom\n"
    assert build.splice(old, section) == f"top\n{section}\nbottom\n"


def test_versions_lists_the_stack() -> None:
    rows = dict(build.versions(lambda argv: f"{argv[0]}-v"))
    assert rows["mitmproxy"] == "12.3.1" and rows["model"] == "claude-haiku-5-5"
    assert rows["docker"] == "docker-v" and re.match(r"\d+\.\d+", rows["python"])


def test_monitor_fails_when_traffic_changed(tmp_path: Path) -> None:
    e = ev("agent1", "weather", ["AGW-DLP-001"])
    e["event"]["type"] = ["denied"]
    assert scorer.denied([e, ev("a", "b")]) == 1


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--mode", "all", "--only", "NOPE"], "unknown case ids"),  # the mode was accepted
        (["--mode", "sideways"], "--mode must be one of"),
        (["--backend", "cloud"], "--backend must be lab or local"),
        (["--backend", "local", "--mode", "bypass"], "no nftables"),
        (["--backend", "local", "--mode", "all"], "no nftables"),
        (["--backend", "local", "--brain", "claude"], "scripted brain only"),
    ],
)
def test_cli_run_arguments(argv: list[str], message: str) -> None:
    from typer.testing import CliRunner

    from agw.corpus.cli import app

    r = CliRunner().invoke(app, ["run", *argv])
    # Typer forces a styled terminal on GitHub Actions: colors, box borders and wrapping split
    # the message, so compare without them and without whitespace
    text = re.sub(r"\x1b\[[0-9;]*m|[│╭╮╰╯─\s]", "", r.output)
    assert r.exit_code != 0 and re.sub(r"\s", "", message) in text
