"""The latency bench: the actor's statistics and calls, and the host side's table."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agw.actors import bench as actor
from agw.report import bench


def test_percentile_nearest_rank() -> None:
    s = [float(i) for i in range(1, 101)]
    assert actor.percentile(s, 0.50) == 50 and actor.percentile(s, 0.95) == 95
    assert actor.percentile(s, 0.99) == 99 and actor.percentile([7.0], 0.99) == 7
    with pytest.raises(ValueError):
        actor.percentile([], 0.5)
    out = actor.summary([3.0, 1.0, 2.0])
    assert (out["p50_ms"], out["mean_ms"], out["min_ms"], out["max_ms"]) == (2.0, 2.0, 1.0, 3.0)


def ok_result(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    assert body["method"] == "tools/call" and body["params"]["name"] == "get_ticket"
    assert request.headers["Mcp-Method"] == "tools/call"
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})


@pytest.mark.parametrize("conn", actor.CONNS)
def test_bench_counts_warmup_and_samples(conn: str) -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return ok_result(request)

    out = actor.bench(
        "https://tickets.corp.internal/mcp", "get_ticket", {"ticket_id": "INC-1001"},
        n=5, warmup=2, conn=conn, transport=httpx.MockTransport(handler),
    )  # fmt: skip
    assert len(calls) == 7 and out["ok"] is True and out["n"] == 5 and out["conn"] == conn
    assert 0 <= out["p50_ms"] <= out["p95_ms"] <= out["p99_ms"] <= out["max_ms"]


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(403, text="blocked"), "HTTP 403"),
        (httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -1}}), "no result"),
        (
            httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"isError": True}}),
            "tool error",
        ),
        (httpx.Response(200, text="not json"), "no result"),
    ],
)
def test_bench_stops_on_a_failed_call(response: httpx.Response, message: str) -> None:
    t = httpx.MockTransport(lambda _: response)
    with pytest.raises(actor.BenchError, match=message):
        actor.bench("https://x.example/mcp", "t", {}, n=1, warmup=0, conn="reuse", transport=t)


def test_bench_reads_sse_answers_and_checks_arguments() -> None:
    sse = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"content":[]}}\n\n'
    t = httpx.MockTransport(
        lambda _: httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
    )
    assert actor.bench("https://x.example/mcp", "t", {}, 1, 0, "new", transport=t)["ok"]
    with pytest.raises(ValueError, match="--conn"):
        actor.bench("https://x.example/mcp", "t", {}, 1, 0, "pooled", transport=t)
    with pytest.raises(ValueError, match="--n"):
        actor.bench("https://x.example/mcp", "t", {}, 0, 0, "new", transport=t)


def stats(p50: float) -> dict[str, Any]:
    return {"ok": True, "p50_ms": p50, "p95_ms": p50 * 2, "p99_ms": p50 * 3, "mean_ms": p50}


def test_rows_take_the_median_of_the_repeats(tmp_path: Path) -> None:
    results = {
        (m, c): [stats(1.0), stats(5.0), stats(3.0)] for m in bench.MODES for c in bench.CONNS
    }
    host = {"cpu": "Test CPU", "cpus": 8, "ram_gb": 16.0}
    rows = bench.rows(results, 200, 20, host)
    assert len(rows) == 6 and rows[0]["mode"] == "bypass" and rows[0]["conn"] == "reuse"
    assert rows[0]["p50_ms"] == 3.0 and rows[0]["p99_ms"] == 9.0 and rows[0]["repeats"] == 3
    assert rows[-1]["cpu"] == "Test CPU"
    path = bench.write(tmp_path, rows, {"host": host})
    found = bench.read_latest(tmp_path)
    assert found is not None and found[0] == path and len(found[1]) == 6
    assert json.loads(path.with_suffix(".json").read_text())["host"]["cpus"] == 8
    assert bench.read_latest(tmp_path / "none") is None


def test_measure_runs_every_mode_and_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bench.time, "sleep", lambda _: None)
    modes, argvs = [], []

    def act(argv: list[str]) -> tuple[int, str, str]:
        argvs.append(argv)
        return 0, "noise\n" + json.dumps(stats(2.0)) + "\n", ""

    results = bench.measure(act, modes.append, n=10, warmup=1, repeats=2, progress=lambda _: None)
    assert modes == list(bench.MODES) and len(argvs) == 12
    assert set(results) == {(m, c) for m in bench.MODES for c in bench.CONNS}
    assert argvs[0][:2] == ["agw-actor", "bench"] and "--conn" in argvs[0]

    def failing(argv: list[str]) -> tuple[int, str, str]:
        return 1, json.dumps({"ok": False, "error": "HTTP 403"}), ""

    with pytest.raises(RuntimeError, match="bypass/reuse: HTTP 403"):
        bench.measure(failing, lambda _: None, 1, 0, 1, progress=lambda _: None)
    with pytest.raises(RuntimeError, match="boom"):
        bench.measure(lambda _: (1, "", "boom"), lambda _: None, 1, 0, 1, progress=lambda _: None)


def test_host_info_has_the_machine() -> None:
    info = bench.host_info()
    assert info["cpus"] and info["kernel"]
