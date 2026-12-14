"""agw-bench: tools/call latency from agent1 in every mode and connection type (PROJECT_SPEC.md
Phase 11 task 4). Each mode and connection type runs `repeats` times; the CSV holds the median
of each statistic over the repeats, one row per mode and connection type."""

import csv
import json
import os
import platform
import statistics
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from agw.gateway.state import CHECK_INTERVAL
from agw.paths import RUN_DIR

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """Latency of tools/call through the gateway in each mode."""


OUT_DIR = RUN_DIR / "bench"
LATEST = "LATEST"
MODES = ("bypass", "monitor", "enforce")
CONNS = ("reuse", "new")
URL = "https://tickets.corp.internal/mcp"
TOOL = "get_ticket"
ARGS = '{"ticket_id": "INC-1001"}'
STATS = ("p50_ms", "p95_ms", "p99_ms", "mean_ms")
COLUMNS = ("mode", "conn", "n", "warmup", "repeats", *STATS, "cpu", "cpus", "ram_gb")
NODE = "agent1"  # registered, so no discovery noise
TIMEOUT = 900.0


def host_info() -> dict[str, Any]:
    """The machine the numbers come from (spec watch out 2)."""
    cpu, ram = platform.processor() or platform.machine(), None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                ram = round(int(line.split()[1]) / (1024 * 1024), 1)
                break
    except OSError, ValueError, IndexError:
        pass
    return {"cpu": cpu, "cpus": os.cpu_count(), "ram_gb": ram, "kernel": platform.release()}


def rows(
    results: Mapping[tuple[str, str], Sequence[Mapping[str, Any]]],
    n: int,
    warmup: int,
    host: Mapping[str, Any],
) -> list[dict[str, Any]]:
    out = []
    for mode in MODES:
        for conn in CONNS:
            runs = results.get((mode, conn)) or []
            if not runs:
                continue
            row: dict[str, Any] = {
                "mode": mode,
                "conn": conn,
                "n": n,
                "warmup": warmup,
                "repeats": len(runs),
            }
            for s in STATS:
                row[s] = round(statistics.median(float(r[s]) for r in runs), 3)
            row |= {k: host.get(k) for k in ("cpu", "cpus", "ram_gb")}
            out.append(row)
    return out


def write(out_dir: Path, rows_: Sequence[Mapping[str, Any]], raw: Mapping[str, Any]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = out_dir / f"{stamp}.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows_)
    path.with_suffix(".json").write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    (out_dir / LATEST).write_text(path.name + "\n")
    return path


def read_latest(out_dir: Path = OUT_DIR) -> tuple[Path, list[dict[str, str]]] | None:
    try:
        path = out_dir / (out_dir / LATEST).read_text().strip()
        with path.open(encoding="utf-8") as f:
            return path, list(csv.DictReader(f))
    except OSError:
        return None


def measure(
    act: Callable[[list[str]], tuple[int, str, str]],
    set_mode: Callable[[str], None],
    n: int,
    warmup: int,
    repeats: int,
    progress: Callable[[str], None] = typer.echo,
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    results: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for mode in MODES:
        set_mode(mode)
        time.sleep(CHECK_INTERVAL + 0.2)  # the gateway reads the mode file once per second
        for conn in CONNS:
            for i in range(repeats):
                argv = ["agw-actor", "bench", "--url", URL, "--tool", TOOL, "--args", ARGS,
                        "--n", str(n), "--warmup", str(warmup), "--conn", conn]  # fmt: skip
                code, stdout, stderr = act(argv)
                try:
                    out = json.loads(stdout.strip().splitlines()[-1])
                except ValueError, IndexError:
                    out = {"ok": False, "error": stderr.strip()[-300:] or "no output"}
                if code != 0 or not out.get("ok"):
                    raise RuntimeError(f"{mode}/{conn}: {out.get('error')}")
                results.setdefault((mode, conn), []).append(out)
                progress(
                    f"{mode:<8} {conn:<6} run {i + 1}/{repeats}: "
                    f"p50 {out['p50_ms']:.2f} ms, p95 {out['p95_ms']:.2f} ms"
                )
    return results


@app.command("run")
def run_cmd(
    quick: Annotated[bool, typer.Option("--quick", help="n 50, warmup 5, one repeat")] = False,
    n: Annotated[int, typer.Option("--n")] = 200,
    warmup: Annotated[int, typer.Option("--warmup")] = 20,
    repeats: Annotated[int, typer.Option("--repeats")] = 3,
    out: Annotated[Path, typer.Option("--out")] = OUT_DIR,
) -> None:
    """Bench bypass, monitor and enforce with reused and new connections; restores the mode."""
    from agw.corpus.backends.lab import BackendError, LabBackend

    if quick:
        n, warmup, repeats = 50, 5, 1
    if n < 1 or warmup < 0 or repeats < 1:
        raise typer.BadParameter("--n and --repeats must be at least 1, --warmup at least 0")
    try:
        be = LabBackend()
    except BackendError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from e

    def act(argv: list[str]) -> tuple[int, str, str]:
        r = be.exec(NODE, argv, TIMEOUT)
        return r.returncode, r.stdout, r.stderr

    before = be.mode()
    started = datetime.now(UTC).isoformat()
    try:
        results = measure(act, be.set_mode, n, warmup, repeats)
    except (RuntimeError, BackendError) as e:
        typer.echo(f"bench failed: {e}", err=True)
        raise typer.Exit(1) from e
    finally:
        if before:
            be.set_mode(before)
    host = host_info()
    table = rows(results, n, warmup, host)
    raw = {
        "started": started,
        "url": URL,
        "tool": TOOL,
        "host": host,
        "runs": {f"{m}/{c}": r for (m, c), r in results.items()},
    }
    path = write(out, table, raw)
    for r in table:
        typer.echo(
            f"{r['mode']:<8} {r['conn']:<6} p50 {r['p50_ms']:>8.2f}  p95 {r['p95_ms']:>8.2f}  "
            f"p99 {r['p99_ms']:>8.2f}  mean {r['mean_ms']:>8.2f} ms"
        )
    typer.echo(f"{len(table)} rows in {path}")
