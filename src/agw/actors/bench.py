"""agw-actor bench: tools/call latency over whatever path the lab is in (PROJECT_SPEC.md Phase 11
task 4). `--conn new` opens a new TCP and TLS connection per call, so it shows the handshake
cost of interception; `--conn reuse` keeps one connection."""

import json
import math
import time
from collections.abc import Sequence
from typing import Any

import httpx

from agw.actors import mcp_raw
from agw.actors.common import json_or_text, sse_data

CONNS = ("reuse", "new")


class BenchError(RuntimeError):
    pass


def percentile(sorted_ms: Sequence[float], q: float) -> float:
    """Nearest rank: the smallest sample with at least q of the samples at or below it."""
    if not sorted_ms:
        raise ValueError("no samples")
    return sorted_ms[max(0, math.ceil(q * len(sorted_ms)) - 1)]


def summary(samples_ms: Sequence[float]) -> dict[str, float]:
    s = sorted(samples_ms)
    return {
        "p50_ms": percentile(s, 0.50),
        "p95_ms": percentile(s, 0.95),
        "p99_ms": percentile(s, 0.99),
        "mean_ms": sum(s) / len(s),
        "min_ms": s[0],
        "max_ms": s[-1],
    }


def _check(resp: httpx.Response) -> None:
    """A failed or blocked call makes the numbers meaningless: stop the run."""
    if not resp.is_success:
        raise BenchError(f"HTTP {resp.status_code}")
    if resp.headers.get("content-type", "").startswith("text/event-stream"):
        messages = [json_or_text(d) for d in sse_data(resp.text)]
        final = next((m for m in reversed(messages) if isinstance(m, dict) and "id" in m), None)
    else:
        final = json_or_text(resp.text)
    if not isinstance(final, dict) or "result" not in final:
        error = final.get("error") if isinstance(final, dict) else final
        raise BenchError(f"no result: {str(error)[:200]}")
    if final["result"].get("isError"):
        raise BenchError("tool error")


def bench(
    url: str,
    tool: str,
    arguments: dict[str, Any],
    n: int,
    warmup: int,
    conn: str,
    timeout: float = mcp_raw.TIMEOUT,
    transport: httpx.BaseTransport | None = None,  # tests only
) -> dict[str, Any]:
    if conn not in CONNS:
        raise ValueError(f"--conn must be one of {', '.join(CONNS)}")
    if n < 1 or warmup < 0:
        raise ValueError("--n must be at least 1 and --warmup at least 0")
    headers, body = mcp_raw.build("tools/call", tool, arguments, legacy_initialize=False)
    content = json.dumps(body).encode()
    # One TLS context for every client (trust from SSL_CERT_FILE): building it per call would
    # add certificate loading to the handshake being measured.
    ctx = httpx.create_ssl_context()
    samples: list[float] = []

    def call(client: httpx.Client) -> float:
        t0 = time.perf_counter()
        resp = client.post(url, headers=headers, content=content)
        elapsed = time.perf_counter() - t0
        _check(resp)
        return elapsed * 1000

    if conn == "reuse":
        with httpx.Client(verify=ctx, timeout=timeout, transport=transport) as client:
            for i in range(warmup + n):
                ms = call(client)
                if i >= warmup:
                    samples.append(ms)
    else:
        for i in range(warmup + n):
            with httpx.Client(verify=ctx, timeout=timeout, transport=transport) as client:
                ms = call(client)
            if i >= warmup:
                samples.append(ms)
    return {"ok": True, "url": url, "tool": tool, "conn": conn, "n": n, "warmup": warmup} | {
        k: round(v, 3) for k, v in summary(samples).items()
    }
