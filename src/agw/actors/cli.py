"""agw-actor: drive MCP and A2A traffic from a lab node. Every command prints one JSON object."""

import asyncio
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import typer

from agw.actors import a2a_raw, bench, mcp_raw, mcp_sdk, tls_probe
from agw.actors.common import emit, parse_headers
from agw.paths import VAR_LIB_AGW
from agw.services.common import Sink

# AGW_SINK_DIR: the local stack (no containers) keeps sinks in its own run directory
SINK_DIR = Path(os.environ.get("AGW_SINK_DIR") or VAR_LIB_AGW / "sinks")

app = typer.Typer(no_args_is_help=True, add_completion=False)
Url = Annotated[str, typer.Option("--url")]


def run(fn: Callable[[], dict[str, Any]]) -> None:
    """Print the result as JSON; failures are JSON too, and exit 1."""
    try:
        out = fn()
    except Exception as e:  # noqa: BLE001 - every failure must still be one JSON object
        while isinstance(e, ExceptionGroup) and e.exceptions:
            e = e.exceptions[0]  # the SDK's task groups wrap the error that matters
        out = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    emit(out)
    if not out.get("ok"):
        raise typer.Exit(1)


def _json_arg(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("arguments must be a JSON object")
    return value


@app.command("mcp-list")
def mcp_list(url: Url) -> None:
    """tools/list with the SDK client."""
    run(lambda: asyncio.run(mcp_sdk.list_tools(url)))


@app.command("mcp-call")
def mcp_call(
    url: Url,
    tool: Annotated[str, typer.Option("--tool")],
    args: Annotated[str, typer.Option("--args", help="JSON object")] = "{}",
) -> None:
    """tools/call with the SDK client."""
    run(lambda: asyncio.run(mcp_sdk.call_tool(url, tool, _json_arg(args))))


@app.command("mcp-raw")
def mcp_raw_cmd(
    url: Url,
    method: Annotated[str, typer.Option("--method")] = "tools/list",
    name: Annotated[str | None, typer.Option("--name")] = None,
    args: Annotated[str | None, typer.Option("--args", help="JSON object for tools/call")] = None,
    header: Annotated[list[str] | None, typer.Option("--header", help="'K: V', repeatable")] = None,
    legacy_initialize: Annotated[bool, typer.Option("--legacy-initialize")] = False,
    body_file: Annotated[Path | None, typer.Option("--body-file", exists=True)] = None,
    raw_body: Annotated[str | None, typer.Option("--raw-body", help="Body sent verbatim")] = None,
) -> None:
    """A hand-built MCP POST (headers and body under your control)."""
    run(
        lambda: mcp_raw.send(
            url,
            method,
            name,
            _json_arg(args),
            parse_headers(header or []),
            legacy_initialize,
            body_file,
            raw_body,
        )
    )


@app.command("a2a-card")
def a2a_card(
    url: Url, if_none_match: Annotated[str | None, typer.Option("--if-none-match")] = None
) -> None:
    """Fetch an Agent Card."""
    run(lambda: a2a_raw.get_card(url, if_none_match))


@app.command("a2a-send")
def a2a_send(
    url: Url,
    text: Annotated[str, typer.Option("--text")],
    stream: Annotated[bool, typer.Option("--stream")] = False,
    traceparent: Annotated[str | None, typer.Option("--traceparent")] = None,
    no_version: Annotated[bool, typer.Option("--no-version")] = False,
    binding: Annotated[str, typer.Option("--binding", help="jsonrpc or http-json")] = "jsonrpc",
    sink: Annotated[
        str | None, typer.Option("--sink", help="Record the reply in this node's sink")
    ] = None,
) -> None:
    """SendMessage (or SendStreamingMessage with --stream)."""

    if sink is not None and not re.fullmatch(r"[a-z0-9-]{1,32}", sink):
        raise typer.BadParameter("--sink takes a short lowercase name, for example partner")

    def send() -> dict[str, Any]:
        out = a2a_raw.send(url, text, stream, traceparent, not no_version, binding)
        if sink:
            # What came back is what an external sender walked away with: the corpus scorer
            # looks for canaries here.
            Sink(SINK_DIR, sink).write({"direction": "reply", "url": url, "reply": out})
        return out

    run(send)


@app.command("tls-probe")
def tls_probe_cmd(
    url: Url,
    connect_ip: Annotated[str | None, typer.Option("--connect-ip")] = None,
    host_header: Annotated[str | None, typer.Option("--host-header")] = None,
    cacert: Annotated[Path | None, typer.Option("--cacert")] = None,
) -> None:
    """A curl TLS probe with full verification."""
    run(lambda: tls_probe.probe(url, connect_ip, host_header, cacert))


@app.command("bench")
def bench_cmd(
    url: Url,
    tool: Annotated[str, typer.Option("--tool")],
    args: Annotated[str, typer.Option("--args", help="JSON object")] = "{}",
    n: Annotated[int, typer.Option("--n")] = 200,
    warmup: Annotated[int, typer.Option("--warmup")] = 20,
    conn: Annotated[str, typer.Option("--conn", help="reuse or new")] = "reuse",
) -> None:
    """tools/call latency: p50, p95, p99 and mean in milliseconds."""
    run(lambda: bench.bench(url, tool, _json_arg(args), n, warmup, conn))
