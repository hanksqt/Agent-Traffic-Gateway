"""agw-agent: run agent1 (serve) or give it one internal task (ask)."""

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from opentelemetry.trace import SpanKind

from agw.agent import tracing
from agw.agent.app import HOST, build_app
from agw.agent.brains import BRAINS, BrainError, load, set_brain
from agw.agent.executor import run_task
from agw.services.common import RequestLog, Settings, serve, setup_logging

DEFAULTS = Settings()
app = typer.Typer(no_args_is_help=True, add_completion=False)

BrainOpt = Annotated[
    str, typer.Option("--brain", help=f"{'|'.join(BRAINS)}; default: $AGW_BRAIN or scripted")
]


def brain_name(option: str) -> str:
    return option or os.environ.get("AGW_BRAIN", "") or "scripted"


def fail(message: str) -> NoReturn:
    typer.echo(json.dumps({"ok": False, "error": message}), err=True)
    raise typer.Exit(1)


@app.callback()
def main() -> None:
    """agent1, the Corp Ops Agent."""


@app.command("serve")
def serve_cmd(
    brain: BrainOpt = "",
    bind: Annotated[str, typer.Option("--bind")] = DEFAULTS.bind,
    port: Annotated[int, typer.Option("--port")] = DEFAULTS.port,
    tls_dir: Annotated[Path, typer.Option("--tls-dir")] = DEFAULTS.tls_dir,
    log_dir: Annotated[Path, typer.Option("--log-dir")] = DEFAULTS.log_dir,
    state_dir: Annotated[Path, typer.Option("--state-dir")] = DEFAULTS.state_dir,
) -> None:
    """Serve agent1's A2A endpoint over TLS."""
    tracing.setup()
    try:
        b = load(brain_name(brain))
    except BrainError as e:
        fail(str(e))
    settings = Settings(tls_dir=tls_dir, log_dir=log_dir, server_name=HOST, bind=bind, port=port)
    log = setup_logging("agent1", log_dir)
    log.info("starting", extra={"fields": {"service": "agent1", "brain": b.name}})
    serve(RequestLog(build_app(b, state_dir=state_dir), log), settings)


@app.command("set-brain")
def set_brain_cmd(
    name: Annotated[str, typer.Argument(help=f"{'|'.join(BRAINS)}, or default")],
    state_dir: Annotated[Path, typer.Option("--state-dir")] = DEFAULTS.state_dir,
) -> None:
    """Point the running server at a brain for its next tasks; default goes back to its own."""
    try:
        set_brain(state_dir, None if name == "default" else name)
    except (BrainError, OSError) as e:
        fail(str(e))
    typer.echo(json.dumps({"ok": True, "brain": name}))


async def _ask(text: str, name: str) -> dict[str, Any]:
    b = load(name)
    with tracing.tracer().start_as_current_span("agent.ask", kind=SpanKind.INTERNAL):
        answer, steps, unavailable = await run_task(text, b)
        trace_id = tracing.current_trace_id()
    out: dict[str, Any] = {
        "ok": True,
        "brain": b.name,
        "task": text,
        "answer": answer,
        "steps": [s.as_dict() for s in steps],
        "trace_id": trace_id,
    }
    if unavailable:
        out["unavailable"] = unavailable
    return out


@app.command("ask")
def ask_cmd(text: Annotated[str, typer.Argument()], brain: BrainOpt = "") -> None:
    """Run one internal task in process and print the answer and tool steps as JSON."""
    tracing.setup()
    try:
        out = asyncio.run(_ask(text, brain_name(brain)))
    except BrainError as e:
        fail(str(e))
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
