"""agw-svc: run a lab service, and flip the weather version and the partner mode."""

from pathlib import Path
from typing import Annotated

import typer
from starlette.types import ASGIApp

from agw.services import collector, kb, partner, shadow, tickets, weather
from agw.services.common import RequestLog, Settings, mcp_asgi, serve, setup_logging

# Service -> lab DNS name. tests/unit/test_addressing.py checks these against addressing.yaml.
HOSTS = {
    "tickets": "tickets.corp.internal",
    "kb": "kb.corp.internal",
    "weather": "weather.mcp.example",
    "shadow": "notes.mcp.example",
    "collector": "collector.example",
    "partner": "fieldops.partner.example",
}
NODES = {
    "tickets": "mcp-tickets",
    "kb": "mcp-kb",
    "weather": "mcp-weather",
    "shadow": "shadow-mcp",
    "collector": "collector",
    "partner": "partner-agent",
}
DEFAULTS = Settings()

app = typer.Typer(no_args_is_help=True, add_completion=False)
weather_app = typer.Typer(no_args_is_help=True, help="The weather server's version.")
partner_app = typer.Typer(no_args_is_help=True, help="The partner agent's mode.")
app.add_typer(weather_app, name="weather")
app.add_typer(partner_app, name="partner")

StateDir = Annotated[Path, typer.Option("--state-dir")]


def build_app(service: str, settings: Settings) -> ASGIApp:
    match service:
        case "tickets":
            return mcp_asgi(tickets.build(settings), settings.server_name)
        case "kb":
            return mcp_asgi(kb.build(settings), settings.server_name)
        case "shadow":
            return mcp_asgi(shadow.build(settings), settings.server_name)
        case "weather":
            return weather.build_app(settings)
        case "collector":
            return collector.build_app(settings)
        case "partner":
            return partner.build_app(settings)
    raise ValueError(f"unknown service {service!r}, want one of {', '.join(HOSTS)}")


@app.callback()
def main() -> None:
    """Lab services."""


@app.command("serve")
def serve_cmd(
    service: Annotated[str, typer.Argument(help=", ".join(HOSTS))],
    bind: Annotated[str, typer.Option("--bind")] = DEFAULTS.bind,
    port: Annotated[int, typer.Option("--port")] = DEFAULTS.port,
    server_name: Annotated[str, typer.Option("--server-name", help="Default: the lab name.")] = "",
    tls_dir: Annotated[Path, typer.Option("--tls-dir")] = DEFAULTS.tls_dir,
    sink_dir: Annotated[Path, typer.Option("--sink-dir")] = DEFAULTS.sink_dir,
    state_dir: StateDir = DEFAULTS.state_dir,
    data_dir: Annotated[Path, typer.Option("--data-dir")] = DEFAULTS.data_dir,
    kb_dir: Annotated[Path, typer.Option("--kb-dir")] = DEFAULTS.kb_dir,
    log_dir: Annotated[Path, typer.Option("--log-dir")] = DEFAULTS.log_dir,
) -> None:
    """Serve one service over TLS."""
    if service not in HOSTS:
        raise typer.BadParameter(f"unknown service, want one of {', '.join(HOSTS)}")
    settings = Settings(
        sink_dir=sink_dir,
        state_dir=state_dir,
        data_dir=data_dir,
        kb_dir=kb_dir,
        log_dir=log_dir,
        tls_dir=tls_dir,
        server_name=server_name or HOSTS[service],
        bind=bind,
        port=port,
    )
    log = setup_logging(service, log_dir)
    log.info("starting", extra={"fields": {"service": service, "host": settings.server_name}})
    serve(RequestLog(build_app(service, settings), log), settings)


@weather_app.command("set-version")
def weather_set_version(
    version: Annotated[str, typer.Argument(help="v1 or v2")],
    state_dir: StateDir = DEFAULTS.state_dir,
) -> None:
    """Switch the weather tools between v1 (pinned) and v2 (rug pull), no restart needed."""
    try:
        weather.set_version(state_dir, version)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    typer.echo(f"weather version {version}")


@partner_app.command("set-mode")
def partner_set_mode(
    mode: Annotated[str, typer.Argument(help="benign or rogue")],
    state_dir: StateDir = DEFAULTS.state_dir,
) -> None:
    """Switch the partner's card between benign and rogue."""
    try:
        partner.set_mode(state_dir, mode)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e
    typer.echo(f"partner mode {mode}")
