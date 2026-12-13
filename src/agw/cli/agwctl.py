"""agwctl: operate the gateway. Runs inside clab-agw-agw (docker exec from the host)."""

import shutil
import subprocess
import time
from pathlib import Path
from typing import Annotated

import typer

from agw import __version__, addressing
from agw.gateway import dns, nft
from agw.paths import CONTAINER_ADDRESSING, CONTAINER_HOSTS, MODE_FILE, READY_FILE

app = typer.Typer(no_args_is_help=True, add_completion=False)
net_app = typer.Typer(no_args_is_help=True, help="Gateway interfaces.")
nft_app = typer.Typer(no_args_is_help=True, help="The inet agw nftables table.")
render_app = typer.Typer(no_args_is_help=True, help="Render files from the addressing data.")
app.add_typer(net_app, name="net")
app.add_typer(nft_app, name="nft")
app.add_typer(render_app, name="render")


def _default_addressing() -> Path:
    return CONTAINER_ADDRESSING if CONTAINER_ADDRESSING.exists() else addressing.DEFAULT_PATH


AddressingOpt = Annotated[
    Path | None, typer.Option("--addressing", help="Defaults to the container copy, else the repo.")
]
ModeOpt = Annotated[str, typer.Option("--mode", help="bypass, monitor or enforce.")]


def _lab(path: Path | None) -> addressing.Lab:
    return addressing.load(path or _default_addressing())


@app.callback()
def main() -> None:
    """Agent-Traffic-Gateway control."""


@app.command()
def version() -> None:
    """Print the package version."""
    typer.echo(__version__)


@app.command()
def status() -> None:
    """Mode file, the mode the loaded nftables table carries, and readiness."""
    file_mode = MODE_FILE.read_text().strip() if MODE_FILE.exists() else "(unset, bypass)"
    typer.echo(f"mode file:   {file_mode}")
    typer.echo(f"nft table:   {nft.active_mode() or 'not loaded'}")
    typer.echo(f"ready:       {'yes' if READY_FILE.exists() else 'no'}")


@net_app.command("apply")
def net_apply(
    addressing_file: AddressingOpt = None,
    wait: Annotated[int, typer.Option("--wait", help="Seconds to wait for the links.")] = 60,
) -> None:
    """Wait for eth1..ethN, then assign the gateway side of every /30 and bring it up."""
    lab = _lab(addressing_file)
    ifs = [n.gateway_if for n in lab.nodes]
    deadline = time.monotonic() + wait
    while missing := [i for i in ifs if not Path("/sys/class/net", i).exists()]:
        if time.monotonic() > deadline:
            typer.echo(f"interfaces still missing after {wait}s: {' '.join(missing)}", err=True)
            raise typer.Exit(1)
        time.sleep(0.5)
    ip = shutil.which("ip")
    if ip is None:
        raise RuntimeError("ip (iproute2) not found on PATH")
    for n in lab.nodes:
        for argv in (
            [ip, "addr", "replace", str(n.gateway), "dev", n.gateway_if],
            [ip, "link", "set", n.gateway_if, "up"],
        ):
            subprocess.run(argv, check=True)  # noqa: S603 - fixed argv from addressing data
        typer.echo(f"{n.gateway_if} {n.gateway} -> {n.name}")


@nft_app.command("render")
def nft_render(mode: ModeOpt = "bypass", addressing_file: AddressingOpt = None) -> None:
    """Print the ruleset for a mode."""
    typer.echo(nft.render(_lab(addressing_file), mode), nl=False)


@nft_app.command("apply")
def nft_apply(mode: ModeOpt = "bypass", addressing_file: AddressingOpt = None) -> None:
    """Render and load the ruleset for a mode, atomically replacing table inet agw."""
    try:
        nft.apply(nft.render(_lab(addressing_file), mode))
    except (ValueError, RuntimeError) as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from e
    typer.echo(f"table inet agw loaded, mode={mode}")


@render_app.command("dns")
def render_dns(
    addressing_file: AddressingOpt = None,
    out: Annotated[Path, typer.Option("--out")] = CONTAINER_HOSTS,
) -> None:
    """Write the dnsmasq hosts file for the lab names."""
    out.write_text(dns.render_hosts(_lab(addressing_file)))
    typer.echo(f"wrote {out}")
