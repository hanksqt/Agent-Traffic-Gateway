"""agwctl: operate the gateway. Runs inside clab-agw-agw (docker exec from the host)."""

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Annotated

import typer

from agw import __version__, addressing
from agw.gateway import dns, nft, state
from agw.paths import (
    CONTAINER_ADDRESSING,
    CONTAINER_HOSTS,
    MODE_FILE,
    READY_FILE,
    REPO_ROOT,
    RUN_DIR,
    STATE_DIR,
)

EVENTS_FILE = Path("/var/log/agw/events.jsonl")

app = typer.Typer(no_args_is_help=True, add_completion=False)
net_app = typer.Typer(no_args_is_help=True, help="Gateway interfaces.")
nft_app = typer.Typer(no_args_is_help=True, help="The inet agw nftables table.")
render_app = typer.Typer(no_args_is_help=True, help="Render files from the addressing data.")
app.add_typer(net_app, name="net")
app.add_typer(nft_app, name="nft")
app.add_typer(render_app, name="render")
capture_app = typer.Typer(no_args_is_help=True, help="Capture decrypted exchanges as fixtures.")
fixtures_app = typer.Typer(no_args_is_help=True, help="Test fixtures from captures (host side).")
events_app = typer.Typer(no_args_is_help=True, help="The gateway event log.")
app.add_typer(capture_app, name="capture")
app.add_typer(fixtures_app, name="fixtures")
app.add_typer(events_app, name="events")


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


def _run(argv: list[str]) -> str:
    exe = shutil.which(argv[0])
    if exe is None:
        return ""
    r = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, check=False)  # noqa: S603
    return r.stdout if r.returncode == 0 else ""


def _counters() -> list[str]:
    """name packets bytes, one per named counter of table inet agw."""
    out = _run(["nft", "-j", "list", "counters", "table", "inet", "agw"])
    if not out:
        return []
    items = json.loads(out).get("nftables", [])
    rows = [i["counter"] for i in items if "counter" in i]
    return [f"{c['name']:<16} {c['packets']:>8} pkts {c['bytes']:>10} bytes" for c in rows]


@app.command()
def status() -> None:
    """Mode, the mode the loaded nftables table carries, counters, mitmdump and events."""
    file_mode = MODE_FILE.read_text().strip() if MODE_FILE.exists() else "(unset, bypass)"
    typer.echo(f"mode file:   {file_mode}")
    typer.echo(f"nft table:   {nft.active_mode() or 'not loaded'}")
    typer.echo(f"ready:       {'yes' if READY_FILE.exists() else 'no'}")
    pids = _run(["pgrep", "-x", "mitmdump"]).split()
    typer.echo(f"mitmdump:    {'pid ' + ' '.join(pids) if pids else 'not running'}")
    n = sum(1 for _ in EVENTS_FILE.open()) if EVENTS_FILE.exists() else 0
    typer.echo(f"events:      {n} in {EVENTS_FILE}")
    typer.echo(f"capture:     {'on' if (STATE_DIR / state.CAPTURE).exists() else 'off'}")
    for line in _counters():
        typer.echo(f"counter      {line}")


@app.command()
def mode(
    new_mode: Annotated[str, typer.Argument(help="bypass, monitor or enforce")],
    addressing_file: AddressingOpt = None,
) -> None:
    """Switch modes: write the mode file, then load the matching nftables table."""
    if new_mode not in nft.MODES:
        raise typer.BadParameter(f"mode must be one of {', '.join(nft.MODES)}")
    ruleset = nft.render(_lab(addressing_file), new_mode)  # render first: fail before any change
    state.write_mode(STATE_DIR, new_mode)
    try:
        nft.apply(ruleset)
    except (ValueError, RuntimeError) as e:
        typer.echo(f"mode file says {new_mode} but nftables did not load: {e}", err=True)
        raise typer.Exit(1) from e
    typer.echo(f"mode {new_mode}")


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


@capture_app.command("start")
def capture_start() -> None:
    """Write every decrypted exchange to /var/log/agw/capture/ until stopped."""
    state.set_capture(STATE_DIR, True)
    typer.echo("capture on")


@capture_app.command("stop")
def capture_stop() -> None:
    state.set_capture(STATE_DIR, False)
    typer.echo("capture off")


@fixtures_app.command("export")
def fixtures_export(
    capture_dir: Annotated[Path, typer.Option("--capture-dir")] = RUN_DIR / "gateway" / "capture",
    out: Annotated[Path, typer.Option("--out")] = REPO_ROOT / "tests" / "fixtures",
    canaries: Annotated[Path, typer.Option("--canaries")] = RUN_DIR / "canaries.json",
) -> None:
    """Copy one capture per kind of exchange into tests/fixtures/, canaries replaced."""
    from agw.gateway import capture  # host side only

    real = json.loads(canaries.read_text()) if canaries.exists() else {}
    try:
        written = capture.export(capture_dir, out, real)
    except ValueError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from e
    for p in written:
        typer.echo(str(p.relative_to(out)))
    typer.echo(f"{len(written)} fixtures in {out}")


@events_app.command("tail")
def events_tail(
    lines: Annotated[int, typer.Option("-n", "--lines")] = 20,
    follow: Annotated[bool, typer.Option("--follow/--no-follow", "-f")] = True,
    path: Annotated[Path, typer.Option("--file")] = EVENTS_FILE,
) -> None:
    """Print the last events, then follow new ones (Ctrl-C to stop)."""
    tail = shutil.which("tail")
    if tail is None:
        raise RuntimeError("tail not found on PATH")
    argv = [tail, "-n", str(lines), *(["-F"] if follow else []), str(path)]
    try:
        subprocess.run(argv, check=False)  # noqa: S603 - fixed argv
    except KeyboardInterrupt:
        sys.exit(0)
