"""agwctl: operate the gateway. Runs inside clab-agw-agw (docker exec from the host)."""

import json
import re
import shutil
import subprocess
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from agw import __version__, addressing
from agw.gateway import dns, nft, state
from agw.gateway import pins as pinlib
from agw.gateway.correlate.incidents import latest
from agw.gateway.events import now_iso
from agw.gateway.inventory import INVENTORY
from agw.gateway.parsers.a2a import card_hash_input
from agw.gateway.policy import loader
from agw.gateway.policy.model import Policy, PolicyError
from agw.paths import (
    CONTAINER_ADDRESSING,
    CONTAINER_HOSTS,
    CONTAINER_POLICY_DIR,
    MODE_FILE,
    POLICY_DIR,
    READY_FILE,
    REPO_ROOT,
    RUN_DIR,
    STATE_DIR,
)

EVENTS_FILE = Path("/var/log/agw/events.jsonl")
HOST_EVENTS_FILE = RUN_DIR / "gateway" / "events.jsonl"
INCIDENTS_FILE = Path("/var/log/agw/incidents.jsonl")
HOST_INCIDENTS_FILE = RUN_DIR / "gateway" / "incidents.jsonl"
HOST_STATE_DIR = RUN_DIR / "state" / "gateway"
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SINCE = re.compile(r"^(\d+)([smhd])$")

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
policy_app = typer.Typer(no_args_is_help=True, help="Validate and show the policy.")
pin_app = typer.Typer(no_args_is_help=True, help="Pin what the gateway last observed.")
pins_app = typer.Typer(no_args_is_help=True, help="Compare pins with what was observed.")
state_app = typer.Typer(no_args_is_help=True, help="Gateway state.")
overlay_app = typer.Typer(no_args_is_help=True, help="Policy overlay profiles.")
app.add_typer(policy_app, name="policy")
app.add_typer(pin_app, name="pin")
app.add_typer(pins_app, name="pins")
app.add_typer(state_app, name="state")
app.add_typer(overlay_app, name="overlay")
incidents_app = typer.Typer(no_args_is_help=True, help="Incidents: related steps, one chain.")
app.add_typer(incidents_app, name="incidents")


def _default_addressing() -> Path:
    return CONTAINER_ADDRESSING if CONTAINER_ADDRESSING.exists() else addressing.DEFAULT_PATH


AddressingOpt = Annotated[
    Path | None, typer.Option("--addressing", help="Defaults to the container copy, else the repo.")
]
ModeOpt = Annotated[str, typer.Option("--mode", help="bypass, monitor or enforce.")]


def _lab(path: Path | None) -> addressing.Lab:
    return addressing.load(path or _default_addressing())


# The same commands run inside the gateway (docker exec) and on the host: container paths when
# they exist, else the repo checkout and its run/ directory.


def _policy_dir(path: Path | None = None) -> Path:
    return path or (CONTAINER_POLICY_DIR if CONTAINER_POLICY_DIR.exists() else POLICY_DIR)


def _state_dir(path: Path | None = None) -> Path:
    return path or (STATE_DIR if STATE_DIR.exists() else HOST_STATE_DIR)


def _events_file(path: Path | None = None) -> Path:
    return path or (EVENTS_FILE if EVENTS_FILE.exists() else HOST_EVENTS_FILE)


PolicyDirOpt = Annotated[Path | None, typer.Option("--policy-dir", help="Default: auto.")]
StateDirOpt = Annotated[Path | None, typer.Option("--state-dir", help="Default: auto.")]
OverlayOpt = Annotated[str | None, typer.Option("--overlay", help="A profile name.")]


def _fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


def _nft_inputs(lab: addressing.Lab) -> dict[str, Any]:
    """A2A inbound targets and the Ollama rule from the policy. nftables must load even when the
    policy is broken (bypass is the break-glass switch), so a bad policy falls back to defaults."""
    try:
        policy = loader.load(_policy_dir())
    except (PolicyError, OSError) as e:
        typer.echo(f"policy not loaded, nftables uses defaults: {e}", err=True)
        return {}
    return nft_inputs(policy, lab)


def nft_inputs(policy: Policy, lab: addressing.Lab) -> dict[str, Any]:
    ips = {str(n.address.ip): n.name for n in lab.nodes}
    inbound = [ips[ip] for la in policy.local_agents.values() for ip in la.ips if ip in ips]
    out: dict[str, Any] = {"a2a_inbound": inbound}
    ol = policy.ollama
    if ol and ol.enabled and ol.host and ol.port:
        sources = tuple(IPv4Address(policy.agents[a].ip) for a in sorted(ol.sources))
        out["ollama"] = nft.Ollama(IPv4Address(ol.host), ol.port, sources)
    return out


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
    file_mode = MODE_FILE.read_text().strip() if MODE_FILE.exists() else "(unset)"
    typer.echo(f"mode file:   {file_mode}")
    typer.echo(f"nft table:   {nft.active_mode() or 'not loaded'}")
    typer.echo(f"ready:       {'yes' if READY_FILE.exists() else 'no'}")
    pids = _run(["pgrep", "-x", "mitmdump"]).split()
    typer.echo(f"mitmdump:    {'pid ' + ' '.join(pids) if pids else 'not running'}")
    n = sum(1 for _ in EVENTS_FILE.open()) if EVENTS_FILE.exists() else 0
    typer.echo(f"events:      {n} in {EVENTS_FILE}")
    typer.echo(f"capture:     {'on' if (STATE_DIR / state.CAPTURE).exists() else 'off'}")
    typer.echo(f"overlay:     {state.read_overlay(STATE_DIR) or 'none'}")
    quarantined = (
        sorted(json.loads((STATE_DIR / state.QUARANTINE).read_text() or "{}"))
        if (STATE_DIR / state.QUARANTINE).exists()
        else []
    )
    typer.echo(f"quarantined: {', '.join(quarantined) or 'none'}")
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
    lab = _lab(addressing_file)
    ruleset = nft.render(lab, new_mode, **_nft_inputs(lab))  # render first: fail before any change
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
    lab = _lab(addressing_file)
    typer.echo(nft.render(lab, mode, **_nft_inputs(lab)), nl=False)


@nft_app.command("apply")
def nft_apply(mode: ModeOpt = "bypass", addressing_file: AddressingOpt = None) -> None:
    """Render and load the ruleset for a mode, atomically replacing table inet agw."""
    try:
        lab = _lab(addressing_file)
        nft.apply(nft.render(lab, mode, **_nft_inputs(lab)))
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
    rule: Annotated[str | None, typer.Option("--rule", help="Only events with this rule.")] = None,
    since: Annotated[str | None, typer.Option("--since", help="For example 30s, 5m, 2h.")] = None,
    path: Annotated[Path | None, typer.Option("--file")] = None,
) -> None:
    """Print the last events, then follow new ones (Ctrl-C to stop)."""
    file = _events_file(path)
    if rule is None and since is None:
        tail = shutil.which("tail")
        if tail is None:
            raise RuntimeError("tail not found on PATH")
        argv = [tail, "-n", str(lines), *(["-F"] if follow else []), str(file)]
        try:
            subprocess.run(argv, check=False)  # noqa: S603 - fixed argv
        except KeyboardInterrupt:
            sys.exit(0)
        return
    cutoff = None
    if since is not None:
        m = SINCE.match(since)
        if m is None:
            raise typer.BadParameter("--since takes a number and s, m, h or d, for example 5m")
        seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
        cutoff = now_iso(time.time() - seconds)
    try:
        _filtered_tail(file, lines if since is None else None, follow, rule, cutoff)
    except KeyboardInterrupt:
        sys.exit(0)


def event_matches(line: str, rule: str | None, cutoff: str | None) -> bool:
    try:
        e = json.loads(line)
    except ValueError:
        return False
    if cutoff is not None and str(e.get("@timestamp", "")) < cutoff:
        return False
    if rule is not None:
        agw = e.get("agw") if isinstance(e.get("agw"), dict) else {}
        ids = {r.get("id") for r in agw.get("rules") or [] if isinstance(r, dict)}
        ids.add((e.get("rule") or {}).get("id"))
        return rule in ids
    return True


def _filtered_tail(
    file: Path, last: int | None, follow: bool, rule: str | None, cutoff: str | None
) -> None:
    with file.open(encoding="utf-8") as f:
        hits = [ln for ln in f if event_matches(ln, rule, cutoff)]
        for ln in hits[-last:] if last is not None else hits:
            typer.echo(ln, nl=False)
        while follow:
            ln = f.readline()
            if not ln:
                time.sleep(0.5)
                continue
            if event_matches(ln, rule, None):
                typer.echo(ln, nl=False)


# --- policy, pins, state, overlays ------------------------------------------------------------


@policy_app.command("validate")
def policy_validate(policy_dir: PolicyDirOpt = None, overlay: OverlayOpt = None) -> None:
    """Schema, references, heuristics file and pins: everything the gateway loads."""
    d = _policy_dir(policy_dir)
    try:
        b = loader.load_bundle(d, overlay)
    except PolicyError as e:
        raise _fail(f"policy invalid: {e}") from e
    p = b.policy
    enabled = sum(1 for r in p.rules.values() if r.enabled)
    tools = sum(len(s.tools) for s in b.pins.mcp.values())
    typer.echo(
        f"policy ok: {d}{f' + {overlay}' if overlay else ''}: {len(p.agents)} agents, "
        f"{len(p.mcp_servers)} MCP servers, {len(p.a2a_peers)} A2A peers, "
        f"{enabled}/{len(p.rules)} rules enabled, {tools} pinned tools, "
        f"{len(b.pins.a2a)} pinned cards"
    )


@policy_app.command("show")
def policy_show(
    policy_dir: PolicyDirOpt = None,
    overlay: OverlayOpt = None,
    key: Annotated[str | None, typer.Option("--key", help="A top-level key.")] = None,
) -> None:
    """Print the merged policy (with the overlay applied) as YAML."""
    try:
        raw = loader.merged(_policy_dir(policy_dir), overlay)
    except PolicyError as e:
        raise _fail(str(e)) from e
    if key is not None:
        if key not in raw:
            raise _fail(f"no key {key!r}")
        value = raw[key]
        typer.echo(value if isinstance(value, str | int) else yaml.safe_dump(value), nl=True)
        return
    typer.echo(yaml.safe_dump(raw, sort_keys=False), nl=False)


@app.command()
def reload(state_dir: StateDirOpt = None) -> None:
    """Make the gateway reload the policy now (it also reloads on any file change)."""
    state.touch_reload(_state_dir(state_dir))
    typer.echo("reload requested")


def _known(kind: str, name: str, policy_dir: Path) -> None:
    if not NAME.match(name):
        raise _fail(f"bad name {name!r}")
    p = loader.load(policy_dir)
    names = p.mcp_servers if kind == "mcp" else p.a2a_peers
    if name not in names:
        raise _fail(
            f"{name} is not in the policy's {'mcp_servers' if kind == 'mcp' else 'a2a_peers'}"
        )


def _pin_path(policy_dir: Path, kind: str, name: str) -> Path:
    return policy_dir / loader.PINS / kind / f"{name}.json"


@pin_app.command("mcp")
def pin_mcp(server: str, policy_dir: PolicyDirOpt = None, state_dir: StateDirOpt = None) -> None:
    """Pin the tools of an MCP server as the gateway last observed them (a tools/list)."""
    pd = _policy_dir(policy_dir)
    _known("mcp", server, pd)
    doc = state.read_observed(_state_dir(state_dir), "mcp", server)
    if not doc or not doc.get("tools"):
        raise _fail(f"nothing observed for {server}: send a tools/list through the gateway first")
    out = _pin_path(pd, "mcp", server)
    pinlib.write(out, pinlib.mcp_document(server, doc["tools"]))
    typer.echo(f"pinned {len(doc['tools'])} tools of {server} in {out}")


@pin_app.command("a2a")
def pin_a2a(peer: str, policy_dir: PolicyDirOpt = None, state_dir: StateDirOpt = None) -> None:
    """Pin a peer's Agent Card as the gateway last observed it."""
    pd = _policy_dir(policy_dir)
    _known("a2a", peer, pd)
    doc = state.read_observed(_state_dir(state_dir), "a2a", peer)
    if not doc or not isinstance(doc.get("card"), dict):
        raise _fail(f"nothing observed for {peer}: fetch its Agent Card through the gateway first")
    out = _pin_path(pd, "a2a", peer)
    pinlib.write(out, pinlib.a2a_document(peer, doc["card"]))
    typer.echo(f"pinned the card of {peer} in {out}")


def _show(pointer: str, old: Any, new: Any) -> str:
    def short(v: Any) -> str:
        text = json.dumps(v, ensure_ascii=False)
        return text if len(text) <= 120 else text[:117] + "..."

    return f"  {pointer or '/'}: {short(old)} -> {short(new)}"


@pins_app.command("diff")
def pins_diff(name: str, policy_dir: PolicyDirOpt = None, state_dir: StateDirOpt = None) -> None:
    """Field-level differences between a pin and what the gateway last observed."""
    pd, sd = _policy_dir(policy_dir), _state_dir(state_dir)
    try:
        pins = pinlib.load(pd / loader.PINS)
    except pinlib.PinError as e:
        raise _fail(str(e)) from e
    lines: list[str] = []
    if name in pins.mcp:
        doc = state.read_observed(sd, "mcp", name)
        if doc is None:
            raise _fail(f"nothing observed for {name}")
        seen = {t["name"]: t for t in doc.get("tools", []) if isinstance(t, dict) and "name" in t}
        pinned = pins.mcp[name].tools
        for tool in sorted(set(pinned) | set(seen)):
            if tool not in seen:
                lines.append(f"{tool}: pinned, not observed")
            elif tool not in pinned:
                lines.append(f"{tool}: observed, never pinned")
            elif changes := pinlib.diff(pinned[tool].definition, seen[tool]):
                lines.append(f"{tool}: changed")
                lines += [_show(*c) for c in changes]
    elif name in pins.a2a:
        doc = state.read_observed(sd, "a2a", name)
        if doc is None or not isinstance(doc.get("card"), dict):
            raise _fail(f"nothing observed for {name}")
        old, new = card_hash_input(pins.a2a[name].card), card_hash_input(doc["card"])
        lines += [_show(*c) for c in pinlib.diff(old, new)]
    else:
        raise _fail(f"no pin for {name}")
    typer.echo("\n".join(lines) if lines else f"{name}: no differences")


@state_app.command("reset")
def state_reset(state_dir: StateDirOpt = None) -> None:
    """Clear observed definitions, quarantines and alert memory (mode and overlay stay)."""
    removed = state.reset(_state_dir(state_dir))
    typer.echo(f"state reset: {', '.join(removed) if removed else 'nothing to clear'}")


@overlay_app.command("set")
def overlay_set(name: str, policy_dir: PolicyDirOpt = None, state_dir: StateDirOpt = None) -> None:
    """Apply a profile from policy/profiles/ on top of the policy (validated first)."""
    try:
        loader.load_bundle(_policy_dir(policy_dir), name)
    except PolicyError as e:
        raise _fail(f"overlay {name} not applied: {e}") from e
    state.write_overlay(_state_dir(state_dir), name)
    typer.echo(f"overlay {name}")


@overlay_app.command("clear")
def overlay_clear(state_dir: StateDirOpt = None) -> None:
    state.write_overlay(_state_dir(state_dir), None)
    typer.echo("overlay cleared")


IncidentsFileOpt = Annotated[Path | None, typer.Option("--file", help="Default: auto.")]


def _incidents(path: Path | None) -> list[dict[str, Any]]:
    f = path or (INCIDENTS_FILE if INCIDENTS_FILE.exists() else HOST_INCIDENTS_FILE)
    if not f.exists():
        return []
    with f.open(encoding="utf-8") as fh:
        return latest(fh)


def _get(rec: dict[str, Any], dotted: str) -> Any:
    node: Any = rec
    for part in dotted.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node


@incidents_app.command("list")
def incidents_list(
    file: IncidentsFileOpt = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Every incident, oldest first."""
    rows = _incidents(file)
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        typer.echo("no incidents")
        return
    from rich.console import Console
    from rich.table import Table

    t = Table("id", "opened", "method", "outcome", "severity", "steps", "summary")
    for r in rows:
        t.add_row(
            _get(r, "incident.id"),
            r.get("opened_at"),
            _get(r, "correlation.method"),
            r.get("outcome"),
            r.get("severity") or "-",
            str(len(r.get("steps") or [])),
            r.get("summary"),
        )
    Console().print(t)


@incidents_app.command("show")
def incidents_show(
    incident_id: Annotated[str | None, typer.Argument(help="An incident id.")] = None,
    last: Annotated[bool, typer.Option("--last", help="The incident opened last.")] = False,
    file: IncidentsFileOpt = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """One incident as a tree of its steps."""
    if (incident_id is None) == (not last):
        raise _fail("give an incident id or --last")
    rows = _incidents(file)
    if last:
        rec = rows[-1] if rows else None
    else:
        rec = next((r for r in rows if _get(r, "incident.id") == incident_id), None)
    if rec is None:
        raise _fail("no such incident" if incident_id else "no incidents")
    if as_json:
        typer.echo(json.dumps(rec, indent=2))
        return
    from rich.console import Console
    from rich.tree import Tree

    head = (
        f"{_get(rec, 'incident.id')}  {rec.get('outcome')}  severity {rec.get('severity')}  "
        f"{_get(rec, 'correlation.method')} ({_get(rec, 'correlation.confidence')})"
    )
    tree = Tree(head)
    if trace_id := _get(rec, "trace.id"):
        tree.add(f"trace {trace_id}")
    steps = tree.add(f"{len(rec.get('steps') or [])} steps")
    for st in rec.get("steps") or []:
        rules = ", ".join(st.get("rules") or []) or "-"
        steps.add(
            f"{st.get('ts')}  {st.get('action')}  {st.get('src')} -> {st.get('dst')}  "
            f"{st.get('decision')}  [{rules}]"
        )
    tree.add(str(rec.get("summary")))
    Console().print(tree)


@app.command("inventory")
def inventory(
    state_dir: StateDirOpt = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Agents, MCP servers and A2A peers the gateway has seen (saved every 10 s)."""
    path = _state_dir(state_dir) / INVENTORY
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise _fail(f"no inventory yet at {path}") from None
    except ValueError as e:
        raise _fail(f"inventory {path} is damaged: {e}") from e
    if as_json:
        typer.echo(json.dumps(doc, indent=2))
        return
    from rich.console import Console
    from rich.table import Table

    def yes(v: Any) -> str:
        return "yes" if v else "[bold red]no[/]"

    con = Console()
    if not con.is_terminal:
        con = Console(width=160)  # docker exec without a tty: do not squeeze to 80 columns
    t = Table(
        "identity",
        "ip",
        "registered",
        "protocols",
        "LLM",
        "servers",
        "DNS only",
        title=f"Agents (updated {doc.get('updated_at')})",
    )
    for a in doc.get("agents") or []:
        t.add_row(
            a["identity"],
            a.get("ip") or "-",
            yes(a.get("registered")),
            ", ".join(a.get("protocols") or []),
            ", ".join(a.get("llm_endpoints") or {}),
            ", ".join(a.get("servers") or {}),
            ", ".join(a.get("dns_only") or []),
        )
    con.print(t)
    t = Table(
        "host", "registered", "server", "versions", "tools", "pins", "clients", title="MCP servers"
    )
    for s in doc.get("mcp_servers") or []:
        name = f"{s.get('server_name') or '?'} {s.get('server_version') or ''}".strip()
        tools = s.get("tool_count")
        t.add_row(
            s["host"],
            yes(s.get("registered")),
            name,
            ", ".join(s.get("supported_versions") or []) or "-",
            "-" if tools is None else str(tools),
            s.get("pin_status") or "-",
            ", ".join(s.get("clients") or {}),
        )
    con.print(t)
    t = Table(
        "peer", "host", "registered", "direction", "card", "skills", "pinned", title="A2A peers"
    )
    for p in doc.get("a2a_peers") or []:
        card = f"{p.get('card_name') or '?'} {p.get('card_version') or ''}".strip()
        t.add_row(
            p["peer"],
            p.get("host") or "-",
            yes(p.get("registered")),
            ", ".join(p.get("direction") or []),
            card,
            ", ".join(p.get("skills") or []),
            p.get("pinned") or "-",
        )
    con.print(t)
