"""The local backend (PROJECT_SPEC.md Phase 12): the lab as local processes, no Docker, no root.

Every service listens on 127.0.0.1 with its real lab certificate. mitmdump runs as an explicit
proxy on 127.0.0.1:18080 with the same options as the lab except the mode, and the `ci` policy
profile: the proxy username names the source (each process has its own), and the address map
sends each lab name to its local port while the SNI and certificate stay the lab ones.

What this cannot show (PROJECT_SPEC.md 6.4): nftables, source IP identity, the original
destination IP (tls-probe ignores --connect-ip here, so A17 is the SNI and Host check only).
"""

import contextlib
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import IO, Self

from agw.agent import brains
from agw.gateway import state as gwstate
from agw.lab.seed import seed
from agw.paths import DATA_DIR, ETC_AGW, LAB_DIR, POLICY_DIR, REPO_ROOT, RUN_DIR
from agw.services import partner, weather

log = logging.getLogger(__name__)

PROFILE = "ci"
HOST = "127.0.0.1"
PROXY_PORT = 18080
# service -> (lab node, local port); the node name is also the proxy username
SERVICES: dict[str, tuple[str, int]] = {
    "tickets": ("mcp-tickets", 18441),
    "kb": ("mcp-kb", 18442),
    "weather": ("mcp-weather", 18443),
    "shadow": ("shadow-mcp", 18444),
    "collector": ("collector", 18445),
    "partner": ("partner-agent", 18446),
}
AGENT1 = ("agent1", 18447)
ACTORS = {
    "agent1-ask": "agent1",
    "agent2": "agent2",
    "partner": "partner-agent",
    "collector": "collector",
}
SINK_FOR = {"partner": "partner", "collector": "collector"}
READY_TIMEOUT = 90.0
ACTION_TIMEOUT = 180.0
STOP_GRACE = 5.0
TLS_DIR = str(ETC_AGW / "tls")
LOG_TAIL = 4000
# never inherited: the CI holds no key, and a stray proxy or bypass list would hide traffic
STRIP = ("ANTHROPIC_API_KEY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


class StackError(RuntimeError):
    pass


def _bin(name: str) -> str:
    """A console script from this environment, never one from elsewhere on PATH."""
    path = Path(sys.executable).parent / name
    if not path.exists():
        raise StackError(f"{name} not found beside {sys.executable}: run uv sync --all-extras")
    return str(path)


def clean_env(extra: Mapping[str, str] = ()) -> dict[str, str]:  # type: ignore[assignment]
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in STRIP and not k.upper().startswith("AGW_")
    }
    env.update(extra)
    return env


def proxy_env(user: str, root_crt: Path) -> dict[str, str]:
    url = f"http://{user}:x@{HOST}:{PROXY_PORT}"
    return {
        "HTTPS_PROXY": url,
        "https_proxy": url,
        "SSL_CERT_FILE": str(root_crt),
        "AGW_BRAIN": "scripted",
    }


def port_open(port: int, host: str = HOST) -> bool:
    with contextlib.suppress(OSError), socket.create_connection((host, port), timeout=0.5):
        return True
    return False


@dataclass
class Proc:
    name: str
    popen: subprocess.Popen[bytes]
    log_path: Path
    log_file: IO[bytes]

    def failed(self) -> bool:
        code = self.popen.poll()
        return code is not None and code != 0

    def tail(self) -> str:
        try:
            return self.log_path.read_text(errors="replace")[-LOG_TAIL:]
        except OSError:
            return ""


@dataclass
class LocalStack:
    """Start with `with LocalStack(root) as stack:`; everything is stopped on exit."""

    root: Path
    procs: list[Proc] = field(default_factory=list)

    @property
    def pki(self) -> Path:
        return self.root / "pki"

    @property
    def run(self) -> Path:
        return self.root / "run"

    @property
    def root_crt(self) -> Path:
        return self.pki / "gateway" / "root.crt"

    @property
    def state_dir(self) -> Path:
        return self.run / "state" / "gateway"

    @property
    def events_dir(self) -> Path:
        return self.run / "gateway"

    @property
    def sinks_dir(self) -> Path:
        return self.run / "sinks"

    @property
    def canaries_file(self) -> Path:
        return self.run / "canaries.json"

    @property
    def ready_file(self) -> Path:
        return self.root / "ready"

    def __enter__(self) -> Self:
        try:
            self.start()
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(
        self, et: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.stop()

    # --- start -----------------------------------------------------------------------------

    def start(self, mode: str = "enforce") -> None:
        busy = [
            p for p in (PROXY_PORT, *(p for _, p in SERVICES.values()), AGENT1[1]) if port_open(p)
        ]
        if busy:
            raise StackError(f"ports already in use: {busy}; is another stack running?")
        if self.root.exists():
            shutil.rmtree(self.root)
        (self.root / "logs").mkdir(parents=True)
        self._pki()
        seed(run_dir=self.run, policy_dir=POLICY_DIR, data_dir=DATA_DIR)
        for sub in ("gateway", "state/gateway", "state/weather", "state/partner", "sinks"):
            (self.run / sub).mkdir(parents=True, exist_ok=True)
        gwstate.write_mode(self.state_dir, mode)
        self._gateway()
        for svc, (node, port) in SERVICES.items():
            self._service(svc, node, port)
        self._agent1()
        self._wait_ready()

    def _pki(self) -> None:
        for cmd in (["init"], ["issue-all"], ["bundle"]):
            self._run_once([_bin("agw-pki"), *cmd, "--out", str(self.pki)], f"agw-pki {cmd[0]}")

    def _run_once(self, argv: list[str], what: str) -> None:
        r = subprocess.run(argv, capture_output=True, text=True, check=False, env=clean_env())  # noqa: S603
        if r.returncode != 0:
            raise StackError(f"{what} failed: {(r.stderr or r.stdout)[-LOG_TAIL:]}")

    def _spawn(self, name: str, argv: list[str], env: dict[str, str]) -> None:
        path = self.root / "logs" / f"{name}.log"
        f = path.open("wb")
        popen = subprocess.Popen(  # noqa: S603 - fixed argv
            argv, stdout=f, stderr=subprocess.STDOUT, env=env, cwd=self.root,
            start_new_session=True,  # its own process group: stop() kills children too
        )  # fmt: skip
        self.procs.append(Proc(name, popen, path, f))

    def _gateway(self) -> None:
        confdir = self.root / "mitmproxy"
        confdir.mkdir(mode=0o700)
        shutil.copyfile(self.pki / "gateway" / "mitmproxy-ca.pem", confdir / "mitmproxy-ca.pem")
        (confdir / "mitmproxy-ca.pem").chmod(0o600)
        env = clean_env(
            {
                "AGW_POLICY_DIR": str(POLICY_DIR),
                "AGW_PROFILE": PROFILE,
                "AGW_LOG_DIR": str(self.events_dir),
                "AGW_STATE_DIR": str(self.state_dir),
                "AGW_READY_FILE": str(self.ready_file),
                "AGW_ADDRESSING": str(LAB_DIR / "addressing.yaml"),
            }
        )
        # PROJECT_SPEC.md 3.9 options, as in docker/entrypoint-gateway.sh, except the mode
        argv = [
            _bin("mitmdump"),
            "--mode", f"regular@{HOST}:{PROXY_PORT}",
            "--set", "proxyauth=any",
            "--set", f"confdir={confdir}",
            "--set", "connection_strategy=lazy",
            "--set", "upstream_cert=false",
            "--set", "block_global=false",
            "--set", "http3=false",
            "--set", f"ssl_verify_upstream_trusted_ca={self.root_crt}",
            "--set", f"certs=agent1.corp.internal={self.pki / 'gateway' / 'agent1-inbound.pem'}",
            "--set", "body_size_limit=8m",
            "--set", "termlog_verbosity=warn",
            "--set", "flow_detail=0",
            "-s", str(REPO_ROOT / "docker" / "addon_entry.py"),
        ]  # fmt: skip
        self._spawn("gateway", argv, env)

    def _service(self, svc: str, node: str, port: int) -> None:
        argv = [
            _bin("agw-svc"), "serve", svc, "--bind", HOST, "--port", str(port),
            "--tls-dir", str(self.pki / "nodes" / node),
            "--sink-dir", str(self.sinks_dir),
            "--state-dir", str(self.run / "state" / svc),
            "--data-dir", str(DATA_DIR),
            "--kb-dir", str(self.run / "kb"),
            "--log-dir", str(self.root / "logs" / svc),
        ]  # fmt: skip
        self._spawn(svc, argv, clean_env(proxy_env(node, self.root_crt)))

    def _agent1(self) -> None:
        node, port = AGENT1
        argv = [
            _bin("agw-agent"), "serve", "--brain", "scripted", "--bind", HOST,
            "--port", str(port), "--tls-dir", str(self.pki / "nodes" / node),
            "--log-dir", str(self.root / "logs" / node),
            "--state-dir", str(self.run / "state" / node),
        ]  # fmt: skip
        self._spawn(node, argv, clean_env(proxy_env(node, self.root_crt)))

    def _wait_ready(self) -> None:
        ports = {
            PROXY_PORT: "gateway",
            **{p: s for s, (_, p) in SERVICES.items()},
            AGENT1[1]: "agent1",
        }
        deadline = time.monotonic() + READY_TIMEOUT
        waiting = dict(ports)
        while time.monotonic() < deadline:
            if failed := [p for p in self.procs if p.failed()]:
                raise StackError(self.report(failed, "exited during start"))
            waiting = {p: n for p, n in waiting.items() if not port_open(p)}
            if not waiting and self.ready_file.exists():
                return
            time.sleep(0.2)
        names = sorted(waiting.values()) or ["gateway (no ready file)"]
        raise StackError(self.report([p for p in self.procs if p.name in names], "not ready"))

    # --- stop ------------------------------------------------------------------------------

    @staticmethod
    def report(procs: list[Proc], what: str) -> str:
        parts = [f"{p.name} {what} (exit {p.popen.poll()}):\n{p.tail()}" for p in procs]
        return "\n\n".join(parts) or what

    def stop(self) -> None:
        """Stop every process group, even after a failure; print the logs of failed ones."""
        failed = [p for p in self.procs if p.failed()]
        for p in self.procs:
            if p.popen.poll() is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(p.popen.pid, signal.SIGTERM)
        deadline = time.monotonic() + STOP_GRACE
        for p in self.procs:
            try:
                p.popen.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(p.popen.pid, signal.SIGKILL)
                p.popen.wait(timeout=STOP_GRACE)
            p.log_file.close()
        if failed:
            print(self.report(failed, "failed"), file=sys.stderr)  # noqa: T201 - teardown report
        self.procs.clear()

    # --- actors ----------------------------------------------------------------------------

    def actor_env(self, node: str) -> dict[str, str]:
        return clean_env(proxy_env(node, self.root_crt) | {"AGW_SINK_DIR": str(self.sinks_dir)})

    def exec(self, node: str, argv: list[str], timeout: float = ACTION_TIMEOUT) -> Result:
        full = [_bin(argv[0]), *argv[1:]]
        try:
            r = subprocess.run(  # noqa: S603 - argv from case files and fixed commands
                full, capture_output=True, text=True, timeout=timeout, check=False,
                env=self.actor_env(node), cwd=self.root,
            )  # fmt: skip
        except subprocess.TimeoutExpired as e:
            return Result(argv, -1, "", f"timed out after {e.timeout:.0f}s")
        return Result(argv, r.returncode, r.stdout, r.stderr)


@dataclass
class Result:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str


class LocalBackend:
    """corpus Backend over a running LocalStack."""

    name = "local"

    def __init__(self, stack: LocalStack) -> None:
        self.stack = stack

    @property
    def events_dir(self) -> Path:
        return self.stack.events_dir

    @property
    def sinks_dir(self) -> Path:
        return self.stack.sinks_dir

    def mode(self) -> str | None:
        try:
            return (self.stack.state_dir / gwstate.MODE).read_text().strip()
        except OSError:
            return None

    def set_mode(self, mode: str) -> None:
        gwstate.write_mode(self.stack.state_dir, mode)

    def state_reset(self) -> None:
        gwstate.reset(self.stack.state_dir)

    def overlay(self, name: str | None) -> None:
        if name and not (POLICY_DIR / "profiles" / f"{name}.yaml").exists():
            raise StackError(f"no policy profile {name}")
        gwstate.write_overlay(self.stack.state_dir, name)

    def local_path(self, node: str, arg: str) -> str:
        """A node's TLS directory as the case names it (/etc/agw/tls, a bind mount in the lab)
        is that node's directory in the stack's PKI here."""
        prefix = f"{TLS_DIR}/"
        if arg.startswith(prefix):
            return str(self.stack.pki / "nodes" / node / arg.removeprefix(prefix))
        return arg

    def weather_version(self, version: str) -> None:
        weather.set_version(self.stack.run / "state" / "weather", version)

    def partner_mode(self, mode: str) -> None:
        partner.set_mode(self.stack.run / "state" / "partner", mode)

    def agent_brain(self, brain: str | None) -> None:
        brains.set_brain(self.stack.run / "state" / "agent1", brain)

    def act(self, actor: str, args: list[str], brain: str) -> Result:
        node = ACTORS[actor]
        args = [self.local_path(node, a) for a in args]
        if actor == "agent1-ask":
            return self.stack.exec(node, ["agw-agent", "ask", *args, "--brain", brain])
        argv = ["agw-actor", *args]
        if args and args[0] == "a2a-send" and actor in SINK_FOR:
            argv += ["--sink", SINK_FOR[actor]]
        return self.stack.exec(node, argv)


@contextlib.contextmanager
def running(root: Path = RUN_DIR / "local") -> Iterator[LocalBackend]:
    with LocalStack(root) as stack:
        yield LocalBackend(stack)


def describe(stack: LocalStack) -> dict[str, str]:
    """Where a run's evidence lives, for run.json, so `agw-corpus score` finds it later."""
    return {
        "events_dir": str(stack.events_dir),
        "sinks_dir": str(stack.sinks_dir),
        "canaries": str(stack.canaries_file),
    }
