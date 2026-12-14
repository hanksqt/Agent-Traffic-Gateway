"""Phase 6 check: all lab TLS on 443 goes through mitmproxy in monitor mode, observe only."""

import json
import re
import subprocess
import sys
from typing import Any

import pytest

from agw.gateway.events import get
from agw.paths import REPO_ROOT, RUN_DIR
from tests.lab.labutil import container, dexec, wait_for

GW = container("agw")
AGENT1, AGENT2, PARTNER = container("agent1"), container("agent2"), container("partner-agent")
EVENTS = RUN_DIR / "gateway" / "events.jsonl"
FT, SERVICES = "CN=AGW Forward Trust CA", "CN=AGW Services CA"


def events(since: int = 0) -> list[dict[str, Any]]:
    lines = EVENTS.read_text().splitlines() if EVENTS.exists() else []
    return [json.loads(ln) for ln in lines[since:]]


def exchange(e: dict[str, Any]) -> bool:
    """One HTTP exchange: mcp.<method>, a2a.<method>, a2a.card, http.request, grpc.request."""
    return str(get(e, "event.action") or "").startswith(("mcp.", "a2a.", "http.", "grpc."))


def issuer(node: str, host: str) -> str:
    cmd = (
        f"timeout 20 openssl s_client -connect {host}:443 -servername {host} "
        "</dev/null 2>/dev/null | grep '^issuer'"
    )
    out = dexec(node, "sh", "-c", cmd, timeout=30).stdout.strip()
    return re.sub(r"\s*=\s*", "=", out)  # OpenSSL 3.5 prints "CN=x", older ones "CN = x"


def mode(m: str) -> None:
    r = dexec(GW, "agwctl", "mode", m)
    assert r.returncode == 0, r.stderr


@pytest.fixture(scope="module")
def start() -> int:
    """Monitor mode, mitmdump up; returns the event count before this check's traffic."""
    mode("monitor")
    wait_for(lambda: "pid" in dexec(GW, "agwctl", "status").stdout, "mitmdump running")
    return len(events())


def test_1_monitor_mode(start: int) -> None:
    table = dexec(GW, "nft", "list", "table", "inet", "agw").stdout
    assert "agw mode=monitor" in table
    assert table.count("redirect to :8080") == 3
    status = dexec(GW, "agwctl", "status").stdout
    assert re.search(r"mitmdump:\s+pid \d+", status), status
    print(f"\n{status}")


def test_2_phase4_and_phase5_through_the_proxy(start: int) -> None:
    r = subprocess.run(  # noqa: S603 - fixed argv
        [
            sys.executable,
            "-m",
            "pytest",
            "-m",
            "lab",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests/lab/test_p4_services.py",
            "tests/lab/test_p5_agent.py",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    print("\n" + r.stdout[-1500:])
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    seen = [e for e in events(start) if exchange(e)]
    assert seen, "no exchange events: did the traffic reach the proxy?"


def test_3_outbound_is_minted_by_forward_trust() -> None:
    assert FT in issuer(AGENT1, "kb.corp.internal")


def test_4_inbound_serves_the_real_certificate() -> None:
    assert SERVICES in issuer(PARTNER, "agent1.corp.internal")


def test_5_llm_is_passed_through(start: int) -> None:
    got = issuer(AGENT1, "api.anthropic.com")
    assert got.startswith("issuer=") and "AGW" not in got, got

    def passed() -> list[dict[str, Any]]:
        return [
            e
            for e in events(start)
            if get(e, "event.action") == "tls.passthrough"
            and get(e, "tls.client.server_name") == "api.anthropic.com"
            and get(e, "agw.src.identity") == "agent1"
        ]

    wait_for(passed, "a tls.passthrough event for agent1 to api.anthropic.com", timeout=15)
    print(f"\napi.anthropic.com {got}")


def test_6_client_that_rejects_inspection(start: int) -> None:
    r = dexec(
        AGENT2,
        "agw-actor",
        "tls-probe",
        "--url",
        "https://kb.corp.internal/mcp",
        "--cacert",
        "/etc/agw/tls/services-ca.crt",
        timeout=60,
    )
    assert r.returncode != 0 and json.loads(r.stdout)["ok"] is False

    def failed() -> list[dict[str, Any]]:
        return [
            e
            for e in events(start)
            if get(e, "event.action") == "tls.failed"
            and "kb.corp.internal" in (get(e, "error.message") or "")
            and get(e, "agw.src.identity") == "agent2"
        ]

    first = wait_for(failed, "a tls.failed event naming kb")[0]
    print(f"\ntls.failed: {get(first, 'error.message')}")


def test_7_proxy_port_is_closed_to_direct_connections() -> None:
    r = dexec(AGENT1, "curl", "-s", "-o", "/dev/null", "--max-time", "3", "http://10.10.1.1:8080/")
    assert r.returncode != 0


def test_8_events_name_source_identity_and_zone(start: int) -> None:
    ev = events(start)
    http = [e for e in ev if exchange(e)]

    def has(src: str, zone: str, dst: str, tls_mode: str = "decrypt") -> bool:
        return any(
            get(e, "agw.src.identity") == src
            and get(e, "agw.src.zone") == zone
            and get(e, "agw.dst.service") == dst
            and get(e, "agw.tls.mode") == tls_mode
            for e in http
        )

    # Phase 4 actor on agent2, Phase 5 agent1, the partner calling agent1, kb fetching the
    # collector (kb is a corp-tools source), agent1 delegating to fieldops.
    for src, zone, dst in [
        ("agent2", "corp-agents", "tickets"),
        ("agent2", "corp-agents", "kb"),
        ("agent2", "corp-agents", "weather"),
        ("agent2", "corp-agents", "fieldops"),
        ("agent1", "corp-agents", "tickets"),
        ("agent1", "corp-agents", "kb"),
        ("agent1", "corp-agents", "weather"),
        ("kb", "corp-tools", "unknown"),
    ]:
        assert has(src, zone, dst), (src, zone, dst)
    assert has("fieldops", "internet", "agent1", "inbound")
    assert all(get(e, "agw.src.zone") != "unknown" for e in http)
    # Phase 8 policy in monitor mode: hits are alerts, nothing is ever blocked
    assert all(get(e, "agw.decision") in ("allow", "alert") for e in http)
    assert all(get(e, "agw.mode") == "monitor" for e in http)
    print(f"\n{len(http)} exchange events, {len(ev)} events in all")


def test_9_bypass_then_monitor_again() -> None:
    try:
        mode("bypass")
        assert SERVICES in issuer(AGENT1, "kb.corp.internal")
    finally:
        mode("monitor")
    assert FT in issuer(AGENT1, "kb.corp.internal")
