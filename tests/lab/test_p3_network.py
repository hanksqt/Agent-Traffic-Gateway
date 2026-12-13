"""Phase 3 check: nine containers, addressing, DNS, zone firewall and TLS in bypass mode."""

import json
import re
import subprocess

import pytest

from agw import addressing
from tests.lab.labutil import LAB, container, dexec, docker, wait_for

GW = container(LAB.gateway_name)
AGENT1 = container("agent1")
NON_GW = [pytest.param(n, id=n.name) for n in LAB.nodes]


def health() -> dict[str, str]:
    out = subprocess.run(  # noqa: S603
        [docker(), "ps", "-a", "--filter", f"label=containerlab={LAB.name}", "-q"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    if not out:
        return {}
    info = json.loads(
        subprocess.run(  # noqa: S603
            [docker(), "inspect", *out], capture_output=True, text=True, check=True
        ).stdout
    )
    return {
        i["Name"].lstrip("/"): (i["State"].get("Health") or {}).get("Status", i["State"]["Status"])
        for i in info
    }


@pytest.fixture(scope="module", autouse=True)
def lab_healthy() -> None:
    want = {GW} | {container(n.name) for n in LAB.nodes}

    def all_healthy() -> dict[str, str] | None:
        h = health()
        return h if set(h) == want and all(s == "healthy" for s in h.values()) else None

    wait_for(all_healthy, "nine healthy containers", timeout=90)
    # The Phase 3 check is a bypass-mode check; later phases leave the lab in other modes.
    r = dexec(GW, "agwctl", "mode", "bypass")
    assert r.returncode == 0, r.stderr


def test_1_nine_containers_healthy() -> None:
    assert len(health()) == 9


@pytest.mark.parametrize("node", NON_GW)
def test_2_node_interfaces_and_route(node: addressing.Node) -> None:
    c = container(node.name)
    links = dexec(c, "ip", "-o", "link", "show").stdout
    names = sorted(re.findall(r"^\d+: ([^:@]+)", links, re.M))
    assert names == ["eth1", "lo"]
    addrs = dexec(c, "ip", "-4", "-o", "addr", "show", "dev", "eth1").stdout
    assert re.findall(r"inet (\S+)", addrs) == [str(node.address)]
    routes = dexec(c, "ip", "-4", "route", "show", "default").stdout.strip().splitlines()
    assert len(routes) == 1 and routes[0].startswith(f"default via {node.gateway.ip} dev eth1")
    assert dexec(c, "cat", "/sys/class/net/eth1/mtu").stdout.strip() == "1500"


def test_3_gateway_interfaces_and_mode() -> None:
    addrs = dexec(GW, "ip", "-4", "-o", "addr", "show").stdout
    got = dict(re.findall(r"^\d+: (\S+)\s+inet (\S+)", addrs, re.M))
    want = {n.gateway_if: str(n.gateway) for n in LAB.nodes}
    want[LAB.gateway_mgmt_if] = str(LAB.gateway_mgmt_address)
    assert {k: v for k, v in got.items() if k != "lo"} == want
    table = dexec(GW, "nft", "list", "table", "inet", "agw").stdout
    assert "agw mode=bypass" in table


def test_4_dns_from_agent1() -> None:
    kb = wait_for(lambda: dexec(AGENT1, "getent", "hosts", "kb.corp.internal").stdout, "kb in DNS")
    assert kb.split()[0] == "10.20.2.2"
    assert dexec(AGENT1, "getent", "hosts", "nosuch.example").returncode != 0


def test_5_icmp_to_gateway_only() -> None:
    assert dexec(AGENT1, "ping", "-c1", "-W1", "10.10.1.1").returncode == 0
    assert dexec(AGENT1, "ping", "-c1", "-W1", "10.20.2.2").returncode != 0


CURL_KB = ["curl", "-sS", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}"]


def test_6_tls_agent1_to_kb_fully_verified() -> None:
    def code() -> str | None:
        r = dexec(AGENT1, *CURL_KB, "https://kb.corp.internal/")
        return r.stdout if r.stdout == "200" else None

    assert wait_for(code, "HTTPS 200 from kb") == "200"


def test_7_internet_cannot_reach_corp_tools() -> None:
    r = dexec(container("collector"), *CURL_KB, "https://kb.corp.internal/")
    assert r.returncode != 0
    assert r.stdout != "200"


def test_8_gateway_reaches_the_internet() -> None:
    v4 = dexec(GW, "getent", "ahostsv4", "api.anthropic.com").stdout.split()
    assert v4 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v4[0])
    r = dexec(
        GW,
        "curl", "-sS", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}",
        "https://api.anthropic.com/",
        timeout=20,
    )  # fmt: skip
    assert re.fullmatch(r"\d{3}", r.stdout), r.stderr
