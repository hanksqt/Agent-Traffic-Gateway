"""addressing.yaml is the single source of truth: everything that repeats it must agree."""

from ipaddress import IPv4Network
from pathlib import Path

import pytest
import yaml

from agw import addressing
from agw.gateway import dns
from agw.paths import LAB_DIR, POLICY_DIR
from agw.pki.ca import PERMITTED_DNS, PERMITTED_IP

LAB = addressing.load()
TOPO = yaml.safe_load((LAB_DIR / "agw.clab.yml").read_text())
NODES = TOPO["topology"]["nodes"]


def dnsmasq_conf() -> dict[str, list[str]]:
    conf: dict[str, list[str]] = {}
    for line in (LAB_DIR / "dnsmasq.conf").read_text().splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            conf.setdefault(key, []).append(value)
    return conf


# --- addressing.yaml itself -----------------------------------------------------------------------


def test_every_link_is_a_30_with_gateway_low_node_high() -> None:
    for n in LAB.nodes:
        net = n.address.network
        assert net.prefixlen == 30, n.name
        assert n.gateway.network == net, n.name
        low, high = list(net.hosts())
        assert n.gateway.ip == low, f"{n.name}: gateway must hold the lower usable address"
        assert n.address.ip == high, f"{n.name}: node must hold the upper usable address"


def test_subnets_and_interfaces_unique() -> None:
    nets = [n.address.network for n in LAB.nodes] + [LAB.mgmt_subnet]
    for i, a in enumerate(nets):
        for b in nets[i + 1 :]:
            assert not a.overlaps(b), (a, b)
    ifs = [n.gateway_if for n in LAB.nodes]
    assert ifs == [f"eth{i}" for i in range(1, len(LAB.nodes) + 1)]
    assert LAB.gateway_mgmt_if == "eth0"


def test_mgmt_addresses_inside_mgmt_subnet() -> None:
    assert LAB.gateway_mgmt_address.network == LAB.mgmt_subnet
    assert IPv4Network(f"{LAB.mgmt_bridge}/32").subnet_of(LAB.mgmt_subnet)


def test_zones_match_address_ranges() -> None:
    ranges = {
        "corp-agents": IPv4Network("10.10.0.0/16"),
        "corp-tools": IPv4Network("10.20.0.0/16"),
        "internet": IPv4Network("203.0.113.0/24"),
    }
    for n in LAB.nodes:
        assert n.address.network.subnet_of(ranges[n.zone]), n.name


# --- Containerlab topology ------------------------------------------------------------------------


def test_topology_name_and_mgmt() -> None:
    assert TOPO["name"] == LAB.name
    assert TOPO["mgmt"] == {"network": LAB.mgmt_network, "ipv4-subnet": str(LAB.mgmt_subnet)}
    gw = NODES[LAB.gateway_name]
    assert gw["mgmt-ipv4"] == str(LAB.gateway_mgmt_address.ip)
    assert gw["image"] == LAB.gateway_image


def test_topology_nodes_match() -> None:
    assert set(NODES) == {LAB.gateway_name} | {n.name for n in LAB.nodes}


@pytest.mark.parametrize("node", LAB.nodes, ids=lambda n: n.name)
def test_topology_env_and_binds(node: addressing.Node) -> None:
    t = NODES[node.name]
    # Role-specific settings beyond the three addressing variables: agent1 picks its brain.
    extra = {"AGW_BRAIN": "scripted"} if node.name == "agent1" else {}
    assert t["env"] == {
        "AGW_ROLE": node.name,
        "AGW_ADDR": str(node.address),
        "AGW_GW": str(node.gateway.ip),
        **extra,
    }
    assert f"../pki/out/nodes/{node.name}:/etc/agw/tls:ro" in t["binds"]
    group = TOPO["topology"]["groups"][t["group"]]
    assert group["network-mode"] == "none"
    assert group["image"] == node.image


def test_topology_links_match() -> None:
    links = TOPO["topology"]["links"]
    want = [[f"{LAB.gateway_name}:{lk.gateway_if}", f"{lk.node}:eth1"] for lk in LAB.links]
    assert [lk["endpoints"] for lk in links] == want
    assert all(lk["mtu"] == LAB.mtu == 1500 for lk in links)


def test_topology_safety_settings() -> None:
    d = TOPO["topology"]["defaults"]
    assert d["restart-policy"] == "no"  # a string: bare no would parse as False
    assert d["cap-add"] == ["NET_ADMIN"]
    assert d["sysctls"] == {
        "net.ipv6.conf.all.disable_ipv6": 1,
        "net.ipv6.conf.default.disable_ipv6": 1,
    }
    assert d["healthcheck"]["test"] == ["CMD-SHELL", "test -f /run/agw/ready"]
    gw = NODES[LAB.gateway_name]
    assert gw["sysctls"] == {
        "net.ipv4.ip_forward": 1,
        "net.ipv4.conf.all.send_redirects": 0,
        "net.ipv4.conf.default.send_redirects": 0,
    }
    assert not any(n.get("privileged") for n in NODES.values())


def test_topology_bind_sources_are_repo_paths() -> None:
    for name, t in NODES.items():
        for bind in t.get("binds", []):
            src = (LAB_DIR / bind.split(":")[0]).resolve()
            assert src.is_relative_to(LAB_DIR.parent), (name, bind)
            assert ".secrets" not in bind or name == "agent1", (name, bind)


# --- DNS ------------------------------------------------------------------------------------------


def test_hosts_rendering_matches() -> None:
    lines = [ln for ln in dns.render_hosts(LAB).splitlines() if not ln.startswith("#")]
    assert lines == [f"{n.address.ip} {n.dns}" for n in LAB.nodes if n.dns]


def test_dnsmasq_listens_on_every_gateway_address_only() -> None:
    conf = dnsmasq_conf()
    listen = conf["listen-address"][0].split(",")
    assert listen == [str(n.gateway.ip) for n in LAB.nodes]
    assert str(LAB.gateway_mgmt_address.ip) not in listen
    assert "bind-interfaces" in conf
    assert conf["addn-hosts"] == ["/etc/agw/hosts"]
    assert conf["local"] == ["/corp.internal/", "/example/"]


# --- PKI names ------------------------------------------------------------------------------------


def test_every_dns_name_is_inside_the_name_constraints() -> None:
    for n in LAB.nodes:
        assert n.dns, n.name
        assert any(n.dns == d or n.dns.endswith(f".{d}") for d in PERMITTED_DNS), n.dns
        assert any(n.address.ip in IPv4Network(c) for c in PERMITTED_IP), n.name


def test_tls_servers_have_names() -> None:
    assert len(LAB.tls_servers) == 7
    assert "agent2" not in {n.name for n in LAB.tls_servers}


# --- Policy (Phase 8 writes policy/policy.yaml) ---------------------------------------------------


def test_policy_matches_addressing() -> None:
    path: Path = POLICY_DIR / "policy.yaml"
    if not path.exists():
        pytest.skip("policy/policy.yaml arrives in Phase 8")
    policy = yaml.safe_load(path.read_text())
    for zone, trust in LAB.zones.items():
        assert policy["zones"][zone]["trust"] == trust
    by_host = {n.dns: n for n in LAB.nodes}
    for sid, svc in policy.get("mcp_servers", {}).items():
        node = by_host[svc["host"]]
        assert [str(node.address.ip)] == svc["ips"], sid
        assert node.zone == svc["zone"], sid
