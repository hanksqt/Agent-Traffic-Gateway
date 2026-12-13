"""Load lab/addressing.yaml, the single source of truth for nodes, links and addresses."""

from dataclasses import dataclass
from ipaddress import IPv4Interface, IPv4Network
from pathlib import Path
from typing import Any

import yaml

from agw.paths import LAB_DIR

DEFAULT_PATH = LAB_DIR / "addressing.yaml"
NODE_INTERFACE = "eth1"


@dataclass(frozen=True)
class Node:
    name: str
    zone: str
    role: str
    gateway_if: str
    gateway: IPv4Interface  # agw side of the /30
    address: IPv4Interface  # node side of the /30
    dns: str | None
    listens: tuple[str, ...]
    image: str
    container: str

    @property
    def tls_server(self) -> bool:
        return "443/tcp" in self.listens


@dataclass(frozen=True)
class Link:
    id: str
    gateway_if: str
    node: str
    subnet: IPv4Network


@dataclass(frozen=True)
class Lab:
    name: str
    mtu: int
    mgmt_network: str
    mgmt_subnet: IPv4Network
    mgmt_bridge: str
    gateway_name: str
    gateway_image: str
    gateway_container: str
    gateway_mgmt_if: str
    gateway_mgmt_address: IPv4Interface
    zones: dict[str, int]
    nodes: tuple[Node, ...]

    @property
    def links(self) -> tuple[Link, ...]:
        return tuple(
            Link(f"L{i}", n.gateway_if, n.name, n.address.network)
            for i, n in enumerate(self.nodes, start=1)
        )

    @property
    def tls_servers(self) -> tuple[Node, ...]:
        return tuple(n for n in self.nodes if n.tls_server)

    def node(self, name: str) -> Node:
        for n in self.nodes:
            if n.name == name:
                return n
        raise KeyError(name)


def _require(data: dict[str, Any], key: str, where: str) -> Any:
    if key not in data:
        raise ValueError(f"addressing: missing '{key}' in {where}")
    return data[key]


def parse(data: dict[str, Any]) -> Lab:
    lab_name = _require(data, "lab", "top level")
    mgmt = _require(data, "mgmt", "top level")
    gw = _require(data, "gateway", "top level")
    zones = {str(k): int(v) for k, v in _require(data, "zones", "top level").items()}
    image = _require(data, "node_image", "top level")
    nodes = []
    for raw in _require(data, "nodes", "top level"):
        where = f"node {raw.get('name', '?')}"
        zone = _require(raw, "zone", where)
        if zone not in zones:
            raise ValueError(f"addressing: {where} has unknown zone '{zone}'")
        name = _require(raw, "name", where)
        nodes.append(
            Node(
                name=name,
                zone=zone,
                role=_require(raw, "role", where),
                gateway_if=_require(raw, "gateway_if", where),
                gateway=IPv4Interface(_require(raw, "gateway", where)),
                address=IPv4Interface(_require(raw, "address", where)),
                dns=raw.get("dns"),
                listens=tuple(raw.get("listens") or ()),
                image=image,
                container=f"clab-{lab_name}-{name}",
            )
        )
    names = [n.name for n in nodes]
    if len(set(names)) != len(names):
        raise ValueError("addressing: duplicate node names")
    gw_name = _require(gw, "name", "gateway")
    return Lab(
        name=lab_name,
        mtu=int(_require(data, "mtu", "top level")),
        mgmt_network=_require(mgmt, "network", "mgmt"),
        mgmt_subnet=IPv4Network(_require(mgmt, "subnet", "mgmt")),
        mgmt_bridge=_require(mgmt, "bridge", "mgmt"),
        gateway_name=gw_name,
        gateway_image=_require(gw, "image", "gateway"),
        gateway_container=f"clab-{lab_name}-{gw_name}",
        gateway_mgmt_if=_require(gw, "mgmt_interface", "gateway"),
        gateway_mgmt_address=IPv4Interface(_require(gw, "mgmt_address", "gateway")),
        zones=zones,
        nodes=tuple(nodes),
    )


def load(path: Path = DEFAULT_PATH) -> Lab:
    with path.open(encoding="utf-8") as f:
        return parse(yaml.safe_load(f))
