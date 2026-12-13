"""Lab DNS: the hosts file dnsmasq serves through addn-hosts (PROJECT_SPEC.md Section 3.6)."""

from agw.addressing import Lab


def render_hosts(lab: Lab) -> str:
    lines = [f"{n.address.ip} {n.dns}" for n in lab.nodes if n.dns]
    return "# Rendered by agwctl from lab/addressing.yaml. Do not edit.\n" + "\n".join(lines) + "\n"
