"""The pki/out layout and the operations behind agw-pki: init, issue-all, bundle.

pki/out/
  ca/        root, services, forward-trust (.key and .crt). Never mounted anywhere.
  nodes/<n>/ server.key, server-chain.pem (leaf, Services CA), root.crt, services-ca.crt
  gateway/   mitmproxy-ca.pem (Forward Trust key, cert, Root), agent1-inbound.pem, root.crt
"""

from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from agw.addressing import Lab
from agw.pki import ca

INBOUND_NODE = "agent1"


@dataclass(frozen=True)
class Layout:
    out: Path

    @property
    def ca_dir(self) -> Path:
        return self.out / "ca"

    @property
    def gateway_dir(self) -> Path:
        return self.out / "gateway"

    def ca_key(self, stem: str) -> Path:
        return self.ca_dir / f"{stem}.key"

    def ca_cert(self, stem: str) -> Path:
        return self.ca_dir / f"{stem}.crt"

    def node_dir(self, node: str) -> Path:
        return self.out / "nodes" / node

    def server_key(self, node: str) -> Path:
        return self.node_dir(node) / "server.key"

    def server_chain(self, node: str) -> Path:
        return self.node_dir(node) / "server-chain.pem"

    def issuer(self, stem: str) -> ca.Issuer:
        return ca.load_issuer(self.ca_key(stem), self.ca_cert(stem))


class AlreadyInitialized(Exception):
    pass


def init(layout: Layout, force: bool = False) -> None:
    if layout.ca_cert("root").exists() and not force:
        raise AlreadyInitialized(f"{layout.ca_dir} exists; pass --force to replace the whole PKI")
    ca.ensure_dir(layout.out)
    root = ca.make_root()
    services = ca.make_sub_ca(root, ca.SERVICES_CN, ca.SERVICES_DAYS)
    forward = ca.make_sub_ca(root, ca.FORWARD_TRUST_CN, ca.FORWARD_TRUST_DAYS)
    for stem, issuer in (("root", root), ("services", services), ("forward-trust", forward)):
        ca.write_key(layout.ca_key(stem), issuer.key)
        ca.write_cert(layout.ca_cert(stem), issuer.cert)


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
    except ValueError, TypeError, InvalidSignature:
        return False
    return True


def issue_all(layout: Layout, lab: Lab, force: bool = False) -> list[str]:
    """Issue one Services CA leaf per TLS server. Keeps a leaf that is still signed by the current
    Services CA unless force is set, so a re-run does not churn keys under a running lab."""
    services = layout.issuer("services")
    issued = []
    for node in lab.tls_servers:
        if not node.dns:
            raise ValueError(f"{node.name} listens on 443 but has no DNS name")
        chain = layout.server_chain(node.name)
        if not force and chain.exists() and layout.server_key(node.name).exists():
            if _issued_by(x509.load_pem_x509_certificate(chain.read_bytes()), services.cert):
                continue
        leaf = ca.make_leaf(services, node.dns)
        ca.write_key(layout.server_key(node.name), leaf.key)
        ca.write_file(chain, ca.cert_pem(leaf.cert) + ca.cert_pem(services.cert), ca.CERT_MODE)
        issued.append(node.dns)
    return issued


def bundle(layout: Layout, lab: Lab) -> None:
    root_pem = layout.ca_cert("root").read_bytes()
    services_pem = layout.ca_cert("services").read_bytes()
    forward = layout.issuer("forward-trust")
    # mitmproxy reads the CA key and certificate from one file, then the rest as the chain.
    ca.write_file(
        layout.gateway_dir / "mitmproxy-ca.pem",
        ca.key_pem(forward.key) + ca.cert_pem(forward.cert) + root_pem,
        ca.KEY_MODE,
    )
    # Inbound inspection presents agent1's own identity to the partner.
    inbound = (
        layout.server_key(INBOUND_NODE).read_bytes()
        + layout.server_chain(INBOUND_NODE).read_bytes()
    )
    ca.write_file(layout.gateway_dir / "agent1-inbound.pem", inbound, ca.KEY_MODE)
    ca.write_file(layout.gateway_dir / "root.crt", root_pem, ca.CERT_MODE)
    for node in lab.nodes:
        ca.write_file(layout.node_dir(node.name) / "root.crt", root_pem, ca.CERT_MODE)
        ca.write_file(layout.node_dir(node.name) / "services-ca.crt", services_pem, ca.CERT_MODE)
