import datetime as dt
import re
import socket
import ssl
import stat
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agw import addressing
from agw.pki import ca, issue
from agw.pki.verify import SUBTREE_VIOLATION, openssl_verify, verify_all

LAB = addressing.load()
PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z ]+)-----\r?\n.+?-----END \1-----\r?\n", re.S)


@pytest.fixture(scope="module")
def layout(tmp_path_factory: pytest.TempPathFactory) -> issue.Layout:
    lay = issue.Layout(tmp_path_factory.mktemp("pki") / "out")
    issue.init(lay)
    issue.issue_all(lay, LAB)
    issue.bundle(lay, LAB)
    return lay


def cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def ext[T: x509.ExtensionType](c: x509.Certificate, kind: type[T]) -> x509.Extension[T]:
    return c.extensions.get_extension_for_class(kind)


def days(c: x509.Certificate) -> int:
    return (c.not_valid_after_utc - c.not_valid_before_utc - ca.BACKDATE).days


def ski(c: x509.Certificate) -> bytes:
    return ext(c, x509.SubjectKeyIdentifier).value.digest


def assert_ca(c: x509.Certificate, path_length: int | None) -> None:
    bc = ext(c, x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == path_length
    ku = ext(c, x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
    assert not ku.value.digital_signature
    ext(c, x509.SubjectKeyIdentifier)


# --- 1. Every extension and criticality from Section 3.7 ------------------------------------------


def test_root(layout: issue.Layout) -> None:
    root = cert(layout.ca_cert("root"))
    assert root.subject == root.issuer
    assert isinstance(root.public_key(), ec.EllipticCurvePublicKey)
    assert root.public_key().curve.name == "secp384r1"
    assert isinstance(root.signature_hash_algorithm, hashes.SHA384)
    assert_ca(root, path_length=None)
    assert days(root) == ca.ROOT_DAYS
    root.verify_directly_issued_by(root)


@pytest.mark.parametrize(
    ("stem", "valid_days"),
    [("services", ca.SERVICES_DAYS), ("forward-trust", ca.FORWARD_TRUST_DAYS)],
)
def test_subordinate_cas(layout: issue.Layout, stem: str, valid_days: int) -> None:
    root, sub = cert(layout.ca_cert("root")), cert(layout.ca_cert(stem))
    assert sub.public_key().curve.name == "secp256r1"
    assert isinstance(sub.signature_hash_algorithm, hashes.SHA384)  # signed by the P-384 root
    assert_ca(sub, path_length=0)
    assert ext(sub, x509.AuthorityKeyIdentifier).value.key_identifier == ski(root)
    nc = ext(sub, x509.NameConstraints)
    assert nc.critical and nc.value.excluded_subtrees is None
    permitted = {str(getattr(g, "value", g)) for g in nc.value.permitted_subtrees or []}
    assert permitted == {"corp.internal", "example", "10.0.0.0/8", "203.0.113.0/24", "127.0.0.0/8"}
    assert days(sub) == valid_days
    sub.verify_directly_issued_by(root)


@pytest.mark.parametrize("node", LAB.tls_servers, ids=lambda n: n.name)
def test_server_leaf(layout: issue.Layout, node: addressing.Node) -> None:
    services = cert(layout.ca_cert("services"))
    blocks = PEM_BLOCK.findall(layout.server_chain(node.name).read_bytes())
    assert blocks == [b"CERTIFICATE", b"CERTIFICATE"]
    leaf = cert(layout.server_chain(node.name))
    assert leaf.public_key().curve.name == "secp256r1"
    assert isinstance(leaf.signature_hash_algorithm, hashes.SHA256)
    bc = ext(leaf, x509.BasicConstraints)
    assert bc.critical and not bc.value.ca
    ku = ext(leaf, x509.KeyUsage)
    assert ku.critical and ku.value.digital_signature
    assert not (ku.value.key_cert_sign or ku.value.crl_sign or ku.value.key_encipherment)
    assert list(ext(leaf, x509.ExtendedKeyUsage).value) == [x509.ExtendedKeyUsageOID.SERVER_AUTH]
    sans = ext(leaf, x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sans == [node.dns]
    ext(leaf, x509.SubjectKeyIdentifier)
    assert ext(leaf, x509.AuthorityKeyIdentifier).value.key_identifier == ski(services)
    assert days(leaf) == ca.LEAF_DAYS
    leaf.verify_directly_issued_by(services)


def test_leaf_names_match_addressing(layout: issue.Layout) -> None:
    names = {n.dns for n in LAB.tls_servers}
    assert names == {
        "tickets.corp.internal", "kb.corp.internal", "agent1.corp.internal", "weather.mcp.example",
        "fieldops.partner.example", "collector.example", "notes.mcp.example",
    }  # fmt: skip


# --- 2. Strict Python TLS handshake ---------------------------------------------------------------


def handshake(chain: Path, key: Path, cafile: Path, hostname: str) -> None:
    """In-process TLS server on 127.0.0.1; the client uses Python's default (strict) context."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(chain, key)
    client_ctx = ssl.create_default_context(cafile=str(cafile))
    assert client_ctx.verify_flags & ssl.VERIFY_X509_STRICT
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)

        def serve() -> None:
            try:
                conn, _ = listener.accept()
                with server_ctx.wrap_socket(conn, server_side=True):
                    pass
            except ssl.SSLError, OSError:
                pass  # the client side reports the failure

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                with client_ctx.wrap_socket(raw, server_hostname=hostname) as tls:
                    assert tls.version() in ("TLSv1.2", "TLSv1.3")
        finally:
            t.join(5)


def test_python_strict_handshake_kb(layout: issue.Layout) -> None:
    handshake(
        layout.server_chain("mcp-kb"),
        layout.server_key("mcp-kb"),
        layout.ca_cert("root"),
        "kb.corp.internal",
    )


def test_python_handshake_wrong_name_fails(layout: issue.Layout) -> None:
    with pytest.raises(ssl.SSLCertVerificationError, match="Hostname mismatch"):
        handshake(
            layout.server_chain("mcp-kb"),
            layout.server_key("mcp-kb"),
            layout.ca_cert("root"),
            "tickets.corp.internal",
        )


# --- 3. Name constraints bite ---------------------------------------------------------------------


@pytest.fixture
def outside(layout: issue.Layout, tmp_path: Path) -> tuple[Path, Path]:
    forward = layout.issuer("forward-trust")
    leaf = ca.make_leaf(forward, "outside.test")
    chain, key = tmp_path / "outside-chain.pem", tmp_path / "outside.key"
    chain.write_bytes(ca.cert_pem(leaf.cert) + ca.cert_pem(forward.cert))
    key.write_bytes(ca.key_pem(leaf.key))
    return chain, key


def test_constraints_openssl(layout: issue.Layout, outside: tuple[Path, Path]) -> None:
    ok, out = openssl_verify(
        layout.ca_cert("root"), layout.ca_cert("forward-trust"), "outside.test", outside[0]
    )
    assert not ok
    assert SUBTREE_VIOLATION in out


def test_constraints_python(layout: issue.Layout, outside: tuple[Path, Path]) -> None:
    with pytest.raises(ssl.SSLCertVerificationError, match=SUBTREE_VIOLATION):
        handshake(outside[0], outside[1], layout.ca_cert("root"), "outside.test")


def test_forward_trust_leaf_for_lab_name_is_fine(layout: issue.Layout, tmp_path: Path) -> None:
    """What mitmproxy will do: mint a lab name under Forward Trust. That must verify."""
    forward = layout.issuer("forward-trust")
    leaf = ca.make_leaf(forward, "kb.corp.internal")
    path = tmp_path / "minted.pem"
    path.write_bytes(ca.cert_pem(leaf.cert))
    ok, out = openssl_verify(
        layout.ca_cert("root"), layout.ca_cert("forward-trust"), "kb.corp.internal", path
    )
    assert ok, out


def test_verify_all_passes(layout: issue.Layout) -> None:
    results = verify_all(layout, LAB)
    assert [r for r in results if not r.ok] == []
    assert len(results) == len(LAB.tls_servers) + 1


# --- 4. Bundle order and contents -----------------------------------------------------------------


def split(path: Path) -> list[tuple[bytes, bytes]]:
    return [(m.group(1), m.group(0)) for m in PEM_BLOCK.finditer(path.read_bytes())]


def same_key(pem: bytes, key: ec.EllipticCurvePrivateKey) -> bool:
    other = serialization.load_pem_private_key(pem, password=None)
    return other.public_key() == key.public_key()


def test_mitmproxy_bundle_order(layout: issue.Layout) -> None:
    blocks = split(layout.gateway_dir / "mitmproxy-ca.pem")
    assert [label for label, _ in blocks] == [b"PRIVATE " + b"KEY", b"CERTIFICATE", b"CERTIFICATE"]
    forward = layout.issuer("forward-trust")
    assert same_key(blocks[0][1], forward.key)
    assert x509.load_pem_x509_certificate(blocks[1][1]) == forward.cert
    assert x509.load_pem_x509_certificate(blocks[2][1]) == cert(layout.ca_cert("root"))


def test_inbound_bundle(layout: issue.Layout) -> None:
    blocks = split(layout.gateway_dir / "agent1-inbound.pem")
    assert [label for label, _ in blocks] == [b"PRIVATE " + b"KEY", b"CERTIFICATE", b"CERTIFICATE"]
    agent1 = ca.load_issuer(layout.server_key("agent1"), layout.server_chain("agent1"))
    assert same_key(blocks[0][1], agent1.key)
    assert x509.load_pem_x509_certificate(blocks[1][1]) == agent1.cert
    assert x509.load_pem_x509_certificate(blocks[2][1]) == cert(layout.ca_cert("services"))


def test_every_node_dir_has_public_certs(layout: issue.Layout) -> None:
    for node in LAB.nodes:
        d = layout.node_dir(node.name)
        assert (d / "root.crt").read_bytes() == layout.ca_cert("root").read_bytes()
        assert (d / "services-ca.crt").read_bytes() == layout.ca_cert("services").read_bytes()
        assert (d / "server.key").exists() == node.tls_server


def test_ca_keys_stay_out_of_mounted_dirs(layout: issue.Layout) -> None:
    ca_pems = {layout.ca_key(s).read_bytes() for s in ("root", "services")}
    for f in [*layout.gateway_dir.iterdir(), *(layout.out / "nodes").rglob("*")]:
        if f.is_file():
            body = f.read_bytes()
            assert not any(k in body for k in ca_pems), f


# --- Permissions, idempotence, refusal ------------------------------------------------------------


def test_permissions(layout: issue.Layout) -> None:
    for p in [layout.out, *layout.out.rglob("*")]:
        mode = stat.S_IMODE(p.stat().st_mode)
        if p.is_dir():
            assert mode == 0o700, p
        elif p.suffix == ".key" or p.name in ("mitmproxy-ca.pem", "agent1-inbound.pem"):
            assert mode == 0o600, p
        else:
            assert mode == 0o644, p


def test_init_refuses_overwrite(layout: issue.Layout) -> None:
    with pytest.raises(issue.AlreadyInitialized):
        issue.init(layout)


def test_issue_all_is_idempotent_until_ca_changes(tmp_path: Path) -> None:
    lay = issue.Layout(tmp_path / "out")
    issue.init(lay)
    assert len(issue.issue_all(lay, LAB)) == len(LAB.tls_servers)
    assert issue.issue_all(lay, LAB) == []
    assert len(issue.issue_all(lay, LAB, force=True)) == len(LAB.tls_servers)
    issue.init(lay, force=True)  # new Services CA: old leaves no longer chain
    assert len(issue.issue_all(lay, LAB)) == len(LAB.tls_servers)


def test_validity_starts_slightly_in_the_past(layout: issue.Layout) -> None:
    leaf = cert(layout.server_chain("mcp-kb"))
    assert leaf.not_valid_before_utc < dt.datetime.now(dt.UTC)
