"""Lab CA hierarchy (PROJECT_SPEC.md Section 3.7): key generation, certificate builders, file IO.

Root (P-384, SHA-384) signs two name-constrained subordinates (P-256): Services, which signs the
real server identities, and Forward Trust, which mitmproxy uses to mint inspection certificates.
"""

import datetime as dt
import os
from dataclasses import dataclass
from ipaddress import IPv4Network
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ORG = "AGW Lab"
ROOT_CN = "AGW Lab Root CA"
SERVICES_CN = "AGW Services CA"
FORWARD_TRUST_CN = "AGW Forward Trust CA"

ROOT_DAYS = 5 * 365
SERVICES_DAYS = 3 * 365
FORWARD_TRUST_DAYS = 2 * 365
LEAF_DAYS = 365
# Backdate so a container clock a little behind the host still accepts fresh certificates.
BACKDATE = dt.timedelta(minutes=5)

PERMITTED_DNS = ("corp.internal", "example")
PERMITTED_IP = ("10.0.0.0/8", "203.0.113.0/24", "127.0.0.0/8")

DIR_MODE = 0o700
KEY_MODE = 0o600
CERT_MODE = 0o644

CA_KEY_USAGE = x509.KeyUsage(
    digital_signature=False,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)


@dataclass(frozen=True)
class Issuer:
    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate


def name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def new_key(curve: ec.EllipticCurve) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(curve)


def sign_hash(issuer_key: ec.EllipticCurvePrivateKey) -> hashes.HashAlgorithm:
    # Match the hash to the signing curve: P-384 signs with SHA-384, P-256 with SHA-256.
    return hashes.SHA384() if issuer_key.curve.key_size >= 384 else hashes.SHA256()


def name_constraints() -> x509.NameConstraints:
    permitted: list[x509.GeneralName] = [x509.DNSName(d) for d in PERMITTED_DNS]
    permitted += [x509.IPAddress(IPv4Network(n)) for n in PERMITTED_IP]
    return x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None)


def _builder(
    subject: x509.Name,
    issuer_name: x509.Name,
    public_key: ec.EllipticCurvePublicKey,
    days: int,
    now: dt.datetime,
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - BACKDATE)
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def _aki(issuer: Issuer) -> x509.AuthorityKeyIdentifier:
    ski = issuer.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)


def make_root(now: dt.datetime | None = None) -> Issuer:
    now = now or dt.datetime.now(dt.UTC)
    key = new_key(ec.SECP384R1())
    subject = name(ROOT_CN)
    cert = (
        _builder(subject, subject, key.public_key(), ROOT_DAYS, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(CA_KEY_USAGE, critical=True)
        .sign(key, sign_hash(key))
    )
    return Issuer(key, cert)


def make_sub_ca(root: Issuer, cn: str, days: int, now: dt.datetime | None = None) -> Issuer:
    now = now or dt.datetime.now(dt.UTC)
    key = new_key(ec.SECP256R1())
    cert = (
        _builder(name(cn), root.cert.subject, key.public_key(), days, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(CA_KEY_USAGE, critical=True)
        .add_extension(_aki(root), critical=False)
        .add_extension(name_constraints(), critical=True)
        .sign(root.key, sign_hash(root.key))
    )
    return Issuer(key, cert)


def make_leaf(issuer: Issuer, dns: str, now: dt.datetime | None = None) -> Issuer:
    """A TLS server certificate for one DNS name."""
    now = now or dt.datetime.now(dt.UTC)
    key = new_key(ec.SECP256R1())
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    cert = (
        _builder(name(dns), issuer.cert.subject, key.public_key(), LEAF_DAYS, now)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
        .add_extension(_aki(issuer), critical=False)
        .sign(issuer.key, sign_hash(issuer.key))
    )
    return Issuer(key, cert)


# --- PEM and files -------------------------------------------------------------------------------


def key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def ensure_dir(path: Path) -> None:
    """Create path and missing parents as 0700. mkdir(parents=True) ignores mode for parents."""
    missing = []
    p = path
    while not p.exists():
        missing.append(p)
        p = p.parent
    for d in reversed(missing):
        d.mkdir(mode=DIR_MODE)
    path.chmod(DIR_MODE)


def write_file(path: Path, data: bytes, mode: int) -> None:
    """Write with the final mode from the first byte: a key is never briefly world-readable."""
    ensure_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)
    tmp.replace(path)


def write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    write_file(path, key_pem(key), KEY_MODE)


def write_cert(path: Path, cert: x509.Certificate) -> None:
    write_file(path, cert_pem(cert), CERT_MODE)


def load_issuer(key_path: Path, cert_path: Path) -> Issuer:
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError(f"{key_path}: not an EC private key")
    return Issuer(key, x509.load_pem_x509_certificate(cert_path.read_bytes()))
