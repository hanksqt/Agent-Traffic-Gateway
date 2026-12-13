"""Strict openssl verification of every leaf, plus proof that the name constraints bite."""

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from agw.addressing import Lab
from agw.pki import ca
from agw.pki.issue import Layout

OUTSIDE_NAME = "outside.test"
SUBTREE_VIOLATION = "permitted subtree violation"


@dataclass(frozen=True)
class Result:
    name: str
    ok: bool
    detail: str


def openssl_verify(root: Path, intermediate: Path, hostname: str, leaf: Path) -> tuple[bool, str]:
    """openssl verify reads only the first certificate in leaf, so a chain file works too."""
    exe = shutil.which("openssl")
    if exe is None:
        raise RuntimeError("openssl not found on PATH")
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [
            exe,
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-CAfile",
            str(root),
            "-untrusted",
            str(intermediate),
            "-verify_hostname",
            hostname,
            str(leaf),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip()


def verify_leaves(layout: Layout, lab: Lab) -> list[Result]:
    results = []
    for node in lab.tls_servers:
        dns = node.dns or ""
        ok, out = openssl_verify(
            layout.ca_cert("root"), layout.ca_cert("services"), dns, layout.server_chain(node.name)
        )
        results.append(Result(dns, ok, "OK" if ok else out))
    return results


def verify_constraints_bite(layout: Layout) -> Result:
    """A Forward Trust leaf for a non-lab name must be rejected by the name constraints."""
    forward = layout.issuer("forward-trust")
    leaf = ca.make_leaf(forward, OUTSIDE_NAME)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "outside.pem"
        path.write_bytes(ca.cert_pem(leaf.cert))
        ok, out = openssl_verify(
            layout.ca_cert("root"), layout.ca_cert("forward-trust"), OUTSIDE_NAME, path
        )
    bites = not ok and SUBTREE_VIOLATION in out
    detail = f"rejected: {SUBTREE_VIOLATION}" if bites else f"NOT rejected as expected: {out}"
    return Result(f"{OUTSIDE_NAME} (negative)", bites, detail)


def verify_all(layout: Layout, lab: Lab) -> list[Result]:
    return [*verify_leaves(layout, lab), verify_constraints_bite(layout)]
