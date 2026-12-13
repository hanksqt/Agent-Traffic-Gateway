"""agw-pki: build and check the lab PKI (PROJECT_SPEC.md Section 3.7, Phase 2)."""

from pathlib import Path
from typing import Annotated

import typer
from cryptography import x509
from rich.console import Console
from rich.table import Table

from agw import addressing
from agw.paths import PKI_OUT
from agw.pki import issue
from agw.pki.verify import verify_all

app = typer.Typer(no_args_is_help=True, add_completion=False)
console = Console()

Out = Annotated[Path, typer.Option("--out", help="PKI output directory.")]
Addressing = Annotated[
    Path, typer.Option("--addressing", help="Lab addressing file.", exists=True, dir_okay=False)
]


def _require_init(layout: issue.Layout) -> None:
    if not layout.ca_cert("root").exists():
        console.print(f"[red]no PKI in {layout.out}[/]: run agw-pki init first")
        raise typer.Exit(1)


@app.command()
def init(out: Out = PKI_OUT, force: Annotated[bool, typer.Option("--force")] = False) -> None:
    """Create the Root CA and both subordinate CAs."""
    try:
        issue.init(issue.Layout(out), force=force)
    except issue.AlreadyInitialized as e:
        console.print(f"[yellow]{e}[/]")
        raise typer.Exit(1) from e
    console.print(f"CAs written to {out / 'ca'}")
    if force:
        console.print(
            "[yellow]Every old certificate is now invalid: re-run issue-all and bundle, "
            "and redeploy the lab.[/]"
        )


@app.command("issue-all")
def issue_all(
    out: Out = PKI_OUT,
    addressing_file: Addressing = addressing.DEFAULT_PATH,
    force: Annotated[
        bool, typer.Option("--force", help="Re-issue leaves that are still valid.")
    ] = False,
) -> None:
    """Issue one server leaf per TLS server in the addressing file."""
    layout = issue.Layout(out)
    _require_init(layout)
    issued = issue.issue_all(layout, addressing.load(addressing_file), force=force)
    console.print(f"issued {len(issued)} leaf certificate(s): {', '.join(issued) or 'none needed'}")


@app.command()
def bundle(out: Out = PKI_OUT, addressing_file: Addressing = addressing.DEFAULT_PATH) -> None:
    """Assemble the gateway bundles and per-node directories."""
    layout = issue.Layout(out)
    _require_init(layout)
    issue.bundle(layout, addressing.load(addressing_file))
    console.print(f"bundles written to {layout.gateway_dir} and {out / 'nodes'}")


@app.command()
def verify(out: Out = PKI_OUT, addressing_file: Addressing = addressing.DEFAULT_PATH) -> None:
    """openssl -x509_strict verification of every leaf, plus the name constraint negative test."""
    layout = issue.Layout(out)
    _require_init(layout)
    results = verify_all(layout, addressing.load(addressing_file))
    for r in results:
        console.print(f"{'[green]PASS[/]' if r.ok else '[red]FAIL[/]'}  {r.name}: {r.detail}")
    if not all(r.ok for r in results):
        raise typer.Exit(1)


def _sans(cert: x509.Certificate) -> str:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ""
    return ", ".join(str(v) for v in ext.get_values_for_type(x509.DNSName))


@app.command()
def show(out: Out = PKI_OUT) -> None:
    """Table of subject, issuer, SANs and expiry."""
    layout = issue.Layout(out)
    _require_init(layout)
    files = sorted(layout.ca_dir.glob("*.crt")) + sorted((out / "nodes").glob("*/server-chain.pem"))
    table = Table("file", "subject", "issuer", "SANs", "expires (UTC)")
    for f in files:
        cert = x509.load_pem_x509_certificate(f.read_bytes())  # first certificate only
        table.add_row(
            str(f.relative_to(out)),
            cert.subject.rfc4514_string(),
            cert.issuer.rfc4514_string(),
            _sans(cert),
            cert.not_valid_after_utc.strftime("%Y-%m-%d"),
        )
    console.print(table)
