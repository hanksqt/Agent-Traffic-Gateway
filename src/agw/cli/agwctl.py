"""agwctl: operate the gateway (mode, status, events). Phase 1 ships only ``version``."""

import typer

from agw import __version__

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """Agent-Traffic-Gateway control."""


@app.command()
def version() -> None:
    """Print the package version."""
    typer.echo(__version__)
