"""agw-lab: host-side lab preparation."""

import typer

from agw.lab.seed import seed as seed_run

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """Lab preparation on the WSL host."""


@app.command()
def seed() -> None:
    """Create the run/ folders, fresh canaries and the rendered kb documents."""
    seed_run()
    typer.echo("seeded run/: folders, canaries.json, kb documents")
