"""agw-report: build docs/results.md and run/report/index.html from what run/ holds."""

from pathlib import Path
from typing import Annotated

import typer

from agw.corpus.model import CaseError
from agw.paths import CORPUS_DIR, RUN_DIR
from agw.report.build import REPORT_HTML, RESULTS_MD, build, gather

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """Reports from corpus runs, incidents, the bench and the model study."""


@app.command("build")
def build_cmd(
    results_md: Annotated[Path, typer.Option("--results-md")] = RESULTS_MD,
    report_html: Annotated[Path, typer.Option("--html")] = REPORT_HTML,
    run_dir: Annotated[Path, typer.Option("--run-dir")] = RUN_DIR,
    corpus: Annotated[Path, typer.Option("--corpus")] = CORPUS_DIR,
) -> None:
    """Write the generated section of docs/results.md and the HTML report."""
    try:
        data = gather(corpus, run_dir)
    except CaseError as e:
        typer.echo(f"corpus invalid: {e}", err=True)
        raise typer.Exit(1) from e
    md, page = build(data, results_md, report_html)
    for line in data["summary"]:
        typer.echo(line)
    typer.echo(f"wrote {md} and {page}")
