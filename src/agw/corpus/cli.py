"""agw-corpus: validate, run and score the attack and benign corpus (runs on the host)."""

import json
from pathlib import Path
from typing import Annotated

import typer

from agw.corpus import model, scorer
from agw.corpus.runner import ALL, LATEST, run
from agw.gateway.nft import MODES
from agw.paths import CORPUS_DIR, RUN_DIR

app = typer.Typer(no_args_is_help=True, add_completion=False)
OUT_DIR = RUN_DIR / "corpus"
CANARIES = RUN_DIR / "canaries.json"
BRAINS = ("scripted", "claude", "ollama")

CorpusOpt = Annotated[Path, typer.Option("--corpus", help="Corpus directory.")]


def _cases(corpus: Path) -> dict[str, model.Case]:
    try:
        return model.load(corpus)
    except model.CaseError as e:
        typer.echo(f"corpus invalid: {e}", err=True)
        raise typer.Exit(1) from e


def _canaries(path: Path) -> dict[str, str]:
    if not path.exists():
        typer.echo(f"{path} missing: run make lab-up (agw-lab seed writes it)", err=True)
        raise typer.Exit(1)
    data = json.loads(path.read_text())
    return {k: str(v) for k, v in data.items() if isinstance(v, str)}


@app.command()
def validate(corpus: CorpusOpt = CORPUS_DIR) -> None:
    """Check every case file against corpus/schema.json."""
    cases = _cases(corpus)
    attacks = sum(1 for c in cases.values() if c.attack)
    typer.echo(f"corpus ok: {attacks} attacks, {len(cases) - attacks} benign")


@app.command("list")
def list_cases(corpus: CorpusOpt = CORPUS_DIR) -> None:
    for c in _cases(corpus).values():
        rules = ", ".join(c.enforce.rules) or "zero alerts"
        typer.echo(f"{c.id}  {c.kind:<6}  {c.title:<40}  {rules}; {c.enforce.decision}")


@app.command("run")
def run_cmd(
    backend: Annotated[str, typer.Option("--backend")] = "lab",
    mode: Annotated[
        str, typer.Option("--mode", help="bypass, monitor, enforce or all")
    ] = "enforce",
    brain: Annotated[str, typer.Option("--brain")] = "scripted",
    only: Annotated[str | None, typer.Option("--only", help="Comma-separated case ids")] = None,
    corpus: CorpusOpt = CORPUS_DIR,
    out: Annotated[Path, typer.Option("--out")] = OUT_DIR,
    canaries: Annotated[Path, typer.Option("--canaries")] = CANARIES,
) -> None:
    """Run cases against the lab, recording each case's time window."""
    if mode not in (*MODES, "all"):
        raise typer.BadParameter(f"--mode must be one of {', '.join(MODES)} or all")
    if brain not in BRAINS:
        raise typer.BadParameter(f"--brain must be one of {', '.join(BRAINS)}")
    if backend != "lab":
        raise typer.BadParameter("only the lab backend exists so far (local arrives in Phase 12)")
    from agw.corpus.backends.lab import BackendError, LabBackend

    cases = _cases(corpus)
    ids = [i.strip() for i in only.split(",") if i.strip()] if only else list(cases)
    unknown = [i for i in ids if i not in cases]
    if unknown:
        raise typer.BadParameter(f"unknown case ids: {', '.join(unknown)}")
    selected = [cases[i] for i in ids if backend in cases[i].backends]
    try:
        be = LabBackend()
    except BackendError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from e
    run_dir = run(selected, be, mode, brain, _canaries(canaries), out)
    modes = len(ALL) if mode == "all" else 1
    typer.echo(f"{len(selected)} cases x {modes} modes run, results in {run_dir}")


@app.command()
def score(
    run_dir: Annotated[Path | None, typer.Option("--run", help="Default: the latest run")] = None,
    require_all: Annotated[bool, typer.Option("--require-all")] = False,
    corpus: CorpusOpt = CORPUS_DIR,
    out: Annotated[Path, typer.Option("--out")] = OUT_DIR,
    events_dir: Annotated[Path, typer.Option("--events-dir")] = RUN_DIR / "gateway",
    sinks_dir: Annotated[Path, typer.Option("--sinks-dir")] = RUN_DIR / "sinks",
    canaries: Annotated[Path, typer.Option("--canaries")] = CANARIES,
) -> None:
    """Score a run; with --require-all, exit 1 unless every case passes."""
    if run_dir is None:
        latest = out / LATEST
        if not latest.exists():
            typer.echo("no runs yet: agw-corpus run first", err=True)
            raise typer.Exit(1)
        run_dir = out / latest.read_text().strip()
    scores = scorer.score_run(run_dir, _cases(corpus), events_dir, sinks_dir, _canaries(canaries))
    (run_dir / "scores.json").write_text(json.dumps(scorer.dump(scores), indent=2) + "\n")
    typer.echo(f"run {run_dir.name}")
    typer.echo(scorer.table(scores))
    passed = sum(s.passed for s in scores)
    typer.echo(f"{passed}/{len(scores)} PASS")
    if require_all and (not scores or passed != len(scores)):
        raise typer.Exit(1)
