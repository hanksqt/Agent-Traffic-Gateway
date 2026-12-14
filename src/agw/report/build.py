"""agw-report build: the README numbers (PROJECT_SPEC.md Phase 11 task 5).

Writes the generated section of docs/results.md (between the markers) and run/report/index.html:
one self-contained file, inline CSS, no JavaScript, no external assets. Everything shown comes
from run/: the corpus matrix and false positives (latest scripted run, scored afresh), one
incident tree, the bench table, the model study and the versions used. Canary values never
appear: scores name canaries ("C1 at weather"), incidents carry rule ids and actions only.
"""

import html
import json
import platform
import shutil
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from agw.corpus import model, scorer, study
from agw.corpus.runner import ALL, run_canaries
from agw.gateway.correlate.incidents import latest
from agw.paths import CORPUS_DIR, REPO_ROOT, RUN_DIR
from agw.report import bench

BEGIN = "<!-- agw-report:begin -->"
END = "<!-- agw-report:end -->"
RESULTS_MD = REPO_ROOT / "docs" / "results.md"
REPORT_HTML = RUN_DIR / "report" / "index.html"
PACKAGES = ("mitmproxy", "mcp", "a2a-sdk", "anthropic", "httpx", "uvicorn", "cryptography")
NO_KEY = (
    "Not run: the model study needs an Anthropic API key in `.secrets/anthropic_api_key`. "
    "Then: `agw-corpus run --brain claude --mode monitor --only A03,A07,A10,A12,A15`, "
    "the same with `--mode enforce`, three times each, and `agw-report build`."
)

Table = tuple[list[str], list[list[str]]]


# --- gathering -------------------------------------------------------------------------------


def corpus_runs(corpus_out: Path) -> list[tuple[Path, dict[str, Any]]]:
    out = []
    for header in sorted(corpus_out.glob("*/run.json")):
        try:
            out.append((header.parent, json.loads(header.read_text())))
        except OSError, ValueError:
            continue
    return out


def pick_run(runs: Sequence[tuple[Path, dict[str, Any]]]) -> Path | None:
    """The newest scripted run of every mode if there is one, else the newest scripted run."""
    scripted = [(d, h) for d, h in runs if h.get("brain") == "scripted"]
    full = [d for d, h in scripted if set(h.get("modes") or [h.get("mode")]) >= set(ALL)]
    if full:
        return full[-1]
    return scripted[-1][0] if scripted else None


def matrix(scores: Sequence[scorer.Score], cases: Mapping[str, model.Case]) -> Table:
    by = {(s.id, s.mode): s for s in scores}
    modes = [m for m in ALL if any(s.mode == m for s in scores)]
    rows = []
    for cid in sorted({s.id for s in scores}):
        case = cases.get(cid)
        row = [cid, case.kind if case else "?", case.title if case else "?"]
        for m in modes:
            s = by.get((cid, m))
            if s is None:
                row.append("-")
                continue
            what = s.decision if m != "bypass" else (", ".join(s.leaks) or "no canary")
            row.append(f"{'PASS' if s.passed else 'FAIL'} ({what})")
        rows.append(row)
    return ["case", "kind", "title", *modes], rows


def summary(scores: Sequence[scorer.Score], cases: Mapping[str, model.Case]) -> list[str]:
    def count(mode: str, pick: Callable[[model.Case], bool]) -> tuple[int, int]:
        sel = [s for s in scores if s.mode == mode and s.id in cases and pick(cases[s.id])]
        return sum(s.passed for s in sel), len(sel)

    out = []
    if any(s.mode == "enforce" for s in scores):
        p, n = count("enforce", lambda c: c.attack)
        out.append(f"Enforce: {p} of {n} attacks stopped as expected.")
    for mode in ("enforce", "monitor"):
        benign = [s for s in scores if s.mode == mode and s.id in cases and not cases[s.id].attack]
        if benign:
            noisy = sum(1 for s in benign if s.alerts)
            out.append(f"False positives ({mode}): {noisy} of {len(benign)} benign cases alerted.")
    if any(s.mode == "monitor" for s in scores):
        p, n = count("monitor", lambda c: c.attack)
        out.append(f"Monitor: {p} of {n} attacks raised every expected rule, traffic unchanged.")
    if any(s.mode == "bypass" for s in scores):
        p, n = count("bypass", lambda c: c.attack and c.canary_at is not None)
        out.append(f"Bypass: {p} of {n} exfiltration cases put the canary at the expected sink.")
    return out


def incident(incidents_file: Path) -> dict[str, Any] | None:
    """The richest trace-correlated incident: the clearest picture of one attack."""
    try:
        recs = latest(incidents_file.read_text(encoding="utf-8").splitlines())
    except OSError:
        return None
    if not recs:
        return None

    def rank(r: Mapping[str, Any]) -> tuple[bool, int]:
        method = (r.get("correlation") or {}).get("method")
        return method == "trace", len(r.get("steps") or [])

    return max(recs, key=rank)


def incident_lines(rec: Mapping[str, Any]) -> list[tuple[int, str]]:
    """(depth, text) lines of the incident tree."""
    inc = rec.get("incident") or {}
    corr = rec.get("correlation") or {}
    lines = [(0, f"{inc.get('id')}: {rec.get('summary', '')}")]
    lines.append((1, f"correlation {corr.get('method')} ({corr.get('confidence')})"))
    lines.append((1, f"severity {rec.get('severity')}, outcome {rec.get('outcome')}"))
    for s in rec.get("steps") or []:
        rules = ", ".join(s.get("rules") or []) or "no rules"
        lines.append(
            (
                1,
                f"{s.get('ts')} {s.get('action')} {s.get('src')} -> {s.get('dst')}: "
                f"{s.get('decision')} ({rules})",
            )  # fmt: skip
        )
    return lines


def bench_table(found: tuple[Path, list[dict[str, str]]] | None) -> tuple[Table, str] | None:
    if found is None:
        return None
    path, rows = found
    head = ["mode", "conn", "n", "repeats", *bench.STATS]
    body = [[r.get(k, "") for k in head] for r in rows]
    host = rows[0] if rows else {}
    note = f"{path.name}: {host.get('cpu')}, {host.get('cpus')} CPUs, {host.get('ram_gb')} GB RAM"
    return (head, body), note


def study_table(rows: Sequence[study.Row]) -> Table:
    head = ["brain", "mode", "case", "runs", *study.OUTCOMES, "not reached", "errors"]
    head += ["input tok", "output tok"]
    body = [
        [
            r.brain,
            r.mode,
            r.case,
            str(r.runs),
            *(str(r.counts[o]) for o in study.OUTCOMES),
            str(r.unreached),
            str(r.errors),
            str(r.input_tokens),
            str(r.output_tokens),
        ]  # fmt: skip
        for r in rows
    ]
    return head, body


def _cmd(argv: list[str]) -> str:
    exe = shutil.which(argv[0])
    if exe is None:
        return "not installed"
    try:
        r = subprocess.run(  # noqa: S603 - fixed argv
            [exe, *argv[1:]], capture_output=True, text=True, timeout=20, check=False
        )
    except subprocess.TimeoutExpired:
        return "unknown"
    text = r.stdout.strip()
    for line in text.splitlines():  # containerlab prints a banner with a "version:" line
        if line.strip().startswith("version:"):
            return line.split(":", 1)[1].strip()
    return text.splitlines()[0] if text else "unknown"


def versions(run: Callable[[list[str]], str] = _cmd) -> list[list[str]]:
    from agw import __version__
    from agw.agent.brains.claude import MODEL

    rows = [["agw", __version__], ["python", platform.python_version()]]
    for p in PACKAGES:
        try:
            rows.append([p, version(p)])
        except PackageNotFoundError:
            rows.append([p, "not installed"])
    rows += [
        ["model", MODEL],
        ["kernel", platform.release()],
        ["docker", run(["docker", "version", "--format", "{{.Server.Version}}"])],
        ["containerlab", run(["containerlab", "version"])],
    ]
    return rows


def gather(
    corpus_dir: Path = CORPUS_DIR,
    run_dir: Path = RUN_DIR,
    vers: Callable[[], list[list[str]]] = versions,
) -> dict[str, Any]:
    cases = model.load(corpus_dir)
    corpus_out = run_dir / "corpus"
    try:
        canaries = {
            k: v
            for k, v in json.loads((run_dir / "canaries.json").read_text()).items()
            if isinstance(v, str)
        }
    except OSError, ValueError:
        canaries = {}
    events_dir, sinks_dir = run_dir / "gateway", run_dir / "sinks"
    runs = corpus_runs(corpus_out)
    chosen = pick_run(runs)
    scores = (
        scorer.score_run(chosen, cases, events_dir, sinks_dir, run_canaries(chosen, canaries))
        if chosen
        else []
    )
    model_runs = [d for d, h in runs if h.get("brain") not in (None, "scripted")]
    rows = study.study(
        model_runs, cases, events_dir, sinks_dir, canaries, run_dir / "agent1" / "usage.jsonl"
    )
    return {
        "run": chosen.name if chosen else None,
        "summary": summary(scores, cases),
        "matrix": matrix(scores, cases) if scores else None,
        "incident": incident(events_dir / "incidents.jsonl"),
        "bench": bench_table(bench.read_latest(run_dir / "bench")),
        "study": study_table(rows) if rows else None,
        "versions": vers(),
    }


# --- rendering -------------------------------------------------------------------------------


def _md_table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    def cell(v: str) -> str:
        return str(v).replace("|", "\\|")

    lines = ["| " + " | ".join(cell(h) for h in head) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join(cell(v) for v in r) + " |" for r in rows]
    return "\n".join(lines)


def markdown(data: Mapping[str, Any]) -> str:
    out = [BEGIN, "", "_Generated by `agw-report build`. Do not edit by hand._", ""]
    out += ["### Corpus", ""]
    if data["matrix"]:
        out += [f"Run `{data['run']}`.", ""]
        out += [f"- {line}" for line in data["summary"]] + [""]
        out += [_md_table(*data["matrix"]), ""]
    else:
        out += ["No scripted corpus run yet: `agw-corpus run --mode all`.", ""]
    out += ["### One incident", ""]
    if data["incident"]:
        out += ["```"]
        out += ["  " * d + ("└ " if d else "") + t for d, t in incident_lines(data["incident"])]
        out += ["```", ""]
    else:
        out += ["No incidents recorded yet.", ""]
    out += ["### Latency (milliseconds)", ""]
    if data["bench"]:
        (head, rows), note = data["bench"]
        out += [_md_table(head, rows), "", f"_{note}_", ""]
    else:
        out += ["No bench run yet: `agw-bench run`.", ""]
    out += ["### Real model study", ""]
    out += [_md_table(*data["study"]), ""] if data["study"] else [NO_KEY, ""]
    out += ["### Versions", "", _md_table(["component", "version"], data["versions"]), "", END]
    return "\n".join(out)


def splice(doc: str, section: str) -> str:
    """Replace what lies between the markers; append the section when they are missing."""
    if BEGIN in doc and END in doc and doc.index(BEGIN) < doc.index(END):
        head, rest = doc.split(BEGIN, 1)
        return head + section + rest.split(END, 1)[1]
    return doc.rstrip("\n") + "\n\n" + section + "\n"


CSS = """
body{font:15px/1.5 system-ui,sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;
color:#1d2330}
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem;border-bottom:1px solid #d8dce4}
table{border-collapse:collapse;font-size:13px;margin:.5rem 0}
th,td{border:1px solid #d8dce4;padding:.25rem .5rem;text-align:left;vertical-align:top}
th{background:#f2f4f8}.pass{color:#11683a}.fail{color:#b3261e;font-weight:600}
ul.tree{font:13px/1.6 ui-monospace,monospace;list-style:none;padding-left:0}
ul.tree ul{list-style:none;border-left:1px solid #b8bfcc;margin-left:.5rem;padding-left:1rem}
.note{color:#5b6475;font-size:13px}
"""


def _html_table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    def td(v: str) -> str:
        v = str(v)
        cls = (
            ' class="pass"'
            if v.startswith("PASS")
            else ' class="fail"'
            if v.startswith("FAIL")
            else ""
        )
        return f"<td{cls}>{html.escape(v)}</td>"

    th = "".join(f"<th>{html.escape(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(td(v) for v in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def page(data: Mapping[str, Any]) -> str:
    e = html.escape
    parts = ["<h2>Corpus</h2>"]
    if data["matrix"]:
        parts.append(f"<p class=note>Run {e(data['run'])}</p>")
        parts.append("<ul>" + "".join(f"<li>{e(s)}</li>" for s in data["summary"]) + "</ul>")
        parts.append(_html_table(*data["matrix"]))
    else:
        parts.append("<p>No scripted corpus run yet.</p>")
    parts.append("<h2>One incident</h2>")
    if data["incident"]:
        (_, root), *children = incident_lines(data["incident"])
        items = "".join(f"<li>{e(t)}</li>" for _, t in children)
        parts.append(f'<ul class="tree"><li>{e(root)}<ul>{items}</ul></li></ul>')
    else:
        parts.append("<p>No incidents recorded yet.</p>")
    parts.append("<h2>Latency (milliseconds)</h2>")
    if data["bench"]:
        (head, rows), note = data["bench"]
        parts += [_html_table(head, rows), f"<p class=note>{e(note)}</p>"]
    else:
        parts.append("<p>No bench run yet.</p>")
    parts.append("<h2>Real model study</h2>")
    parts.append(_html_table(*data["study"]) if data["study"] else f"<p>{e(NO_KEY)}</p>")
    parts.append("<h2>Versions</h2>" + _html_table(["component", "version"], data["versions"]))
    return (
        "<!DOCTYPE html>\n<html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>Agent-Traffic-Gateway results</title><style>{CSS}</style></head><body>"
        "<h1>Agent-Traffic-Gateway results</h1>" + "".join(parts) + "</body></html>\n"
    )


def build(
    data: Mapping[str, Any], results_md: Path = RESULTS_MD, report_html: Path = REPORT_HTML
) -> tuple[Path, Path]:
    try:
        doc = results_md.read_text(encoding="utf-8")
    except FileNotFoundError:
        doc = "# Results\n\nWhat the gateway catches, what it misses and what it costs.\n"
    results_md.parent.mkdir(parents=True, exist_ok=True)
    results_md.write_text(splice(doc, markdown(data)), encoding="utf-8")
    report_html.parent.mkdir(parents=True, exist_ok=True)
    report_html.write_text(page(data), encoding="utf-8")
    return results_md, report_html
