"""Nothing local-only, generated or key-shaped may ever be tracked by git."""

import re
import subprocess

from agw.paths import REPO_ROOT

FORBIDDEN_FILES = {"CLAUDE.md", ".env"}
FORBIDDEN_DIRS = (".secrets/", ".claude/", "pki/out/", "run/")
FORBIDDEN_SUFFIXES = (".key", ".pem")
# Built from two halves so this file never matches its own pattern.
PEM_PRIVATE_KEY = re.compile(
    re.escape("-----" + "BEGIN").encode() + rb"(?: [A-Z0-9]+)* PRIVATE " + b"KEY-----"
)


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607 - git from PATH is the point
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    ).stdout
    return [p for p in out.decode().split("\0") if p]


def bad_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (
        path in FORBIDDEN_FILES
        or name.startswith(".env.")
        or path.startswith(FORBIDDEN_DIRS)
        or path.endswith(FORBIDDEN_SUFFIXES)
    )


def test_tracked_files_exist() -> None:
    assert "pyproject.toml" in tracked_files()


def test_no_forbidden_paths_tracked() -> None:
    assert [p for p in tracked_files() if bad_path(p)] == []


def test_no_private_keys_tracked() -> None:
    hits = []
    for path in tracked_files():
        file = REPO_ROOT / path
        if file.is_file() and PEM_PRIVATE_KEY.search(file.read_bytes()):
            hits.append(path)
    assert hits == []


def test_rules_catch_examples() -> None:
    for path in ("CLAUDE.md", ".secrets/x", "run/a.jsonl", "pki/out/root.crt", "a/b.key", "c.pem"):
        assert bad_path(path), path
    for path in ("src/agw/paths.py", "docs/CLAUDE.md.txt", "runbook.md"):
        assert not bad_path(path), path
    header = ("-----" + "BEGIN EC PRIVATE " + "KEY-----").encode()
    assert PEM_PRIVATE_KEY.search(header)


# Built at runtime so this file does not match itself.
INSECURE_TLS = ("verify=" + "False", "curl" + " -k", "--" + "insecure", "CERT_" + "NONE")


def test_no_insecure_tls_in_source() -> None:
    hits = []
    for path in tracked_files():
        if path.startswith(("src/", "docker/", "scripts/", "lab/")):
            text = (REPO_ROOT / path).read_text(encoding="utf-8", errors="replace")
            hits += [f"{path}: {bad}" for bad in INSECURE_TLS if bad in text]
    assert hits == []
