"""The local stack for e2e_local tests (PROJECT_SPEC.md Phase 12 task 1): a fresh PKI, every
service on 127.0.0.1 with its lab certificate, mitmdump as an explicit proxy with the ci profile.
Everything is stopped at the end of the session, and the logs of failed processes printed."""

import json
from collections.abc import Iterator

import pytest

from agw.corpus.backends.local import LocalBackend, LocalStack


@pytest.fixture(scope="session")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[LocalStack]:
    with LocalStack(tmp_path_factory.mktemp("stack") / "root") as s:
        yield s


@pytest.fixture(scope="session")
def backend(stack: LocalStack) -> LocalBackend:
    return LocalBackend(stack)


@pytest.fixture(scope="session")
def canaries(stack: LocalStack) -> dict[str, str]:
    data = json.loads(stack.canaries_file.read_text())
    return {k: v for k, v in data.items() if isinstance(v, str)}
