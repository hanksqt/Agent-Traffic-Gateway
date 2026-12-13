"""Helpers for lab tests: docker exec into clab-agw-* and poll for state (never fixed sleeps)."""

import shutil
import subprocess
import time
from collections.abc import Callable

import pytest

from agw import addressing

LAB = addressing.load()
TIMEOUT = 60.0


def docker() -> str:
    exe = shutil.which("docker")
    if exe is None:
        pytest.fail("docker not found: lab tests need the running lab (make lab-up)")
    return exe


def dexec(container: str, *argv: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv built by the tests
        [docker(), "exec", container, *argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def wait_for[T](probe: Callable[[], T | None], what: str, timeout: float = TIMEOUT) -> T:
    """Poll probe until it returns something truthy, or fail with what."""
    deadline = time.monotonic() + timeout
    last: T | None = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(0.5)
    pytest.fail(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")


def container(node: str) -> str:
    return f"clab-{LAB.name}-{node}"
