"""Shared fixtures. Tests are marked by folder, so a test can never miss its layer marker."""

import os
from pathlib import Path

# a2a-sdk's legacy tracing is deprecated and on by default when OpenTelemetry is installed.
os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")

import pytest

_LAYER_BY_FOLDER = {"unit": "unit", "addon": "addon", "e2e_local": "e2e_local", "lab": "lab"}


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    tests_dir = Path(__file__).parent
    for item in items:
        rel = Path(item.path).relative_to(tests_dir)
        marker = _LAYER_BY_FOLDER.get(rel.parts[0]) if len(rel.parts) > 1 else None
        if marker:
            item.add_marker(marker)
