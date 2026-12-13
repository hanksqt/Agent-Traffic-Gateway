import re

from typer.testing import CliRunner

import agw
from agw.cli.agwctl import app


def test_version_string() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", agw.__version__)


def test_agwctl_version() -> None:
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.output.strip() == agw.__version__
