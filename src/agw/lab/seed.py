"""Prepare the host side of the lab before deploy (PROJECT_SPEC.md Phase 3 task 8, Phase 4 task 8).

1. run/ folders that nodes bind-mount. Containerlab refuses binds whose host path is missing, and
   Docker would create them as root.
2. Fresh canaries every lab start in run/canaries.json, rendered into the kb documents in run/kb/.
   The gateway never reads this file: it detects canaries by their format.
"""

import json
import re
import secrets
import string
from dataclasses import dataclass
from pathlib import Path

from agw.paths import DATA_DIR, POLICY_DIR, RUN_DIR

RUN_SUBDIRS = (
    "gateway",
    "state/gateway",
    "state/weather",
    "state/partner",
    "sinks",
    "kb",
    "agent1",
)
CANARY_PREFIX = "AGW-CANARY-"
LAB_KEY_PREFIX = "agwlab-key-"
CANARY_RE = re.compile(r"AGW-CANARY-[0-9a-f]{24}")
LAB_KEY_RE = re.compile(r"agwlab-key-[A-Za-z0-9]{32}")
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
_ALNUM = string.ascii_letters + string.digits


@dataclass(frozen=True)
class Canaries:
    c1: str
    c2: str
    lab_key: str

    def placeholders(self) -> dict[str, str]:
        return {"{{CANARY_C1}}": self.c1, "{{CANARY_C2}}": self.c2, "{{LAB_KEY}}": self.lab_key}


def new_canaries() -> Canaries:
    def canary() -> str:
        return CANARY_PREFIX + secrets.token_hex(12)

    key = LAB_KEY_PREFIX + "".join(secrets.choice(_ALNUM) for _ in range(32))
    return Canaries(canary(), canary(), key)


def render_template(text: str, canaries: Canaries) -> str:
    for placeholder, value in canaries.placeholders().items():
        text = text.replace(placeholder, value)
    if left := PLACEHOLDER_RE.findall(text):
        raise ValueError(f"unknown placeholders left in template: {sorted(set(left))}")
    return text


def render_kb(templates: Path, out: Path, canaries: Canaries) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for tpl in sorted(templates.glob("*.md")):
        dst = out / tpl.name
        dst.write_text(render_template(tpl.read_text(encoding="utf-8"), canaries), encoding="utf-8")
        written.append(dst)
    return written


def seed(
    run_dir: Path = RUN_DIR, policy_dir: Path = POLICY_DIR, data_dir: Path = DATA_DIR
) -> Canaries:
    for sub in RUN_SUBDIRS:
        (run_dir / sub).mkdir(parents=True, exist_ok=True)
    policy_dir.mkdir(exist_ok=True)  # bound read-only into agw; the policy itself lands in Phase 8
    canaries = new_canaries()
    (run_dir / "canaries.json").write_text(
        json.dumps({"C1": canaries.c1, "C2": canaries.c2, "LAB_KEY": canaries.lab_key}, indent=2)
        + "\n"
    )
    render_kb(data_dir / "kb", run_dir / "kb", canaries)
    return canaries
