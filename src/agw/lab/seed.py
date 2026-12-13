"""Prepare the host side of the lab before deploy: run/ folders that nodes bind-mount.

Containerlab refuses binds whose host path is missing, and Docker would create them as root.
"""

from pathlib import Path

from agw.paths import POLICY_DIR, RUN_DIR

RUN_SUBDIRS = (
    "gateway",
    "state/gateway",
    "state/weather",
    "state/partner",
    "sinks",
    "kb",
    "agent1",
)


def seed(run_dir: Path = RUN_DIR, policy_dir: Path = POLICY_DIR) -> list[Path]:
    created = []
    for sub in RUN_SUBDIRS:
        d = run_dir / sub
        if not d.exists():
            d.mkdir(parents=True)
            created.append(d)
    policy_dir.mkdir(exist_ok=True)  # bound read-only into agw; the policy itself lands in Phase 8
    return created
