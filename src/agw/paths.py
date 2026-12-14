"""Host and container paths in one place, so a move is a one-line change.

Host paths are for the CLIs that run from the repo checkout with ``uv run``. Container paths are
where the lab topology bind-mounts that material inside the nodes.
"""

from pathlib import Path

# Host side: the repo checkout (src/agw/paths.py -> repo root).
REPO_ROOT = Path(__file__).resolve().parents[2]
SECRETS_DIR = REPO_ROOT / ".secrets"
API_KEY_FILE = SECRETS_DIR / "anthropic_api_key"
PKI_OUT = REPO_ROOT / "pki" / "out"
RUN_DIR = REPO_ROOT / "run"
LAB_DIR = REPO_ROOT / "lab"
POLICY_DIR = REPO_ROOT / "policy"
DATA_DIR = REPO_ROOT / "data"
CORPUS_DIR = REPO_ROOT / "corpus"

# Container side.
ETC_AGW = Path("/etc/agw")  # read-only config, certificates, policy
VAR_LIB_AGW = Path("/var/lib/agw")  # writable state, sinks, events
OPT_AGW = Path("/opt/agw")  # code-adjacent data (kb, tickets, addon entry)
RUN_AGW = Path("/run/agw")  # runtime flags such as the ready marker
CONTAINER_API_KEY_FILE = Path("/run/secrets/anthropic_api_key")
CONTAINER_ADDRESSING = ETC_AGW / "lab" / "addressing.yaml"
CONTAINER_HOSTS = ETC_AGW / "hosts"
CONTAINER_POLICY_DIR = ETC_AGW / "policy"
STATE_DIR = VAR_LIB_AGW / "state"
MODE_FILE = STATE_DIR / "mode"
READY_FILE = RUN_AGW / "ready"
