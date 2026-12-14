"""Policy loading: schema, references, overlays, the bundle, and reload on change."""

import shutil
from pathlib import Path

import pytest
import yaml

from agw.gateway.policy import loader
from agw.gateway.policy.model import RULES, ActionSpec, PolicyError
from agw.paths import POLICY_DIR


@pytest.fixture
def pdir(tmp_path: Path) -> Path:
    d = tmp_path / "policy"
    shutil.copytree(POLICY_DIR, d)
    return d


def edit(pdir: Path, change) -> None:  # noqa: ANN001
    raw = yaml.safe_load((pdir / "policy.yaml").read_text())
    change(raw)
    (pdir / "policy.yaml").write_text(yaml.safe_dump(raw))


def test_lab_policy_loads() -> None:
    b = loader.load_bundle(POLICY_DIR)
    p = b.policy
    assert p.mode_default == "monitor" and p.identity_mode == "ip"
    assert [z.trust for z in p.zones.values()] == [90, 80, 10]
    assert p.agents["agent1"].tools["kb"] == {"search_docs", "read_doc", "fetch_url"}
    assert p.unregistered.tools["tickets"] == {"get_ticket", "list_tickets"}
    assert set(p.rules) == set(RULES) and all(r.enabled for r in p.rules.values())
    assert p.rules["AGW-MCP-006"].enforce == ActionSpec("block", "alert")
    assert p.on_parse_failure.pick(True) == "block" and p.on_parse_failure.pick(False) == "alert"
    assert p.passthrough == {"api.anthropic.com": frozenset({"agent1"})}
    assert p.lower("corp-agents", "internet") and not p.lower("corp-agents", "corp-tools")
    assert p.trust("nowhere") == 0
    assert p.correlation["boundary_stamping"] == "replace"
    assert b.overlay is None and set(b.pins.mcp) == {"tickets", "kb", "weather"}


def test_overlay_is_a_deep_merge() -> None:
    b = loader.load_bundle(POLICY_DIR, "no-stamp")
    assert b.policy.correlation["boundary_stamping"] == "off"
    assert b.policy.correlation["heuristic_window_seconds"] == 120  # untouched sibling
    assert b.overlay == "no-stamp"


def test_deep_merge_lists_replace() -> None:
    base = {"a": {"b": [1, 2], "c": 1}, "d": 1}
    assert loader.deep_merge(base, {"a": {"b": [3]}}) == {"a": {"b": [3], "c": 1}, "d": 1}
    assert loader.deep_merge(base, {"a": 5}) == {"a": 5, "d": 1}


@pytest.mark.parametrize("name", ["../etc", "UPPER", "", "a/b"])
def test_overlay_names_are_checked(name: str) -> None:
    with pytest.raises(PolicyError, match="overlay name"):
        loader.overlay_path(POLICY_DIR, name)


def test_missing_overlay_file(pdir: Path) -> None:
    with pytest.raises(PolicyError):
        loader.load(pdir, "nope")


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda r: r.pop("zones"), "zones"),
        (lambda r: r.update(mode_default="loud"), "mode_default"),
        (lambda r: r.update(bogus=1), "bogus"),
        (lambda r: r["rules"].update({"AGW-MCP-002": {"enforce": "explode"}}), "rules"),
    ],
)
def test_schema_errors(pdir: Path, change, match: str) -> None:  # noqa: ANN001
    edit(pdir, change)
    with pytest.raises(PolicyError, match=match):
        loader.load(pdir)


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda r: r["mcp_servers"]["kb"].update(zone="mars"), "unknown zone mars"),
        (lambda r: r["agents"]["agent1"]["tools"].update(nowhere=["x"]), "unknown server nowhere"),
        (lambda r: r["agents"]["agent1"].update(a2a_out=["ghost"]), "unknown peer ghost"),
        (lambda r: r["egress"].append({"from": "ghost", "to": ["kb"]}), "unknown identity"),
        (lambda r: r["egress"].append({"from": "agent1", "to": ["ghost"]}), "unknown service"),
        (lambda r: r["tls"]["passthrough"][0].update(sources=["ghost"]), "unknown agent ghost"),
        (lambda r: r["rules"].update({"AGW-XYZ-999": {"enabled": True}}), "unknown rule"),
        (lambda r: r["a2a_peers"]["fieldops"].update(inbound_to=["ghost"]), "unknown local"),
    ],
)
def test_dangling_references(pdir: Path, change, match: str) -> None:  # noqa: ANN001
    edit(pdir, change)
    with pytest.raises(PolicyError, match=match):
        loader.load(pdir)


def test_heuristics_file_must_stay_inside(pdir: Path) -> None:
    edit(pdir, lambda r: r["heuristics"].update(file="../outside.yaml"))
    with pytest.raises(PolicyError, match="inside"):
        loader.load_bundle(pdir)


def test_broken_pin_breaks_the_bundle(pdir: Path) -> None:
    (pdir / "pins" / "mcp" / "kb.json").write_text("{")
    with pytest.raises(PolicyError):
        loader.load_bundle(pdir)


def test_rule_defaults_when_omitted(pdir: Path) -> None:
    edit(pdir, lambda r: r.update(rules={}))
    p = loader.load(pdir)
    assert p.rules["AGW-DLP-001"].enforce == ActionSpec("block", "block")
    assert p.rules["AGW-SYS-001"].severity == "medium"


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_store_reloads_on_change_and_keeps_last_good(pdir: Path, tmp_path: Path) -> None:
    clock = Clock()
    overlay = tmp_path / "state" / "overlay"
    marker = tmp_path / "state" / "reload"
    store = loader.PolicyStore(pdir, overlay, marker, clock)
    first = store.current()
    assert store.current() is first and store.reloads == 1
    edit(pdir, lambda r: r.update(mode_default="enforce"))
    assert store.current() is first  # checked at most once per second
    clock.t += 1.5
    second = store.current()
    assert second is not first and second.policy.mode_default == "enforce"
    (pdir / "policy.yaml").write_text("version: [")
    clock.t += 1.5
    assert store.current() is second and store.error  # a broken edit never takes it down
    edit_ok = yaml.safe_load((POLICY_DIR / "policy.yaml").read_text())
    (pdir / "policy.yaml").write_text(yaml.safe_dump(edit_ok))
    clock.t += 1.5
    assert store.current().policy.mode_default == "monitor" and store.error is None
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text("no-stamp\n")
    clock.t += 1.5
    assert store.current().overlay == "no-stamp"
    before = store.current()
    marker.write_text("1")
    clock.t += 1.5
    assert store.current() is not before


def test_store_without_a_good_policy_raises(tmp_path: Path) -> None:
    store = loader.PolicyStore(tmp_path / "missing")
    with pytest.raises(PolicyError):
        store.current()
