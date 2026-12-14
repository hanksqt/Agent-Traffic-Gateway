"""The base profile (the local stack's `ci`) under a case overlay, and the registry's explicit
mode lookups (PROJECT_SPEC.md Phase 12)."""

from agw import addressing
from agw.gateway import context
from agw.gateway.policy import loader
from agw.paths import POLICY_DIR


def test_base_profile_then_overlay() -> None:
    raw = loader.merged(POLICY_DIR, "no-stamp", base="ci")
    assert raw["identity"]["mode"] == "proxy_user"
    assert raw["address_map"]["kb.corp.internal:443"] == "127.0.0.1:18442"
    assert raw["correlation"]["boundary_stamping"] == "off"
    assert loader.merged(POLICY_DIR)["identity"]["mode"] == "ip"
    assert loader.load(POLICY_DIR, None, base="ci").identity_mode == "proxy_user"


def test_store_watches_and_applies_the_base(tmp_path) -> None:  # noqa: ANN001
    overlay = tmp_path / "overlay"
    overlay.write_text("no-stamp")
    store = loader.PolicyStore(POLICY_DIR, overlay, base="ci")
    b = store.current()
    assert b.policy.identity_mode == "proxy_user" and b.overlay == "no-stamp"
    assert any("ci.yaml" in str(x) for x in store._inputs("no-stamp"))


def test_registry_explicit_mode_lookups() -> None:
    reg = context.build(loader.load(POLICY_DIR, base="ci"), addressing.load())
    lab = addressing.load()
    ip = {n.name: str(n.address.ip) for n in lab.nodes}
    a1 = reg.source_user("agent1", "127.0.0.1")
    assert (a1.identity, a1.kind, a1.zone) == ("agent1", "agent", reg.zone(ip["agent1"]))
    a2 = reg.source_user("agent2", "127.0.0.1")
    assert (a2.identity, a2.kind, a2.zone) == ("agent2", "unregistered", reg.zone(ip["agent2"]))
    kb = reg.source_user("mcp-kb", "127.0.0.1")
    assert (kb.identity, kb.zone) == ("kb", reg.zone(ip["mcp-kb"]))
    nobody = reg.source_user("nobody", "127.0.0.1")
    assert nobody.kind == "unregistered" and nobody.zone == reg.zone("127.0.0.1")
    # a real source address wins over the name
    assert reg.source_user("agent1", ip["collector"]).zone == reg.zone(ip["collector"])
    assert reg.lab_ip("kb.corp.internal") == ip["mcp-kb"]
    assert reg.lab_ip("notes.mcp.example") == ip["shadow-mcp"]
    assert reg.lab_ip("api.anthropic.com") is None and reg.lab_ip(None) is None
