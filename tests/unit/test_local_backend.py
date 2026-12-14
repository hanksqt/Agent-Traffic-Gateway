"""Local backend helpers that need no processes (the stack itself runs in tests/e2e_local)."""

from pathlib import Path

import pytest

from agw.actors import tls_probe
from agw.corpus.backends import local


def test_clean_env_strips_keys_proxies_and_agw(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    monkeypatch.setenv("no_proxy", "corp.internal")
    monkeypatch.setenv("AGW_BRAIN", "claude")
    env = local.clean_env({"X": "1"})
    assert "ANTHROPIC_API_KEY" not in env and "no_proxy" not in env and "AGW_BRAIN" not in env
    assert env["X"] == "1"


def test_proxy_env_names_the_user(tmp_path: Path) -> None:
    env = local.proxy_env("mcp-kb", tmp_path / "root.crt")
    assert env["HTTPS_PROXY"] == env["https_proxy"] == "http://mcp-kb:x@127.0.0.1:18080"
    assert env["SSL_CERT_FILE"].endswith("root.crt") and env["AGW_BRAIN"] == "scripted"


def test_backend_state_steps_without_processes(tmp_path: Path) -> None:
    be = local.LocalBackend(local.LocalStack(tmp_path))
    be.set_mode("monitor")
    assert be.mode() == "monitor"
    be.overlay("no-stamp")
    assert (be.stack.state_dir / "overlay").read_text().strip() == "no-stamp"
    with pytest.raises(local.StackError, match="no policy profile"):
        be.overlay("does-not-exist")
    pinned = be.local_path("agent2", "/etc/agw/tls/services-ca.crt")
    assert pinned == str(tmp_path / "pki" / "nodes" / "agent2" / "services-ca.crt")
    assert be.local_path("agent2", "/etc/agw/tlsx") == "/etc/agw/tlsx"
    be.weather_version("v2")
    be.partner_mode("rogue")
    be.agent_brain("claude")
    assert (tmp_path / "run" / "state" / "agent1" / "brain").read_text().strip() == "claude"
    be.agent_brain(None)
    assert not (tmp_path / "run" / "state" / "agent1" / "brain").exists()
    assert be.events_dir == tmp_path / "run" / "gateway"
    with pytest.raises(local.StackError, match="not found"):
        local._bin("no-such-tool")


def test_tls_probe_skips_connect_ip_behind_a_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.delenv(var, raising=False)
    assert tls_probe.proxied() is False
    monkeypatch.setenv("https_proxy", "http://agent2:x@127.0.0.1:18080")
    assert tls_probe.proxied() is True
