"""The rendered ruleset per mode matches its golden file (regenerate deliberately, then review)."""

from ipaddress import IPv4Address
from pathlib import Path

import pytest

from agw import addressing
from agw.gateway import nft

LAB = addressing.load()
GOLDEN = Path(__file__).parents[1] / "fixtures" / "nft"


@pytest.mark.parametrize("mode", nft.MODES)
def test_matches_golden(mode: str) -> None:
    assert nft.render(LAB, mode) == (GOLDEN / f"{mode}.nft").read_text()


@pytest.mark.parametrize("mode", nft.MODES)
def test_mode_comment_and_atomic_replace(mode: str) -> None:
    text = nft.render(LAB, mode)
    assert f'comment "agw mode={mode}"' in text
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert lines[:3] == ["table inet agw", "delete table inet agw", "table inet agw {"]
    assert "flush ruleset" not in text


def test_bypass_forwards_and_never_redirects() -> None:
    text = nft.render(LAB, "bypass")
    assert "redirect" not in text
    assert "dport 8080" not in text
    assert "iifname @agents_ifs tcp dport 443 accept" in text


@pytest.mark.parametrize("mode", ["monitor", "enforce"])
def test_inspecting_modes_redirect_and_do_not_forward_443(mode: str) -> None:
    text = nft.render(LAB, mode)
    assert text.count("redirect to :8080") == 3
    assert "tcp dport 8080 ct status dnat accept" in text
    forward = text.split("chain forward {")[1].split("}")[0]
    assert "dport 443" not in forward


def test_ollama_rule_only_when_enabled() -> None:
    assert "11434" not in nft.render(LAB, "enforce")
    cfg = nft.Ollama(IPv4Address("172.20.99.1"), 11434, (IPv4Address("10.10.1.2"),))
    text = nft.render(LAB, "enforce", ollama=cfg)
    assert "ip saddr { 10.10.1.2 } ip daddr 172.20.99.1 tcp dport 11434 accept" in text
    forward = text.split("chain forward {")[1]
    assert forward.index("11434") < forward.index('counter name "drop_forward" drop')


def test_unknown_mode_rejected() -> None:
    with pytest.raises(ValueError, match="unknown mode"):
        nft.render(LAB, "permissive")
