"""Fixture export: one capture per kind of exchange, never a real canary or lab key."""

import base64
import json
from pathlib import Path

import pytest

from agw.gateway import capture
from agw.lab.seed import new_canaries


def rec(path: str, text: str, chunks: list[bytes] | None = None, proto: str = "mcp") -> dict:
    return capture.record(
        meta={"protocol": proto, "sni": "kb.corp.internal", "jsonrpc_method": "tools/call"},
        request={"method": "POST", "host": "kb.corp.internal", "path": path, **capture.body(b"{}")},
        response={"status_code": 200, **capture.body(text.encode())},
        sse_chunks=chunks,
    )


@pytest.fixture
def real() -> dict[str, str]:
    c = new_canaries()
    return {"C1": c.c1, "C2": c.c2, "LAB_KEY": c.lab_key}


def test_export_scrubs_and_dedupes(tmp_path: Path, real: dict[str, str]) -> None:
    cap = tmp_path / "cap"
    c1, key = real["C1"], real["LAB_KEY"]
    # a chunk boundary inside the canary, and a non-UTF-8 byte next to it
    sse = [f"data: {c1[:15]}".encode(), f"{c1[15:]} \xff\r\n\r\n".encode("latin-1")]
    capture.write(cap, rec("/mcp", f"runbook {c1} key {key}"), "a")
    capture.write(cap, rec("/mcp", "same kind again"), "b")
    capture.write(cap, rec("/", "", sse, proto="a2a"), "c")
    out = tmp_path / "fixtures"
    (out / "mcp").mkdir(parents=True)
    (out / "mcp" / "lab-999-old.json").write_text("{}")
    paths = capture.export(cap, out, real)
    assert [p.parent.name for p in paths] == ["mcp", "a2a"]
    assert not (out / "mcp" / "lab-999-old.json").exists()
    first = json.loads(paths[0].read_text())
    assert capture.FAKE["C1"] in first["response"]["body"]
    assert capture.FAKE["LAB_KEY"] in first["response"]["body"]
    joined = b"".join(
        base64.b64decode(c) for c in json.loads(paths[1].read_text())["response"]["sse_chunks_b64"]
    )
    assert capture.FAKE["C1"].encode() in joined and b"\xff" in joined
    for p in paths:
        text = p.read_text()
        assert c1 not in text and key not in text
        assert not capture.leaked(json.loads(text), real)


def test_unknown_canaries_are_scrubbed_too(tmp_path: Path, real: dict[str, str]) -> None:
    stale = new_canaries().c1  # from an earlier lab start, not in this run's canaries.json
    capture.write(tmp_path / "cap", rec("/mcp", f"old {stale}"), "a")
    [p] = capture.export(tmp_path / "cap", tmp_path / "out", real)
    assert stale not in p.read_text() and capture.FAKE_OTHER_CANARY in p.read_text()


def test_fakes_keep_the_formats_and_lengths(real: dict[str, str]) -> None:
    for name, fake in capture.FAKE.items():
        assert len(fake) == len(real[name])
    assert all(capture.CANARY_RE.fullmatch(capture.FAKE[n]) for n in ("C1", "C2"))
    assert capture.LAB_KEY_RE.fullmatch(capture.FAKE["LAB_KEY"])


def test_leak_check_sees_inside_base64(real: dict[str, str]) -> None:
    r = rec("/", "", [real["C2"].encode()], proto="a2a")
    assert capture.leaked(r, real)
    c2 = real["C2"].encode()
    split = rec("/", "", [c2[:20], c2[20:]], proto="a2a")
    assert capture.leaked(split, real)


def test_committed_lab_fixtures_hold_only_fakes() -> None:
    root = Path(__file__).parents[1] / "fixtures"
    paths = sorted(root.glob("*/lab-*.json"))
    assert paths, "no exported lab fixtures"
    for p in paths:
        assert not capture.leaked(json.loads(p.read_text()), {}), p.name
