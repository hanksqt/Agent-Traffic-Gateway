from agw.gateway.parsers.textwalk import Limits, Text, escape, walk


def test_pointers_keys_and_order() -> None:
    w = walk({"a": ["x", {"b/c": "y~"}], "n": 1, "t": True, "z": None})
    assert list(w) == [
        Text("/a", "a", True),
        Text("/n", "n", True),
        Text("/t", "t", True),
        Text("/z", "z", True),
        Text("/a/0", "x"),
        Text("/a/1/b~1c", "b/c", True),
        Text("/a/1/b~1c", "y~"),
    ]
    assert not w.truncated and w.reason is None and w.texts[0] == "a"
    assert escape("~/") == "~0~1" and escape(3) == "3"
    assert (
        walk("s", base="/params").texts == ["s"] and walk("s", base="/p").items[0].pointer == "/p"
    )


def test_node_limit() -> None:
    w = walk(["a"] * 50, Limits(max_nodes=10))
    assert w.truncated and w.reason == "more than 10 nodes" and len(w.items) == 9


def test_byte_limit_on_values_and_keys() -> None:
    w = walk(["aaaa", "bbbb", "cccc"], Limits(max_bytes=9))
    assert w.truncated and w.texts == ["aaaa", "bbbb"]
    k = walk({"k" * 10: "v"}, Limits(max_bytes=5))
    assert k.truncated and k.items == [] and "bytes" in (k.reason or "")
    assert walk("é", Limits(max_bytes=1)).truncated  # bytes, not characters


def test_depth_limit_skips_only_the_deep_branch() -> None:
    w = walk({"deep": [[["hidden"]]], "shallow": "seen"}, Limits(max_depth=2))
    assert w.truncated and w.reason == "deeper than 2"
    assert "seen" in w.texts and "hidden" not in w.texts


def test_default_limits_hold_lab_sized_values() -> None:
    w = walk({"content": [{"type": "text", "text": "x" * 100_000}] * 10})
    assert not w.truncated and w.bytes > 1_000_000
