import base64

import pytest

from agw.gateway.parsers.headers import HeaderDecodeError, Headers, decode_sentinel


def sentinel(text: str) -> str:
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


def test_lookup_is_case_insensitive_and_ordered() -> None:
    h = Headers.of([("Mcp-Method", "tools/call"), ("X-A", "1"), ("x-a", "2")])
    assert h.get("mcp-method") == h.get("MCP-METHOD") == "tools/call"
    assert h.get_all("X-a") == ["1", "2"]
    assert "MCP-method" in h and "missing" not in h and 3 not in h
    assert h.get("missing") is None and h.decoded("missing") is None
    assert Headers.of({"A": "b"}).get("a") == "b"


@pytest.mark.parametrize("text", ["café", "日本語のツール", "plain", ""])
def test_sentinel_round_trip(text: str) -> None:
    assert decode_sentinel(sentinel(text)) == text
    assert Headers.of({"Mcp-Name": sentinel(text)}).decoded("mcp-name") == text


def test_values_without_a_sentinel_are_untouched() -> None:
    assert decode_sentinel("Get_Ticket") == "Get_Ticket"
    assert decode_sentinel("=?base64?") == "=?base64?"  # not a full sentinel


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("=?base64?not base64!?=", "malformed base64 sentinel"),
        ("=?base64?YQ?=", "bad base64"),  # strict: padding required
        ("=?base64?YW=J?=", "malformed base64 sentinel"),
        ("=?base64?YR==?=", "non-canonical base64"),  # trailing bits set: still "a"
        (f"=?base64?{base64.b64encode(bytes([0xFF, 0xFE])).decode()}?=", "not UTF-8"),
    ],
)
def test_garbage_is_an_error(value: str, why: str) -> None:
    with pytest.raises(HeaderDecodeError, match=why):
        decode_sentinel(value)


def test_mcp_params() -> None:
    h = Headers.of(
        [
            ("Mcp-Param-Doc_Id", "D-1"),
            ("mcp-param-doc_id", "D-2"),
            ("MCP-PARAM-City", sentinel("Zürich")),
            ("Mcp-Param-", "ignored"),
            ("Mcp-Method", "tools/call"),
        ]
    )
    assert h.mcp_params() == {"doc_id": ["D-1", "D-2"], "city": [sentinel("Zürich")]}
