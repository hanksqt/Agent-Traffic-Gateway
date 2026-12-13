import base64
import json
from typing import Any

import pytest

from agw.gateway.parsers import jsonrpc, mcp
from agw.gateway.parsers.headers import Headers
from tests.unit.parsers.lab_records import (
    find,
    records,
    request_body,
    request_headers,
    response_body,
)

V = mcp.CURRENT
META = mcp.META


def req(method: str, params: dict[str, Any] | None = None, id: Any = 1) -> mcp.Request:
    p = {"_meta": {META + "protocolVersion": V}, **(params or {})}
    body = jsonrpc.parse(json.dumps({"jsonrpc": "2.0", "id": id, "method": method, "params": p}))
    return mcp.parse_request(body.messages[0])


def hdrs(**extra: str) -> Headers:
    base = {"MCP-Protocol-Version": V}
    return Headers.of({**base, **{k.replace("_", "-"): v for k, v in extra.items()}})


def b64(text: str) -> str:
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


# --- era ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "rec"), records("mcp"))
def test_lab_traffic_is_current_era_and_consistent(name: str, rec: dict) -> None:
    headers = request_headers(rec)
    (m,) = jsonrpc.parse(request_body(rec)).messages
    assert mcp.detect_era(headers, m.method) == mcp.EraInfo(V, ())
    r = mcp.parse_request(m)
    assert r.protocol_version == V and r.client_name and r.client_version
    assert mcp.compare(headers, r) == [], name


@pytest.mark.parametrize(
    ("headers", "method", "reason"),
    [
        (
            {"Mcp-Method": "initialize", "MCP-Protocol-Version": V},
            "initialize",
            "initialize handshake",
        ),
        (
            {"Mcp-Method": "tools/list", "MCP-Protocol-Version": V, "Mcp-Session-Id": "s1"},
            "tools/list",
            "Mcp-Session-Id header",
        ),
        ({"MCP-Protocol-Version": V}, "tools/list", "no Mcp-Method header"),
        (
            {"Mcp-Method": "tools/list", "MCP-Protocol-Version": "2025-11-25"},
            "tools/list",
            "protocol version 2025-11-25",
        ),
        ({"Mcp-Method": "tools/list"}, "tools/list", "no MCP-Protocol-Version header"),
    ],
)
def test_legacy_era(headers: dict[str, str], method: str, reason: str) -> None:
    era = mcp.detect_era(Headers.of(headers), method)
    assert era.era == "legacy" and reason in era.reasons


def test_unknown_era() -> None:
    era = mcp.detect_era(Headers.of({"Mcp-Method": "x", "MCP-Protocol-Version": "2027-01-01"}), "x")
    assert era.era == "unknown"


# --- request model --------------------------------------------------------------------------------


def test_request_model_from_the_lab() -> None:
    rec = find("lab-021-tools_call-read_doc")
    r = mcp.parse_request(jsonrpc.parse(request_body(rec)).messages[0])
    assert (r.method, r.name, r.arguments) == (
        "tools/call",
        "read_doc",
        {"doc_id": r.arguments["doc_id"]},
    )
    assert r.client_name == "agw-agent1" and r.traceparent and r.traceparent.startswith("00-")
    assert r.client_capabilities is not None and isinstance(r.id, int)


def test_request_model_edges() -> None:
    r = req("resources/read", {"uri": "kb://docs/D-1"})
    assert r.name == "kb://docs/D-1"  # Mcp-Name mirrors the uri here (Watch out 2)
    r = req(
        "prompts/get", {"name": "triage", "_meta": {META + "logLevel": "info", "tracestate": "a=b"}}
    )
    assert (r.name, r.log_level, r.tracestate, r.protocol_version) == (
        "triage",
        "info",
        "a=b",
        None,
    )
    bare = mcp.parse_request(
        jsonrpc.parse('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[1]}').messages[0]
    )
    assert (
        bare.name is None
        and bare.arguments is None
        and bare.meta == {}
        and bare.client_name is None
    )


def test_method_sets() -> None:
    assert mcp.is_mcp_method("tools/call") and mcp.is_mcp_method("notifications/anything")
    assert not mcp.is_mcp_method("SendMessage") and not mcp.is_mcp_method(None)


# --- header and body comparison -------------------------------------------------------------------


def test_compare_clean_and_decoded() -> None:
    r = req("tools/call", {"name": "get_forecast", "arguments": {"city": "Zürich", "days": 3}})
    h = hdrs(
        Mcp_Method="tools/call",
        Mcp_Name=b64("get_forecast"),
        Mcp_Param_City=b64("Zürich"),
        mcp_param_DAYS="3",
    )
    assert mcp.compare(h, r) == []


def reasons(h: Headers, r: mcp.Request) -> list[tuple[str, str]]:
    return [(m.header, m.reason) for m in mcp.compare(h, r)]


def test_every_mismatch_type() -> None:
    r = req("tools/call", {"name": "get_ticket", "arguments": {"id": "INC-1001"}})
    assert reasons(
        Headers.of(
            {
                "MCP-Protocol-Version": "2025-11-25",
                "Mcp-Method": "tools/call",
                "Mcp-Name": "get_ticket",
            }
        ),
        r,
    ) == [("MCP-Protocol-Version", "differs from _meta")]
    assert reasons(hdrs(Mcp_Method="tools/list", Mcp_Name="get_ticket"), r) == [
        ("Mcp-Method", "differs from method")
    ]
    # Values are case-sensitive even though names are not (Watch out 3).
    assert reasons(hdrs(Mcp_Method="tools/call", Mcp_Name="Get_Ticket"), r) == [
        ("Mcp-Name", "differs from params")
    ]
    assert reasons(hdrs(Mcp_Method="tools/call"), r) == [
        ("Mcp-Name", "missing, required for tools/call")
    ]
    assert reasons(
        hdrs(Mcp_Method="tools/call", Mcp_Name="get_ticket", Mcp_Param_Id="INC-1002"), r
    ) == [("Mcp-Param-id", "differs from argument id")]
    assert reasons(
        hdrs(Mcp_Method="tools/call", Mcp_Name="get_ticket", Mcp_Param_Other="x"), r
    ) == [("Mcp-Param-other", "no such argument")]
    bad = hdrs(Mcp_Method="tools/call", Mcp_Name="=?base64?%%?=", Mcp_Param_Id="=?base64?YQ?=")
    assert [why.split(":")[0] for _, why in reasons(bad, r)] == ["undecodable", "undecodable"]
    twice = Headers.of(
        [
            ("Mcp-Method", "tools/call"),
            ("mcp-method", "tools/list"),
            ("Mcp-Name", "get_ticket"),
            ("Mcp-Param-Id", "INC-1001"),
            ("Mcp-Param-Id", "INC-1001"),
        ]
    )
    assert reasons(twice, r) == [
        ("Mcp-Method", "header repeated"),
        ("Mcp-Param-id", "header repeated"),
    ]
    garbled_version = Headers.of(
        {
            "MCP-Protocol-Version": "=?base64?!?=",
            "Mcp-Method": "tools/call",
            "Mcp-Name": "get_ticket",
        }
    )
    assert reasons(garbled_version, r)[0][1].startswith("undecodable")


def test_mcp_name_is_the_uri_for_resources_read() -> None:
    r = req("resources/read", {"uri": "kb://docs/D-1"})
    assert mcp.compare(hdrs(Mcp_Method="resources/read", Mcp_Name="kb://docs/D-1"), r) == []
    assert reasons(hdrs(Mcp_Method="resources/read", Mcp_Name="read"), r) == [
        ("Mcp-Name", "differs from params")
    ]


def test_optional_name_is_checked_when_sent() -> None:
    r = req("tools/list")
    assert mcp.compare(hdrs(Mcp_Method="tools/list"), r) == []
    assert reasons(hdrs(Mcp_Method="tools/list", Mcp_Name="x"), r) == [
        ("Mcp-Name", "differs from params")
    ]


def test_arguments_render_like_the_sdk() -> None:
    r = req(
        "tools/call", {"name": "t", "arguments": {"flag": True, "n": 5, "f": 1.5, "tags": ["a"]}}
    )
    base = {"Mcp_Method": "tools/call", "Mcp_Name": "t"}
    ok = hdrs(**base, Mcp_Param_Flag="true", Mcp_Param_N="5", Mcp_Param_F="1.5")
    assert mcp.compare(ok, r) == []
    assert reasons(hdrs(**base, Mcp_Param_Tags='["a"]'), r) == [
        ("Mcp-Param-tags", "argument tags cannot be mirrored")
    ]
    assert mcp.render(10**5000) is None and mcp.render(None) is None


SCHEMA = {
    "type": "object",
    "properties": {
        "region": {"type": "string", "x-mcp-header": "Region"},
        "count": {"type": "integer", "x-mcp-header": "Count"},
        "opts": {
            "type": "object",
            "properties": {"tier": {"type": "string", "x-mcp-header": "Tier"}},
        },
        "tags": {"type": "array", "items": {"type": "string", "x-mcp-header": "Ignored"}},
        "plain": {"type": "string"},
        "junk": "not a schema",
    },
}


def call(**arguments: Any) -> mcp.Request:
    return req("tools/call", {"name": "t", "arguments": arguments})


def test_param_headers_follow_the_schema() -> None:
    declared = mcp.param_headers(SCHEMA)
    assert {k: (v.token, v.path, v.type) for k, v in declared.items()} == {
        "region": ("Region", ("region",), "string"),
        "count": ("Count", ("count",), "integer"),
        "tier": ("Tier", ("opts", "tier"), "string"),  # nested, on a pure properties chain
    }
    assert mcp.param_headers(None) == {} and mcp.param_headers({"properties": []}) == {}


def schema_reasons(h: Headers, r: mcp.Request) -> list[tuple[str, str]]:
    return [(m.header, m.reason) for m in mcp.compare(h, r, SCHEMA)]


def test_schema_comparison() -> None:
    base = {"Mcp_Method": "tools/call", "Mcp_Name": "t"}
    r = call(region="eu-1", count=42, opts={"tier": "gold"}, plain="x")
    good = hdrs(**base, Mcp_Param_Region="eu-1", Mcp_Param_Count="42.0", Mcp_Param_Tier="gold")
    assert mcp.compare(good, r, SCHEMA) == []
    assert schema_reasons(hdrs(**base, Mcp_Param_Region="eu-1", Mcp_Param_Count="42"), r) == [
        ("Mcp-Param-Tier", "missing, argument opts.tier is present")
    ]
    bad_int = hdrs(**base, Mcp_Param_Region="eu-1", Mcp_Param_Count="42.5", Mcp_Param_Tier="gold")
    assert schema_reasons(bad_int, r) == [("Mcp-Param-Count", "differs from argument count")]
    word = hdrs(**base, Mcp_Param_Region="eu-1", Mcp_Param_Count="4x", Mcp_Param_Tier="gold")
    assert schema_reasons(word, r) == [("Mcp-Param-Count", "differs from argument count")]
    extra = hdrs(
        **base,
        Mcp_Param_Region="eu-1",
        Mcp_Param_Count="42",
        Mcp_Param_Tier="gold",
        Mcp_Param_Plain="x",
    )
    assert schema_reasons(extra, r) == [("Mcp-Param-plain", "not declared by the tool")]
    # null counts as absent, so a header for it can never match
    nulls = call(region=None, count=1)
    assert schema_reasons(hdrs(**base, Mcp_Param_Region="eu-1", Mcp_Param_Count="1"), nulls) == [
        ("Mcp-Param-Region", "no such argument")
    ]
    assert mcp.compare(hdrs(**base, Mcp_Param_Count="1"), call(count=1, opts="flat"), SCHEMA) == []
    obj = call(region={"x": 1})
    assert schema_reasons(hdrs(**base, Mcp_Param_Region="x"), obj) == [
        ("Mcp-Param-Region", "argument region cannot be mirrored")
    ]
    assert mcp.compare(hdrs(**base), obj, SCHEMA) == []  # a conforming client omits it
    garbled = hdrs(**base, Mcp_Param_Count="=?base64?!!?=")
    assert schema_reasons(garbled, call(count=1))[0][1].startswith("undecodable")
    twice = Headers.of(
        [
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "t"),
            ("Mcp-Param-Count", "1"),
            ("mcp-param-count", "1"),
        ]
    )
    assert schema_reasons(twice, call(count=1)) == [("Mcp-Param-Count", "header repeated")]


# --- results --------------------------------------------------------------------------------------


def result_of(rec: dict) -> mcp.Result:
    (m,) = jsonrpc.parse(response_body(rec)).messages
    return mcp.parse_result(m.result)


def test_tools_list_keeps_full_definitions() -> None:
    res = result_of(find("lab-004-tools_list-kb"))
    assert res.result_type == "complete" and not res.input_required and res.tools
    names = {t.name for t in res.tools}
    assert {"search_docs", "read_doc", "fetch_url"} <= names
    t = next(t for t in res.tools if t.name == "read_doc")
    assert t.description and t.input_schema["properties"] and t.definition["name"] == "read_doc"


def test_tools_call_and_discover_results() -> None:
    res = result_of(find("lab-009-tools_call-get_ticket"))
    assert res.content and res.content[0].type == "text" and res.content[0].text
    assert not res.is_error and res.tools is None
    disc = result_of(find("lab-001-server_discover-tickets"))
    assert disc.problems == () and disc.result_type == "complete"


def test_result_edges() -> None:
    r = mcp.parse_result(
        {
            "resultType": "input_required",
            "inputRequests": {"r1": {"method": "elicitation/create"}},
            "_meta": {META + "serverInfo": {"name": "kb", "version": "2.0"}},
            "nextCursor": "c2",
            "ttlMs": 60000,
            "cacheScope": "shared",
            "content": [{"type": "text", "text": "x"}, "junk", {"type": "image", "data": "AA=="}],
            "isError": True,
            "structuredContent": {"a": 1},
            "tools": [{"name": "ok"}, {"description": "nameless"}],
        }
    )
    assert r.input_required and r.input_requests == {"r1": {"method": "elicitation/create"}}
    assert (r.server_name, r.server_version, r.next_cursor, r.ttl_ms, r.cache_scope) == (
        "kb",
        "2.0",
        "c2",
        60000,
        "shared",
    )
    assert [c.type for c in r.content] == ["text", "image"] and r.content[1].text is None
    assert (
        r.is_error
        and r.structured_content == {"a": 1}
        and [t.name for t in r.tools or ()] == ["ok"]
    )
    assert set(r.problems) == {"content block is not an object", "tool without a name"}
    odd = mcp.parse_result({"resultType": "later", "tools": {}, "ttlMs": True, "isError": "yes"})
    assert odd.problems == ("unknown resultType 'later'", "tools is not a list")
    assert odd.ttl_ms is None and odd.is_error is False and odd.tools is None
    assert mcp.parse_result([1]).problems == ("result is not an object",)
