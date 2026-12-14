"""The discovery inventory and the dnsmasq query log reader."""

import json
import os
from pathlib import Path

from typer.testing import CliRunner

from agw.cli.agwctl import app
from agw.gateway.inventory import INVENTORY, DnsLog, DnsQuery, Inventory, parse_dns_line


class Clock:
    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> str:
        self.n += 1
        return f"2026-12-13T00:00:{self.n:02d}.000Z"


def inv(tmp_path: Path) -> Inventory:
    return Inventory(tmp_path / INVENTORY, Clock())


def test_agents_flag_what_nobody_registered(tmp_path: Path) -> None:
    i = inv(tmp_path)
    i.agent("agent2", "10.10.2.2", False, "mcp", None, "notes.mcp.example")
    i.agent("agent1", "10.10.1.2", True, "https", None, "api.anthropic.com", "api.anthropic.com")
    i.agent("agent1", None, True, "mcp", "kb", "kb.corp.internal")
    snap = i.snapshot()
    a1, a2 = snap["agents"]
    assert a1["identity"] == "agent1" and a1["ip"] == "10.10.1.2"  # kept when not given
    assert a1["protocols"] == ["https", "llm", "mcp"]
    assert list(a1["llm_endpoints"]) == ["api.anthropic.com"] and list(a1["servers"]) == ["kb"]
    assert a1["first_seen"] < a1["last_seen"]
    assert a2["registered"] is False and a2["protocols"] == ["mcp"]


def test_dns_only_names(tmp_path: Path) -> None:
    i = inv(tmp_path)
    i.agent("agent2", "10.10.2.2", False, "mcp", None, "tickets.corp.internal")
    for name in ("tickets.corp.internal", "notes.mcp.example"):
        i.dns("agent2", "10.10.2.2", False, DnsQuery("2026-12-13T00:00:00.000Z", "A", name, "x"))
    for qtype, name in (("A", "agent2"), ("PTR", "2.2.10.10.in-addr.arpa")):
        i.dns("agent2", "10.10.2.2", False, DnsQuery("2026-12-13T00:00:00.000Z", qtype, name, "x"))
    [a] = i.snapshot()["agents"]
    assert a["dns_only"] == ["notes.mcp.example"] and "dns" in a["protocols"]
    assert a["first_seen"] == "2026-12-13T00:00:00.000Z"  # from the log line


def test_mcp_servers_learn_from_results(tmp_path: Path) -> None:
    i = inv(tmp_path)
    i.mcp_result("nowhere", "tools/list", {"tools": []})  # unseen host: ignored
    i.mcp_server("notes.mcp.example", None, False, "agent2")
    info = {"io.modelcontextprotocol/serverInfo": {"name": "notes", "version": "1.0.0"}}
    i.mcp_result("notes.mcp.example", "tools/call", {"content": [], "_meta": info})
    discover = {"supportedVersions": ["2026-07-28", 5], "_meta": {}}
    i.mcp_result("notes.mcp.example", "server/discover", discover)
    i.mcp_result("notes.mcp.example", "tools/list", {"tools": [{"name": "a"}, {"name": "b"}]})
    i.mcp_result("notes.mcp.example", "tools/call", ["not", "a", "dict"])
    [s] = i.snapshot()["mcp_servers"]
    assert s["server_name"] == "notes" and s["server_version"] == "1.0.0"
    assert s["supported_versions"] == ["2026-07-28"] and s["tool_count"] == 2
    assert s["registered"] is False and s["pin_status"] == "unpinned"
    assert list(s["clients"]) == ["agent2"]
    i.mcp_server("kb.corp.internal", "kb", True, "agent1", "pinned")
    assert i.snapshot()["mcp_servers"][0]["pin_status"] == "pinned"


def test_peers_and_cards(tmp_path: Path) -> None:
    i = inv(tmp_path)
    i.card("ghost", {"name": "x"}, "pinned")  # unseen: ignored
    i.peer("fieldops", "fieldops.partner.example", True, "outbound")
    i.peer("fieldops", None, True, "inbound")
    card = {"name": "FieldOps", "version": "1.0.0", "skills": [{"id": "status"}, {"name": "x"}, 1]}
    i.card("fieldops", card, "pinned")
    i.peer("203.0.113.10", "203.0.113.10", False, "inbound")
    p1, p2 = i.snapshot()["a2a_peers"]
    assert p1["peer"] == "203.0.113.10" and p1["registered"] is False
    assert p2["direction"] == ["inbound", "outbound"] and p2["host"] == "fieldops.partner.example"
    assert (p2["card_name"], p2["card_version"], p2["skills"]) == (
        "FieldOps",
        "1.0.0",
        ["status", "x"],
    )
    assert p2["pinned"] == "pinned"


def test_save_only_when_changed_and_load_back(tmp_path: Path) -> None:
    i = inv(tmp_path)
    assert i.save() is False and not i.path.exists()
    i.agent("agent2", "10.10.2.2", False, "mcp")
    i.mcp_server("notes.mcp.example", None, False, "agent2")
    i.peer("fieldops", "fieldops.partner.example", True, "outbound")
    assert i.save() is True and i.save() is False and i.save(force=True) is True
    i.dns_position = {"inode": 7, "offset": 42}
    i.save(force=True)
    back = Inventory.load(i.path)
    assert back.dns_position == {"inode": 7, "offset": 42}
    assert back.snapshot()["agents"] == i.snapshot()["agents"]
    assert back.agents["agent2"].protocols == {"mcp"}
    assert back.peers["fieldops"].direction == {"outbound"}
    assert not list(tmp_path.glob(".*.tmp"))


def test_load_survives_a_missing_or_damaged_file(tmp_path: Path) -> None:
    assert Inventory.load(tmp_path / "missing.json").agents == {}
    bad = tmp_path / "bad.json"
    for text in ("{", "[]", '{"agents": [{"nope": 1}]}', '{"agents": [1]}'):
        bad.write_text(text)
        assert Inventory.load(bad).agents == {}


def test_parse_dns_line() -> None:
    q = parse_dns_line(
        "Dec 14 01:51:36 dnsmasq[34]: query[A] Kb.Corp.Internal. from 10.10.1.2", 2026
    )
    assert q == DnsQuery("2026-12-14T01:51:36.000Z", "A", "kb.corp.internal", "10.10.1.2")
    assert (
        parse_dns_line("Dec 14 01:51:36 dnsmasq[34]: config kb.corp.internal is NODATA", 2026)
        is None
    )
    odd = parse_dns_line("Feb 30 01:00:00 dnsmasq[1]: query[A] x.example from 1.2.3.4", 2026)
    assert odd is not None and odd.name == "x.example"  # a bad date falls back to now


def test_dns_log_reads_incrementally(tmp_path: Path) -> None:
    log = tmp_path / "dnsmasq.log"
    reader = DnsLog(log)
    assert reader.read() == []  # no file yet
    line = "Dec 14 01:51:36 dnsmasq[34]: query[A] {} from 10.10.2.2\n"
    log.write_text(line.format("a.example") + "Dec 14 01:51:36 dnsmasq[34]: query[A] b.exa")
    assert [q.name for q in reader.read()] == ["a.example"]
    assert reader.read() == []  # the half line waits
    with log.open("a") as f:
        f.write("mple from 10.10.2.2\n")
    assert [q.name for q in reader.read()] == ["b.example"]
    log.write_text(line.format("c.example"))  # truncated by a restart
    assert [q.name for q in reader.read()] == ["c.example"]
    os.replace(log, tmp_path / "old.log")
    log.write_text(line.format("d.example") * 3)  # replaced
    assert [q.name for q in reader.read()] == ["d.example"] * 3
    pos = reader.position
    with log.open("a") as f:
        f.write(line.format("e.example"))
    resumed = DnsLog(log, pos)  # after a restart, from the saved position
    assert [q.name for q in resumed.read()] == ["e.example"]
    fresh = DnsLog(log)  # a new inventory skips the history
    assert fresh.read() == [] and fresh.position == resumed.position


def test_agwctl_inventory(tmp_path: Path) -> None:
    run = CliRunner()
    assert run.invoke(app, ["inventory", "--state-dir", str(tmp_path)]).exit_code == 1
    i = Inventory(tmp_path / INVENTORY)
    i.agent("agent2", "10.10.2.2", False, "mcp", None, "notes.mcp.example")
    i.mcp_server("notes.mcp.example", None, False, "agent2")
    i.peer("fieldops", "fieldops.partner.example", True, "outbound")
    i.save()
    r = run.invoke(app, ["inventory", "--state-dir", str(tmp_path), "--json"])
    assert r.exit_code == 0 and json.loads(r.output)["agents"][0]["identity"] == "agent2"
    r = run.invoke(app, ["inventory", "--state-dir", str(tmp_path)])
    assert r.exit_code == 0 and "agent2" in r.output
    assert all(t in r.output for t in ("Agents", "MCP servers", "A2A peers"))
    (tmp_path / INVENTORY).write_text("{")
    assert run.invoke(app, ["inventory", "--state-dir", str(tmp_path)]).exit_code == 1
