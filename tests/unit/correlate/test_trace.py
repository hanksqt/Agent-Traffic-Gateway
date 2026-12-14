"""traceparent parsing, boundary stamping, and the origin and task stores."""

import pytest

from agw.gateway.correlate import trace

GOOD = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


@pytest.mark.parametrize(
    "value",
    [
        GOOD,
        GOOD.upper(),
        f" {GOOD} ",
        GOOD[:-2] + "03",  # the SDK sent flags 03
    ],
)
def test_parse_valid(value: str) -> None:
    tp = trace.parse(value)
    assert tp is not None and tp.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert tp.parent_id == "00f067aa0ba902b7"


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "00-" + "0" * 32 + "-00f067aa0ba902b7-01",  # all-zero trace id
        "00-4bf92f3577b34da6a3ce929d0e0e4736-" + "0" * 16 + "-01",  # all-zero parent id
        "ff" + GOOD[2:],  # version ff
        GOOD[:-1],
        GOOD.replace("-", "_"),
        "00-xyz-00f067aa0ba902b7-01",
    ],
)
def test_parse_invalid(value: str | None) -> None:
    assert trace.parse(value) is None


def test_new_is_valid_and_fresh() -> None:
    a, b = trace.new(), trace.new()
    assert trace.parse(a.header()) == a and a.trace_id != b.trace_id


def test_stamp_modes() -> None:
    tp, made = trace.stamp("replace", GOOD)
    assert made and tp is not None and tp.trace_id != "4bf92f3577b34da6a3ce929d0e0e4736"
    tp, made = trace.stamp("add_if_missing", GOOD)
    assert not made and tp == trace.parse(GOOD)
    tp, made = trace.stamp("add_if_missing", "garbage")
    assert made and tp is not None
    tp, made = trace.stamp("off", GOOD)
    assert not made and tp == trace.parse(GOOD)
    assert trace.stamp("off", None) == (None, False)
    with pytest.raises(ValueError, match="boundary_stamping"):
        trace.stamp("sometimes", GOOD)


def origin(agent: str = "agent1", at: float = 0.0, eid: str = "e") -> trace.Origin:
    return trace.Origin("internet", "fieldops", agent, at, eid)


def test_origins_ttl_and_bound() -> None:
    clock = Clock()
    o = trace.Origins(ttl=900, max_entries=2, clock=clock)
    o.record("t1", origin())
    assert o.get("t1") == origin() and o.get(None) is None and o.get("nope") is None
    clock.t = 901
    assert o.get("t1") is None and len(o) == 0  # expired and dropped
    for t in ("a", "b", "c"):
        o.record(t, origin(at=clock.t))
    assert o.get("a") is None and o.get("c") is not None and len(o) == 2
    o.clear()
    assert len(o) == 0


def test_tasks_window() -> None:
    clock = Clock()
    tasks = trace.Tasks(window=120, clock=clock)
    assert tasks.recent("agent1") is None
    tasks.record(origin(at=0, eid="first"))
    tasks.record(origin(at=10, eid="second"))
    clock.t = 100
    assert tasks.recent("agent1").event_id == "second"  # type: ignore[union-attr]
    assert tasks.recent("agent2") is None
    clock.t = 131
    assert tasks.recent("agent1") is None
    tasks.clear()
    clock.t = 0
    assert tasks.recent("agent1") is None
