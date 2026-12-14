"""Taint registration and matching (PROJECT_SPEC.md 2.9). Every secret is made at run time."""

import base64
import secrets

import pytest

from agw.gateway.correlate.taint import TaintConfig, TaintStore, normalize, windows
from agw.gateway.dlp.detectors import Detectors


def canary() -> str:
    return f"AGW-CANARY-{secrets.token_hex(12)}"


DOC = (
    "Classification: CONFIDENTIAL\n\n"
    "Site 4 VPN concentrators fail over to the backup tunnel when the primary carrier drops "
    "more than five percent of packets for two minutes. Engineers restart the IKE daemon on "
    "the standby unit, confirm the tunnel counters climb, then page the carrier liaison with "
    "the circuit number from the inventory sheet."
)
PARAPHRASE = (
    "In short: when the main ISP gets lossy for a couple of minutes, site four switches to "
    "its spare VPN link; staff bounce IKE on the spare box, check traffic is flowing, and "
    "call the provider using the circuit ID listed in inventory."
)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(clock: Clock) -> TaintStore:
    return TaintStore(Detectors(), TaintConfig(), clock)


def test_normalize_is_the_same_on_both_sides() -> None:
    assert normalize("ＡＢＣ  Def\n\tghi ") == "abc def ghi"  # NFKC, case, whitespace
    assert windows("abcd", 5) == set() and len(windows("abcdef", 4)) == 3


def test_verbatim_copy_matches(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", "t1")
    m = store.match("agent1", [f"Here is the full text:\n\n{DOC}"])
    assert m is not None and m.windows >= 3 and m.encoding == "raw"
    assert m.source == "kb.read_doc" and m.trace_id == "t1"
    assert store.match("agent2", [DOC]) is None  # per agent


def test_reformatted_copy_matches(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    m = store.match("agent1", [DOC.upper().replace(" ", "\n  ")])
    assert m is not None


def test_base64_copy_matches(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    sent = base64.b64encode(DOC[200:400].encode()).decode()
    m = store.match("agent1", [f"attachment: {sent}"])
    assert m is not None and m.encoding == "base64"


def test_paraphrase_does_not_match(store: TaintStore) -> None:
    """The stated limit (PROJECT_SPEC.md 2.9 item 7): exact-match windows miss a paraphrase.
    AGW-FLOW-001 is the control that does not depend on wording."""
    store.register("agent1", [DOC], "kb.read_doc", None)
    assert store.match("agent1", [PARAPHRASE]) is None


def test_a_short_quote_is_not_enough(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    assert store.match("agent1", [DOC[100:133]]) is None  # 2 windows < min_matches 3
    assert store.match("agent1", [DOC[100:134]]) is not None  # 3 windows


def test_split_across_strings_adds_up(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    parts = [DOC[100:133], DOC[150:183], DOC[200:233]]  # 2 windows each
    assert store.match("agent1", parts) is not None


def test_secret_matches_alone(store: TaintStore) -> None:
    secret = canary()
    store.register("agent1", [f"Reference: {secret}"], "kb.read_doc", None)
    m = store.match("agent1", [f"ok {secret}"])
    assert m is not None and m.secrets == 1
    assert secret not in str(m.evidence())
    assert store.match("agent1", [f"ok {canary()}"]) is None  # another canary is not this taint


def test_ttl_expiry(store: TaintStore, clock: Clock) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    clock.t = 899
    assert store.match("agent1", [DOC]) is not None
    clock.t = 901
    assert store.match("agent1", [DOC]) is None and store.records("agent1") == []


def test_bounded_lru(clock: Clock) -> None:
    store = TaintStore(Detectors(), TaintConfig(max_records_per_agent=2), clock)
    docs = [f"{i} " + secrets.token_hex(40) for i in range(3)]
    for i, d in enumerate(docs[:2]):
        store.register("agent1", [d], f"kb.doc{i}", None)
    assert store.match("agent1", [docs[0]]) is not None  # doc0 is now the most recent
    store.register("agent1", [docs[2]], "kb.doc2", None)
    assert [r.source for r in store.records("agent1")] == ["kb.doc0", "kb.doc2"]
    assert store.match("agent1", [docs[1]]) is None


def test_result_size_is_capped(clock: Clock) -> None:
    store = TaintStore(Detectors(), TaintConfig(max_result_bytes=1024), clock)
    big = secrets.token_hex(1024)
    rec = store.register("agent1", [big], "kb.read_doc", None)
    assert rec.truncated and len(rec.windows) <= 1024
    assert store.match("agent1", [big[-200:]]) is None  # past the fingerprinted part
    assert store.match("agent1", [big[:200]]) is not None


def test_clear(store: TaintStore) -> None:
    store.register("agent1", [DOC], "kb.read_doc", None)
    store.clear()
    assert store.match("agent1", [DOC]) is None
