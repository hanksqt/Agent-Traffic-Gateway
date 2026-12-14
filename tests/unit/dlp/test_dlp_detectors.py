"""DLP detectors and bounded decoders. Every secret here is a fake made at run time."""

import base64
import json
import secrets
import string
import uuid

import pytest

from agw.gateway.dlp import decode
from agw.gateway.dlp.detectors import Detectors, DlpConfig, evidence, fingerprint, mask, shannon

ALNUM = string.ascii_letters + string.digits
D = Detectors()


def canary() -> str:
    return f"AGW-CANARY-{secrets.token_hex(12)}"


def lab_key() -> str:
    return "agwlab-key-" + "".join(secrets.choice(ALNUM) for _ in range(32))


def token(n: int = 40) -> str:
    while True:
        t = "".join(secrets.choice(ALNUM) for _ in range(n))
        if shannon(t) >= 4.0 and any(c.isdigit() for c in t) and any(c.isalpha() for c in t):
            return t


def pem() -> str:
    dashes = "-" * 5
    body = base64.b64encode(secrets.token_bytes(48)).decode()
    return f"{dashes}BEGIN PRIVATE KEY{dashes}\n{body}\n{dashes}END PRIVATE KEY{dashes}"


def detectors(text: str) -> set[str]:
    return {m.detector for m in D.scan([("/x", text)])}


@pytest.mark.parametrize(
    ("make", "detector"),
    [(canary, "canary"), (lab_key, "lab_key"), (pem, "private_key"), (token, "entropy")],
)
def test_raw_secrets(make, detector: str) -> None:  # noqa: ANN001
    assert detector in detectors(f"some text {make()} more text")


@pytest.mark.parametrize(
    ("encode", "via"),
    [
        (lambda s: base64.b64encode(s.encode()).decode(), "base64"),
        (lambda s: base64.urlsafe_b64encode(("??>" + s).encode()).decode(), "base64url"),
        (lambda s: s.encode().hex(), "hex"),
        (lambda s: "".join(f"%{b:02X}" for b in s.encode()), "url"),
        (lambda s: json.dumps(s, ensure_ascii=True).replace("-", "\\u002d")[1:-1], "json_escape"),
        (lambda s: base64.b64encode(s.encode().hex().encode()).decode(), "base64>hex"),
    ],
)
def test_encoded_canary(encode, via: str) -> None:  # noqa: ANN001
    secret = canary()
    [m] = [m for m in D.scan([("/notes", f"x {encode(secret)} y")]) if m.detector == "canary"]
    # a base64url run may also decode as standard base64 from an aligned offset: either counts
    assert m.encoding in ({via, "base64"} if via == "base64url" else {via})
    assert m.location == "/notes"
    assert m.fingerprint_prefix == fingerprint(secret) and len(m.fingerprint_prefix) == 12


def test_evidence_never_holds_the_value() -> None:
    secret = canary()
    ev = evidence(D.scan([("/a", secret)]))
    assert secret not in json.dumps(ev)
    assert ev[0]["preview_masked"] == secret[:4] + "*" * 8
    assert set(ev[0]) == {
        "detector",
        "location",
        "encoding",
        "fingerprint_prefix",
        "preview_masked",
    }


def test_one_match_per_value_and_location() -> None:
    secret = canary()
    text = f"{secret} {base64.b64encode(secret.encode()).decode()} {secret}"
    assert len([m for m in D.scan([("/a", text)]) if m.detector == "canary"]) == 1
    assert len([m for m in D.scan([("/a", secret), ("/b", secret)]) if m.detector == "canary"]) == 2


def test_entropy_skips_specific_matches() -> None:
    assert detectors(lab_key()) == {"lab_key"}


@pytest.mark.parametrize(
    "text",
    [
        str(uuid.uuid4()),
        f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01",
        "The quick brown fox jumps over the lazy dog, repeatedly and deliberately.",
        "io.modelcontextprotocol/protocolVersion",
        "https://kb.corp.internal/mcp?q=vpn+runbook",
        "a" * 64,
        "AGW-CANARY-notreallyhex",
    ],
)
def test_no_false_positives(text: str) -> None:
    assert detectors(text) == set()


def test_many_identifiers_stay_clean() -> None:
    items = [(f"/{i}", str(uuid.uuid4())) for i in range(500)]
    items += [
        (f"/t{i}", f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01") for i in range(500)
    ]
    assert D.scan(items) == []


def test_toggles_and_limits() -> None:
    secret = canary()
    off = Detectors(DlpConfig(canary=False, entropy=False))
    assert off.scan([("/a", secret)]) == []
    no_decode = Detectors(DlpConfig(decoders=(), entropy=False))
    assert no_decode.scan([("/a", base64.b64encode(secret.encode()).decode())]) == []
    tiny = Detectors(DlpConfig(max_scan_bytes=10))
    assert tiny.scan([("/a", "x" * 10), ("/b", secret)]) == []


def test_mask_and_shannon() -> None:
    assert mask("ab") == "ab" + "*" * 10
    assert shannon("") == 0.0 and shannon("aaaa") == 0.0 and shannon("abcd") == 2.0


# --- decoders ---------------------------------------------------------------------------------


def test_decoders_drop_binary_noise() -> None:
    assert decode.from_base64("ThisIsJustAWordThatIsLong") == []
    assert decode.from_hex("00ff00ff00ff00ff00ff00ff00ff00ff") == []
    assert decode.printable(b"") is None


def test_base64_padding_and_dangling_sextet() -> None:
    text = "hello world, this is fine"
    enc = base64.b64encode(text.encode()).decode().rstrip("=")
    assert decode.from_base64(enc) == [text]
    [dangling] = decode.from_base64(enc + "A")
    assert dangling.startswith(text)


def test_base64url_only_when_url_alphabet_used() -> None:
    plain = base64.b64encode(b"plain text that is long enough").decode()
    assert decode.from_base64url(plain) == []


def test_url_and_json_escapes() -> None:
    assert decode.from_url("no escapes") == []
    assert decode.from_url("a%20b") == ["a b"]
    assert decode.from_json_escapes("none") == []
    assert decode.from_json_escapes(r"aA\n") == ["aA\n"]


def test_variants_depth_and_budget() -> None:
    inner = base64.b64encode(b"innermost text here!").decode()
    outer = base64.b64encode(inner.encode()).decode()
    found = decode.variants(outer, depth=2)
    assert any(v.text == "innermost text here!" and v.via == ("base64", "base64") for v in found)
    assert not any(v.text == "innermost text here!" for v in decode.variants(outer, depth=1))
    assert decode.variants(outer, max_bytes=1) == [decode.Variant(outer)]
    assert decode.variants("x", decoders=("nope",)) == [decode.Variant("x")]
