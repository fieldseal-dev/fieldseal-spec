"""The header accessor, `read_header` (docs/09 §4, #241).

No vector can observe an accessor -- it is language-local API surface that no
produce/consume run sees -- so these tests are the whole executable obligation
(the G18 pattern: no `pinned_decisions` key, no `out_of_band` entry, no docs/14
§4 change). They are the ten items of docs/10 §6 item 6, numbered as there.

Fixtures come from the pinned vector files, so no expected value is computed by
the code under test: the `0xFF01` envelopes are `vectors/envelope/ff01.json`,
compared with the `suite_id` and `key_id` each vector declares, and the
`0xFF02` envelope is the input of `errors/policy/suite-not-allowed`.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import warnings
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

import fieldseal  # noqa: E402
from fieldseal import FieldContext, Fieldseal, HeaderFields, read_header  # noqa: E402
from fieldseal.envelope import is_ciphertext, recognize  # noqa: E402
from fieldseal.errors import (  # noqa: E402
    FieldsealWarning,
    SuiteNotAllowed,
    UnknownFormatVersion,
)
from fieldseal.keyprovider import StaticKeyProvider  # noqa: E402

VECTORS = Path(__file__).resolve().parents[3] / "vectors"


def _vectors(path: str) -> list[dict]:
    return json.loads((VECTORS / path).read_text("utf-8"))["vectors"]


FF01 = [(v["id"], bytes.fromhex(v["expected"]["envelope"]),
         int(v["suite_id"], 16), bytes.fromhex(v["key_id"]))
        for v in _vectors("envelope/ff01.json")]
_FF02_VECTOR = next(v for v in _vectors("errors/policy.json")
                    if v["id"] == "errors/policy/suite-not-allowed")
FF02 = bytes.fromhex(_FF02_VECTOR["input"])
FF02_KEY_ID = bytes.fromhex(_FF02_VECTOR["key_id"])
# The 111-byte empty-plaintext envelope: exactly 0xFF01's minimum.
SMALLEST_FF01 = next(env for vid, env, _, _ in FF01
                     if vid == "envelope/ff01/empty-plaintext")

FF01_MIN = 111  # 51 + 12 + 16 + 32
FF02_MIN = 123  # 51 + 24 + 16 + 32

KEY_ID = bytes(range(16))
DEK = bytes(range(32))
INDEX_KEY = bytes(range(32, 64))
CTX = FieldContext(table_uuid=bytes(16), column_uuid=bytes(range(16)),
                   purpose="encrypt", tenant_id=b"t1")


class _Untouchable:
    """A key provider that fails, and records the call, if anything asks it
    for a key."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def encryption_key(self, ctx):
        self.calls.append("encryption_key")
        raise AssertionError("encryption_key called")

    def index_key(self, ctx, version):
        self.calls.append("index_key")
        raise AssertionError("index_key called")

    def decryption_keys(self, header):
        self.calls.append("decryption_keys")
        raise AssertionError("decryption_keys called")


def _client(mode: str = "strict", provider=None) -> Fieldseal:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FieldsealWarning)
        return Fieldseal(
            key_provider=provider or StaticKeyProvider(KEY_ID, DEK, INDEX_KEY),
            allowed_suites={0xFF01}, write_suite=0xFF01, read_mode=mode,
            arm_provisional_suites=True)


def _with_first_byte(blob: bytes, b: int) -> bytes:
    return bytes([b]) + blob[1:]


def _reserved(length: int) -> bytes:
    """`fmt_ver 0x02` over a real envelope's bytes, cut or padded to
    `length`."""
    base = _with_first_byte(FF02, 0x02)
    return (base + b"\0" * length)[:length]


# -- 1. valid envelopes -------------------------------------------------------

@pytest.mark.parametrize("vid,blob,suite_id,key_id", FF01,
                         ids=[vid for vid, _, _, _ in FF01])
def test_a_valid_ff01_envelope_gives_its_suite_and_key_id(vid, blob, suite_id,
                                                          key_id):
    got = read_header(blob)
    assert got == HeaderFields(suite_id=suite_id, key_id=key_id)
    assert got.suite_id == int.from_bytes(blob[1:3], "big") == 0xFF01
    assert got.key_id == blob[3:19]


def test_a_ff02_envelope_is_read_though_this_core_cannot_configure_ff02():
    """docs/09 §4: recognition is registry-only, and 0xFF02 is registered
    even though this build has no backend for it and refuses to configure it
    (test_gates.py)."""
    got = read_header(FF02)
    assert got == HeaderFields(suite_id=0xFF02, key_id=FF02_KEY_ID)
    assert got.key_id == FF02[3:19]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FieldsealWarning)
        with pytest.raises(Exception, match="no backend"):
            Fieldseal(key_provider=StaticKeyProvider(KEY_ID, DEK, INDEX_KEY),
                      allowed_suites={0xFF01, 0xFF02}, write_suite=0xFF01)


def test_header_fields_carries_exactly_two_fields():
    """No `fmt_ver`, `msg_seed`, nonce or offsets (docs/09 §4)."""
    assert HeaderFields._fields == ("suite_id", "key_id")
    assert isinstance(read_header(SMALLEST_FF01), tuple)


# -- 2. non-envelopes give None -----------------------------------------------

@pytest.mark.parametrize("value", [
    b"",
    b"\x01",
    b"\x01\xff",
    SMALLEST_FF01[:FF01_MIN - 1],                     # one under 0xFF01's minimum
    (FF02 + b"\0" * FF02_MIN)[:FF02_MIN - 1],         # one under 0xFF02's minimum
    SMALLEST_FF01[:1] + b"\x00\x01" + SMALLEST_FF01[3:],  # unregistered suite
    _with_first_byte(SMALLEST_FF01, 0x00),
    _with_first_byte(SMALLEST_FF01, 0x03),
    _with_first_byte(SMALLEST_FF01, 0xFF),
], ids=["empty", "one-byte", "two-bytes", "ff01-110", "ff02-122",
        "suite-0001", "fmt-00", "fmt-03", "fmt-ff"])
def test_a_non_envelope_gives_none(value):
    assert read_header(value) is None
    assert is_ciphertext(value) is False


def test_exactly_at_each_suites_minimum_is_an_envelope():
    """The contrast for the two one-under cases above."""
    assert len(SMALLEST_FF01) == FF01_MIN
    assert read_header(SMALLEST_FF01) == HeaderFields(0xFF01,
                                                      SMALLEST_FF01[3:19])
    at_ff02_min = (FF02 + b"\0" * FF02_MIN)[:FF02_MIN]
    assert read_header(at_ff02_min) == HeaderFields(0xFF02, FF02_KEY_ID)


# -- 3. reserved version ------------------------------------------------------

@pytest.mark.parametrize("length", [110, 111, 120, 123, 200, 4096])
def test_reserved_fmt_ver_is_none_and_does_not_raise(length):
    """111 bytes is the case no vector covers (docs/28 J-04): an off-by-one
    floor passes both `errors/format` vectors."""
    value = _reserved(length)
    assert read_header(value) is None
    assert is_ciphertext(value) is False


def test_the_reserved_version_catch_is_load_bearing():
    """The internal recognizer raises at 111 bytes, so the accessor's None
    there is its own catch, not recognition's answer."""
    with pytest.raises(UnknownFormatVersion):
        recognize(_reserved(111))
    assert recognize(_reserved(110)) is None


# -- 4. the invariant ---------------------------------------------------------

FIXTURES: list[object] = (
    [blob for _, blob, _, _ in FF01] + [FF02]
    + [_reserved(n) for n in (110, 111, 120, 123)]
    + [b"", b"\x01", b"\x01\xff", SMALLEST_FF01[:FF01_MIN - 1],
       (FF02 + b"\0" * FF02_MIN)[:FF02_MIN - 1]]
    + [_with_first_byte(SMALLEST_FF01, b) for b in (0x00, 0x02, 0x03, 0xFF)])


@pytest.mark.parametrize("value", FIXTURES)
def test_a_value_exactly_when_is_ciphertext_on_every_fixture(value):
    assert (read_header(value) is not None) is is_ciphertext(value)


_LENGTHS = st.one_of(st.integers(0, 3), st.integers(110, 112),
                     st.integers(122, 124), st.integers(0, 300))
_SUITE_BYTES = st.sampled_from([b"\xff\x01", b"\xff\x02", b"\x00\x01"]) | \
    st.binary(min_size=2, max_size=2)


@st.composite
def _header_shaped(draw) -> bytes:
    length = draw(_LENGTHS)
    first = draw(st.sampled_from([0x00, 0x01, 0x02, 0x03, 0xFF]))
    rest = draw(_SUITE_BYTES) + draw(st.binary(min_size=length,
                                               max_size=length))
    return (bytes([first]) + rest)[:length]


@settings(max_examples=2000, deadline=None)
@given(value=_header_shaped() | st.binary(max_size=300))
def test_a_value_exactly_when_is_ciphertext_on_arbitrary_bytes(value):
    got = read_header(value)
    assert (got is not None) is is_ciphertext(value)
    if got is not None:
        assert got.suite_id == int.from_bytes(value[1:3], "big")
        assert got.key_id == value[3:19]


# -- 5. totality --------------------------------------------------------------

def _released_view() -> memoryview:
    mv = memoryview(bytearray(SMALLEST_FF01))
    mv.release()
    return mv


WRONG_TYPED: dict[str, object] = {
    "none": None,
    "int": 0,
    "str": SMALLEST_FF01.decode("latin-1"),
    "list": list(SMALLEST_FF01),
    "object": object(),
    "signed-bytes-view": memoryview(SMALLEST_FF01).cast("b"),
    "char-view": memoryview(SMALLEST_FF01).cast("c"),
    "strided-view": memoryview(
        bytes(x for b in SMALLEST_FF01 for x in (b, 0)))[::2],
    "two-dimensional-view": memoryview(SMALLEST_FF01 + b"\0").cast(
        "B", [2, (FF01_MIN + 1) // 2]),
}


@pytest.mark.parametrize("name", sorted(WRONG_TYPED))
def test_a_wrong_typed_operand_gives_none_and_agrees_with_is_ciphertext(name):
    value = WRONG_TYPED[name]
    assert read_header(value) is None
    assert is_ciphertext(value) is False


def test_a_released_view_gives_none():
    value = _released_view()
    assert read_header(value) is None
    assert is_ciphertext(value) is False


@pytest.mark.parametrize("value", [SMALLEST_FF01, bytearray(SMALLEST_FF01),
                                   memoryview(SMALLEST_FF01)],
                         ids=["bytes", "bytearray", "memoryview"])
def test_every_byte_type_the_operations_accept_is_read_alike(value):
    assert read_header(value) == HeaderFields(0xFF01, SMALLEST_FF01[3:19])
    assert is_ciphertext(value) is True


@settings(max_examples=500, deadline=None)
@given(value=st.one_of(st.none(), st.integers(), st.text(), st.floats(),
                       st.lists(st.integers(0, 255), max_size=200),
                       st.binary(max_size=300)))
def test_never_raises_on_arbitrary_operands(value):
    got = read_header(value)
    assert (got is not None) is is_ciphertext(value)


# -- 6. no key, no client -----------------------------------------------------

def test_works_with_no_client_constructed(tmp_path):
    """Run in a fresh interpreter, so no client exists anywhere."""
    import subprocess
    code = ("import fieldseal\n"
            f"h = fieldseal.read_header(bytes.fromhex('{SMALLEST_FF01.hex()}'))\n"
            "assert h is not None and h.suite_id == 0xFF01, h\n")
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    run = subprocess.run([sys.executable, "-c", code], env=env, cwd=tmp_path,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_asks_no_provider_and_ignores_read_mode(mode):
    provider = _Untouchable()
    fs = _client(mode, provider=provider)
    for value in FIXTURES:
        assert read_header(value) == read_header(bytes(value))  # type: ignore[arg-type]
        assert (read_header(value) is not None) is fs.is_ciphertext(value)
    assert provider.calls == []


# -- 7. allow-list independence -----------------------------------------------

def test_an_envelope_no_client_allows_is_still_reported():
    """The 0xFF02 fixture is SUITE_NOT_ALLOWED to every client this build can
    construct, and the accessor reports it anyway (spec §3.4: recognition is
    not authorization)."""
    fs = _client()
    assert 0xFF02 not in fs.allowed_suites
    with pytest.raises(SuiteNotAllowed):
        fs.decrypt(FF02, CTX)
    assert read_header(FF02) == HeaderFields(0xFF02, FF02_KEY_ID)


# -- 8. no aliasing -----------------------------------------------------------

def test_the_key_id_is_an_immutable_copy():
    operand = bytearray(SMALLEST_FF01)
    got = read_header(operand)
    assert got is not None and type(got.key_id) is bytes
    before = bytes(got.key_id)
    operand[3:19] = b"\xaa" * 16
    assert got.key_id == before
    assert read_header(operand).key_id == b"\xaa" * 16  # type: ignore[union-attr]
    with pytest.raises(AttributeError):
        got.key_id = b"\x00" * 16  # type: ignore[misc]


def test_the_key_id_does_not_alias_a_memoryview_operand():
    backing = bytearray(SMALLEST_FF01)
    got = read_header(memoryview(backing))
    assert got is not None
    backing[3] ^= 0xFF
    assert got.key_id == SMALLEST_FF01[3:19]


# -- 9. nothing to leak -------------------------------------------------------

def test_a_hostile_operand_leaves_no_trace(capsys, caplog, recwarn):
    marker = b"LEAK-CANARY-" * 20
    hostile = [marker, _with_first_byte(marker, 0x02),
               _with_first_byte(marker, 0x01), marker.decode(), None]
    with caplog.at_level(logging.DEBUG):
        for value in hostile:
            read_header(value)
    out, err = capsys.readouterr()
    assert "LEAK-CANARY" not in out + err
    assert not any("LEAK-CANARY" in r.getMessage() for r in caplog.records)
    assert len(recwarn) == 0


# -- 10. public reachability --------------------------------------------------

def test_reachable_from_the_package_root():
    assert fieldseal.read_header is read_header
    assert fieldseal.HeaderFields is HeaderFields
    assert "read_header" in fieldseal.__all__
    assert "HeaderFields" in fieldseal.__all__
