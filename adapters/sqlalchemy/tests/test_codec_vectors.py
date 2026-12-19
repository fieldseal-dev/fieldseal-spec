"""The `codec/` vector family (spec §3.6) through this adapter's codec.

The codec is a copy of the Django adapter's (`docs/31` §11 decision 2); these
vectors are what hold the two copies together. Every vector either runs or is
skipped for a platform capability this adapter does not have, never for any
other reason, and never counted as passed when skipped.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import sys
import uuid
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from fieldseal_sqlalchemy import Encrypted, FieldsealConfigurationError, codec
from fieldseal_sqlalchemy.errors import FieldsealNotSupported

VECTORS = Path(__file__).resolve().parents[3] / "vectors"

#: What CPython represents (docs/08 §4.8): the same set as the Django adapter.
CAPABILITIES = {"calendar-date", "microsecond-instants", "naive-datetimes"}


def _adapter_vectors() -> list[dict[str, Any]]:
    manifest = json.loads((VECTORS / "MANIFEST.json").read_text("utf-8"))
    out = []
    for entry in manifest["adapter_files"]:
        raw = (VECTORS / entry["path"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]
        doc = json.loads(raw)
        assert doc["status"] == "pinned"
        out.extend(doc["vectors"])
    return out


VECS = _adapter_vectors()


def _value(t: str, lit: dict[str, Any]) -> Any:
    if t == "string":
        if "utf16" in lit:
            return bytes.fromhex(lit["utf16"]).decode("utf-16-be", "surrogatepass")
        return lit["text"]
    if t == "bytes":
        return bytes.fromhex(lit["hex"])
    if t == "int":
        return int(lit["decimal"])
    if t == "decimal":
        return Decimal(lit["decimal"])
    if t == "float":
        return struct.unpack(">d", bytes.fromhex(lit["binary64"]))[0]
    if t == "boolean":
        return lit["boolean"]
    if "naive" in lit:
        return dt.datetime.fromisoformat(lit["naive"])
    if t == "date":
        return dt.date.fromisoformat(lit["date"])
    if t == "datetime":
        return dt.datetime.fromisoformat(lit["instant"])
    raise AssertionError((t, lit))


def _assert_value(t: str, got: Any, lit: dict[str, Any]) -> None:
    want = _value(t, lit)
    if t == "float":
        assert struct.pack(">d", got) == struct.pack(">d", want)
    elif t == "decimal":
        assert isinstance(got, Decimal) and got.as_tuple() == want.as_tuple()
    elif t == "datetime":
        assert got == want and got.utcoffset() == dt.timedelta(0)
    else:
        assert type(got) is type(want) and got == want


@pytest.mark.parametrize("vec", VECS, ids=[v["id"] for v in VECS])
def test_codec_vector(vec: dict[str, Any]) -> None:
    missing = set(vec["requires"]) - CAPABILITIES
    if missing:
        pytest.skip(f"platform capability not held: {sorted(missing)}")
    t, exp = vec["logical_type"], vec["expected"]
    if vec["direction"] == "write":
        value = _value(t, vec["input"])
        if exp.get("refused"):
            with pytest.raises(FieldsealNotSupported):
                codec.render(t, value)
        else:
            assert codec.render(t, value).hex() == exp["plaintext"]
    else:
        raw = bytes.fromhex(vec["plaintext"])
        if exp.get("refused"):
            with pytest.raises(FieldsealNotSupported):
                codec.parse(t, raw)
        else:
            _assert_value(t, codec.parse(t, raw), exp["value"])


def test_every_skip_is_a_capability_skip() -> None:
    """A skip for any reason but a missing capability would be a vector this
    adapter silently does not run (docs/08 §5 item 7)."""
    skipped = [v["id"] for v in VECS if set(v["requires"]) - CAPABILITIES]
    assert len(VECS) == 133 and len(skipped) == 4, (len(VECS), skipped)


@pytest.mark.parametrize("t", [uuid.UUID, dt.time, dt.timedelta, dict, list,
                               object], ids=lambda t: t.__name__)
def test_unmapped_types_are_refused_at_declaration(t: type[Any]) -> None:
    with pytest.raises(FieldsealConfigurationError,
                       match="no spec §3.6 rendering") as e:
        Encrypted(t, column="018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a51")
    assert e.value.findings[0][0] == "FS-S005"


def test_a_str_subclass_is_refused() -> None:
    """Types map by identity (`docs/31` §2.2): a `StrEnum` would render
    through `str()` of its member, not its value."""
    import enum

    class Colour(enum.StrEnum):
        RED = "red"

    with pytest.raises(FieldsealConfigurationError):
        Encrypted(Colour, column="018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a51")


@pytest.mark.parametrize(("kind", "value"), [
    ("int", "42"), ("int", True), ("int", 4.0),
    ("int", __import__("enum").IntEnum("Answer", {"YES": 1}).YES),
    ("decimal", 0.1),
    ("decimal", "1.5"), ("float", 1), ("float", Decimal("1.5")),
    ("boolean", 1), ("date", dt.datetime(2026, 1, 1, tzinfo=dt.UTC)),
    ("datetime", dt.datetime(2026, 1, 1)), ("string", b"x"), ("bytes", "x"),
])
def test_nothing_is_coerced(kind: str, value: Any) -> None:
    """Stricter than the Django copy on input: the declared Python type is the
    contract, so a value of another type is refused, not converted."""
    with pytest.raises(FieldsealNotSupported):
        codec.render(kind, value)


def test_a_read_past_the_integer_bound_is_refused() -> None:
    """§3.6's integer bound on read, which no vector pins (#481)."""
    assert codec.parse("decimal", b"1" + b"0" * 131071) == Decimal("1E+131071")
    with pytest.raises(FieldsealNotSupported):
        codec.parse("decimal", b"1" + b"0" * 131072)


def test_equal_decimals_render_identically() -> None:
    assert codec.render("decimal", Decimal("1.5")) == codec.render(
        "decimal", Decimal("1.50")) == b"1.5"


@pytest.mark.parametrize(("kind", "value", "leaks"), [
    ("decimal", Decimal("NaN"), ["NaN"]),
    ("float", float("inf"), ["inf"]),
    ("string", "SECRET-name\ud800", ["SECRET"]),
    ("int", "SECRET-42", ["SECRET"]),
], ids=["decimal-nan", "float-inf", "string-surrogate", "int-wrong-type"])
def test_a_refused_write_never_carries_the_value(
        kind: str, value: Any, leaks: list[str]) -> None:
    """Spec §9: no plaintext in an error, and nothing chained behind it."""
    with pytest.raises(FieldsealNotSupported) as e:
        codec.render(kind, value)
    for leak in leaks:
        assert leak not in str(e.value)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


@pytest.mark.parametrize(("kind", "raw"), [
    ("string", b"SECRET-\xff"),
    ("int", b"SECRET-42"),
    ("date", b"2026-02-30"),
], ids=["string-not-utf8", "int-not-canonical", "date-not-a-day"])
@pytest.mark.parametrize("decrypted", [True, False], ids=["decrypted", "passed"])
def test_a_refused_read_never_carries_the_value(
        kind: str, raw: bytes, decrypted: bool) -> None:
    with pytest.raises(FieldsealNotSupported) as e:
        codec.parse(kind, raw, label="Thing.v", decrypted=decrypted)
    assert "SECRET" not in str(e.value) and "02-30" not in str(e.value)
    assert "Thing.v" in str(e.value)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


# -- Python's int/str digit limit (#484) ----------------------------------

#: The CPython default, set explicitly so the tests do not depend on how the
#: runner's interpreter was started.
_LIMIT = 4300


@pytest.fixture
def digit_limit() -> Iterator[None]:
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(_LIMIT)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(before)


def test_an_int_over_the_digit_limit_is_a_typed_refusal_on_write(
        digit_limit: None) -> None:
    """Spec §3.6's `int` is unbounded, but `str()` refuses past
    `sys.get_int_max_str_digits()` with a plain ValueError. Before #484 that
    escaped `render` untyped; it is now the not-supported error, naming the
    limit, with nothing chained."""
    with pytest.raises(FieldsealNotSupported, match="get_int_max_str_digits") as e:
        codec.render("int", 10 ** _LIMIT)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


@pytest.mark.parametrize("decrypted", [True, False], ids=["decrypted", "passed"])
def test_an_int_over_the_digit_limit_is_a_typed_refusal_on_read(
        digit_limit: None, decrypted: bool) -> None:
    """The same on read: the bytes are a canonical `int`, so the refusal
    names the limit rather than calling the row non-canonical."""
    raw = b"9" * (_LIMIT + 1)
    with pytest.raises(FieldsealNotSupported, match="get_int_max_str_digits") as e:
        codec.parse("int", raw, label="Thing.v", decrypted=decrypted)
    assert "Thing.v" in str(e.value)
    assert "canonical" not in str(e.value)
    assert "9999" not in str(e.value)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


def test_an_int_at_the_digit_limit_still_round_trips(digit_limit: None) -> None:
    value = 10 ** (_LIMIT - 1)  # exactly _LIMIT digits
    assert codec.parse("int", codec.render("int", value)) == value
    assert codec.parse("int", codec.render("int", -value)) == -value
