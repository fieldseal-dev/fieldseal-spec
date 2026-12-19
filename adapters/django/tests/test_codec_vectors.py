"""The `codec/` vector family (spec §3.6) through this adapter's real codec.

`MANIFEST.adapter_files` is the adapter half of the suite: a core never sees a
logical type, so these vectors bind adapters. Every vector either runs or is
skipped for a platform capability this adapter does not have -- never skipped
for any other reason, and never counted as passed when skipped.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import sys
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from django.db import models

from fieldseal_django import codec
from fieldseal_django.errors import FieldsealConfigurationError, FieldsealNotSupported
from fieldseal_django.fields import Encrypted

VECTORS = Path(__file__).resolve().parents[3] / "vectors"

#: What CPython and Django can represent (docs/08 §4.8). The two capabilities
#: this adapter lacks -- date-as-utc-midnight-instant, millisecond-instants --
#: describe JavaScript's Date, and their vectors are skipped here with that
#: reason.
CAPABILITIES = {"calendar-date", "microsecond-instants", "naive-datetimes"}

FIELDS: dict[str, models.Field[Any, Any]] = {
    "string": models.TextField(),
    "bytes": models.BinaryField(),
    "int": models.BigIntegerField(),
    "decimal": models.DecimalField(max_digits=40, decimal_places=10),
    "float": models.FloatField(),
    "boolean": models.BooleanField(),
    "date": models.DateField(),
    "datetime": models.DateTimeField(),
}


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
    t, field, exp = vec["logical_type"], FIELDS[vec["logical_type"]], vec["expected"]
    if vec["direction"] == "write":
        value = _value(t, vec["input"])
        if exp.get("refused"):
            with pytest.raises(FieldsealNotSupported):
                codec.to_bytes(field, value)
        else:
            assert codec.to_bytes(field, value).hex() == exp["plaintext"]
    else:
        raw = bytes.fromhex(vec["plaintext"])
        if exp.get("refused"):
            with pytest.raises(FieldsealNotSupported):
                codec.from_bytes(field, raw)
        else:
            _assert_value(t, codec.from_bytes(field, raw), exp["value"])


def test_every_skip_is_a_capability_skip() -> None:
    """A skip for any reason but a missing capability would be a vector this
    adapter silently does not run (docs/08 §5 item 7)."""
    skipped = [v["id"] for v in VECS if set(v["requires"]) - CAPABILITIES]
    assert len(VECS) == 133 and len(skipped) == 4, (len(VECS), skipped)


@pytest.mark.parametrize("inner", [
    models.UUIDField(), models.TimeField(), models.DurationField(),
    models.JSONField(), models.GenericIPAddressField(),
], ids=lambda f: type(f).__name__)
def test_unpinned_types_are_refused_at_declaration(
        inner: models.Field[Any, Any]) -> None:
    with pytest.raises(FieldsealConfigurationError, match="no spec §3.6 rendering"):
        Encrypted(inner, column_uuid="0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")


@pytest.mark.parametrize(("inner", "kind"), [
    (models.EmailField(), "string"), (models.SlugField(), "string"),
    (models.URLField(), "string"), (models.SmallIntegerField(), "int"),
    (models.PositiveBigIntegerField(), "int"), (models.DateTimeField(), "datetime"),
    (models.DateField(), "date"), (models.BooleanField(), "boolean"),
], ids=lambda x: type(x).__name__ if isinstance(x, models.Field) else x)
def test_subclasses_map_to_their_logical_type(
        inner: models.Field[Any, Any], kind: str) -> None:
    field = Encrypted(inner, column_uuid="0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")
    assert field.logical_type == kind


def test_equal_decimals_index_identically() -> None:
    """G25's same-adapter finding: before §3.6, 1.5 and 1.50 were different
    plaintexts and so different blind-index values."""
    f = FIELDS["decimal"]
    assert codec.to_bytes(f, Decimal("1.5")) == codec.to_bytes(f, Decimal("1.50")) \
        == codec.to_bytes(f, "1.500") == b"1.5"


def test_a_read_past_the_integer_bound_is_refused() -> None:
    """§3.6's integer bound on read, which no vector pins (#481)."""
    f = FIELDS["decimal"]
    assert codec.from_bytes(f, b"1" + b"0" * 131071) == Decimal("1E+131071")
    with pytest.raises(FieldsealNotSupported):
        codec.from_bytes(f, b"1" + b"0" * 131072)


def test_float_is_refused_for_a_decimal_column() -> None:
    with pytest.raises(FieldsealNotSupported, match="not a decimal"):
        codec.to_bytes(FIELDS["decimal"], 0.1)


@pytest.mark.parametrize(("inner", "value", "canonical"), [
    (models.DecimalField(max_digits=10, decimal_places=2), "1.50", b"1.5"),
    (models.IntegerField(), "042", b"42"),
    (models.FloatField(), "1.50", b"1.5"),
    (models.BooleanField(), "True", b"true"),
    (models.DateField(), "2026-09-08", b"2026-09-08"),
], ids=lambda x: type(x).__name__ if isinstance(x, models.Field) else None)
def test_index_operand_is_the_encrypted_rendering_for_str_input(
        inner: models.Field[Any, Any], value: str, canonical: bytes) -> None:
    """Reviewer 3 on #133: `index_operand` passed every `str` through raw, so
    a `DecimalField` written as "1.50" was encrypted as 1.5 and indexed as
    "1.50" -- a lookup miss §7.5 cannot repair. Only a `string` column's value
    is text to the core; every other type's index operand is exactly the
    bytes the write path encrypts."""
    field = Encrypted(inner, column_uuid="0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")
    assert field.index_operand(value) == codec.to_bytes(inner, value) == canonical


def test_index_operand_keeps_text_as_text_for_a_string_column() -> None:
    """G16 part A is unchanged: a `string` column's value reaches the core as
    `str`, so an unpaired surrogate is refused there as INVALID_ARGUMENT."""
    field = Encrypted(
        models.TextField(), column_uuid="0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b")
    assert field.index_operand("1.50") == "1.50"


@pytest.mark.parametrize(("field", "value", "leaks"), [
    # Django's own coercion error quotes the input.
    (models.IntegerField(), "SECRET-42", ["SECRET"]),
    (models.DecimalField(max_digits=10, decimal_places=2), "SECRET.1", ["SECRET"]),
    (models.DateField(), "SECRET-date", ["SECRET"]),
    # Non-finite values: nothing sensitive, but no value at all is the rule.
    (models.DecimalField(max_digits=10, decimal_places=2), Decimal("NaN"), ["NaN"]),
    (models.FloatField(), float("inf"), ["inf"]),
    # The encode error's `.object` is the whole string.
    (models.CharField(), "SECRET-name\ud800", ["SECRET"]),
], ids=["int-coercion", "decimal-coercion", "date-coercion", "decimal-nan",
        "float-inf", "string-surrogate"])
def test_a_refused_write_never_carries_the_value(
        field: models.Field[Any, Any], value: Any, leaks: list[str]) -> None:
    """Spec §9: an error message never includes plaintext. Not the refusal's
    own text, and no original error attached to it either: a chained cause
    prints in every traceback, and a hidden `__context__` is still there for
    any tool that walks it."""
    with pytest.raises(FieldsealNotSupported) as e:
        codec.to_bytes(field, value)
    for leak in leaks:
        assert leak not in str(e.value)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


@pytest.mark.parametrize(("field", "raw"), [
    (models.TextField(), b"SECRET-\xff"),
    (models.IntegerField(), b"SECRET-42"),
    (models.DateField(), b"2026-02-30"),
], ids=["string-not-utf8", "int-not-canonical", "date-not-a-day"])
@pytest.mark.parametrize("decrypted", [True, False], ids=["decrypted", "passed"])
def test_a_refused_read_never_carries_the_value(
        field: models.Field[Any, Any], raw: bytes, decrypted: bool) -> None:
    """The read side of the same rule (#299): the decode error behind a
    refusal holds the whole value in its `.object`."""
    with pytest.raises(FieldsealNotSupported) as e:
        codec.from_bytes(field, raw, label="Thing.v", decrypted=decrypted)
    assert "SECRET" not in str(e.value) and "02-30" not in str(e.value)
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
    """`to_bytes` already typed this one; the refusal now names the limit,
    the same words as on read, rather than a bare ValueError's class."""
    with pytest.raises(FieldsealNotSupported, match="get_int_max_str_digits") as e:
        codec.to_bytes(FIELDS["int"], 10 ** _LIMIT)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


@pytest.mark.parametrize("decrypted", [True, False], ids=["decrypted", "passed"])
def test_an_int_over_the_digit_limit_is_a_typed_refusal_on_read(
        digit_limit: None, decrypted: bool) -> None:
    """Spec §3.6's `int` is unbounded, but `int()` refuses past
    `sys.get_int_max_str_digits()` with a plain ValueError, which escaped
    `from_bytes` untyped before #484. The bytes are canonical, so the
    refusal names the limit rather than calling the row non-canonical."""
    raw = b"9" * (_LIMIT + 1)
    with pytest.raises(FieldsealNotSupported, match="get_int_max_str_digits") as e:
        codec.from_bytes(FIELDS["int"], raw, label="Thing.v", decrypted=decrypted)
    assert "Thing.v" in str(e.value)
    assert "canonical" not in str(e.value)
    assert "9999" not in str(e.value)
    assert e.value.__cause__ is None
    assert e.value.__context__ is None


def test_an_int_at_the_digit_limit_still_round_trips(digit_limit: None) -> None:
    value = 10 ** (_LIMIT - 1)  # exactly _LIMIT digits
    field = FIELDS["int"]
    assert codec.from_bytes(field, codec.to_bytes(field, value)) == value
