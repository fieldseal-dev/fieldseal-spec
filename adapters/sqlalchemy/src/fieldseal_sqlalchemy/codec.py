"""Value <-> bytes for an `Encrypted` column (`docs/31` §2.2, spec §3.6).

The core encrypts bytes; a column holds a `str`, an `int`, a `Decimal`, a
`date`. This module is the bridge, and it is fixed and non-executing: no
pickle, no general serializer, and a type it does not know is refused rather
than rendered through `str()`.

**A copy, on purpose** (`docs/31` §11 decision 2). The rendering and parsing
below are `fieldseal_django.codec`'s framework-free functions, copied, with the
Django field coercion replaced by a check of the Python type the column
declares. There is no shared package and no change to the core's surface. The
two copies are held together by the vectors: each adapter's suite runs the
whole `codec/` family (`MANIFEST.adapter_files`) through its own codec, so a
rendering that drifts in one copy goes red there (`tests/test_codec_vectors.py`).

**Stricter than the Django adapter on input.** Django coerces through the
inner field (`"042"` to `42`). Here the declared Python type is the contract:
an `int` column takes an `int`, a `Decimal` column a `Decimal`. Nothing is
coerced, so nothing is rounded or reinterpreted before it is encrypted.

Every refusal is raised outside any `except` block and carries no value (spec
§9): a decode error's `.object` holds the whole input, and a chained cause
prints in every traceback.
"""

from __future__ import annotations

import datetime as dt
import math
import re
import sys
from decimal import Decimal
from typing import Any

from .errors import FieldsealNotSupported

#: The Python types `Encrypted` maps, by identity (not `issubclass`): a
#: `StrEnum` is a `str` subclass and is refused at declaration, as are
#: `uuid.UUID`, `datetime.time`, `timedelta`, `dict`, `list` and JSON
#: (`docs/31` §2.2). `bool` and `datetime` are their own entries, so the
#: `int` and `date` entries never see them.
LOGICAL_TYPES: dict[type[Any], str] = {
    str: "string",
    bytes: "bytes",
    int: "int",
    Decimal: "decimal",
    float: "float",
    bool: "boolean",
    dt.date: "date",
    dt.datetime: "datetime",
}


def logical_type_of(python_type: object) -> str | None:
    """The spec §3.6 logical type `python_type` maps to, or None."""
    if not isinstance(python_type, type):
        return None
    return LOGICAL_TYPES.get(python_type)


def unmapped_message(python_type: object) -> str:
    name = getattr(python_type, "__qualname__", None) or type(python_type).__name__
    return (
        f"{name} has no spec §3.6 rendering. Encrypted() takes str, bytes, "
        "int, decimal.Decimal, float, bool, datetime.date or an aware "
        "datetime.datetime. Store anything else as a str your application "
        "renders itself (docs/31 §2.2).")


# -- write --------------------------------------------------------------------

def render(kind: str, value: Any) -> bytes:
    """Serialize `value` under spec §3.6 for a column of logical type `kind`.

    `None` is never rendered: the hook stores NULL as NULL (spec §10.2's
    NULL-preservation invariant) and does not call this for it.
    """
    if value is None:
        raise FieldsealNotSupported(
            "None cannot be encrypted: NULL is stored as NULL, never as an "
            "envelope of a placeholder")
    return _RENDER[kind](value)


def _wrong_type(kind: str, value: Any, want: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a column of spec §3.6 type `{kind}` takes {want}, not "
        f"{type(value).__name__}; nothing is coerced (docs/31 §2.2)")


def _render_string(value: Any) -> bytes:
    if not isinstance(value, str):
        raise _wrong_type("string", value, "str")
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        pass  # its `.object` is the whole string: not chained
    raise FieldsealNotSupported(
        "the string contains an unpaired surrogate, which is not a Unicode "
        "scalar value and has no UTF-8 encoding (spec §3.6)")


def _render_bytes(value: Any) -> bytes:
    if not isinstance(value, bytes):
        raise _wrong_type("bytes", value, "bytes (not bytearray or memoryview)")
    return bytes(value)


def _render_int(value: Any) -> bytes:
    if type(value) is not int:  # as fieldseal_django: no bool, no subclass
        raise _wrong_type("int", value, "int (not bool or a subclass)")
    try:
        return str(value).encode("ascii")
    except ValueError:
        pass  # raised outside the `except`, so nothing is chained
    raise FieldsealNotSupported(_digit_limit_message())


def _render_decimal(value: Any) -> bytes:
    if not isinstance(value, Decimal):
        raise _wrong_type(
            "decimal", value,
            "decimal.Decimal (a float would be rounded to binary64 first)")
    return render_decimal(value)


def _render_float(value: Any) -> bytes:
    if not isinstance(value, float):
        raise _wrong_type("float", value, "float")
    return render_float(value)


def _render_boolean(value: Any) -> bytes:
    if not isinstance(value, bool):
        raise _wrong_type("boolean", value, "bool")
    return b"true" if value else b"false"


def _render_date(value: Any) -> bytes:
    if not isinstance(value, dt.date) or isinstance(value, dt.datetime):
        raise _wrong_type("date", value, "datetime.date (not a datetime)")
    return value.isoformat().encode("ascii")


def _render_datetime(value: Any) -> bytes:
    if not isinstance(value, dt.datetime):
        raise _wrong_type("datetime", value, "datetime.datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise FieldsealNotSupported(
            "a naive datetime has no instant: spec §3.6 refuses rather than "
            "assuming a time zone. Pass an aware datetime")
    try:
        u = value.astimezone(dt.UTC)
    except OverflowError:
        u = None
    if u is None:
        raise FieldsealNotSupported("outside years 0001-9999 in UTC")
    return (f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:"
            f"{u.minute:02d}:{u.second:02d}.{u.microsecond:06d}Z").encode("ascii")


def render_decimal(d: Decimal) -> bytes:
    """Spec §3.6 canonical decimal. From `as_tuple()`, never `normalize()`,
    which rounds to the 28-digit context precision."""
    if not d.is_finite():
        raise FieldsealNotSupported("a decimal must be finite")
    sign, digit_tuple, exp = d.as_tuple()
    assert isinstance(exp, int)
    digits = "".join(map(str, digit_tuple)).lstrip("0")
    if not digits:
        return b"0"
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    if len(stripped) + exp > 131072 or -exp > 16383:
        # §3.6's bound, before any zero is written: "1E+999999999" is 12 bytes.
        raise FieldsealNotSupported(
            "a decimal is limited to 131,072 integer and 16,383 fractional "
            "digits (spec §3.6, Postgres numeric's limits)")
    if exp >= 0:
        body = stripped + "0" * exp
    else:
        point = len(stripped) + exp
        body = (stripped[:point] + "." + stripped[point:] if point > 0
                else "0." + "0" * -point + stripped)
    return (("-" if sign else "") + body).encode("ascii")


def render_float(x: float) -> bytes:
    """Spec §3.6: ECMA-262 Number::toString(x), with negative zero as `-0`.

    `repr` is CPython's shortest round-trip digit string; this lays those
    digits out by ECMAScript's rules, which is where CPython differs (it
    writes `1e+16` and `1e-07` where ECMAScript writes `10000000000000000`
    and `1e-7`).
    """
    if not math.isfinite(x):
        raise FieldsealNotSupported("a float must be finite")
    if x == 0:
        return b"-0" if math.copysign(1.0, x) < 0 else b"0"
    if x < 0:
        return b"-" + render_float(-x)
    mant, _, e = repr(x).partition("e")
    ip, _, fp = mant.partition(".")
    raw = (ip + fp).lstrip("0")
    s = raw.rstrip("0")
    k = len(s)
    n = k + int(e or 0) - len(fp) + (len(raw) - k)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * -n + s
    else:
        out = ((s if k == 1 else s[0] + "." + s[1:])
               + "e" + ("+" if n > 0 else "-") + str(abs(n - 1)))
    return out.encode("ascii")


# -- read ---------------------------------------------------------------------

def stored(kind: str, value: Any) -> bytes | None:
    """A stored value as the bytes the core is handed, or None where it has
    no §3.6 rendering as `kind`.

    The adapter writes only bytes, so any other value is legacy plaintext: on
    SQLite a value keeps its storage class when its column's type changes
    (#580). `bytes()` would turn the integer 3 into three zero bytes. Such a
    value is rendered as a write would render it, with the same refusals:
    nothing is coerced, so an integer in a `string` column and a float in a
    `decimal` one, whose scale it does not carry, have no rendering. Two
    values are not of their column's Python type and are still unambiguous.
    Text is its UTF-8, which `parse` then holds to the canonical rendering,
    and SQLite keeps a boolean as 0 or 1.
    """
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value)
    if isinstance(value, str) and kind != "bytes":
        kind = "string"
    elif kind == "boolean" and type(value) is int and value in (0, 1):
        value = bool(value)
    try:
        return render(kind, value)
    except FieldsealNotSupported:
        return None


def not_stored_message(kind: str, value: Any, label: str) -> str:
    return (
        f"{label}: the stored value is not an envelope: the database returned "
        f"{type(value).__name__}, not bytes, so it is legacy plaintext, which "
        f"this column's spec §3.6 `{kind}` type does not read from that. "
        "Nothing was decrypted. Either the column's declared type does not "
        "match what the legacy column holds, or the row needs migrating "
        "through a second column (docs/31 §2.2, §9).")


def parse(kind: str, raw: bytes, *, label: str | None = None,
          decrypted: bool = True) -> Any:
    """Inverse of `render`: refuse anything but the canonical rendering.

    `decrypted` says what `raw` is: True, the plaintext of an envelope that
    verified; False, a stored value that was not an envelope and that the
    core passed through under a non-strict read mode (spec §10.3). Either way
    a coerced value would hide the problem, and the message never carries the
    value (spec §9).
    """
    try:
        value = _PARSE[kind](raw)
    except _NotCanonical:
        value = _REFUSED
    except _DigitLimit:
        value = _OVER_DIGIT_LIMIT
    if value is _OVER_DIGIT_LIMIT:
        raise FieldsealNotSupported(
            (f"{label}: " if label else "") + _digit_limit_message())
    if value is _REFUSED:
        raise _refuse(kind, label, decrypted)
    return value


_INT = re.compile(r"0|-?[1-9][0-9]*")
_DECIMAL = re.compile(r"-?(0|[1-9][0-9]{0,131071})(\.[0-9]{0,16382}[1-9])?")
_FLOAT = re.compile(r"-?[0-9]+(\.[0-9]+)?(e[+-][0-9]+)?")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_DATETIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


class _NotCanonical(Exception):
    """The bytes are not §3.6's rendering. Carries nothing: `parse` words the
    refusal, because only it knows whether the bytes were decrypted."""


class _DigitLimit(Exception):
    """The bytes are a canonical `int`, but longer than this interpreter
    converts (`sys.get_int_max_str_digits()`, Python 3.11+). Spec §3.6's
    `int` is unbounded, so this is not `_NotCanonical`: the row is fine and
    the limit is the interpreter's (#484)."""


#: What `parse` holds when the int is over the digit limit.
_OVER_DIGIT_LIMIT: Any = object()


def _digit_limit_message() -> str:
    """The refusal for an `int` over Python's int/str conversion limit, on
    either side. It names the limit, never the value (spec §9)."""
    return (
        "the int has more decimal digits than this Python converts between "
        f"int and str (sys.get_int_max_str_digits() is "
        f"{sys.get_int_max_str_digits()}). Spec §3.6's `int` is unbounded, "
        "so the value is not wrong; raise the limit with "
        "sys.set_int_max_str_digits() or PYTHONINTMAXSTRDIGITS if such "
        "values are expected.")


#: What `parse` holds when the parse refused, so it raises outside `except`.
_REFUSED: Any = object()


def _refuse(kind: str, label: str | None,
            decrypted: bool) -> FieldsealNotSupported:
    where = f"{label}: " if label else ""
    if decrypted:
        return FieldsealNotSupported(
            f"{where}the decrypted value is not spec §3.6's canonical "
            f"`{kind}` rendering. The envelope was authentic, so this is not "
            "tampering: the row was written by something that does not "
            "render §3.6, or the column's declared type changed after it was "
            "written. Changing the type is a new plaintext encoding and "
            "needs a backfill, not an edit.")
    return FieldsealNotSupported(
        f"{where}the stored value is not an envelope: it is legacy plaintext "
        "the core passed through under the read mode (spec §10.3), and its "
        f"bytes are not this column's spec §3.6 `{kind}` rendering. Nothing "
        "was decrypted. Either the row needs migrating "
        "(`tools/backfill/PROCEDURE.md`), or the column's declared type does "
        "not match what the legacy column holds.")


def _ascii(raw: bytes) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        raise _NotCanonical() from None


def _parse_string(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _NotCanonical() from None


def _parse_bytes(raw: bytes) -> bytes:
    return bytes(raw)


def _parse_int(raw: bytes) -> int:
    s = _ascii(raw)
    if not _INT.fullmatch(s):
        raise _NotCanonical()
    try:
        return int(s)
    except ValueError:
        pass  # Python's int/str digit limit; not chained (see `_DigitLimit`)
    raise _DigitLimit()


def _parse_decimal(raw: bytes) -> Decimal:
    s = _ascii(raw)
    if s == "-0" or not _DECIMAL.fullmatch(s):
        raise _NotCanonical()
    return Decimal(s)


def _parse_float(raw: bytes) -> float:
    s = _ascii(raw)
    if not _FLOAT.fullmatch(s):
        raise _NotCanonical()
    x = float(s)
    if not math.isfinite(x) or render_float(x) != raw:
        raise _NotCanonical()
    return x


def _parse_boolean(raw: bytes) -> bool:
    if raw == b"true":
        return True
    if raw == b"false":
        return False
    raise _NotCanonical()


def _parse_date(raw: bytes) -> dt.date:
    s = _ascii(raw)
    if not _DATE.fullmatch(s):
        raise _NotCanonical()
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        raise _NotCanonical() from None


def _parse_datetime(raw: bytes) -> dt.datetime:
    s = _ascii(raw)
    if not _DATETIME.fullmatch(s):
        raise _NotCanonical()
    try:
        return dt.datetime(int(s[0:4]), int(s[5:7]), int(s[8:10]),
                           int(s[11:13]), int(s[14:16]), int(s[17:19]),
                           int(s[20:26]), tzinfo=dt.UTC)
    except ValueError:  # year 0000, hour 24, second 60, February 30
        raise _NotCanonical() from None


_RENDER = {
    "string": _render_string, "bytes": _render_bytes, "int": _render_int,
    "decimal": _render_decimal, "float": _render_float,
    "boolean": _render_boolean, "date": _render_date,
    "datetime": _render_datetime,
}
_PARSE = {
    "string": _parse_string, "bytes": _parse_bytes, "int": _parse_int,
    "decimal": _parse_decimal, "float": _parse_float,
    "boolean": _parse_boolean, "date": _parse_date,
    "datetime": _parse_datetime,
}
