"""The legacy values of the two-column shape, by the ORM's ordinary read
(PROCEDURE §6.3 step 1), with a value the client cannot convert pinned on
the one row and column that holds it (§5.2 step 6, §7.4, #436).

On SQLite a column keeps whatever storage class a value was written in, so a
`DecimalField` or `DateTimeField` column can hold text, or a blob, that the
backend's converters refuse on the client after the database returned the
rows. Measured on Django 5.2.20 and 6.1.4 (#436): text in a `DecimalField`
raises `TypeError` on 5.2 and `decimal.InvalidOperation` on 6.1, an
overflowing one (`'1e999'`) `InvalidOperation` on both, a blob `TypeError`,
and text with a date's shape and invalid parts in a `DateTimeField`
`ValueError`. Raised inside one `values_list`, any of them ended the whole
run. Some of these messages can quote the stored value, so none is ever
printed or kept: only a code is.

Some arrive as a database error from the driver, raised on the client while
it reads a fetched result, and quoting the value (review of #446): on SQLite,
text that is not UTF-8 in a text column (`sqlite3.OperationalError`, "Could
not decode to UTF-8 column … with text …", which carries no SQLite error
code), and on Postgres under psycopg 3, a `timestamptz` holding `infinity`,
`-infinity` or a year past 9999 (`psycopg.DataError` with no SQLSTATE: the
server sent the value and the client's loader refused it). Neither touches
the transaction, so `client_side` tells them from the database's own errors
and they fail alone too, as §7.4 names: "a driver's data exception raised
while it reads a fetched result". Any other database error is not caught.
Under psycopg2, unmeasured, every database error still aborts the batch.

Not every bad legacy value raises (#445). On SQLite, text in a
`DateTimeField` that has no date's shape reads as `None`, a REAL in an
`IntegerField` reads as a float (which the codec then truncated: 12.5 was
encrypted as 12). `checked` catches these after the read: a value whose
read is not the legacy field's type, or `None` where the database holds a
value, is `RENDERING_REFUSED` too. On Postgres the column types are
enforced and the check never fires. One case it cannot see: in a
`BooleanField` column, the SQLite driver's own converter reads every value
but 1 as `False` (text, 2, 0.5), which is a bool like any other.
"""

from __future__ import annotations

import datetime
import decimal
import importlib
import sqlite3
import uuid
from collections.abc import Iterable
from typing import Any

from django.db import Error as DatabaseError


def _psycopg_data_error() -> type[Exception] | None:
    """psycopg 3's `DataError`, where psycopg 3 is installed. Django's
    Postgres backend may run on psycopg2 instead, or there may be none, so
    it is looked up rather than imported, and typing does not need it."""
    try:
        module = importlib.import_module("psycopg")
    except ImportError:
        return None
    error: type[Exception] = module.DataError
    return error


_PSYCOPG_DATA_ERROR = _psycopg_data_error()


class Unreadable:
    """A legacy value the client could not read: its PROCEDURE §7.4 code
    stands where the value would. It holds no part of the value."""

    __slots__ = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code

    def __repr__(self) -> str:
        return f"Unreadable({self.code!r})"


def conversion_code(e: Exception) -> str:
    """PROCEDURE §7.4's code for an error a one-field read raised without
    the database: `RENDERING_REFUSED` for a conversion of the fetched value
    the client refused (`TypeError`, `ValueError`, or an `ArithmeticError`,
    which takes in `decimal.InvalidOperation` and `OverflowError`), and
    `INTERNAL` for anything else, which this frontend cannot tell is a
    refusal of the value (#418)."""
    if isinstance(e, TypeError | ValueError | ArithmeticError):
        return "RENDERING_REFUSED"
    return "INTERNAL"


def client_side(e: DatabaseError) -> bool:
    """Whether a database error is the driver refusing a fetched value on
    the client, which leaves the transaction usable, rather than an error of
    the database's own: an SQLite error with no SQLite error code (its
    decoding of a text value), or a psycopg 3 `DataError` with no SQLSTATE
    (its loader's refusal; one the server raised carries its SQLSTATE).
    Django keeps the driver's error as `__cause__`."""
    cause = e.__cause__
    if isinstance(cause, sqlite3.OperationalError):
        return getattr(cause, "sqlite_errorcode", None) is None
    if _PSYCOPG_DATA_ERROR is not None and isinstance(cause,
                                                       _PSYCOPG_DATA_ERROR):
        return getattr(cause, "sqlstate", None) is None
    return False


def read(queryset: Any, keys: Iterable[Any],
         names: list[str]) -> dict[Any, tuple[Any, ...]]:
    """The legacy columns `names` of the rows whose keys are `keys`, by key.

    One read for all of them. If the client cannot convert what it returned,
    each row is read again alone, and a row that fails alone is read one
    field at a time, so that an unreadable value is an `Unreadable` in its
    own row and field and every other value is read. A row gone between the
    reads is absent, as it would be from the one read. A database error is
    not caught, at whichever read raises it, unless `client_side` says the
    driver raised it on a fetched value: otherwise it aborts the batch
    (§5.4).
    """
    keys = list(dict.fromkeys(keys))
    if not names or not keys:
        return {}
    try:
        return {record[0]: record[1:] for record in
                queryset.filter(pk__in=keys).values_list("pk", *names)}
    except DatabaseError as e:
        if not client_side(e):
            raise
    except Exception:  # noqa: BLE001, S110 - found again row by row below
        pass
    out: dict[Any, tuple[Any, ...]] = {}
    for key in keys:
        row = queryset.filter(pk=key)
        try:
            found = list(row.values_list(*names))
        except DatabaseError as e:
            if not client_side(e):
                raise
            found = None
        except Exception:  # noqa: BLE001, S112 - found again field by field
            found = None
        if found is not None:
            if found:
                out[key] = tuple(found[0])
            continue
        values: list[Any] = []
        for name in names:
            try:
                one = list(row.values_list(name, flat=True))
            except DatabaseError as e:
                if not client_side(e):
                    raise
                values.append(Unreadable("RENDERING_REFUSED"))
                continue
            except Exception as e:  # noqa: BLE001 - a value failure, by its code
                values.append(Unreadable(conversion_code(e)))
                continue
            if not one:
                break
            values.append(one[0])
        else:
            out[key] = tuple(values)
    return out


_INTS = ("IntegerField", "BigIntegerField", "SmallIntegerField",
         "PositiveIntegerField", "PositiveBigIntegerField",
         "PositiveSmallIntegerField", "AutoField", "BigAutoField",
         "SmallAutoField")
_STRS = ("CharField", "TextField", "SlugField", "FilePathField",
         "GenericIPAddressField", "IPAddressField", "URLField", "EmailField")


def _of_type(internal: str, value: Any) -> bool | None:
    """Whether `value` is what the ORM's read of a field of `internal`
    type returns, or None for a type this module does not check."""
    if internal in _INTS:
        return isinstance(value, int) and not isinstance(value, bool)
    if internal == "FloatField":
        return (isinstance(value, float | int)
                and not isinstance(value, bool))
    if internal == "DecimalField":
        return isinstance(value, decimal.Decimal)
    if internal == "BooleanField":
        return isinstance(value, bool)
    if internal == "DateTimeField":
        return isinstance(value, datetime.datetime)
    if internal == "DateField":
        return (isinstance(value, datetime.date)
                and not isinstance(value, datetime.datetime))
    if internal == "TimeField":
        return isinstance(value, datetime.time)
    if internal in _STRS:
        return isinstance(value, str)
    if internal == "BinaryField":
        return isinstance(value, bytes | bytearray | memoryview)
    if internal == "UUIDField":
        return isinstance(value, uuid.UUID)
    return None


def checked(field: Any, value: Any, stored_null: bool | None) -> Any:
    """`value`, the ORM's read of legacy `field`, or an `Unreadable` if the
    read changed it without raising (#445): `None` where the database holds
    a value (`stored_null` is False), or a value that is not the field's
    type. `stored_null` is what the raw select saw, or None if unknown. A
    field whose type this module does not know is not checked."""
    if isinstance(value, Unreadable):
        return value
    if value is None:
        return (Unreadable("RENDERING_REFUSED") if stored_null is False
                else value)
    if _of_type(field.get_internal_type(), value) is False:
        return Unreadable("RENDERING_REFUSED")
    return value
