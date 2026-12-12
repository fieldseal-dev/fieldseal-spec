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

Not every bad legacy value raises. Text in a `DateTimeField` that has no
date's shape reads as `None`, and a REAL in an `IntegerField` reads as a
float: silent misreads, which this module cannot see and does not claim to
(#435).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.db import Error as DatabaseError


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


def read(queryset: Any, keys: Iterable[Any],
         names: list[str]) -> dict[Any, tuple[Any, ...]]:
    """The legacy columns `names` of the rows whose keys are `keys`, by key.

    One read for all of them. If the client cannot convert what it returned,
    each row is read again alone, and a row that fails alone is read one
    field at a time, so that an unreadable value is an `Unreadable` in its
    own row and field and every other value is read. A row gone between the
    reads is absent, as it would be from the one read. A database error is
    not caught, at whichever read raises it: it aborts the batch (§5.4).
    """
    keys = list(dict.fromkeys(keys))
    if not names or not keys:
        return {}
    try:
        return {record[0]: record[1:] for record in
                queryset.filter(pk__in=keys).values_list("pk", *names)}
    except DatabaseError:
        raise
    except Exception:  # noqa: BLE001, S110 - found again row by row below
        pass
    out: dict[Any, tuple[Any, ...]] = {}
    for key in keys:
        row = queryset.filter(pk=key)
        try:
            found = list(row.values_list(*names))
        except DatabaseError:
            raise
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
            except DatabaseError:
                raise
            except Exception as e:  # noqa: BLE001 - a value failure, by its code
                values.append(Unreadable(conversion_code(e)))
                continue
            if not one:
                break
            values.append(one[0])
        else:
            out[key] = tuple(values)
    return out
