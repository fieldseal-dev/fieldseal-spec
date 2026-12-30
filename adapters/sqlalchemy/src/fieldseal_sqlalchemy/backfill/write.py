"""The statement every job writes with (`docs/31` §12.4).

An `UPDATE` by key over a stand-in for the installed table. The stand-in
carries the named columns only, each encrypted or index column under the type
object of the installed column, so the values bind through the same guards as
the application's: a `Sealed` or an `IndexValue` made for that column, or
`None`. It is a stand-in and not the `Table` because an `UPDATE` on the
`Table` fires every `onupdate` of it, which would change an `updated_at` on
every row a backfill touches.

The engine hook refuses a write to a stand-in. `Installation.private_write`
lets one through, by the identity of the statement, for one execution.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import sqlalchemy as sa
from sqlalchemy.sql.dml import Update


def _key(position: int) -> str:
    return f"fieldseal_key_{position}"


def _set(position: int) -> str:
    # not the column's name, which SQLAlchemy reserves in an UPDATE
    return f"fieldseal_set_{position}"


class ColumnWrite:
    """`UPDATE table SET <columns> WHERE <key>`, for one list of columns."""

    def __init__(self, table: sa.Table, key: Sequence[str],
                 columns: Sequence[str]) -> None:
        if not key or not columns:
            raise ValueError("a write needs a key and at least one column")
        self._table = table
        self._key = tuple(key)
        self._columns = tuple(columns)

    def statement(self) -> Update:
        """A new statement. Each one is let through the hook once, so each
        execution takes its own."""
        t = self._table
        twin = sa.table(
            t.name,
            *(sa.column(t.c[k].name, t.c[k].type)
              for k in dict.fromkeys((*self._key, *self._columns))),
            schema=t.schema)
        stmt = sa.update(twin).values({
            twin.c[t.c[k].name]: sa.bindparam(_set(i), type_=t.c[k].type)
            for i, k in enumerate(self._columns)})
        for i, k in enumerate(self._key):
            stmt = stmt.where(
                twin.c[t.c[k].name] == sa.bindparam(
                    _key(i), type_=t.c[k].type))
        return stmt

    def row(self, key: Sequence[Any], values: Mapping[str, Any],
            ) -> dict[str, Any]:
        """The parameters of one row: exactly the statement's columns."""
        if len(key) != len(self._key) or set(values) != set(self._columns):
            raise ValueError("the row does not match the statement's columns")
        return {**{_set(i): values[k] for i, k in enumerate(self._columns)},
                **{_key(i): v for i, v in enumerate(key)}}
