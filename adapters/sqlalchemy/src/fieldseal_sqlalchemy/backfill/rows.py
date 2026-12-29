"""The batch's select, and the legacy values of the two-column shape
(PROCEDURE §5.2 step 4, §6.3 step 1; `docs/31` §12.7).

Stored bytes cannot be read through the installed `Table`, whose columns
decrypt, so the select is over a stand-in with untyped columns. A legacy
column is read through its own type, which is what an application's select
gives, and an unreadable one fails its own value and not the batch.

**A value the read changes without an error.** The codec coerces nothing, so
a legacy value of another Python type than the target's is refused there. Four
reads keep the type and change the value: a `Boolean` on SQLite reads any
number but 0 as `True`, and a `Numeric` or a `Float` can round. Those columns
are selected twice, through the type and raw, and refused where the two
differ. A NULL read where the column holds a value is refused too.
"""

from __future__ import annotations

import decimal
import enum
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from .base import BackfillError
from .catalog import KeyColumn, encode_key


class Unreadable:
    """A value the read refused: its PROCEDURE §7.4 code stands where the
    value would. It holds no part of the value."""

    __slots__ = ("code",)

    def __init__(self, code: str) -> None:
        self.code = code

    def __repr__(self) -> str:
        return f"Unreadable({self.code!r})"


#: A stored value of an encrypted or index column that is not bytes, and so is
#: no envelope and no index value: on SQLite a column keeps any storage class.
NOT_BYTES = Unreadable("RENDERING_REFUSED")


@dataclass(frozen=True)
class Row:
    key: tuple[Any, ...]
    #: `cursor_value`'s form of `key`, and the row's `row_key`
    row_key: str
    #: per target, the stored bytes, `NOT_BYTES` or None
    stored: tuple[bytes | Unreadable | None, ...]
    #: per target, whether its legacy column is NULL (None: in place)
    source_null: tuple[bool | None, ...]
    #: per target, its legacy value or an `Unreadable` (None: in place)
    legacy: tuple[Any, ...]
    #: the tenant column's stored value, or None
    tenant: Any = None
    #: per version column, its value or an `Unreadable`
    versions: tuple[Any, ...] = ()
    #: the stored value of each index column asked for: bytes, `NOT_BYTES` or
    #: None
    index_stored: tuple[bytes | Unreadable | None, ...] = ()


def client_side(e: DBAPIError) -> bool:
    """Whether the driver refused a value it had fetched, which leaves the
    transaction usable, rather than the database a statement: an error with
    no code of the database's. psycopg gives `sqlstate` (`infinity` in a
    `date` has none), `sqlite3` gives `sqlite_errorcode` (text that is not
    UTF-8 has none)."""
    return (getattr(e.orig, "sqlstate", None) is None
            and getattr(e.orig, "sqlite_errorcode", None) is None
            and not e.connection_invalidated)


def conversion_code(e: Exception, column: sa.Column[Any]) -> str:
    """PROCEDURE §7.4's code for an error the read of one value raised."""
    if isinstance(e, DBAPIError | ValueError | TypeError | ArithmeticError):
        return "RENDERING_REFUSED"
    if isinstance(e, LookupError) and isinstance(column.type, sa.Enum):
        return "RENDERING_REFUSED"  # not among the values the Enum declares
    return "INTERNAL"


class _Read(enum.Enum):
    """What a select reads of each row."""

    #: every value, in one statement
    WHOLE = enum.auto()
    #: the tenant, version and legacy values one at a time, by key, so that
    #: one the client cannot convert is found alone
    ONE_BY_ONE = enum.auto()
    #: only what tells a value's class
    CLASSES = enum.auto()


class Reader:
    """Selects one run's rows."""

    def __init__(self, table: sa.Table, key: Sequence[KeyColumn],
                 targets: Sequence[tuple[sa.Column[Any], sa.Column[Any] | None]],
                 *, tenant: sa.Column[Any] | None = None,
                 versions: Sequence[sa.Column[Any]] = (),
                 indexes: Sequence[sa.Column[Any]] = (),
                 only: Any = None, sqlite: bool) -> None:
        """`only` is `clear`'s tenant, a value of the tenant column's type:
        a condition that spares the select other tenants' rows. It is the
        database's comparison, so it can let some of them through and miss a
        row of the tenant's (PROCEDURE §14.2)."""
        self._key = tuple(key)
        self._targets = tuple(targets)
        self._tenant = tenant
        self._versions = tuple(versions)
        self._indexes = tuple(indexes)
        self._sqlite = sqlite
        named = [k.column for k in key]
        named += [c for pair in targets for c in pair if c is not None]
        named += [c for c in (tenant, *versions, *indexes)
                  if c is not None]
        #: untyped, so nothing decrypts and nothing converts
        self._twin = sa.table(
            table.name, *(sa.column(n) for n in dict.fromkeys(
                c.name for c in named)), schema=table.schema)

        self._only = None if only is None or tenant is None else (
            self._tenant_text(tenant, only).in_(
                _spellings(tenant, only, sqlite)))

    # -- the select ---------------------------------------------------------

    def select(self, conn: Connection, *, after: tuple[Any, ...] | None,
               limit: int, lock: bool, classes: bool = False) -> list[Row]:
        """Up to `limit` rows with key greater than `after`, in key order.

        With `lock`, locked against concurrent writers until commit: `FOR
        UPDATE` on Postgres, which waits for a locked row and never skips
        it, and on SQLite the transaction's own lock. With `classes`, only
        what tells a value's class: no legacy value, tenant or version.
        """
        where = None if after is None else self._where(after, ">")
        if self._only is not None:
            where = self._only if where is None else sa.and_(where, self._only)
        if classes:
            return self._select(conn, where, limit, lock, _Read.CLASSES)
        return self._whole(conn, where, limit, lock)

    def again(self, conn: Connection, key: tuple[Any, ...]) -> Row | None:
        """One row by its key, read in one statement, or None if it is gone."""
        rows = self._whole(conn, self._where(key, "="), 1, False)
        return rows[0] if rows else None

    def _whole(self, conn: Connection, where: Any, limit: int,
               lock: bool) -> list[Row]:
        try:
            return self._select(conn, where, limit, lock, _Read.WHOLE)
        except DBAPIError as e:
            if not client_side(e):
                raise
        except BackfillError:
            raise
        except Exception:  # noqa: BLE001, S110 - found again value by value
            pass
        try:
            return self._select(conn, where, limit, lock, _Read.ONE_BY_ONE)
        except DBAPIError as e:
            if not client_side(e):
                raise
            raise BackfillError(
                "the driver could not read a primary key of this table, so "
                "the cursor cannot walk past the row that holds it "
                f"({type(e.orig).__name__}, and nothing more is printed of "
                "it). Correct the row, then resume the run.") from None

    def _raw(self, column: sa.Column[Any]) -> Any:
        return self._twin.c[column.name]

    def _tenant_text(self, tenant: sa.Column[Any], value: Any) -> Any:
        """The tenant column, in lower case where it holds a UUID as text:
        one in upper case is the same tenant (PROCEDURE §5.5)."""
        raw = self._raw(tenant)
        if not _uuid_as_text(tenant, value, self._sqlite):
            return raw
        return sa.func.lower(raw if self._sqlite else sa.cast(raw, sa.Text()))

    def _typed(self, column: sa.Column[Any]) -> Any:
        # the type's own SQL around a selected column (`column_expression`)
        # is rendered here as it is in the application's select
        return sa.type_coerce(self._raw(column), column.type)

    def _where(self, values: Sequence[Any], op: str) -> Any:
        cols = [self._raw(k.column) for k in self._key]
        binds = [sa.bindparam(None, v, type_=k.column.type)
                 for k, v in zip(self._key, values, strict=True)]
        if op == "=":
            return sa.and_(*(c == b for c, b in zip(cols, binds, strict=True)))
        if len(cols) == 1:
            return cols[0] > binds[0]
        return sa.tuple_(*cols) > sa.tuple_(*binds)

    def _select(self, conn: Connection, where: Any, limit: int, lock: bool,
                read: _Read) -> list[Row]:
        out = [self._raw(k.column) for k in self._key]
        for target, source in self._targets:
            out.append(self._stored(target))
            if source is not None:
                out.append(self._raw(source).is_(None))
        out += [self._stored(c) for c in self._indexes]
        if read is _Read.WHOLE:
            if self._tenant is not None:
                out.append(self._raw(self._tenant))
            out += [self._typed(c) for c in self._versions]
            for _, source in self._targets:
                if source is not None:
                    out += self._legacy_terms(source, conn)
        stmt = sa.select(*(c.label(f"fieldseal_{i}")
                           for i, c in enumerate(out)))
        if where is not None:
            stmt = stmt.where(where)
        stmt = stmt.order_by(
            *(self._raw(k.column) for k in self._key)).limit(limit)
        if lock and not self._sqlite:
            stmt = stmt.with_for_update()
        return [self._row(conn, iter(r), read)
                for r in conn.execute(stmt).all()]

    def _stored(self, target: sa.Column[Any]) -> Any:
        """An encrypted or index column's bytes. On SQLite, any other storage
        class is told by a 1 and not fetched: the driver raises on text that
        is not UTF-8."""
        col = self._raw(target)
        if not self._sqlite:
            return col
        return sa.case((col.is_(None), sa.null()),
                       (sa.func.typeof(col) == "blob", col), else_=1)

    def _row(self, conn: Connection, values: Any, read: _Read) -> Row:
        key = tuple(k.read(next(values)) for k in self._key)
        stored: list[bytes | Unreadable | None] = []
        nulls: list[bool | None] = []
        for _, source in self._targets:
            v = next(values)
            stored.append(_bytes(v))
            nulls.append(None if source is None else bool(next(values)))
        indexes = tuple(_bytes(next(values)) for _ in self._indexes)
        if read is _Read.CLASSES:
            return Row(key, encode_key(self._key, key), tuple(stored),
                       tuple(nulls), (), None, (), indexes)
        if read is _Read.WHOLE:
            tenant = None if self._tenant is None else next(values)
            versions = tuple(next(values) for _ in self._versions)
            legacy = tuple(
                None if source is None else _checked(
                    conn, source, null, *(next(values) for _ in
                                          self._legacy_terms(source, conn)))
                for (_, source), null in zip(self._targets, nulls,
                                             strict=True))
        else:
            tenant = None if self._tenant is None else self._one(
                conn, key, self._tenant, [self._raw(self._tenant)])
            versions = tuple(self._one(conn, key, c, [self._typed(c)])
                             for c in self._versions)
            legacy = tuple(
                None if source is None else self._one(
                    conn, key, source, self._legacy_terms(source, conn),
                    null=null)
                for (_, source), null in zip(self._targets, nulls,
                                             strict=True))
        return Row(key, encode_key(self._key, key), tuple(stored),
                   tuple(nulls), legacy, tenant, versions, indexes)

    def _one(self, conn: Connection, key: tuple[Any, ...],
             column: sa.Column[Any], terms: list[Any],
             null: bool | None = None) -> Any:
        """One value of one row the batch holds, or an `Unreadable`."""
        stmt = sa.select(*(t.label(f"fieldseal_{i}")
                           for i, t in enumerate(terms))).where(
                               self._where(key, "="))
        try:
            found = conn.execute(stmt).one()
        except DBAPIError as e:
            if not client_side(e):
                raise
            return Unreadable(conversion_code(e, column))
        except Exception as e:  # noqa: BLE001 - a value failure, by its code
            return Unreadable(conversion_code(e, column))
        if null is None:
            return found[0]
        return _checked(conn, column, null, *found)

    # -- legacy values ------------------------------------------------------

    def _legacy_terms(self, source: sa.Column[Any],
                      conn: Connection) -> list[Any]:
        """The legacy column through its type, and raw where that read can
        change a value and keep its type."""
        out = [self._typed(source)]
        if _same_type_misreads(source, conn):
            out.append(self._raw(source))
        return out


def _uuid_as_text(column: sa.Column[Any], value: Any, sqlite: bool) -> bool:
    return isinstance(value, uuid.UUID) and (
        sqlite or not getattr(column.type, "native_uuid", True))


def _spellings(column: sa.Column[Any], value: Any, sqlite: bool) -> list[Any]:
    """How a tenant can be stored: a UUID as text has two forms."""
    if _uuid_as_text(column, value, sqlite):
        return [sa.literal(v, sa.Text()) for v in (value.hex, str(value))]
    if isinstance(value, uuid.UUID):
        return [sa.literal(value, sa.Uuid(as_uuid=True))]
    if isinstance(value, int):
        return [sa.literal(value, sa.BigInteger())]
    return [sa.literal(value, sa.LargeBinary() if isinstance(value, bytes)
                       else sa.Text())]


def _bytes(value: Any) -> bytes | Unreadable | None:
    if value is None:
        return None
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value)
    return NOT_BYTES


def _same_type_misreads(source: sa.Column[Any], conn: Connection) -> bool:
    # A `TypeDecorator`'s result is taken as the application's value: its own
    # conversion is one the check cannot find (docs/31 §12.7).
    return isinstance(source.type.dialect_impl(conn.dialect),
                      sa.Boolean | sa.Numeric | sa.Float)


def _checked(conn: Connection, source: sa.Column[Any], null: bool | None,
             value: Any, *raw: Any) -> Any:
    """`value`, or an `Unreadable` where the read changed what is stored."""
    if value is None:
        return None if null else NOT_READ
    if not raw:
        return value
    if isinstance(source.type.dialect_impl(conn.dialect), sa.Boolean):
        same = isinstance(raw[0], bool) or (
            isinstance(raw[0], int) and raw[0] in (0, 1))
    else:
        same = _equal_numbers(value, raw[0])
    return value if same else NOT_READ


#: A legacy value whose read is not what the column holds.
NOT_READ = Unreadable("RENDERING_REFUSED")


def _decimal(value: Any) -> decimal.Decimal | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        return decimal.Decimal(repr(value))
    if isinstance(value, int | decimal.Decimal):
        return decimal.Decimal(value)
    return None


def _equal_numbers(a: Any, b: Any) -> bool:
    x, y = _decimal(a), _decimal(b)
    if x is None or y is None:
        return False
    return (x.is_nan() and y.is_nan()) or x == y
