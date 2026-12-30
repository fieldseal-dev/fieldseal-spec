"""The table as the database holds it: its columns' names, its key and its
tenant column (PROCEDURE §4 *Names*, §5.1, §5.5; `docs/31` §12.6).

`config` records the catalog's names, and the cursor walks the key in the
catalog's order, because either can differ from what the `Table` says: a
`Column` named with `quoted_name(..., quote=False)` is folded by Postgres,
SQLite matches names without regard to case, and a `Table` may list its key's
columns in another order than the index is sorted in.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import NoSuchTableError
from sqlalchemy.types import TypeDecorator

from ..types import Encrypted, IndexColumn
from .base import BackfillError

_UUID_TEXT = re.compile(
    r"[0-9a-fA-F]{32}"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{12}")
_UUID_HEX = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class KeyColumn:
    """One column of the primary key."""

    column: sa.Column[Any]
    #: its name in the catalog
    name: str
    #: §5.1's type: `int`, `uuid` or `text`
    kind: str
    #: for `uuid`: the column's type binds a `uuid.UUID`, not a `str`
    as_uuid: bool = False
    #: for `uuid`: the database stores 32 hex digits, not a UUID
    as_hex: bool = False

    def read(self, raw: Any) -> Any:
        """The value the column's type binds, from the stored one. A value
        the key's type did not write is refused: the cursor would compare it
        with the values it did."""
        ok: bool
        if self.kind == "int":
            ok = isinstance(raw, int) and not isinstance(raw, bool)
        elif self.kind == "text":
            ok = isinstance(raw, str)
        elif self.as_hex:
            ok = isinstance(raw, str) and _UUID_HEX.fullmatch(raw) is not None
        else:
            ok = isinstance(raw, uuid.UUID) or (
                isinstance(raw, str) and _UUID_TEXT.fullmatch(raw) is not None)
        if not ok:
            raise BackfillError(
                f"a row's key holds, in {self.name}, a value that is not "
                f"stored as the column's type writes a {self.kind} "
                "(PROCEDURE §5.1): NULL, or, on SQLite, another storage "
                "class or another spelling of a UUID. The cursor cannot walk "
                "past it. Correct the row, then resume the run. Nothing was "
                "written by this batch.")
        return self._bound(raw) if self.kind == "uuid" else raw

    def _bound(self, value: Any) -> Any:
        u = value if isinstance(value, uuid.UUID) else uuid.UUID(value)
        return u if self.as_uuid else str(u)

    def decode(self, text: str) -> Any:
        if self.kind == "int":
            return int(text)
        return self._bound(text) if self.kind == "uuid" else text


def encode(kind: str, value: Any) -> str:
    """One value in §5.1's encoding."""
    if kind == "int":
        return str(int(value))
    if kind == "uuid":
        return str(value if isinstance(value, uuid.UUID) else uuid.UUID(value))
    return str(value)


def encode_key(key: Sequence[KeyColumn], values: Sequence[Any]) -> str:
    """`cursor_value` and `row_key`: a JSON array of strings, one per key
    column, in the catalog's order."""
    return json.dumps([encode(k.kind, v)
                       for k, v in zip(key, values, strict=True)])


def decode_key(key: Sequence[KeyColumn], text: str) -> tuple[Any, ...]:
    return tuple(k.decode(t)
                 for k, t in zip(key, json.loads(text), strict=True))


def kind_of(column: sa.Column[Any], dialect: Any) -> str | None:
    """§5.1's type of a key or tenant column, or None.

    From the type the column has on this database, so a variant counts. A
    `TypeDecorator` is none of them: what the application binds from it is
    not what the column stores.
    """
    typ = column.type.dialect_impl(dialect)
    if isinstance(column.type, TypeDecorator) or isinstance(
            typ, TypeDecorator | sa.Enum):
        return None
    if isinstance(typ, sa.Integer):
        return "int"
    if isinstance(typ, sa.Uuid):
        return "uuid"
    if isinstance(typ, sa.String):  # Text and its variants are Strings
        return "text"
    return None


def tenant_kind(table: sa.Table, column: sa.Column[Any], dialect: Any) -> str:
    """The §5.5 type of a tenant column, or a refusal."""
    name = f"{table.fullname}.{column.key}"
    if isinstance(column.type, Encrypted | IndexColumn):
        raise BackfillError(
            f"--tenant {column.key}: {name} is a column the adapter writes, "
            "so it stores an envelope or an index value and not a tenant "
            "(PROCEDURE §5.5).")
    kind = kind_of(column, dialect)
    if kind is not None:
        return kind
    if not isinstance(column.type, TypeDecorator) and isinstance(
            column.type.dialect_impl(dialect), sa.LargeBinary):
        return "binary"
    raise BackfillError(
        f"--tenant {column.key}: {name} is a {type(column.type).__name__}. "
        "The tenant is taken from what the column stores, so the column has "
        "to be a String or Text, LargeBinary, Integer or Uuid, not an Enum "
        "or a TypeDecorator (PROCEDURE §5.5, docs/31 §12.6).")


def tenant_bytes(kind: str, value: Any) -> bytes | None:
    """The `tenant_id` of PROCEDURE §5.5's table, from a stored value.

    None means the row has no tenant: NULL; a stored value that is not of the
    column's type, which SQLite allows (`bytes(5)` or `str(b"abc")` would
    bind a tenant nobody has); and an empty text or binary value, which
    `tenant_scope` refuses too (#484).
    """
    if kind == "binary":
        if isinstance(value, bytes | bytearray | memoryview) and len(value):
            return bytes(value)
    elif kind == "text":
        if isinstance(value, str) and value:
            return value.encode("utf-8")
    elif kind == "int":
        if isinstance(value, int) and not isinstance(value, bool):
            return encode(kind, value).encode("ascii")
    elif kind == "uuid":
        if isinstance(value, uuid.UUID) or (
                isinstance(value, str) and _UUID_TEXT.fullmatch(value)):
            return encode(kind, value).encode("ascii")
    return None


def scope_value(kind: str, text: str | None, hex_text: str | None) -> Any:
    """A `clear` run's tenant as the operator gave it, as a value of the
    tenant column's type (PROCEDURE §14.2).

    `binary` takes hex and every other type text, an `int` in §5.1's
    rendering and a `uuid` in one of the two forms §5.5 takes, so that what
    was typed is the tenant the rows render to, and not a near one.
    """
    if kind == "binary":
        if hex_text is None:
            raise BackfillError(
                "the tenant column is binary: give the tenant as hex with "
                "--scope-hex, not --scope (PROCEDURE §5.5, §14.2).")
        try:
            value: Any = bytes.fromhex(hex_text)
        except ValueError:
            raise BackfillError("--scope-hex is not hexadecimal.") from None
    elif text is None:
        raise BackfillError(
            f"the tenant column is {kind}: give the tenant with --scope, not "
            "--scope-hex (PROCEDURE §5.5, §14.2).")
    elif kind == "int":
        try:
            value = int(text)
        except ValueError:
            value = None
        if value is None or str(value) != text or not -2**63 <= value < 2**63:
            raise BackfillError(
                "--scope: the tenant column is int, and the tenant must be "
                "written in decimal, with a leading - for a negative value "
                "and no leading zeros or spaces, and fit in 64 bits "
                "(PROCEDURE §5.1, §5.5).")
    elif kind == "uuid":
        if not _UUID_TEXT.fullmatch(text):
            raise BackfillError(
                "--scope: the tenant column is uuid, and the tenant must be "
                "32 hex digits or the hyphenated form (PROCEDURE §5.5).")
        value = uuid.UUID(text)
    else:
        value = text
        if any("\ud800" <= c <= "\udfff" for c in value):
            raise BackfillError("--scope is not UTF-8 text.")
    if tenant_bytes(kind, value) is None:
        raise BackfillError(
            "the scope is empty: a row whose tenant is empty has no tenant, "
            "so no scope is that tenant (PROCEDURE §5.5, §14.2).")
    return value


class Catalog:
    """What the database's catalog says of one table."""

    def __init__(self, conn: Connection, table: sa.Table) -> None:
        self.table = table
        self._dialect = conn.dialect
        inspector = sa.inspect(conn)
        try:
            self._names = [c["name"] for c in inspector.get_columns(
                table.name, schema=table.schema)]
            self._primary = list(inspector.get_pk_constraint(
                table.name, schema=table.schema)["constrained_columns"])
        except NoSuchTableError:
            raise BackfillError(
                f"the table {table.fullname} does not exist in the engine's "
                "database.") from None

    def name(self, column: sa.Column[Any]) -> str:
        """`column`'s name as the catalog stores it, matched as the database
        matches the name SQLAlchemy sends."""
        wanted = column.name
        if self._dialect.name == "sqlite":
            found = next((n for n in self._names
                          if _ascii_lower(n) == _ascii_lower(wanted)), None)
        else:
            if getattr(wanted, "quote", None) is False:
                wanted = _ascii_lower(wanted)
            found = next((n for n in self._names if n == wanted), None)
        if found is None:
            raise BackfillError(
                f"{self.table.fullname} has no column {column.name} in the "
                "engine's database, though the Table declares it. Migrate "
                "the database first.")
        return str(found)

    def key(self) -> tuple[KeyColumn, ...]:
        """The primary key, in the catalog's order (PROCEDURE §5.1)."""
        full = self.table.fullname
        declared = {self.name(c): c for c in self.table.primary_key.columns}
        if not self._primary or not declared:
            where = "the database" if not self._primary else "its Table"
            raise BackfillError(
                f"{full} has no primary key in {where}. The cursor is the "
                "primary key (PROCEDURE §5.1).")
        if set(declared) != set(self._primary):
            raise BackfillError(
                f"the primary key of {full} is ({', '.join(self._primary)}) "
                f"in the database and ({', '.join(declared)}) in its Table. "
                "The two have to hold the same columns: the cursor walks the "
                "database's key (PROCEDURE §5.1, docs/31 §12.6).")
        return tuple(self._key_column(n, declared[n]) for n in self._primary)

    def _key_column(self, name: str, column: sa.Column[Any]) -> KeyColumn:
        kind = kind_of(column, self._dialect)
        if kind is None:
            raise BackfillError(
                f"{self.table.fullname}.{column.key}, a primary key column, "
                f"is a {type(column.type).__name__}. PROCEDURE §5.1 supports "
                "Integer, Uuid, and String or Text key columns, and not an "
                "Enum or a TypeDecorator (docs/31 §12.6).")
        typ: Any = column.type.dialect_impl(self._dialect)
        native = self._dialect.supports_native_uuid and getattr(
            typ, "native_uuid", False)
        return KeyColumn(column, name, kind,
                         as_uuid=bool(getattr(typ, "as_uuid", False)),
                         as_hex=kind == "uuid" and not native)


def _ascii_lower(name: str) -> str:
    """Folded as SQLite and an unquoted Postgres name are: ASCII only."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)
