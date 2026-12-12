"""The engine hook: sealing on write, and the write-shape refusals (`docs/31`
§2.1).

`install()` registers `Installation.before_execute` on the engine with
`retval=True`. It is the one layer every SQLAlchemy write passes through:
a flush `INSERT` and `UPDATE`, `merge`, ORM bulk insert, ORM bulk update by
primary key and a Core executemany all arrive here with their values in the
parameters (measured, `docs/31` §1), where mapper events never see the bulk
paths. For an `Insert` or `Update` on a table with encrypted columns it

1. refuses the shapes whose values never reach the parameters (inline
   `.values()`, `INSERT … SELECT`, an upsert `set_` that does not copy the
   proposed row's source and indexes together), because those would store
   plaintext, bytes under the wrong context, or an index out of step with
   its source, with nothing raised;
2. refuses an index column given a value by the application, or set without
   its source on an `UPDATE`;
3. replaces each encrypted value with a `Sealed` envelope and writes every
   declared index of that source, serving and building, as an `IndexValue`
   under its sibling's key, `None` when the source is `None` (spec §10.2's
   NULL-preservation invariant).

Every refusal is raised here, where SQLAlchemy does not wrap it and attaches
no parameters (`docs/31` §1): the caller gets the adapter's exception itself,
and no message carries a row's values.

**Private SQLAlchemy attributes.** Inline values live in `_values` and
`_multi_values`, an `INSERT … SELECT`'s target columns in `_select_names`, and
an upsert's clause in `_post_values_clause`; SQLAlchemy documents none of them
(`docs/31` §2.1, §11 decision 3). Each is read with a sentinel, an absent one
refuses the statement rather than serving it, and
`tests/test_sqlalchemy_behaviour.py` pins that each is still there and still
holds what this module expects, so an upgrade that moves one goes red.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.sql.dml import Insert, Update, ValuesBase

from .binding import ColumnBinding, IndexBinding
from .errors import FieldsealNotSupported
from .types import IndexValue, Sealed

_MISSING: Any = object()


@dataclass(eq=False)
class TableState:
    """One installed table: its encrypted and index columns by column key."""

    fullname: str
    encrypted: dict[str, ColumnBinding] = field(default_factory=dict)
    indexes: dict[str, IndexBinding] = field(default_factory=dict)
    #: source key -> [(sibling key, binding)], every index, serving or building
    siblings: dict[str, list[tuple[str, IndexBinding]]] = field(
        default_factory=dict)
    #: sibling key -> source key
    source_of: dict[str, str] = field(default_factory=dict)

    def guarded(self, key: str) -> bool:
        return key in self.encrypted or key in self.indexes

    def label(self, key: str) -> str:
        b = self.encrypted.get(key) or self.indexes.get(key)
        return b.label if b is not None else f"{self.fullname}.{key}"


def _fullname(table: Any) -> str | None:
    name = getattr(table, "fullname", None)
    return name if isinstance(name, str) else None


class Installation:
    """The installed tables of one `install()`, and the engine hook."""

    def __init__(self, tables: Mapping[str, TableState]) -> None:
        self.tables = dict(tables)

    # -- the hook ---------------------------------------------------------

    def before_execute(self, conn: Any, clauseelement: Any,
                       multiparams: Any, params: Any,
                       execution_options: Any) -> tuple[Any, Any, Any]:
        if not isinstance(clauseelement, (Insert, Update)):
            return clauseelement, multiparams, params
        state = self.tables.get(_fullname(clauseelement.table) or "")
        if state is None:
            return clauseelement, multiparams, params
        is_insert = isinstance(clauseelement, Insert)
        self._check_statement(clauseelement, state, is_insert)
        if multiparams:
            multiparams = [self._seal_row(state, row, is_insert)
                           for row in multiparams]
        if params:
            params = self._seal_row(state, params, is_insert)
        return clauseelement, multiparams, params

    # -- sealing ----------------------------------------------------------

    def _seal_row(self, state: TableState, row: Any, is_insert: bool) -> Any:
        if not isinstance(row, Mapping):
            # Positional parameters name no column. Left alone: an encrypted
            # column bound this way reaches the type's guard and is refused.
            return row
        out = dict(row)
        for key, value in row.items():
            if key not in state.indexes:
                continue
            if value is not None:
                raise FieldsealNotSupported(
                    f"{state.label(key)} was given a value by the "
                    "application. An index column holds only what the adapter "
                    "derives from its source in the same write; leave it "
                    "unset (docs/31 §2.1). Nothing was written.")
            if not is_insert and state.source_of[key] not in row:
                raise FieldsealNotSupported(
                    f"{state.label(key)} is set without its source "
                    f"{state.label(state.source_of[key])} in this UPDATE, "
                    "which would leave the index out of step with the stored "
                    "value. Write the source and the adapter derives every "
                    "index of it (docs/31 §2.1). Nothing was written.")
        for key, binding in state.encrypted.items():
            if key not in row:
                continue
            value = row[key]
            siblings = state.siblings.get(key, [])
            if value is None:
                for sib, _ in siblings:
                    out[sib] = None
                continue
            envelope, derived = binding.seal(value)
            out[key] = Sealed(envelope, binding)
            for sib, ib in siblings:
                out[sib] = IndexValue(derived[ib], ib)
        return out

    # -- the shapes the parameters do not carry ---------------------------

    def _check_statement(self, stmt: ValuesBase, state: TableState,
                         is_insert: bool) -> None:
        values = getattr(stmt, "_values", _MISSING)
        multi = getattr(stmt, "_multi_values", _MISSING)
        if values is _MISSING or multi is _MISSING:
            raise _cannot_inspect(state, "_values/_multi_values")
        named: list[str] = []
        if values:
            named += [k for k in self._keys(state, values) if state.guarded(k)]
        for group in multi or ():
            for entry in group:
                if isinstance(entry, Mapping):
                    named += [k for k in self._keys(state, entry)
                              if state.guarded(k)]
                elif state.encrypted or state.indexes:
                    # A positional row covers every column of the table.
                    named += list(state.encrypted) + list(state.indexes)
        if named:
            first = state.label(named[0])
            raise FieldsealNotSupported(
                f"{first} is given an inline value (`.values(...)`), which "
                "the adapter cannot seal: a literal would reach the type's "
                "guard, `None` would leave the old index in place, and a SQL "
                "expression would store bytes under the wrong context. Pass "
                "the values as parameters instead, which the adapter seals "
                "and indexes: `session.execute(update(Model), [{\"id\": ..., "
                f"\"{named[0]}\": ...}}])` or `connection.execute(insert(table), "
                "[{...}])` (docs/31 §2.1). Nothing was written.")
        if is_insert:
            self._check_from_select(stmt, state)
            self._check_upsert(stmt, state)

    @staticmethod
    def _keys(state: TableState, values: Mapping[Any, Any]) -> list[str]:
        out = []
        for k in values:
            if isinstance(k, str):
                out.append(k)
                continue
            table = _fullname(getattr(k, "table", None))
            key = getattr(k, "key", None)
            if isinstance(key, str) and (table is None or table == state.fullname):
                out.append(key)
        return out

    def _check_from_select(self, stmt: Any, state: TableState) -> None:
        if getattr(stmt, "select", None) is None:
            return
        names = getattr(stmt, "_select_names", _MISSING)
        if names is _MISSING or names is None:
            raise _cannot_inspect(state, "_select_names")
        hit = [n for n in names if isinstance(n, str) and state.guarded(n)]
        if hit:
            raise FieldsealNotSupported(
                f"INSERT ... SELECT into {state.label(hit[0])}: the selected "
                "values never bind through the column's type, so plaintext "
                "would be stored silently with its index left NULL, and an "
                "envelope copied from another column would land under the "
                "wrong context. Read the rows and write them back as "
                "parameters, which the adapter seals and indexes (docs/31 "
                "§2.1). Nothing was written.")

    def _check_upsert(self, stmt: Any, state: TableState) -> None:
        clause = getattr(stmt, "_post_values_clause", _MISSING)
        if clause is _MISSING:
            raise _cannot_inspect(state, "_post_values_clause")
        if clause is None:
            return
        if hasattr(clause, "update_values_to_set"):  # SQLite, Postgres
            raw = clause.update_values_to_set
            proposed = getattr(stmt, "excluded", None)
        elif hasattr(clause, "update"):  # MySQL ON DUPLICATE KEY UPDATE
            raw = clause.update
            proposed = getattr(stmt, "inserted", None)
        else:  # ON CONFLICT DO NOTHING
            return
        if not isinstance(raw, Mapping):
            raise _cannot_inspect(state, "the upsert's set_ mapping")
        pairs = list(raw.items())
        named: dict[str, Any] = {}
        for k, v in pairs:
            keys = self._keys(state, {k: None})
            if keys and state.guarded(keys[0]):
                named[keys[0]] = v
        if not named:
            return
        for key, value in named.items():
            own = proposed.get(key) if proposed is not None else None
            copies = own is not None and value is own
            complete = (
                all(sib in named for sib, _ in state.siblings.get(key, ()))
                if key in state.encrypted
                else state.source_of[key] in named)
            if not (copies and complete):
                raise FieldsealNotSupported(
                    f"the upsert's set_ names {state.label(key)} with anything "
                    "but the proposed row's own value, or without its source "
                    "and every index of it. It may only copy from the "
                    "proposed row, naming the source and all its indexes "
                    "together, e.g. set_={\"email\": stmt.excluded.email, "
                    "\"email_bidx\": stmt.excluded.email_bidx}: the proposed "
                    "row came through the adapter, so the copy is sealed and "
                    "indexed (docs/31 §2.1). Nothing was written.")


def _cannot_inspect(state: TableState, attr: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a write to {state.fullname} cannot be checked: SQLAlchemy no longer "
        f"has the statement attribute `{attr}` this adapter reads to find "
        "values that bypass sealing (docs/31 §2.1). Refused rather than "
        "served; the installed SQLAlchemy is not one this adapter supports.")
