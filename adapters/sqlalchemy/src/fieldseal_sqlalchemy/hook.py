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

import logging
import weakref
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Table
from sqlalchemy.sql import visitors
from sqlalchemy.sql.ddl import ExecutableDDLElement
from sqlalchemy.sql.dml import Insert, Update, ValuesBase
from sqlalchemy.sql.elements import ColumnClause
from sqlalchemy.sql.lambdas import StatementLambdaElement
from sqlalchemy.sql.selectable import Alias
from sqlalchemy.sql.util import find_tables

from .binding import ColumnBinding, IndexBinding
from .errors import FieldsealNotSupported
from .lookups import approve
from .reads import (
    check_created,
    check_expression,
    check_reads,
    elements,
    executed,
)
from .types import DERIVED, IndexValue, Sealed

_MISSING: Any = object()


@dataclass(eq=False)
class TableState:
    """One installed table: its encrypted and index columns by column key."""

    fullname: str
    table: Any = None
    encrypted: dict[str, ColumnBinding] = field(default_factory=dict)
    indexes: dict[str, IndexBinding] = field(default_factory=dict)
    #: source key -> [(sibling key, binding)], every index, serving or building
    siblings: dict[str, list[tuple[str, IndexBinding]]] = field(
        default_factory=dict)
    #: sibling key -> source key
    source_of: dict[str, str] = field(default_factory=dict)
    #: physical name -> key, for every column whose name differs from its
    #: key and is no other column's key
    keys_by_name: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.table is not None:
            keys = set(self.table.c.keys())
            self.keys_by_name = {c.name: c.key for c in self.table.c
                                 if c.name != c.key and c.name not in keys}

    def guarded(self, key: str) -> bool:
        return key in self.encrypted or key in self.indexes

    def resolve(self, name: str) -> str:
        """A string naming a column, as a key: SQLAlchemy accepts a column's
        physical name where it means its key in an upsert's `set_` and
        renders it as given, so a guarded column named by its physical name
        must be checked as that column (`docs/31` §2.1)."""
        return self.keys_by_name.get(name, name)

    def exact_key(self, name: str) -> str | None:
        """The key of the column `name` spells exactly, by key or by
        physical name, or None: no case folding and no quoting, which is how
        SQLAlchemy matches a parameter to a column."""
        key = self.resolve(name)
        return key if self.table is not None and key in self.table.c else None

    def label(self, key: str) -> str:
        b = self.encrypted.get(key) or self.indexes.get(key)
        return b.label if b is not None else f"{self.fullname}.{key}"


PRIVATE_TRANSLATED = (
    "a backfill write on a connection with a schema_translate_map: "
    "SQLAlchemy maps the schema of a Table and not of the stand-in this "
    "statement writes through, so it would write a table other than the one "
    "the application uses. Run the backfill on an engine without the map "
    "(docs/31 §12.4). Nothing was written.")


def _fullname(table: Any) -> str | None:
    name = getattr(table, "fullname", None)
    return name if isinstance(name, str) else None


def fold(name: str) -> str:
    """A table name as a database may read it: without quotes, its last
    dotted segment, case-folded. SQLite matches identifiers case-insensitively
    even when quoted, and a `quoted_name(..., False)` reaches the database
    unquoted, so an exact compare would let `"RR_P"` or `public.rr_p` past
    the write-target check (`docs/31` §2.1)."""
    bare = name.rsplit(".", 1)[-1]
    return bare.strip('"`[]').lower()


#: every installation alive in the process, so a name check can see the
#: tables of all of them
_LIVE: weakref.WeakSet[Installation] = weakref.WeakSet()


def named_like_any(table: Any, first: Installation | None = None
                   ) -> str | None:
    """The fullname of an installed table, in any live installation, whose
    name this table's folds to; `first`'s own tables are tried first."""
    name = getattr(_unaliased(table), "name", None)
    if not isinstance(name, str):
        return None
    folded = fold(name)
    for inst in ([first] if first is not None else []) + list(_LIVE):
        hit = inst.names.get(folded)
        if hit is not None:
            return hit
    return None


def raw_name(table: Any) -> bool:
    """Whether a table is named by `quoted_name(..., quote=False)`: raw SQL
    in the table position, so no folding can say which table it is."""
    name = getattr(_unaliased(table), "name", None)
    return getattr(name, "quote", None) is False


def _exact_tableless_key(state: TableState, c: Any) -> str | None:
    """The key of `state`'s column that a column with no table spells
    exactly, or None for a quoted name, a `literal_column()` or any name
    that is not a key or physical name as written."""
    name = getattr(c, "name", None)
    if not isinstance(name, str) or getattr(name, "quote", None) is not None:
        return None
    if getattr(c, "is_literal", False):
        return None
    return state.exact_key(name)


def _inexact_values_key(state: TableState, k: Any) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a `.values()` key on {state.fullname} that names no column of it "
        f"exactly ({type(k).__name__}). SQLAlchemy renders such a key as "
        "written, so the adapter could not tell whether it writes an "
        "encrypted or index column. Key `.values()` by the column's key, "
        "its exact name, or the Column itself (docs/31 §2.1). Nothing was "
        "written.")


def written_columns(key: Any) -> list[Any]:
    """The columns a non-string `.values()` key writes.

    A column is itself. Any other expression, `type_coerce(t.c.email, ...)`,
    a label or a grouping, is rendered by SQLAlchemy as the column it wraps,
    so every column inside it counts as written (fourth review of #448: a
    `type_coerce()` key has no `.key`, was skipped, and stored plaintext)."""
    if isinstance(key, ColumnClause):
        return [key]
    return [el for el in visitors.iterate(key)
            if isinstance(el, ColumnClause)]


def _unaliased(target: Any) -> Any:
    """The selectable an alias stands for: DML on `t.alias()` or on an ORM
    `aliased(P)` writes `t` (`docs/31` §2.1)."""
    while isinstance(target, Alias):
        target = target.element
    return target


class Installation:
    """The installed tables of one `install()`, and the engine hook."""

    def __init__(self, tables: Mapping[str, TableState]) -> None:
        self.tables = dict(tables)
        #: folded table name -> installed fullname
        self.names = {fold(s.table.name): s.fullname
                      for s in self.tables.values()}
        #: the ids of this installation's bindings, so an engine installed
        #: for another MetaData can tell a column that is not its own
        self.bindings = {id(b) for s in self.tables.values()
                         for b in (*s.encrypted.values(), *s.indexes.values())}
        #: the backfill frontend's statements that may run, by identity
        self._private: dict[int, Update] = {}
        _LIVE.add(self)

    @contextmanager
    def private_write(self, stmt: Update) -> Iterator[None]:
        """Let the backfill frontend execute `stmt`, this very object, once
        (`docs/31` §12.4).

        The hook then seals nothing in it and checks nothing of it. What is
        left are the types' guards: each encrypted or index column of the
        statement binds only a `Sealed` or an `IndexValue` made for it. The
        approval ends with the block, used or not. Not for an application:
        a statement passed here writes an envelope without its indexes, or
        an index without its source, if it is built to."""
        if type(stmt) is not Update:
            raise TypeError("private_write() takes an Update, got "
                            f"{type(stmt).__name__}")
        # the statement is held, so its id is no other object's meanwhile
        self._private[id(stmt)] = stmt
        try:
            yield
        finally:
            self._private.pop(id(stmt), None)

    def named_like_installed(self, table: Any) -> str | None:
        """The installed fullname a table's name folds to, in this
        installation or any other live one, or None.

        Every installation's names count: a hook knows only its own tables,
        so an untyped stand-in for another installation's table on this
        engine would otherwise be served, and stored unsealed (fourth
        review of #448)."""
        return named_like_any(table, first=self)

    def installed_state(self, table: Any) -> TableState | None:
        """The installed table this is, through any alias, or None."""
        target = _unaliased(table)
        if isinstance(target, Table):
            state = self.tables.get(target.fullname)
            if state is not None and target._deannotate() is state.table:
                return state
        return None

    def _target(self, stmt: ValuesBase) -> TableState | None:
        """The installed table a write goes to, or None for any other table.

        A write is matched to an installed table only through that `Table`
        or an alias of it. Any other spelling of a target whose name is an
        installed table's, a `sa.table()` stand-in, a `Table` of another
        `MetaData` or schema, or a join over one, is refused: it would bind
        through untyped columns, so the hook could neither find nor seal its
        values (`docs/31` §2.1).
        """
        state = self.installed_state(stmt.table)
        if state is not None:
            return state
        target = _unaliased(stmt.table)
        tables = find_tables(target, include_aliases=True)
        raw = next((t for t in tables if raw_name(t)
                    and self.installed_state(t) is None), None)
        if raw is not None:
            raise FieldsealNotSupported(
                f"a write to {getattr(_unaliased(raw), 'name', '?')!r}, a "
                "table named by quoted_name(..., quote=False): the name "
                "reaches the database as raw SQL, where whitespace, comments "
                "or a schema can make it an installed table that no name "
                "check can recognise. Name the table plainly, or write "
                "through the installed Table or the mapped class (docs/31 "
                "§2.1). Nothing was written.")
        hit = next((t for t in tables
                    if self.named_like_installed(t) is not None), None)
        if hit is None:
            return None
        name = getattr(_unaliased(hit), "name", "?")
        raise FieldsealNotSupported(
            f"a write to {name!r} that does not go through the installed "
            f"Table {self.named_like_installed(hit)!r} or an alias of it: a "
            "`sa.table()` stand-in, a Table of another MetaData or schema, a "
            "name that differs only in case or quoting, or a join binds "
            "through columns that are not the adapter's, so its values would "
            "be stored unsealed and its indexes left stale. Write through the "
            "installed Table or the mapped class (docs/31 §2.1). Nothing was "
            "written.")

    # -- the hook ---------------------------------------------------------

    def before_execute(self, conn: Any, clauseelement: Any,
                       multiparams: Any, params: Any,
                       execution_options: Any) -> tuple[Any, Any, Any]:
        if logs_rows(conn.engine):
            raise FieldsealNotSupported(ROW_LOGGING)
        if self._private and self._private.get(
                id(clauseelement)) is clauseelement:
            del self._private[id(clauseelement)]
            if execution_options.get("schema_translate_map"):
                # SQLAlchemy applies the map to a Table and not to the
                # stand-in, so this would write the untranslated table
                raise FieldsealNotSupported(PRIVATE_TRANSLATED)
            DERIVED.set({})  # it holds no lookup, and none is left over
            return clauseelement, multiparams, params
        held = executed(clauseelement)
        if held is not clauseelement:  # a Sequence or a column default
            if held is not None:  # no type decrypts what it returns
                self._check_nested(held)
                approve(check_expression(held), execution_options, held)
            return clauseelement, multiparams, params
        self._check_nested(clauseelement)
        state = None
        is_insert = isinstance(clauseelement, Insert)
        if isinstance(clauseelement, (Insert, Update)):
            state = self._target(clauseelement)
            self._check_other_tables(clauseelement, state)
            if state is not None:
                self._check_statement(clauseelement, state, is_insert)
        approve(check_created(clauseelement)
                if isinstance(clauseelement, ExecutableDDLElement)
                else check_reads(clauseelement), execution_options, clauseelement)
        if state is None:
            return clauseelement, multiparams, params
        if multiparams:
            multiparams = [self._seal_row(state, row, is_insert)
                           for row in multiparams]
        if params:
            params = self._seal_row(state, params, is_insert)
        return clauseelement, multiparams, params

    def _check_nested(self, stmt: Any) -> None:
        """Refuse an `INSERT` or `UPDATE` inside the statement, a
        data-modifying CTE above all, whose target is an installed table:
        its values are inline or bound without a row the hook could seal, and
        when the statement executed is a `SELECT` nothing else would look at
        it (`docs/31` §2.1)."""
        for el in elements(stmt):
            if el is stmt or not isinstance(el, (Insert, Update)):
                continue
            state = self._target(el)
            if state is not None and isinstance(stmt, StatementLambdaElement):
                raise FieldsealNotSupported(
                    f"an {type(el).__name__.upper()} on {state.fullname} "
                    "built with lambda_stmt(): the adapter does not read a "
                    "lambda statement's values, so it could neither seal nor "
                    "check them. Build the statement without lambda_stmt() "
                    "(docs/31 §2.1). Nothing was written.")
            if state is not None:
                raise FieldsealNotSupported(
                    f"an {type(el).__name__.upper()} on {state.fullname} "
                    "inside another statement (a data-modifying CTE, or one "
                    "added with add_cte()): its values bind with no row the "
                    "adapter could seal, so plaintext would be stored or an "
                    "index left stale. Execute the write on its own, with "
                    "its values as parameters (docs/31 §2.1). Nothing was "
                    "written.")

    def _check_other_tables(self, stmt: Any,
                            state: TableState | None) -> None:
        """Refuse a value keyed by a column of an installed table other than
        the statement's own target: a multi-table `UPDATE` (MySQL's
        `UPDATE a, b SET b.x = …`) writes it, inline and unsealed."""
        values = getattr(stmt, "_values", None) or {}
        multi = getattr(stmt, "_multi_values", None) or ()
        keys = list(values)
        for group in multi:
            for entry in group:
                if isinstance(entry, Mapping):
                    keys += list(entry)
        cols = [c for key in keys if not isinstance(key, str)
                for c in written_columns(key)]
        for k in cols:
            table = getattr(k, "table", None)
            if table is None:
                continue
            other = self.installed_state(table)
            if other is not None and other is state:
                continue
            if other is None and self.named_like_installed(table) is None:
                continue
            raise FieldsealNotSupported(
                f"a write to {stmt.table} sets a column of "
                f"{other.fullname if other else _unaliased(table)} (a "
                "multi-table UPDATE), which the adapter cannot seal: the "
                "value is inline and binds through no hook. Write each table "
                "on its own, with its values as parameters (docs/31 §2.1). "
                "Nothing was written.")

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

    def _keys(self, state: TableState,
              values: Mapping[Any, Any]) -> list[str]:
        """The column keys of `state` a `.values()` mapping writes.

        A string key resolves by key or physical name; SQLAlchemy refuses
        one that matches no column itself. Any other key is held to the
        exact-name rule of an upsert `set_` (`_set_key`), because SQLAlchemy
        renders it as written: a key with no column inside it (a bare
        `bindparam("email")`) is refused, and so is one wrapping a column
        with no table unless that column names one of `state`'s exactly
        (fifth review of #448: `bindparam` keys and `type_coerce` over
        `literal_column('"email"')` or `column("EMAIL")` stored plaintext).

        A column of another table is a key too: on a single-table dialect
        SQLAlchemy matches a bare one to the target by its `.key` and renders
        a wrapped one by its bare name, so a bare one counts as writing the
        target's column of that key or name, and a wrapped one is refused
        (sixth review of #448: `{other.c.email: ...}` stored plaintext).
        """
        out = []
        for k in values:
            if isinstance(k, str):
                out.append(state.resolve(k))
                continue
            cols = written_columns(k)
            if not cols:
                raise _inexact_values_key(state, k)
            for c in cols:
                table = _fullname(_unaliased(getattr(c, "table", None)))
                if table is None:
                    key = _exact_tableless_key(state, c)
                    if key is None:
                        raise _inexact_values_key(state, k)
                    out.append(key)
                elif table == state.fullname:
                    out.append(c.key)
                elif c is k:
                    out += [state.resolve(c.key), state.resolve(c.name)]
                else:
                    raise _inexact_values_key(state, k)
        return out

    def _set_key(self, state: TableState, k: Any) -> str:
        """The column key an upsert `set_` key names, exactly, or a refusal.

        SQLAlchemy renders a `set_` key it cannot match to a column exactly
        as given, with only a warning (pinned by
        `test_upsert_set_unmatched_key_rendered_verbatim`), so any spelling
        the adapter does not resolve itself, a case or quoting variant, a
        `literal_column()`, a column of another table, could write a guarded
        column unchecked (`docs/31` §2.1).
        """
        key: str | None = None
        if isinstance(k, str):
            key = state.exact_key(k)
        else:
            table = getattr(k, "table", None)
            if table is None:
                key = _exact_tableless_key(state, k)
            elif self.installed_state(table) is state:
                ck = getattr(k, "key", None)
                key = ck if isinstance(ck, str) and ck in state.table.c \
                    else None
        if key is None:
            raise FieldsealNotSupported(
                f"the upsert's set_ on {state.fullname} has a key that names "
                f"no column of it exactly ({k!r}). SQLAlchemy would render it "
                "as given, so the adapter could not tell whether it writes "
                "an encrypted or index column. Key set_ by the column's key, "
                "its exact name, or the Column itself (docs/31 §2.1). Nothing "
                "was written.")
        return key

    def _check_from_select(self, stmt: Any, state: TableState) -> None:
        if getattr(stmt, "select", None) is None:
            return
        names = getattr(stmt, "_select_names", _MISSING)
        if names is _MISSING or names is None:
            raise _cannot_inspect(state, "_select_names")
        hit = [state.resolve(n) for n in names
               if isinstance(n, str) and state.guarded(state.resolve(n))]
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
        named: dict[str, Any] = {}
        for k, v in raw.items():
            key = self._set_key(state, k)
            if state.guarded(key):
                named[key] = v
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


ROW_LOGGING = (
    "the engine's logger is enabled for DEBUG (echo=\"debug\", or the "
    "sqlalchemy.engine logger or a parent of it, the root logger included, "
    "at DEBUG), where SQLAlchemy logs every "
    "result row, decrypted values included; hide_parameters hides only bind "
    "parameters (spec §2.3, docs/31 §5). Set the logger to INFO or above. "
    "Nothing was executed.")


def logs_rows(engine: Any) -> bool:
    """Whether SQLAlchemy would log this engine's result rows: it does when
    its logger is enabled for DEBUG (`docs/31` §5, pinned by
    `test_engine_logs_rows_at_debug`). Read at every statement, because a
    logger's level can change after `install()`."""
    logger = getattr(engine, "logger", None)
    return bool(logger is not None and logger.isEnabledFor(logging.DEBUG))


def _cannot_inspect(state: TableState, attr: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a write to {state.fullname} cannot be checked: SQLAlchemy no longer "
        f"has the statement attribute `{attr}` this adapter reads to find "
        "values that bypass sealing (docs/31 §2.1). Refused rather than "
        "served; the installed SQLAlchemy is not one this adapter supports.")
