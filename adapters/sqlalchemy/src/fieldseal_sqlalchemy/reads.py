"""The statement check for reads (`docs/31` §3.3, layer 2).

The comparators (`types.py`) see an operator applied to an encrypted column.
They never see a bare `order_by(E)`, the column as a function's argument, a
comparison built from the other side (`literal(v) == E`, `plain == E`), a
wrapper (`cast(E, String) == v`), or the column inside a subquery that is
compared. Each of those makes the database read envelope bytes, and most run
with no error and a wrong answer (spec §10.2). This module walks the statement
in the engine hook, before it compiles, and refuses them.

**The rule is a list of positions that are served, not of shapes that are
refused** (#553). A list of refused shapes has to be complete, and the first
one drafted for this check was not. An encrypted column is served as

- a column that reaches the result, where its type decrypts it: a selected
  column, through any subquery or CTE in `FROM`, a branch of `UNION ALL`, a
  scalar subquery in the select list, or `RETURNING`;
- the operand of `IS NULL` or `IS NOT NULL`, and the one argument of a plain
  `count()`: both read null-ness only, exact under spec §10.2's
  NULL-preservation invariant;
- a column of an `EXISTS` subquery's select list, which SQL never reads;
- what the write checks in `hook.py` already decide: a write target, and an
  upsert copying the proposed row.

It is refused in every other position, one this module has never heard of
included: an element with no rule of its own passes "refused" to everything
under it. An index column is served in the same positions, and in ordering,
grouping and `DISTINCT` as well (spec §7.10's row for the sibling column).

**What the walk cannot see**, documented in the README: the text of `text()`
and `literal_column()`, and what the ORM adds when it compiles the statement
(loader criteria, a joined eager load's join). A relationship's own join
condition is checked at startup instead (FS-S012).
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from enum import Enum
from typing import Any

from sqlalchemy import Table
from sqlalchemy.dialects.postgresql.ext import DistinctOnClause
from sqlalchemy.orm.context import FromStatement
from sqlalchemy.sql import operators, visitors
from sqlalchemy.sql.dml import Delete, Insert, Update
from sqlalchemy.sql.elements import (
    BinaryExpression,
    BindParameter,
    BooleanClauseList,
    Case,
    Cast,
    ClauseList,
    ColumnClause,
    Grouping,
    Label,
    Null,
    Over,
    Tuple,
    TypeCoerce,
    UnaryExpression,
    _label_reference,
    _textual_label_reference,
)
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy.sql.functions import count as _count
from sqlalchemy.sql.lambdas import LambdaElement
from sqlalchemy.sql.selectable import (
    Alias,
    AliasedReturnsRows,
    CompoundSelect,
    Exists,
    FromClause,
    Join,
    ScalarSelect,
    Select,
    SelectStatementGrouping,
    TextualSelect,
    _CompoundSelectKeyword,
    _MemoizedSelectEntities,
)

from .errors import FieldsealNotSupported
from .types import Encrypted, IndexColumn, _ColumnComparison, _label_of


class Read(Enum):
    """What the database does with a column in a position."""

    RESULT = "reaches the result"
    UNREAD = "is never read"
    KEY = "orders, groups or deduplicates"
    VALUE = "reads the stored bytes"


#: Set operations that compare whole rows. `UNION ALL` compares nothing.
_COMPARING = {k for k in _CompoundSelectKeyword
              if k is not _CompoundSelectKeyword.UNION_ALL}


def check_reads(stmt: Any) -> None:
    """Refuse the statement if any encrypted or index column in it stands in
    a position that is not served, or if a hand-typed encrypted parameter
    stands anywhere a write does not put it."""
    _Walk().visit(stmt, Read.RESULT, "the select list")


def check_expression(expr: Any) -> None:
    """The same rule for a bare SQL expression, a relationship's join
    condition (FS-S012), as a predicate."""
    _Walk().visit(expr, Read.VALUE, "a join condition")


def encrypted_label(el: Any) -> str:
    """The column's own label once installed, else its name."""
    if getattr(getattr(el.type, "_slot", None), "binding", None) is not None:
        return _label_of(el.type)
    name = getattr(el, "name", None)
    return f"{name!r}, {_label_of(el.type)}" if name else _label_of(el.type)


def bare(el: Any) -> Any:
    """The element under any ORM annotation, for identity."""
    return el._deannotate() if el is not None else None


def guarded_type(el: Any) -> bool:
    return isinstance(getattr(el, "type", None), (Encrypted, IndexColumn))


def result_columns(stmt: Any) -> Iterator[Any]:
    """The elements of a select list, a table or entity as its columns and a
    `Bundle` as its members."""
    if isinstance(stmt, CompoundSelect):
        yield from result_columns(stmt.selects[0])
    elif isinstance(stmt, SelectStatementGrouping):
        yield from result_columns(stmt.element)
    elif isinstance(stmt, TextualSelect):
        yield from stmt.column_args
    elif isinstance(stmt, Select):
        yield from _flat(stmt._raw_columns)


def _flat(elements: Iterable[Any]) -> Iterator[Any]:
    for el in elements:
        if _is_from(el):
            yield from el.c
        elif isinstance(el, ClauseList):
            yield from _flat(el.clauses)
        else:
            yield el


class _Walk:
    """One statement's walk. `how` is what the database does with a column
    there, `where` names the position for the message."""

    def __init__(self) -> None:
        #: a CTE is reached once per reference, and a recursive one from
        #: inside itself, so each is walked once per way of reading it
        self._seen: set[tuple[int, Read]] = set()
        #: the selects around the current element, for a string label
        self._around: list[Any] = []

    # -- statements -------------------------------------------------------

    def _dml(self, stmt: Any) -> None:
        kind = type(stmt).__name__.upper()
        handled: list[Any] = [stmt.table]
        for el in _flat(stmt._returning):
            self.visit(el, Read.RESULT, "RETURNING")
        handled += stmt._returning
        for name in ("_values", "_multi_values"):
            for value in _values(getattr(stmt, name, None), handled):
                self.visit(value, Read.VALUE, f"a value the {kind} writes")
        source = getattr(stmt, "select", None)
        if source is not None:
            handled.append(source)
            self.visit(source, Read.VALUE, "the SELECT an INSERT copies from")
        clause = getattr(stmt, "_post_values_clause", None)
        if clause is not None:
            handled.append(clause)
            self._upsert(clause)
        self._rest(stmt, handled, f"a condition of the {kind}")

    def _upsert(self, clause: Any) -> None:
        """`hook._check_upsert` has already held every guarded target to a
        copy of its own proposed value; anything written to a plain column,
        and the conditions, are checked here."""
        sets = (getattr(clause, "update_values_to_set", None)
                or getattr(clause, "update", None) or {})
        for key, value in dict(sets).items():
            if not _element(value):
                continue
            if isinstance(value, ColumnClause) \
                    and getattr(key, "key", key) in _names(value):
                continue  # the proposed row's own value
            self.visit(value, Read.VALUE, "an upsert's set_")
        for name in ("update_whereclause", "inferred_target_whereclause"):
            cond = getattr(clause, name, None)
            if _element(cond):
                self.visit(cond, Read.VALUE, "an upsert's condition")

    # -- elements ---------------------------------------------------------

    def visit(self, el: Any, how: Read, where: str) -> None:
        if isinstance(el, ColumnClause):
            self._column(el, how, where)
        elif isinstance(el, BindParameter):
            self._parameter(el)
        elif isinstance(el, (Insert, Update, Delete)):
            self._dml(el)
        elif isinstance(el, _ColumnComparison):
            raise _refusal(next(s for s in (el.left, el.right)
                                if guarded_type(s)),
                           "is compared with another column")
        elif isinstance(el, (Select, CompoundSelect, TextualSelect,
                             SelectStatementGrouping)):
            self._rows(el, how, where)
        elif _is_from(el):
            self._from(el, how)
        elif isinstance(el, FromStatement):
            for col in _flat(el._raw_columns):
                self.visit(col, how, where)
            self.visit(el.element, how, where)
        elif isinstance(el, Exists):
            for child in el.get_children():
                self.visit(child, Read.UNREAD, "EXISTS")
        elif isinstance(el, ScalarSelect):
            self.visit(el.element, how, where if how is not Read.VALUE else
                       "a subquery whose rows the database compares")
        elif isinstance(el, (Grouping, Label)):
            self.visit(el.element, how, where)
        elif isinstance(el, _label_reference):
            self.visit(el.element, how, where)
        elif isinstance(el, _textual_label_reference):
            self._string_label(el, where)
        elif isinstance(el, LambdaElement):
            for child in el.get_children():
                self.visit(child, how, where)
        elif isinstance(el, BinaryExpression) and _null_test(el):
            pass
        elif isinstance(el, UnaryExpression) and how is Read.KEY \
                and el.modifier is not None:
            # desc(), asc(), nulls_last(): still the key itself
            self.visit(el.element, how, where)
        elif isinstance(el, UnaryExpression) \
                and el.operator is operators.distinct_op:
            self.visit(el.element, Read.KEY, "DISTINCT")
        elif isinstance(el, DistinctOnClause):
            for child in el.get_children():
                self.visit(child, Read.KEY, "DISTINCT ON")
        elif isinstance(el, FunctionElement):
            self._function(el, where)
        elif isinstance(el, Over):
            self._over(el, where)
        elif isinstance(el, ClauseList) and how in (Read.RESULT, Read.KEY):
            for child in el.clauses:  # a Bundle, or several keys
                self.visit(child, how, where)
        else:
            self._rest(el, (), _inside(el, where))

    def _rest(self, el: Any, handled: Iterable[Any], where: str) -> None:
        """Everything with no rule of its own: the bytes are read."""
        done = {id(h) for h in handled}
        for child in el.get_children():
            if id(child) not in done:
                self.visit(child, Read.VALUE, where)

    def _column(self, el: Any, how: Read, where: str) -> None:
        if not guarded_type(el) or how in (Read.RESULT, Read.UNREAD):
            return
        if how is Read.KEY and isinstance(el.type, IndexColumn):
            return
        raise _refusal(el, f"is read in {where}")

    def _parameter(self, el: Any) -> None:
        if not guarded_type(el):
            return
        raise FieldsealNotSupported(
            f"a parameter typed as {_label_of(el.type)} outside the values of "
            "an INSERT or an UPDATE. An envelope is fresh on every write, so "
            "a parameter encrypted for a comparison matches nothing, and a "
            "text() statement's values are never sealed. Write through the "
            "installed Table or the mapped class (docs/31 §3.3). Nothing was "
            "executed.")

    def _function(self, el: Any, where: str) -> None:
        name = getattr(el, "name", type(el).__name__)
        args = list(el.clauses)
        if isinstance(el, _count) and len(args) == 1 \
                and isinstance(args[0], ColumnClause):
            return  # null-ness only: spec §10.2's carve-out
        self._rest(el, (), f"an argument of {name}()")

    def _over(self, el: Any, where: str) -> None:
        self.visit(el.element, Read.VALUE, where)
        handled = [el.element]
        for part, name in ((el.partition_by, "a window's PARTITION BY"),
                           (el.order_by, "a window's ORDER BY")):
            if part is not None:
                handled.append(part)
                self.visit(part, Read.KEY, name)
        self._rest(el, handled, "a window")

    # -- rows -------------------------------------------------------------

    def _rows(self, el: Any, how: Read, where: str) -> None:
        if isinstance(el, SelectStatementGrouping):
            self.visit(el.element, how, where)
            return
        if isinstance(el, TextualSelect):
            for col in el.column_args:
                self.visit(col, how, where)
            self._rest(el, el.column_args, "a text() statement")
            return
        self._around.append(el)
        if isinstance(el, CompoundSelect):
            self._compound(el, how, where)
        else:
            self._select(el, how, where)
        self._around.pop()

    def _keys(self, el: Any) -> list[Any]:
        for part, name in ((el._order_by_clauses, "ORDER BY"),
                           (el._group_by_clauses, "GROUP BY")):
            for key in part:
                self.visit(key, Read.KEY, name)
        return [*el._order_by_clauses, *el._group_by_clauses]

    def _compound(self, el: Any, how: Read, where: str) -> None:
        if el.keyword in _COMPARING:
            how = Read.VALUE
            where = f"the select list of a {el.keyword.value}"
        elif how is Read.RESULT:
            _check_branches(el)
        for part in el.selects:
            self.visit(part, how, where)
        self._rest(el, [*el.selects, *self._keys(el)],
                   "a clause of the statement")

    def _select(self, el: Any, how: Read, where: str) -> None:
        for col in el._raw_columns:
            if _is_from(col):
                if how is Read.VALUE:
                    for c in col.c:
                        self.visit(c, how, where)
                self._from(col, how)
            else:
                self.visit(col, how, where)
        # Postgres' DISTINCT ON: `select.distinct(...)`, and 2.1's extension
        for key in el._distinct_on:
            self.visit(key, Read.KEY, "DISTINCT ON")
        ext = el._pre_columns_clause
        on = el._distinct_on or (ext is not None and any(
            isinstance(e, DistinctOnClause) for e in visitors.iterate(ext)))
        if el._distinct and not on and how is Read.RESULT:
            self._distinct(el)
        # `with_only_columns()` after a join() keeps the old select list here
        # for its joins alone; it reaches nothing.
        memo = [m for m in el._memoized_select_entities
                if isinstance(m, _MemoizedSelectEntities)]
        for m in memo:
            self._rest(m, m._raw_columns, "a join condition")
        self._rest(el, [*el._raw_columns, *el._distinct_on, *memo,
                        *self._keys(el)], "a condition of the statement")

    def _distinct(self, el: Any) -> None:
        """`SELECT DISTINCT` compares every selected column. It is exact over
        an encrypted one only beside its table's primary key: two rows equal
        on the key are one stored row, with one envelope (`docs/12` §3.2
        serves Django's full-row `distinct()` for the same reason)."""
        cols = list(_flat(el._raw_columns))
        have = {(id(bare(c.table)), c.key) for c in cols
                if isinstance(c, ColumnClause) and c.table is not None}
        for c in cols:
            inner = c.element if isinstance(c, Label) else c
            if not guarded_type(c) or isinstance(c.type, IndexColumn):
                continue
            table = getattr(inner, "table", None)
            key: Any = table.primary_key if table is not None \
                and _is_table(table) else ()
            if len(key) and all((id(bare(table)), k.key) in have
                                for k in key):
                continue
            raise _refusal(c, "is read in SELECT DISTINCT without its "
                              "table's primary key beside it")

    def _from(self, el: Any, how: Read) -> None:
        """A `FROM`: a subquery there hands its columns on, and what the
        statement then does with them is checked where it does it."""
        if isinstance(el, Join):
            self._from(el.left, how)
            self._from(el.right, how)
            self.visit(el.onclause, Read.VALUE, "a join condition")
        elif _is_table(el):
            return
        elif isinstance(el, AliasedReturnsRows):
            mark = (id(bare(el)), Read.RESULT)
            if mark in self._seen:
                return
            self._seen.add(mark)
            inner = el.element
            self.visit(inner, Read.RESULT, "a subquery's select list")
            self._rest(el, (inner,), "a FROM clause")
        else:
            self._rest(el, (), "a FROM clause")

    # -- string labels ----------------------------------------------------

    def _string_label(self, el: Any, where: str) -> None:
        """`order_by("email")` holds a string, resolved by the compiler
        against the select's columns and then its FROMs. Resolved here the
        same way; where one name fits several columns, any encrypted one
        refuses it."""
        name = el.element
        if not self._around:
            return
        select = self._around[-1]
        cols = list(result_columns(select))
        for c in cols:
            if isinstance(c, Label) and c.name == name:
                hits = [c]
                break
        else:
            hits = [c for c in cols if name in _names(c)]
            if not hits and isinstance(select, Select):
                hits = [c for f in select.get_final_froms()
                        for t in _tables(f) for c in t.c if name in _names(c)]
        for c in hits:
            if isinstance(getattr(c, "type", None), Encrypted):
                raise _refusal(c, f"is read in {where}, named by the string "
                                  f"{name!r}")


# -- helpers ---------------------------------------------------------------


def _element(value: Any) -> bool:
    return hasattr(value, "get_children")


def _values(values: Any, handled: list[Any]) -> Iterator[Any]:
    """The expressions a `.values()` writes, the keys marked handled. A
    parameter is the value of a write, which the hook seals or refuses."""
    groups = [values] if isinstance(values, dict) else [
        entry for group in values or () for entry in group]
    for entry in groups:
        pairs = entry.items() if hasattr(entry, "items") else [
            (None, v) for v in entry]
        for k, v in pairs:
            if _element(k):
                handled.append(k)
            if _element(v):
                handled.append(v)
                if not isinstance(v, BindParameter):
                    yield v


def _null_test(el: Any) -> bool:
    """`E IS [NOT] NULL`: the operand's null-ness is all that is read."""
    return (el.operator in (operators.is_, operators.is_not)
            and isinstance(el.right, Null)
            and isinstance(el.left, ColumnClause))


def _is_from(el: Any) -> bool:
    """SQLAlchemy's functions are `FROM` elements too, for table-valued use;
    here one is an expression, whose arguments are read."""
    return isinstance(el, FromClause) and not isinstance(el, FunctionElement)


def _is_table(el: Any) -> bool:
    while isinstance(el, Alias):
        el = el.element
    return isinstance(el, Table)


def _tables(el: Any) -> Iterator[Any]:
    if isinstance(el, Join):
        yield from _tables(el.left)
        yield from _tables(el.right)
    elif isinstance(el, FromClause):
        yield el


def _names(c: Any) -> set[str]:
    """Every name a string can reach a column by."""
    return {n for n in (getattr(c, "name", None), getattr(c, "key", None),
                        getattr(c, "_tq_label", None)) if n}


def _check_branches(el: Any) -> None:
    """A `UNION ALL` takes its result types from the first branch, so a
    column under another branch's type is never decrypted, or decrypted under
    the wrong context: `union_all(select(plain), select(E))` returned
    envelope bytes with nothing raised (measured, #553)."""
    branches = [list(result_columns(s)) for s in el.selects]
    for row in zip(*branches, strict=False):
        cols = [c for c in row if not _is_null(c)]
        slots = {id(c.type._slot) if guarded_type(c) else None for c in cols}
        if len(slots) > 1:
            raise _refusal(next(c for c in cols if guarded_type(c)),
                           "shares a column of a UNION ALL with a different "
                           "column. The database returns both under the first "
                           "branch's type, so one would come back undecrypted "
                           "or fail to decrypt; it")


def _is_null(c: Any) -> bool:
    while isinstance(c, (Label, Grouping)):
        c = c.element
    return isinstance(c, Null)


def _inside(el: Any, where: str) -> str:
    """The position under an element with no rule of its own, for the
    message."""
    for kind, name in _NAMED:
        if isinstance(el, kind):
            return name
    return where


_NAMED: tuple[tuple[type[Any], str], ...] = (
    (Cast, "a cast()"), (TypeCoerce, "a type_coerce()"), (Tuple, "a tuple_()"),
    (Case, "a CASE expression"),
    (BooleanClauseList, "a condition"),
    (BinaryExpression, "a comparison or another operator"))


def _refusal(el: Any, what: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"{encrypted_label(el)} {what}. The database holds envelopes under a "
        "fresh nonce, so ordering, grouping, comparing or computing on them "
        "gives a wrong answer with no error (spec §10.2). An encrypted column "
        "is served as a selected column, in `IS [NOT] NULL` and in a plain "
        "`count()`. Read the rows and do the rest in Python after decryption "
        "(docs/31 §3.3). Nothing was executed.")
