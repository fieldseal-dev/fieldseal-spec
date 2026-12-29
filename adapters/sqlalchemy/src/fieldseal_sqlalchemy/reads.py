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

**Lookup terms.** The same walk collects every lookup term (`E == v` and
`E.in_(vs)`, rewritten onto the index by the comparator) with what may be done
with it. A term matches a bucket, a superset of the answer (spec §7.5), so
where it stands decides whether that superset can be narrowed:

- `Bucket.VERIFIED`: under `AND` in the statement's own `WHERE`, or in an
  inner join's condition. Every returned row satisfies it, so the session
  listener can decrypt and drop the collisions.
- `Bucket.BY_REQUEST`: under `OR`, in `EXISTS`, an `IN` subquery, a subquery
  in `FROM`, or a branch of a `UNION` or `INTERSECT`. The rows cannot be
  checked, but a wider match still gives a wider answer, so
  `fieldseal_candidates` lifts the refusal.
- `Bucket.NEVER`: anywhere a wider match can give a *narrower* answer, or
  writes to it, or where this module cannot tell. Spec §10.2 (G24) forbids a
  hatch there, and requires the message not to name one.

A position with no rule of its own is `NEVER`, for the reason above.

**What the ORM adds later.** A loader option's criteria join the statement, or
one it leads to, only when the ORM compiles it, so they are read from the
option here. A relationship's own join condition is checked at startup
(FS-S012).

**What the walk cannot see**, documented in the README: the text of `text()`
and `literal_column()`.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Any, NamedTuple

from sqlalchemy import Table
from sqlalchemy.dialects.postgresql.ext import DistinctOnClause
from sqlalchemy.engine.default import StrCompileDialect
from sqlalchemy.orm.context import FromStatement
from sqlalchemy.sql import operators, visitors
from sqlalchemy.sql.ddl import _TableViaSelect
from sqlalchemy.sql.dml import Delete, Insert, Update
from sqlalchemy.sql.elements import (
    BinaryExpression,
    BindParameter,
    BooleanClauseList,
    Case,
    Cast,
    ClauseElement,
    ClauseList,
    ColumnClause,
    Grouping,
    Label,
    Null,
    Over,
    TableValuedColumn,
    TextClause,
    Tuple,
    TypeCoerce,
    UnaryExpression,
    _label_reference,
    _textual_label_reference,
)
from sqlalchemy.sql.functions import FunctionElement
from sqlalchemy.sql.functions import count as _count
from sqlalchemy.sql.lambdas import LambdaElement
from sqlalchemy.sql.schema import DefaultGenerator
from sqlalchemy.sql.selectable import (
    Alias,
    AliasedReturnsRows,
    CompoundSelect,
    Exists,
    FromClause,
    Join,
    Lateral,
    ScalarSelect,
    Select,
    SelectStatementGrouping,
    TextualSelect,
    _CompoundSelectKeyword,
    _MemoizedSelectEntities,
)

from .errors import FieldsealNotSupported
from .types import (
    Encrypted,
    IndexColumn,
    Lookup,
    LookupValue,
    _ColumnComparison,
    _label_of,
)


class Bucket(IntEnum):
    """What may be done with the bucket a lookup term matches. A position
    under another takes the stricter of the two."""

    VERIFIED = 0
    BY_REQUEST = 1
    NEVER = 2


@dataclass(frozen=True)
class Term:
    """One lookup term in a statement."""

    #: the index column it compares, of the table or alias it was built on
    column: Any
    lookups: tuple[LookupValue, ...]
    bucket: Bucket
    #: the position that made it less than VERIFIED
    why: str


class Read(Enum):
    """What the database does with a column in a position."""

    RESULT = "reaches the result"
    UNREAD = "is never read"
    KEY = "orders, groups or deduplicates"
    VALUE = "reads the stored bytes"


#: Set operations that compare whole rows. `UNION ALL` compares nothing.
_COMPARING = {k for k in _CompoundSelectKeyword
              if k is not _CompoundSelectKeyword.UNION_ALL}


def executed(clauseelement: Any) -> Any:
    """The SQL an execution holds, or None. `connection.scalar()` also takes
    a `Sequence` or a column default, which is no SQL element and cannot be
    walked as one (#575); a default may hold an expression."""
    if not isinstance(clauseelement, DefaultGenerator):
        return clauseelement
    held = getattr(clauseelement, "arg", None)
    return held if isinstance(held, ClauseElement) else None


def check_reads(stmt: Any) -> list[Term]:
    """Refuse the statement if any encrypted or index column in it stands in
    a position that is not served, or if a hand-typed encrypted parameter
    stands anywhere a write does not put it. Returns its lookup terms."""
    walk = _Walk()
    walk.visit(stmt, Read.RESULT, "the select list")
    return walk.terms


def check_expression(expr: Any) -> list[Term]:
    """The same rule for a bare SQL expression, a relationship's join
    condition (FS-S012), as a predicate."""
    walk = _Walk()
    walk.visit(expr, Read.VALUE, "a join condition")
    return walk.terms


def check_from(selectable: Any) -> list[Term]:
    """The same rule for what a relationship loads its rows from, when that is
    a subquery (FS-S012)."""
    walk = _Walk()
    walk._from(selectable)
    return walk.terms


def check_created(ddl: Any) -> list[Term]:
    """The same rule for the SELECT of a `CREATE TABLE ... AS` (which is what
    `select(...).into()` is) or a `CREATE VIEW` (#577). The new table keeps
    the columns' types, so a copied envelope is decrypted when it is read
    through that table; its rows are chosen here, where no check follows."""
    if not isinstance(ddl, _TableViaSelect):
        return []
    walk = _Walk()
    with walk._at(Bucket.NEVER, "in a CREATE TABLE ... AS or a CREATE VIEW, "
                                "which would hold every row of the bucket"):
        walk.visit(ddl.selectable, Read.RESULT, "the select list")
    return walk.terms


def written_froms(stmt: Any) -> list[Any]:
    """What an UPDATE or a DELETE reads its rows from besides its own table.
    SQLAlchemy works it out from the columns the statement names, at compile
    time, so it is among no element's children (#577)."""
    if not isinstance(stmt, (Update, Delete)):
        return []
    named = [*stmt._where_criteria, *stmt._returning,
             *_values(getattr(stmt, "_values", None), [])]
    out: dict[int, Any] = {}
    for el in named:
        for frm in getattr(el, "_from_objects", ()):
            if frm is not stmt.table:
                out[id(frm)] = frm
    return list(out.values())


def _subquery_of(entity: Any) -> Any:
    """The subquery or CTE an alias stands for, or None for a mapped class
    or an alias of its table."""
    frm = getattr(entity, "selectable", None)
    return None if frm is None or _is_table(frm) else frm


def joined_from(select: Any) -> list[tuple[Any, bool]]:
    """The subqueries a select reads because it joins along a relationship,
    each with whether it is on the optional side. `join(A.visits)` and
    `join(V.patient.of_type(A))` read `A`, which is a subquery where `A` is an
    alias of one, and only the attribute names it (`docs/31` §3.3).
    `subqueryload()` under a `joinedload()` is written that way."""
    if not isinstance(select, Select):
        return []
    out = []
    for part in (select, *select._memoized_select_entities):
        for target, onclause, _, flags in part._setup_joins:
            for named in (target, onclause):
                out += [(_subquery_of(getattr(named, "parent", None)), False),
                        (_subquery_of(getattr(named, "_of_type", None)),
                         flags["isouter"])]
    return [(frm, optional) for frm, optional in out if frm is not None]


def loaded_from(stmt: Any) -> list[tuple[Any, bool]]:
    """The subqueries a loader option joins into the statement, or into one
    it leads to, each with whether the ORM adds the join itself: it does for
    `joinedload(V.patient.of_type(A))` and for a `defaultload()` of a
    relationship mapped `lazy="joined"`, and `contains_eager()` reads a join
    the statement already has. Any other loader selects from the subquery in
    a statement of its own, which is checked when it runs."""
    out = []
    for option in getattr(stmt, "_with_options", ()):
        for part in getattr(option, "context", ()):
            # an option of the application's own can hold anything here
            strategy = getattr(part, "strategy", None) or ()
            if dict(strategy).get("lazy", "joined") != "joined":
                continue
            given = getattr(part, "local_opts", {}).get("eager_from_alias")
            frm = _subquery_of(getattr(part, "_of_type", None))
            if _element(given) and not _is_table(given):
                out.append((given, False))
            elif frm is not None:
                out.append((frm, True))
    return out


def option_criteria(stmt: Any) -> Iterator[Any]:
    """What a loader option adds to the statement, or to one it leads to,
    when the ORM compiles it: `with_loader_criteria()`, a relationship's
    `and_()` under `joinedload()` or its kin, and `with_expression()`. Each
    is followed by the FROMs its columns bring with them."""
    for option in getattr(stmt, "_with_options", ()):
        for c in (getattr(option, "where_criteria", None), *(
                c for part in getattr(option, "context", ())
                for c in getattr(part, "_extra_criteria", None) or ())):
            if _element(c):
                yield c
                yield from getattr(c, "_from_objects", ())


def elements(stmt: Any) -> Iterator[Any]:
    """Every element of a statement, as `visitors.iterate()`, and what
    SQLAlchemy adds only when it compiles: the FROMs of an UPDATE or a DELETE,
    a subquery that only a join or a loader option names, and a loader
    option's criteria, wherever they stand in the statement."""
    if isinstance(stmt, _TableViaSelect):
        stmt = stmt.selectable
    todo, seen = deque([stmt]), set()
    while todo:
        el = todo.popleft()
        yield el
        todo.extend(el.get_children())
        for added in (*written_froms(el), *option_criteria(el),
                      *(frm for frm, _ in joined_from(el)),
                      *(frm for frm, _ in loaded_from(el))):
            if id(added) not in seen:
                seen.add(id(added))
                todo.append(added)


#: Functions of one row. Any other name may be an aggregate, whose answer the
#: database computes over the whole bucket.
_SCALAR = frozenset((
    "abs", "ceil", "ceiling", "char_length", "coalesce", "concat",
    "current_date", "current_time", "current_timestamp", "date", "date_trunc",
    "extract", "floor", "greatest", "least", "left", "length", "localtime",
    "localtimestamp", "lower", "ltrim", "now", "nullif", "random", "replace",
    "right", "round", "rtrim", "strftime", "substr", "substring", "trim",
    "upper"))


_SELECTS = (Select, CompoundSelect, SelectStatementGrouping)


def computes(el: Any, outer: Any = None) -> str | None:
    """The first function in an expression that may answer over several rows,
    or a window. A subquery inside it answers over its own rows, but for an
    aggregate of the columns of `outer`, the select around it, alone: SQL
    computes that one over the outer rows (#577)."""
    if isinstance(el, Over):
        return "a window function"
    raw = el.text if isinstance(el, TextClause) else (
        el.name if getattr(el, "is_literal", False) else "")
    if "(" in raw:  # raw SQL: any call in it may be an aggregate
        return "a function in raw SQL text"
    if isinstance(el, FunctionElement):
        name = str(getattr(el, "name", type(el).__name__))
        if name.lower() not in _SCALAR or tuple(
                getattr(el, "packagenames", ())):
            return f"{name}()"
    if isinstance(el, _SELECTS) and outer is not None:
        return _outer_aggregate(el, outer)
    if isinstance(el, (Select, CompoundSelect, TextualSelect)) \
            or _is_from(el):
        return None
    for child in el.get_children():
        hit = computes(child, outer)
        if hit is not None:
            return hit
    return None


def _outer_aggregate(inner: Any, outer: Any) -> str | None:
    """An aggregate in the subquery `inner`, or in one nested in it wherever
    it stands, over columns of `outer` alone, or None."""
    rows = _read_by(_froms(outer))
    return _aggregate_over(rows, rows, _Sight(rows, rows), inner, {})


class _Sight(NamedTuple):
    """What a subquery may take from the selects around it, by SQLAlchemy's
    rules for correlating."""

    #: the tables that `.correlate()` and `.correlate_except()` choose from
    named: set[int]
    #: those taken with neither, when the subquery reads another one beside
    unasked: set[int]


def _aggregate_over(rows: set[int], around: set[int], sight: _Sight, el: Any,
                    seen: dict[tuple[int, frozenset[int]], Any]
                    ) -> str | None:
    """An aggregate in the subquery `el` over columns of `rows` alone: the
    tables of the outer select that no select between it and `el` reads for
    itself, where `el` can see that one's. `around` holds the tables of every
    select around `el`."""
    if isinstance(el, SelectStatementGrouping):
        return _aggregate_over(rows, around, sight, el.element, seen)
    mark = (id(el), frozenset(rows))
    if not rows or mark in seen:  # a recursive CTE stands inside itself
        return None
    seen[mark] = el  # kept, so that no other element takes its id
    todo: list[Any] = []
    own: set[int] = set()
    if isinstance(el, CompoundSelect):
        # Each branch correlates as the compound would, standing in its place.
        for branch in el.selects:
            hit = _aggregate_over(rows, around, sight, branch, seen)
            if hit is not None:
                return hit
        todo = [*el._order_by_clauses, *el._group_by_clauses]
    elif isinstance(el, Select):
        el = written(el)
        own = _own(el, sight)
        todo = [*el.get_children(), *_froms(el)]
    around = around | own
    # An aggregate of the outer rows is one wherever it stands, the WHERE and
    # the FROM included: the database computes it for the select the rows
    # belong to.
    while todo:
        part: Any = todo.pop()
        if isinstance(part, (ColumnClause, _MemoizedSelectEntities)) \
                or _is_table(part):
            continue
        within = _Sight(around, own)
        left = rows - own
        if isinstance(part, AliasedReturnsRows) \
                and isinstance(part.element, _SELECTS):
            if not isinstance(part, Lateral):
                # A subquery in FROM does not see the tables beside it, so
                # the same name in there is still the outer select's.
                within, left = _Sight(around - own, set()), rows
            part = part.element
        if isinstance(part, _SELECTS):
            hit = _aggregate_over(left, around, within, part, seen)
            if hit is not None:
                return hit
            continue
        if isinstance(part, FunctionElement):
            hit = computes(part)
            if hit is not None:
                tables = _named_in(part, within)
                if tables and tables <= left:
                    return f"{hit} over the outer rows"
        todo.extend(part.get_children())
    return None


def _own(select: Any, sight: _Sight) -> set[int]:
    """The tables a select reads for itself, and not from the selects around
    it. A table inside a join is never taken from them."""
    froms = _froms(select)
    whole = {_which(f) for f in froms if not isinstance(f, Join)}
    read = _read_by(froms)
    if select._correlate_except is not None:
        taken = sight.named - {_which(f) for f in select._correlate_except}
    elif not select._auto_correlate:
        taken = sight.named & {_which(f) for f in select._correlate or ()}
    elif read - sight.unasked:
        taken = sight.unasked
    else:
        taken = set()
    return read - (whole & taken)


def _named_in(el: Any, sight: _Sight) -> set[int]:
    """The tables whose columns an expression names, without those that a
    subquery inside it reads for itself."""
    if isinstance(el, ColumnClause):
        return {_which(el.table)} if el.table is not None else set()
    if not isinstance(el, Select):
        return {t for part in el.get_children() for t in _named_in(part, sight)}
    own = _own(el, sight)
    out: set[int] = set()
    todo: list[Any] = [*el.get_children(), *_froms(el)]
    while todo:
        part: Any = todo.pop()
        if isinstance(part, _MemoizedSelectEntities) or _is_table(part):
            continue
        if isinstance(part, Join):
            todo.extend(part.get_children())
        elif _is_from(part):  # it does not see the tables beside it
            out |= _named_in(part, _Sight(sight.named - own, set()))
        else:
            out |= _named_in(part, _Sight(sight.named | own, own)) - own
    return out


_DIALECT = StrCompileDialect()


def _compile_state(select: Any) -> Any:
    """What SQLAlchemy works out of a select before it writes any SQL. It asks
    for a compiler, which compiles nothing here, and each call gets its own:
    the ORM leaves every `with_loader_criteria()` it meets on the compiler."""
    return select._compile_state_factory(
        select, _DIALECT.statement_compiler(_DIALECT, None))


def _froms(select: Any) -> list[Any]:
    """The FROMs of a select standing alone, a correlated one included.
    `Select.get_final_froms()` compiles the whole statement first, which fails
    where a subquery that correlates is taken out of the select around it."""
    return list(_compile_state(select)._get_display_froms())


def written(select: Any) -> Any:
    """A select as the ORM writes it, or the select itself without the ORM.

    What an entity loads beside its columns is in no element of the statement
    the caller built: a `column_property()`, a `query_expression()` with its
    default or a `with_expression()` option, and the same on the entity of a
    `joinedload()`, with that relationship's `order_by` (#613). So the ORM's
    own compile state is asked, rather than a list of those spellings."""
    if select._propagate_attrs.get("compile_state_plugin") != "orm":
        return select
    return _compile_state(select).statement


def _which(table: Any) -> int:
    """The table a FROM stands for, by identity. An adapter of the ORM's
    copies an alias where it rewrites an expression, and SQLAlchemy takes a
    copy for its original when it correlates."""
    table = bare(table)
    while table._is_clone_of is not None:
        table = bare(table._is_clone_of)
    return id(table)


def _read_by(froms: Iterable[Any]) -> set[int]:
    return {_which(t) for f in froms for t in _tables(f)}


def cuts(select: Any, nested: bool = False) -> str | None:
    """What makes a select's rows depend on how many rows matched, so that a
    wider bucket can push a right row out of it, or None."""
    return cuts_as_built(select, nested) or adds(select)


def adds(select: Any) -> str | None:
    """What `cuts()` looks for, in what the ORM adds to the select."""
    if not isinstance(select, Select):
        return None
    full = written(select)
    hit = None if full is select else _computed(full)
    return hit and (
        f"{hit} that a mapped attribute or a loader option adds to it (a "
        "column_property(), a query_expression(), with_expression() or a "
        "relationship's order_by; defer() leaves an attribute out)")


def _computed(select: Any) -> str | None:
    for el in (*select._raw_columns, *select._order_by_clauses):
        hit = computes(el, select)
        if hit is not None:
            return hit
    return None


def cuts_as_built(select: Any, nested: bool = False) -> str | None:
    """`cuts()` without what the ORM adds, which costs a compile to tell."""
    if select._limit_clause is not None or select._offset_clause is not None \
            or select._fetch_clause is not None:
        return "LIMIT or OFFSET"
    if isinstance(select, Select):
        # inside a subquery, a plain DISTINCT drops only equal rows
        if _is_distinct(select) and (not nested or select._distinct_on
                                 or select._pre_columns_clause is not None):
            return "DISTINCT"
        if select._group_by_clauses:
            return "GROUP BY"
        return _computed(select)
    return None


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
        #: inside itself, so each is walked once per way of using it
        self._seen: set[tuple[int, Bucket]] = set()
        #: the statements around the current element, for a column known
        #: only by its name
        self._around: list[Any] = []
        self.terms: list[Term] = []
        self._bucket = Bucket.VERIFIED
        self._why = ""

    @contextmanager
    def _at(self, bucket: Bucket, why: str) -> Iterator[None]:
        """Everything visited inside stands at `bucket` or stricter."""
        before = self._bucket, self._why
        if bucket > self._bucket:
            self._bucket, self._why = bucket, why
        try:
            yield
        finally:
            self._bucket, self._why = before

    # -- statements -------------------------------------------------------

    def _dml(self, stmt: Any) -> None:
        kind = type(stmt).__name__.upper()
        why = ("in a DELETE, which would delete every row of the bucket"
               if kind == "DELETE" else
               f"in an {kind}, which would write every row of the bucket")
        self._options(stmt)
        self._around.append(stmt)
        with self._at(Bucket.NEVER, why):
            self._dml_parts(stmt, kind)
        self._around.pop()

    def _dml_parts(self, stmt: Any, kind: str) -> None:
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
        for frm in written_froms(stmt):
            self._from(frm)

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
        elif isinstance(el, TableValuedColumn):
            self._whole_row(el, how, where)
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
            self._from(el)
        elif isinstance(el, FromStatement):
            self._options(el)
            for col in _flat(el._raw_columns):
                self.visit(col, how, where)
            with self._at(Bucket.BY_REQUEST, "in a from_statement()"):
                self.visit(el.element, how, where)
        elif isinstance(el, Exists):
            with self._at(Bucket.BY_REQUEST, "inside EXISTS"):
                for child in el.get_children():
                    self.visit(child, Read.UNREAD, "EXISTS")
        elif isinstance(el, ScalarSelect):
            if how is Read.UNREAD:  # EXISTS holds its select in one
                self.visit(el.element, how, where)
                return
            with self._at(Bucket.NEVER, "in a scalar subquery"):
                self.visit(el.element, how, where if how is not Read.VALUE
                           else _COMPARED)
        elif isinstance(el, (Grouping, Label)):
            self.visit(el.element, how, where)
        elif isinstance(el, _label_reference):
            self.visit(el.element, how, where)
        elif isinstance(el, _textual_label_reference):
            self._string_label(el, where)
        elif isinstance(el, LambdaElement):
            with self._at(Bucket.BY_REQUEST, "in a lambda statement"):
                for child in el.get_children():
                    self.visit(child, how, where)
        elif isinstance(el, BinaryExpression) and _null_test(el):
            pass
        elif isinstance(el, BinaryExpression) and _is_term(el):
            self._term(el)
        elif isinstance(el, BinaryExpression) \
                and el.operator is operators.in_op \
                and _is_subquery(el.right):
            self._rest(el, (el.right,), _inside(el, where))
            inner = el.right.element if isinstance(el.right, ScalarSelect) \
                else el.right
            with self._at(Bucket.BY_REQUEST, "in an IN subquery"):
                self.visit(inner, Read.VALUE, _COMPARED)
        elif isinstance(el, BooleanClauseList) \
                and el.operator in (operators.and_, operators.or_):
            under_or = el.operator is operators.or_ and len(el.clauses) > 1
            with self._at(Bucket.BY_REQUEST if under_or else self._bucket,
                          "under OR"):
                for child in el.clauses:
                    self.visit(child, how, _inside(el, where))
        elif isinstance(el, UnaryExpression) and how is Read.KEY \
                and el.modifier is not None:
            # desc(), asc(), nulls_last(): still the key itself
            self.visit(el.element, how, where)
        elif _is_distinct_op(el):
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
        """Everything with no rule of its own: the bytes are read, and a
        lookup there may be negated or counted."""
        done = {id(h) for h in handled}
        negated = isinstance(el, UnaryExpression) \
            and el.operator is operators.inv
        with self._at(Bucket.NEVER, "under a negation" if negated
                      else f"in {where}"):
            for child in el.get_children():
                if id(child) not in done:
                    self.visit(child, Read.VALUE, where)

    def _term(self, el: Any) -> None:
        """`index = lookup` or `index IN (lookups)`, as the comparator built
        it, or with the operator turned by a negation."""
        value = el.right.value
        lookups = tuple(value) if isinstance(value, (list, tuple)) \
            else (value,)
        bucket, why = self._bucket, self._why
        if el.operator not in (operators.eq, operators.in_op):
            bucket, why = Bucket.NEVER, "under a negation"
        self.terms.append(Term(el.left, lookups, bucket, why))

    def _column(self, el: Any, how: Read, where: str) -> None:
        if how is Read.UNREAD:
            return
        if not guarded_type(el):
            if el.table is None and not el.is_literal:
                self._named(el.name, how, where, f"column({el.name!r})")
            return
        if how is Read.RESULT:
            return
        if how is Read.KEY and isinstance(el.type, IndexColumn):
            return
        raise _refusal(el, f"is read in {where}")

    def _whole_row(self, el: Any, how: Read, where: str) -> None:
        """`table.table_valued()`, a row as one value: no type decrypts the
        columns inside it, wherever it goes (#577)."""
        for c in el.scalar_alias.c if how is not Read.UNREAD else ():
            if guarded_type(c):
                raise _refusal(c, "is part of a whole row, "
                                  f"table_valued(), in {where}")

    def _parameter(self, el: Any) -> None:
        if isinstance(el.type, Lookup):
            raise FieldsealNotSupported(
                "a lookup's parameter was taken out of the comparison it was "
                "built in. Build the predicate with `==` or `in_()` on the "
                "encrypted column (docs/31 §3.1). Nothing was executed.")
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
        # `Sequence.next_value()` is a function with no arguments to read
        args = list(getattr(el, "clauses", ()))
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
                if guarded_type(col):  # any other name is the text's own
                    self.visit(col, how, where)
            self._rest(el, el.column_args, "a text() statement")
            return
        self._options(el)
        self._around.append(el)
        if isinstance(el, CompoundSelect):
            self._compound(el, how, where)
        else:
            self._select(el, how, where)
        self._around.pop()

    def _keys(self, el: Any) -> list[Any]:
        for part, name in ((el._order_by_clauses, "ORDER BY"),
                           (el._group_by_clauses, "GROUP BY")):
            with self._at(Bucket.NEVER, f"in {name}"):
                for key in part:
                    self.visit(key, Read.KEY, name)
        return [*el._order_by_clauses, *el._group_by_clauses]

    def _compound(self, el: Any, how: Read, where: str) -> None:
        if el.keyword in _COMPARING:
            how = Read.VALUE
            where = f"the select list of a {el.keyword.value}"
        elif how is Read.RESULT:
            _check_branches(el)
        minus = el.keyword in (_CompoundSelectKeyword.EXCEPT,
                               _CompoundSelectKeyword.EXCEPT_ALL)
        cut = cuts(el, nested=True) if len(self._around) > 1 else None
        with self._at(Bucket.NEVER if minus or cut else Bucket.BY_REQUEST,
                      f"in a subquery with {cut}" if cut and not minus else
                      f"in a branch of {el.keyword.value}"):
            for part in el.selects:
                self.visit(part, how, where)
        self._rest(el, [*el.selects, *self._keys(el)],
                   "a clause of the statement")

    def _select(self, el: Any, how: Read, where: str) -> None:
        cut = "HAVING" if el._having_criteria else (
            cuts(el, nested=True) if len(self._around) > 1 else None)
        with self._at(Bucket.NEVER if cut else self._bucket,
                      f"in a {'sub' if len(self._around) > 1 else ''}query "
                      f"with {cut}"):
            self._select_parts(el, how, where)

    def _select_parts(self, el: Any, how: Read, where: str) -> None:
        # `with_only_columns()` after a join() keeps the old select list here
        # for its joins alone; it reaches nothing.
        memos = el._memoized_select_entities
        # A FULL join makes the rows of every FROM and join before it
        # optional too, whichever way they were added.
        full = any(flags["full"] for part in (el, *memos)
                   for *_, flags in part._setup_joins)
        froms = Bucket.NEVER if full else self._bucket
        for col in el._raw_columns:
            if _is_from(col):
                if how is Read.VALUE:
                    for c in col.c:
                        self.visit(c, how, where)
                with self._at(froms, _OUTER):
                    self._from(col)
            else:
                with self._at(Bucket.NEVER, "in the select list"):
                    self.visit(col, how, where)
        for key in el._distinct_on:
            self.visit(key, Read.KEY, "DISTINCT ON")
        ext = el._pre_columns_clause
        on = el._distinct_on or (ext is not None and any(
            isinstance(e, DistinctOnClause) for e in visitors.iterate(ext)))
        if _is_distinct(el) and not on and how is Read.RESULT:
            self._distinct(el)
        for cond in el._where_criteria:
            self.visit(cond, Read.VALUE, "WHERE")
        handled = [*el._raw_columns, *el._distinct_on, *el._where_criteria,
                   *self._keys(el), *self._joins(el, full)]
        for memo in memos:
            handled += [memo, *self._joins(memo, full)]
        for frm in el.get_children():
            if _is_from(frm) and not any(frm is h for h in handled):
                handled.append(frm)
                with self._at(froms, _OUTER):
                    self._from(frm)
        for frm, optional in joined_from(el):
            with self._at(Bucket.NEVER if optional else froms, _OUTER):
                self._from(frm)
        self._rest(el, handled, "HAVING" if el._having_criteria
                   else "a clause of the statement")

    def _joins(self, el: Any, full: bool) -> list[Any]:
        """The joins `Select.join()` recorded, each an entity or a
        relationship, whose own condition the ORM has already spelled out.
        `full`: one join of the statement is a FULL join."""
        done = []
        for target, onclause, left, flags in el._setup_joins:
            outer = flags["isouter"] or full
            with self._at(Bucket.NEVER if outer else self._bucket, _OUTER):
                for part in (target, onclause, left):
                    while not isinstance(part, ClauseElement) \
                            and hasattr(part, "__clause_element__"):
                        part = part.__clause_element__()
                    if part is None or isinstance(part, str):
                        continue
                    done.append(part)
                    if _is_from(part):
                        self._from(part)
                    else:
                        self.visit(part, Read.VALUE, "a join condition")
        return done

    def _distinct(self, el: Any) -> None:
        """`SELECT DISTINCT` compares every selected column. It is exact over
        an encrypted one only beside its table's primary key: two rows equal
        on the key are one stored row, with one envelope (`docs/12` §3.2
        serves Django's full-row `distinct()` for the same reason)."""
        cols = list(_flat(el._raw_columns))
        have = {(id(bare(c.table)), c.key)
                for c in map(_undistinct, cols)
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

    def _from(self, el: Any) -> None:
        """A `FROM`: a subquery there hands its columns on, and what the
        statement then does with them is checked where it does it."""
        if isinstance(el, Join):
            with self._at(Bucket.NEVER if el.full else self._bucket, _OUTER):
                self._from(el.left)
            with self._at(Bucket.NEVER if el.full or el.isouter
                          else self._bucket, _OUTER):
                self._from(el.right)
                self.visit(el.onclause, Read.VALUE, "a join condition")
        elif _is_table(el):
            return
        elif isinstance(el, AliasedReturnsRows):
            mark = (id(bare(el)), self._bucket)
            if mark in self._seen:
                return
            self._seen.add(mark)
            inner = el.element
            with self._at(Bucket.BY_REQUEST, "in a subquery or a CTE"):
                self.visit(inner, Read.RESULT, "a subquery's select list")
            self._rest(el, (inner,), "a FROM clause")
        else:
            self._rest(el, (), "a FROM clause")

    def _options(self, stmt: Any) -> None:
        """A lookup in a loader option's criteria, or in a subquery the ORM
        joins in, would run where nothing re-verifies it."""
        self._around.append(stmt)
        with self._at(Bucket.NEVER, "in the criteria of a loader option, "
                                    "which no check follows"):
            for c in option_criteria(stmt):
                self.visit(c, Read.VALUE, "a loader option's criteria")
        for frm, added in loaded_from(stmt):
            with self._at(Bucket.NEVER if added else self._bucket, _LOADED):
                self._from(frm)
        self._around.pop()

    # -- string labels ----------------------------------------------------

    def _string_label(self, el: Any, where: str) -> None:
        """`order_by("email")` holds a string, resolved by the compiler
        against the select's columns and then its FROMs. Resolved here the
        same way; where one name fits several columns, any encrypted one
        refuses it."""
        self._named(el.element, Read.KEY, where, f"the string {el.element!r}")

    def _named(self, name: str, how: Read, where: str, spelled: str) -> None:
        """A column known only by its name, a string label or a `column()`
        of no table. The innermost statement that has the name decides. A
        statement's own sort key means its select list first; anywhere else,
        a window and `GROUP BY` included, a name means a column of the FROMs,
        and one in the select list does not end the search."""
        for stmt in reversed(self._around):
            shown, read = _selected(stmt, name), _from_named(stmt, name)
            first, then = (shown, read) if where in _SORTED else (read, shown)
            found = any(name in _names(c) for c in first)
            if not found or (how is Read.KEY and where not in _SORTED):
                hits = first + then  # either may be meant
            else:
                hits = first
            for c in hits:
                if guarded_type(c) and not (how is Read.KEY and isinstance(
                        c.type, IndexColumn)):
                    raise _refusal(c, f"is read in {where}, named by "
                                      f"{spelled}")
            if found or (where in _SORTED and hits):
                return


# -- helpers ---------------------------------------------------------------


_SORTED = ("ORDER BY", "DISTINCT ON")  # where a name means a label first
_COMPARED = "a subquery whose rows the database compares"
_LOADED = ("in a subquery that joinedload() joins in, where a wrong match is "
           "loaded as a related object")
_OUTER = ("in the condition of an outer join, where a wrong match hides the "
          "row's absence")


def _is_term(el: Any) -> bool:
    return isinstance(el.right, BindParameter) \
        and isinstance(el.right.type, Lookup)


def _is_subquery(el: Any) -> bool:
    return isinstance(el, (ScalarSelect, Select, CompoundSelect,
                           SelectStatementGrouping))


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


def _is_distinct(select: Any) -> bool:
    """Whether a select compiles to `SELECT DISTINCT`: by `.distinct()`, or by
    a `distinct(x)` that its select list begins with, which SQL reads as the
    same thing (#575). It may be the left end of an expression,
    `distinct(x).collate(...)`; inside a function it is the function's."""
    if select._distinct:
        return True
    el = next(_flat(select._raw_columns), None)
    while el is not None and not isinstance(
            el, (FunctionElement, FromClause, ScalarSelect)):
        if _is_distinct_op(el):
            return True
        el = next(iter(el.get_children()), None)
    return False


def _is_distinct_op(el: Any) -> bool:
    return isinstance(el, UnaryExpression) \
        and el.operator is operators.distinct_op


def _undistinct(el: Any) -> Any:
    """The column under a `distinct(x)`, labelled or not."""
    inner = el.element if isinstance(el, Label) else el
    return inner.element if _is_distinct_op(inner) else el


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


def _match(c: Any, name: str) -> bool:
    """Case is ignored, as SQLite does even for a quoted name."""
    return name.lower() in {n.lower() for n in _names(c)}


def _selected(stmt: Any, name: str) -> list[Any]:
    """What `name` means in a select list. A label of that exact name hides
    the columns; one in another case does not, since SQLAlchemy and Postgres
    pass over it."""
    hits = [c for c in result_columns(stmt) if _match(c, name)]
    return [c for c in hits if isinstance(c, Label)
            and name in _names(c)][:1] or hits


def _from_named(stmt: Any, name: str) -> list[Any]:
    """The columns called `name` in the tables a statement reads."""
    if isinstance(stmt, Select):
        froms = _froms(stmt)
    elif isinstance(stmt, (Insert, Update, Delete)):
        froms = [stmt.table, *(f for w in getattr(stmt, "_where_criteria", ())
                               for f in w._from_objects)]
    else:
        return []
    return [c for f in froms for t in _tables(f) for c in t.c
            if _match(c, name)]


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
