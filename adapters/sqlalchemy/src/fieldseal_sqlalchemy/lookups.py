"""Equality lookups: what the engine hook lets run, and the re-verification
(`docs/31` §3.2, spec §7.5).

A lookup's predicate matches a bucket: every row holding the value, and rows
holding others that collide with it, which spec §7.4 requires there to be. So
two layers stand behind the comparator that wrote it.

**The session listener** (`verify`) serves a `select()` run through a
`Session`. It checks that the statement is one whose rows can be narrowed
afterwards, runs it with each looked-up source column added to the select
list, and returns the rows whose decrypted value equals the one asked for,
under the index's own normalizer.

The source is read from the row and not from the entity, because they can
differ: an object already in the session keeps the attributes it was loaded
with, so a query that finds a row another transaction has changed returns that
object with its old value. Compared by the entity, a true match would be
dropped (measured, second review of #553).

**The engine hook** (`approve`) is below every entry point. It lets a lookup
run only if the listener has taken charge of that very lookup in this
execution, or the caller asked for the bucket with
`execution_options(fieldseal_candidates=True)`; so a Core
`connection.execute()`, which no session listener sees, cannot return an
unverified bucket. What a wider bucket makes wrong and no filter can repair
(`Bucket.NEVER`) is refused here, whichever way the statement arrived and
whatever its options say (spec §10.2, G24). Then it derives each lookup, once,
under the tenant bound now.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from sqlalchemy.sql.elements import BindParameter, ColumnClause, Label
from sqlalchemy.sql.selectable import Select

from .binding import IndexBinding
from .errors import FieldsealNotSupported
from .reads import (
    Bucket,
    Term,
    adds,
    bare,
    check_reads,
    cuts_as_built,
    elements,
    executed,
    result_columns,
)
from .tenantlookup import naming_the_tenant_filter
from .types import DERIVED, Lookup, LookupValue, _label_of

#: The caller's request for the unverified bucket (spec §10.2's hatch).
CANDIDATES = "fieldseal_candidates"
#: The lookups the listener verifies in one execution. The lookups
#: themselves, not a flag: a query some other code runs meanwhile, or a term
#: another listener adds to this one, is not among them. It guards against
#: accident, not against code that forges the option.
_VERIFYING = "_fieldseal_verifying"

_NONE: Mapping[LookupValue, bytes] = {}


def _binding(term: Term) -> IndexBinding:
    binding: IndexBinding | None = term.lookups[0].slot.binding \
        if term.lookups else term.column.type._slot.binding
    if binding is None:
        raise FieldsealNotSupported(
            f"a lookup on {_label_of(term.column.type)} that install() never "
            "bound: install the MetaData that holds its table on the engine "
            "that runs the statement (docs/31 §4.1). Nothing was executed.")
    return binding


def _refuse_never(terms: Iterable[Term]) -> None:
    """The refusals `fieldseal_candidates` does not lift. The message must
    not name it (spec §10.2)."""
    for term in terms:
        binding = _binding(term)
        if binding.building:
            raise FieldsealNotSupported(
                f"a lookup through {binding.label}, which is declared "
                "building=True: rows the reindex has not reached hold NULL "
                "there, so the answer would be short "
                "(tools/backfill/PROCEDURE.md §13.4, docs/31 §2.3). Nothing "
                "was executed.")
        if term.bucket is Bucket.NEVER:
            raise FieldsealNotSupported(
                f"a lookup on {binding.source.label} {term.why}. A blind "
                "index matches a bucket, the rows asked for and others that "
                "collide with them, and there the extra rows would change "
                "the answer in a way no later check could repair (spec §7.5, "
                "§10.2). Run the lookup as a select() of its own, and use "
                "the primary keys of the rows it returns (docs/31 §3.2). "
                "Nothing was executed.")


def _by_request(term: Term, why: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a lookup on {_binding(term).source.label} {why}. A blind index "
        "matches a bucket, the rows asked for and others that collide with "
        "them, and the adapter could not drop the others from this answer "
        "(spec §7.5). Select the entity, or its columns with the encrypted "
        "one among them, through a Session, with the lookups under AND, and "
        "do the rest in Python on the rows it returns; or take the "
        f"unverified bucket with execution_options({CANDIDATES}=True) and "
        "check each row yourself (docs/31 §3.2). Nothing was executed.")


# -- the engine hook --------------------------------------------------------


def approve(terms: list[Term], options: Mapping[str, Any], stmt: Any) -> None:
    """Refuse the lookups that may not run as they stand, and derive the
    rest for this execution's bind processing."""
    if not terms:
        if DERIVED.get():
            DERIVED.set(_NONE)
        return
    DERIVED.set(_NONE)
    _refuse_never(terms)
    if options.get(CANDIDATES) is not True:
        verifying = options.get(_VERIFYING) or ()
        for term in terms:
            # A loader runs its own statement under the options of the one it
            # loads for, so a verified lookup repeated in it is no proof.
            if term.bucket is Bucket.BY_REQUEST:
                raise _by_request(term, term.why)
            if all(v in verifying for v in term.lookups) and term.lookups:
                continue
            if term.lookups:
                raise _by_request(term, "outside a Session's select(), as "
                                        "from a Core connection")
        # Here and not in the listener: another listener may have added an
        # option to the statement since.
        added = adds(stmt)
        if added is not None:
            raise _by_request(terms[0], f"in a select() with {added}, which "
                                        "the database applies to the whole "
                                        "bucket")
    DERIVED.set({v: _binding(term).lookup(v.value)
                 for term in terms for v in term.lookups})


# -- the session listener ---------------------------------------------------

#: A lookup of the select being verified, while its rows are read.
_READING: ContextVar[Term | None] = ContextVar(
    "fieldseal_sqlalchemy_reading", default=None)


@contextmanager
def _reading(term: Term) -> Iterator[None]:
    token = _READING.set(term)
    try:
        yield
    finally:
        _READING.reset(token)


def _check_batch(state: Any) -> None:
    """Refuse a `selectinload()` that computes over the rows it loads, while
    a lookup's rows are read. It loads for every parent of the bucket in one
    statement, before the wrong parents are dropped, so a window or an
    aggregate there answers for their children too (#613)."""
    term = _READING.get()
    if term is None or not isinstance(state.parameters, Mapping) \
            or "primary_keys" not in state.parameters:
        return
    added = adds(state.statement)
    if added is not None:
        raise _by_request(term, "beside a selectinload(), or another loader "
                                "that reads for many rows at once, whose "
                                f"select has {added}, which the database "
                                "applies to the rows of the whole bucket")


def _has_lookup(stmt: Any) -> bool:
    return any(isinstance(el, BindParameter) and isinstance(el.type, Lookup)
               for el in elements(stmt))


def verify(state: Any) -> Any:
    """`SessionEvents.do_orm_execute`: run a select that holds lookups and
    return its verified rows, or None for any other statement."""
    stmt = state.statement
    if executed(stmt) is not stmt or not _has_lookup(stmt):
        _check_batch(state)
        return None
    options = state.execution_options
    if options.get(CANDIDATES) is True:
        return None  # the hook decides what the request lifts
    terms = check_reads(stmt)
    _refuse_never(terms)
    for term in terms:
        if term.bucket is not Bucket.VERIFIED:
            raise _by_request(term, term.why)
    assert isinstance(stmt, Select)  # anything else is not VERIFIED
    _check_shape(state, stmt, terms, options)

    sources: dict[tuple[int, str], int] = {}
    columns: list[Any] = []
    checks: list[tuple[int, IndexBinding, set[tuple[bool, bytes]]]] = []
    for term in terms:
        binding = _binding(term)
        source = _source(term)
        key = (id(source.table), source.key)
        if key not in sources:
            sources[key] = len(columns)
            columns.append(source.label(f"fieldseal_source_{len(columns)}"))
        checks.append((sources[key], binding,
                       {binding.equality(v.value) for v in term.lookups}))

    single = _single_entity(state, stmt)
    with _reading(terms[0]), naming_the_tenant_filter(any(
            binding.source.tenant_bound for _, binding, _ in checks)):
        result = state.invoke_statement(
            statement=stmt.add_columns(*columns),
            execution_options={_VERIFYING: frozenset(
                v for term in terms for v in term.lookups)})
        return _filtered(result, len(columns), checks, single)


def _source(term: Term) -> Any:
    """The encrypted column a term's index is derived from, of the same table
    or alias."""
    column = bare(term.column)
    return column.table.c[column.type.declaration.source]


def _check_shape(state: Any, stmt: Any, terms: list[Term],
                 options: Mapping[str, Any]) -> None:
    first = terms[0]
    cut = cuts_as_built(stmt)
    if cut is not None:
        raise _by_request(first, f"in a select() with {cut}, which the "
                                 "database applies to the whole bucket")
    if options.get("yield_per") or options.get("stream_results") or (
            state.is_orm_statement and state.load_options._yield_per):
        raise _by_request(first, "in a streamed select() (yield_per, "
                                 "stream_results, AsyncSession.stream()): "
                                 "the checked rows are held in memory")
    selected = set()
    for col in result_columns(stmt):
        while isinstance(col, Label):
            col = col.element
        if isinstance(col, ColumnClause) and col.table is not None:
            selected.add((id(bare(col.table)), bare(col).key))
    for term in terms:
        source = _source(term)
        if (id(source.table), source.key) not in selected:
            raise _by_request(term, "in a select() that does not return that "
                                    "column")


def _single_entity(state: Any, stmt: Any) -> bool:
    """Whether the rows are one entity each, which the legacy `Query` unwraps:
    the source columns added to the statement would hide it."""
    if not state.is_orm_statement or state.load_options._only_return_tuples:
        return False
    described = stmt.column_descriptions
    if len(described) != 1:
        return False
    expr = described[0]["expr"]
    return (expr is not None and expr is described[0].get("entity")) \
        or bool(getattr(expr, "single_entity", False))  # a Bundle's


def _filtered(result: Any, extra: int,
              checks: list[tuple[int, IndexBinding, set[tuple[bool, bytes]]]],
              single: bool) -> Any:
    """The result without the rows that only collide, and without the source
    columns that were added to tell."""
    # joinedload() of a collection makes SQLAlchemy insist on unique(). It is
    # applied here to read the rows, and insisted on again for the caller.
    insists = result._unique_filter_state
    if insists:
        result = result.unique()
    frozen = result.freeze()
    # not `keys()`, which leaves out an alias's, having no name
    width = len(frozen.metadata._keys) - extra
    rows = [row for row in frozen.data if all(
        row[width + at] is not None
        and binding.equality(row[width + at]) in wanted
        for at, binding, wanted in checks)]
    out = frozen.with_new_rows(rows)()
    if insists:
        out._unique_filter_state = insists
    out._attributes = out._attributes.union({"is_single_entity": single})
    return out.columns(*range(width))
