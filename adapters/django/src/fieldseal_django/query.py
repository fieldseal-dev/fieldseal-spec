"""The L2 query path: index rewriting plus mandatory §7.5 re-verification.

**The design decision this file implements** is `docs/12` §3.2's deferred one,
settled as option C: `_fetch_all` re-verifies by default and `.candidates()`
opts out. The alternative -- an explicit `.verified()` that callers must
remember -- was rejected because its failure mode is silent: a forgotten call
returns collision rows, which is precisely the wrong answer spec §10.2 exists
to forbid. The safe path has to be the default path.

**The cost of that decision is that this module owns private Django API.**
`_fetch_all` is not a documented extension point. `tests/test_query_private_api.py` pins
every assumption this module makes about it, so that a Django upgrade breaks
the build rather than silently returning unverified rows.

**What re-verification compares** is spec §7.5's comparison rule (G19,
[#78], resolved 2026-08-26): `normalize(stored)` against
`normalize(queried)` under the index's own normalizer, not raw plaintext. On a
column declaring `nfc-casefold-v1` a row stored `Ada@Example.com` matches a
query for `ada@example.com` -- because the index already merged them, and a
verification step that un-merged them would leave the caseless lookup the
normalizer exists to enable unreachable from the ORM (`docs/12` §3.3 refuses
`iexact` on exactly that reasoning). The normalizer comes from the core; an
adapter that reimplemented `nfc-casefold-v1` would be reimplementing
portability surface where a disagreement is a silent lookup miss.

**The hard part is not the rewrite, it is what shrinks.** Verification drops
rows after the database has already applied `LIMIT`, `COUNT` and `OFFSET`, so
every queryset method that answers from SQL rather than from materialized rows
is wrong by default. Each one is handled explicitly below; none is left to
inherit a wrong answer. The dividing line throughout: a predicate is
*approximate* only when it touches the blind index. `IS NULL` -- spelled
`__isnull` or `filter(field=None)` -- is answered exactly by the envelope
column itself (NULL plaintext is stored as NULL, never as an encrypted
placeholder), so it is served with no obligation, in any combination.

**A second family is not verification's to lift either, and this one is a
filter (G24, [#100], decided 2026-09-06):** an encrypted term in a
*subtractive* position -- `exclude()`, a negated `Q`, XOR -- is refused on
every queryset, `.candidates()` included. The hatch hands the caller §7.5,
and §7.5 is a filter obligation: a superset can be narrowed to the answer,
an exclusion cannot be widened back to it, because the rows the database
dropped are not in what the caller was handed. Spec §10.2 carries the rule;
this adapter lifted it until G24 closed, and the Prisma adapter did not,
which is the divergence the issue was filed for.

**Nor is a write (0.5.0).** `update()` and `delete()` over rows a blind index
selected and nothing re-checked are refused on every queryset, `.candidates()`
included, and wherever the bucket stands: in the queryset's own filter, in a
subquery inside it, or in the value written. The hatch hands over rows to
check, and a write leaves none. See `_UncheckedQuery`.

**A third refusal family, G20 ([#80]), is orthogonal to verification:** SQL
that *reads envelope bytes* -- `ORDER BY`, `GROUP BY`, `DISTINCT`, aggregate
and function expressions over them -- is meaningless on every queryset,
obligations or none, and `.candidates()` does not lift it. See the section
comment above `order_by` for what was measured before those refusals were
written. The one aggregate that reads no envelope bytes is carved out (G23,
[#89]): a plain, non-distinct `Count(field)` counts null-ness alone, and the
§10.2 NULL-preservation invariant (the same one that makes `__isnull` exact,
above) makes it equal the plaintext count exactly, so it is served.
"""

from __future__ import annotations

import sys
from collections.abc import AsyncIterator, Iterator
from types import FrameType
from typing import Any, NoReturn

from django.db import models
from django.db.backends.utils import CursorWrapper
from django.db.models.base import ModelBase
from django.db.models.expressions import NegatedExpression
from django.db.models.functions import Coalesce
from django.db.models.query import BaseIterable, EmptyQuerySet, ValuesIterable
from django.db.models.sql import (
    AND,
    DeleteQuery,
    InsertQuery,
    Query,
    UpdateQuery,
)
from django.db.models.sql.compiler import SQLCompiler, SQLUpdateCompiler
from django.db.models.sql.where import WhereNode
from django.dispatch import Signal

from .columnref import refuse_ciphertext_use, returned_column
from .errors import FieldsealNotSupported
from .tenantlookup import naming_the_tenant_filter

#: The positions a wider index bucket *narrows* rather than widens, named for
#: the refusal message. `.candidates()` does not lift either (G24, [#100]):
#: XOR is here because it is negation once expanded, and a widened operand
#: flips rows out of the answer exactly as an `exclude()` does.
_NEGATED = "a negated combination"
_XOR = ("an XOR combination -- negation once expanded, since `a XOR b` is "
        "`(a AND NOT b) OR (NOT a AND b)`")


#: Appended to a refusal whose usual justification is bucket mechanics, when
#: the column has no bucket for the claim to be about. The refusal itself is
#: unchanged -- what changes is that it stops asserting a §7.4 bucket that
#: does not exist, and stops prescribing a remedy that is itself refused.
#: G23's precedent, one clause up: a refusal MUST NOT carry a false
#: justification (spec §10.2).
_NO_BUCKET_TAIL = (" Fetch the rows and filter in Python after decryption, "
                   "which is the honest fallback in either direction.")


class _Bucketed:
    """What the walk reports for an indexed term seen while §7.5 was off.

    There is no obligation to record -- `.candidates()` handed §7.5 to the
    caller -- but a bucket on a tenant-bound column holds other tenants' rows
    too, and an error reading one names the likely cause (#556). Carried as a
    marker in the walk's own result list so that neither walker grows a
    parameter for it. That the rows are a bucket is read off the query itself
    (`index_lookups`).
    """

    __slots__ = ("field",)

    def __init__(self, field: Any) -> None:
        self.field = field


def _embedded_index_query(value: Any, bucket_only: bool = False,
                          expressions_only: bool = False,
                          subtracted_only: bool = False) -> Any:
    """The first embedded `Query` a blind index selected the rows of, or None.

    `filter(x__in=qs)` hands Django the queryset, so `resolve_expression`
    sees it; `Exists(qs)` and `Subquery(qs)` take `qs.query` in their
    constructor and never call the queryset again, so the mark has to live
    on the `Query` (see `_mark_query`) and the operand has to be walked as
    an expression tree to find it.

    `expressions_only` skips a bare queryset operand, which is the other
    route's to police: `filter(x__in=qs.candidates())` is the shape three
    refusal messages recommend and must stay served, while an `Exists` or
    `Subquery` *wrapping* the same queryset has no layer beneath it and is
    refused wherever it appears.

    `subtracted_only` finds the ones below a negation or an XOR inside
    `value`: `Case(When(~Q(pk__in=bucket), ...))` (#585). There the wider
    bucket takes rows out, whatever is later done with the expression.

    An iterable operand is deliberately not iterated. `__in` values are
    consumed twice -- here and again by the SQL compiler -- and a generator
    handed to both would arrive at the second exhausted, which is the hazard
    `_predicate` materializes for.

    `bucket_only` leaves a queryset that re-verifies to `resolve_expression`,
    which refuses it with the reason that is its own.

    The query is read all the way down (#558's follow-up): in
    `exclude(pk__in=Model.objects.filter(pk__in=qs.candidates()))` the operand
    is exact by its own marks, and the bucket one level below it is what gets
    subtracted. So are the values it returns (`index_lookups`).
    """
    stack = [(value, not subtracted_only)]
    while stack:
        node, wanted = stack.pop()
        if expressions_only and isinstance(node, models.QuerySet):
            continue
        query = getattr(node, "query", node)
        if (wanted and isinstance(query, Query)
                and not (bucket_only and is_verifying(query))
                and index_lookups(query, embedded=True, returned=True)):
            return query
        wanted = wanted or _subtracts(node)
        stack.extend((part, wanted) for part in _parts(node))
    return None


def _unplaced(value: Any, kind: str) -> list[Any]:
    """The parts of an expression below which a bucket has no position.

    `kind` says what `value` is given for: the "condition" of a `filter()`,
    the "operand" of one (`filter(name=value)`), or an "aggregate". Followed
    from the outside in, a bucket has a position where every step keeps it: a
    `Q` that joins with AND or OR, a lookup with the queryset on its right,
    `ExpressionWrapper`, the `filter=` of an aggregate. Whatever else holds it
    decides: `then=0` in a `Case`, `Exact(In(...), False)`, a function, one
    aggregate minus another. None of these is read for what it does, so each
    is given back whole. A negation is refused before this is asked
    (`_refuse_subtracted_index`).
    """
    found: list[Any] = []
    stack = [(value, kind)]
    while stack:
        node, kind = stack.pop()
        if isinstance(node, (models.QuerySet, models.Subquery)):
            continue
        if isinstance(node, (list, tuple, set, frozenset, models.ExpressionWrapper)):
            stack.extend((part, kind) for part in _parts(node))
        elif kind == "condition" and isinstance(node, models.Q):
            stack.extend(
                (child[1], "operand") if isinstance(child, (list, tuple))
                else (child, "condition") for child in node.children)
        elif kind == "condition" and isinstance(node, models.Lookup):
            found.append(node.lhs)
            if not isinstance(node.rhs, models.QuerySet):
                found.append(node.rhs)
        elif kind == "aggregate" and isinstance(node, models.Aggregate):
            # Django 6 keeps the condition in an expression of its own.
            where = node.filter
            found.extend(part for part in _parts(node) if part is not where)
            stack.append((getattr(where, "condition", where), "condition"))
        elif kind == "aggregate" and isinstance(node, Coalesce):
            stack.extend((part, kind) for part in _parts(node))
        else:
            found.append(node)
    return found


def _names(value: Any) -> set[str]:
    """Every name an expression refers to: an `F`, and the left side of each
    term of a `Q` (`When(b__gt=0, ...)`)."""
    found: set[str] = set()
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, models.F):
            found.add(node.name)
        elif isinstance(node, models.Q):
            found.update(str(child[0]) for child in node.children
                         if isinstance(child, (list, tuple)))
        if not isinstance(node, models.QuerySet):
            stack.extend(_parts(node))
        if isinstance(node, models.Lookup):
            stack.append(node.rhs)
    return found


def _subtracts(node: Any) -> bool:
    """Whether what is below `node` is negated: `~Q(...)`, `~Exists(...)`, and
    XOR, which is negation once expanded."""
    return (isinstance(node, NegatedExpression)
            or (isinstance(node, (models.Q, WhereNode))
                and (node.negated or node.connector == models.Q.XOR)))


def _parts(node: Any) -> list[Any]:
    """The expressions `node` is made of, resolved or not.

    An operand, and the ordering of a query, are not resolved yet when they
    are read: a condition in them (`Case(When(pk__in=bucket, ...))`) is still
    a `Q`, which has no source expressions and holds the queryset itself. A
    `FilteredRelation` holds its condition the same way, and a lookup built by
    hand takes a queryset (`In(F("pk"), bucket)`) or a `Q`
    (`Exact(Value(True), ~Q(pk__in=bucket))`) on its right for a plain value.
    """
    if isinstance(node, (list, tuple, set, frozenset)):
        # `pk__in=[Subquery(bucket)]`; plain values are not walked.
        return [item for item in node if hasattr(item, "resolve_expression")]
    if isinstance(node, models.Q):
        return [child[1] if isinstance(child, (list, tuple)) else child
                for child in node.children]
    if isinstance(node, models.FilteredRelation):
        return [node.condition]
    getter = getattr(node, "get_source_expressions", None)
    parts = [] if getter is None else list(getter())
    if (isinstance(node, models.Lookup)
            and isinstance(node.rhs, (models.QuerySet, models.Q))):
        parts.append(node.rhs)
    return parts


def index_lookups(query: Any, embedded: bool = False,
                  returned: bool = False,
                  statements: bool = False) -> list[Any]:
    """The blind-index comparisons in `query`'s WHERE.

    Read off the compiled-to-be lookups rather than off the queryset's marks,
    because a query can hold one that nothing recorded: a plain Django
    queryset's (`Model._base_manager`), or one changed after the queryset
    walked its filters. `embedded` also descends into subqueries and set
    operations, which is what a subtractive position has to ask
    (`_refuse_bucket_operand`, `_refuse_xor`), and reads what else decides the
    rows of each query (`_row_expressions`), and the columns the embedded ones
    return: `exclude(pk__in=visits.annotate(p=Subquery(bucket)).values("p"))`
    has no comparison in any WHERE but the bucket's. `returned` reads the
    columns of `query` itself too. Without it the caller only asks which rows
    `query` holds, which its columns do not change.

    `statements` reads the common table expressions django-cte keeps beside the
    query (`_with_ctes`) as well: a write joined to one picks its rows there.
    """
    from .fields import _IndexedLookup

    found: list[Any] = []
    stack = [*query.where.children,
             *(_row_expressions(query) if embedded else ()),
             *(query.annotation_select.values() if returned else ()),
             *(_statements(query) if statements else ())]
    while stack:
        node = stack.pop()
        if isinstance(node, models.QuerySet):
            node = node.query  # In a `Q` that is not resolved yet.
        if isinstance(node, Query):
            if statements:
                stack.extend(_statements(node))
            if embedded:
                stack.extend(node.where.children)
                stack.extend(_row_expressions(node))
                stack.extend(node.annotation_select.values())
        elif isinstance(node, _IndexedLookup):
            found.append(node)
        else:
            stack.extend(_parts(node))
    return found


def _row_expressions(query: Any) -> list[Any]:
    """What decides the rows of `query`, beside its WHERE.

    - The queries a set operation combines.
    - The condition of a `FilteredRelation`, which is in the `ON` of a join.
      Both places are read: only the join is left once `|` merged the query
      into another, and only the declaration is there while nothing but the
      ordering names the relation.
    - What a grouped query groups by. `.values("q").annotate(p=Max(...))
      .values("p")` no longer selects `q`, and `q` still decides each `p`.
    - The ordering, where the query keeps only some rows (a slice, `DISTINCT
      ON`) or is grouped, since Django adds the ordering to the GROUP BY. It
      can name any annotation, so all of them are read then.
    """
    found = [*query.combined_queries,
             *(relation.condition
               for relation in query._filtered_relations.values())]
    for join in query.alias_map.values():
        relation = getattr(join, "filtered_relation", None)
        if relation is not None:
            found.append(relation.resolved_condition)
    grouped = query.group_by is not None
    if query.group_by is True:
        for selected in query.annotation_select.values():
            found.extend(selected.get_group_by_cols())
    elif grouped:
        found.extend(query.group_by)
    if (query.is_sliced or query.distinct_fields
            or (grouped and query.order_by)):
        found.extend(query.annotations.values())
        found.extend(_parts(query.order_by))
    return found


def _computes_over_rows(query: Any) -> bool:
    """Whether an annotation or the ordering of `query` holds a window
    function over its rows. One inside a subquery is over the subquery's."""
    stack = [*query.annotations.values(), *query.order_by]
    while stack:
        node = stack.pop()
        if isinstance(node, models.Window):
            return True
        if not isinstance(node, (models.Subquery, Query)):
            stack.extend(_parts(node))
    return False


def _statements(query: Any) -> list[Any]:
    return [cte.query for cte in getattr(query, "_with_ctes", ())]


def conjoined_lookups(query: Any) -> list[Any]:
    """The blind-index comparisons every row of `query` has to satisfy.

    Those under un-negated ANDs alone. A re-check can decide no other one: in
    `lookup.query.combine(plain.query, OR)` it drops the other side's rows.
    """
    from .fields import _IndexedLookup

    found: list[Any] = []
    stack: list[Any] = [query.where]
    while stack:
        node = stack.pop()
        if isinstance(node, _IndexedLookup):
            found.append(node)
        elif (isinstance(node, WhereNode) and not node.negated
                and (node.connector == AND or len(node.children) == 1)):
            stack.extend(node.children)
    return found


def is_verifying(query: Any) -> bool:
    """Whether rows matched by `query` still have to be re-verified."""
    return bool(getattr(query, "fieldseal_verify", False)
                and getattr(query, "fieldseal_obligations", ()))


def holds_unchecked_rows(query: Any) -> bool:
    """Whether a blind index selected rows behind `query` that nothing
    re-verifies: its own under `.candidates()`, or those of a query inside it.

    A verifying query re-checks its own comparisons, except those a
    `.candidates()` side of `&` brought in.
    """
    found = index_lookups(query, embedded=True, statements=True)
    if not is_verifying(query):
        return bool(found)
    opted_out = getattr(query, "fieldseal_opted_out", ())
    checked = {id(node) for node in index_lookups(query)
               if node.lhs.output_field not in opted_out}
    return any(id(node) not in checked for node in found)


def refuse_unchecked_write(method: str) -> NoReturn:
    raise FieldsealNotSupported(
        f"{method} is not available over rows that a filter on an encrypted "
        "column selected and nothing re-checked: a `.candidates()` queryset, "
        "or one with such a queryset inside it. Spec §7.4 mandates that some "
        "of those rows hold another value, on a tenant-bound column another "
        "tenant's, and spec §7.5 re-verification cannot run on a write, so it "
        "would change them. .candidates() is for reading. Fetch the checked "
        "rows, with your own tenant filter on a tenant-bound column, and act "
        "on their primary keys: `rows = Model.objects.filter(field=value, "
        "tenant=tenant)`, then `Model.objects.filter(pk__in=[row.pk for row "
        "in rows])` (docs/12 §3.2)."
    )


def writes(query: Any) -> bool:
    """Whether a lookup compiling for `query` compiles into a write.

    Django makes an `UPDATE` or a `DELETE` by changing the class of the query
    that holds the filter. Where it then selects the rows in a statement of
    their own -- an `UPDATE` of a parent table, a `DELETE` with a join -- it
    changes the class again, to a bare `Query`. A query marked
    `fieldseal_unchecked` was given `_UncheckedQuery` with the mark, so a
    marked one of another class is one of those.
    """
    return (isinstance(query, (UpdateQuery, DeleteQuery, InsertQuery))
            or (getattr(query, "fieldseal_unchecked", False)
                and not isinstance(query, _UncheckedQuery)))


def _running(frame: FrameType, kind: Any, *names: str) -> bool:
    """Whether `frame` runs one of these methods of an instance of `kind`."""
    return (frame.f_code.co_name in names
            and isinstance(frame.f_locals.get("self"), kind))


def _asks(frame: FrameType) -> bool:
    """Whether `frame` runs a read of its own: a method of a queryset, or the
    loop over its rows. Django compiles a subquery without either."""
    return isinstance(frame.f_locals.get("self"),
                      (models.QuerySet, BaseIterable))


def _aside(frame: FrameType) -> bool:
    """Whether `frame` is one of the places where Django calls other code for
    something else than the rows or the SQL it is working on.

    What that code reads or prints is its own: a signal receiver, `__init__()`
    or `from_db()` of a model, a converter or the preparation of a field's
    value, an `execute_wrapper`, a prefetch, `save()`, a callable in
    `defaults`. Only what is known to be aside is listed, so that anything
    else counts as part of the work.
    """
    return (
        _running(frame, Signal, "send", "send_robust", "asend", "asend_robust")
        or _running(frame, models.Model, "__init__")
        or (frame.f_code.co_name == "from_db"
            and isinstance(frame.f_locals.get("cls"), ModelBase))
        or _running(frame, SQLCompiler, "apply_converters")
        or _running(frame, models.Field, "pre_save", "get_db_prep_save",
                    "get_db_prep_value")
        or isinstance(frame.f_locals.get("self"), CursorWrapper)
        or _running(frame, models.Model, "save", "save_base")
        or frame.f_code.co_name == "resolve_callables"
        or (frame.f_code.co_name == "prefetch_related_objects"
            and "model_instances" in frame.f_locals)
    )


def _statement(frame: FrameType | None) -> FrameType | None:
    """The `execute_sql()` that runs the statement `frame` is compiling for;
    None if that is a statement of its own that is not running yet.

    Django also asks for a compiler before the read it belongs to has one: a
    queryset read in an `execute_wrapper` or a `Field.pre_save()`, while an
    `INSERT` is sent or built. The next `execute_sql()` up is then the
    `INSERT`'s, and the queryset's own frame comes before it. So does the one
    of `str(query)`, which runs nothing. `sql_with_params()` alone says
    nothing: an expression can put its SQL into the statement around it.
    """
    while frame is not None and not _running(
            frame, SQLCompiler, "execute_sql", "execute_returning_sql"):
        if (_asks(frame) or _aside(frame)
                or _running(frame, Query, "__str__")):
            return None
        frame = frame.f_back
    return frame


def _read_for_a_delete(frame: FrameType | None) -> bool:
    """Whether what is being read decides which rows `QuerySet.delete()`
    deletes.

    It does if `delete()` is fetching its rows at that moment: the queryset it
    holds as `del_query` is on the stack. What an application's own iterable
    class then reads counts, whether it is that queryset, a copy of it or
    another one, and whatever helpers it goes through, because nothing tells
    the rows it yields from those it only looks at. What is `_aside` does not.
    """
    asking: list[Any] = []
    while frame is not None and not _aside(frame):
        if _asks(frame):
            asking.append(frame.f_locals["self"])
        if _running(frame, models.QuerySet, "delete") and any(
                frame.f_locals.get("del_query") is one for one in asking):
            return True
        frame = frame.f_back
    return False


def compiles_for_a_write() -> str | None:
    """What writes, if the statement being compiled is a write or picks the
    rows of one; None for a read.

    The mark on the outer query is not always there in time. Django resolves
    an ordering only while it compiles, so `Note.objects.order_by(
    Exists(bucket))[:1]` has no mark when `update()` and `delete()` ask, and a
    django-cte body is never resolved into the query around it. But every
    query is compiled before its statement is sent, by the one around it, and
    the call stack says which that is (`_statement`):

    - an `UPDATE`, a `DELETE` or an `INSERT`; or a `SELECT` that Django runs
      to find the rows of an `UPDATE` that reaches a parent table;
    - or the read `QuerySet.delete()` starts with, where the model has a
      cascade or a signal receiver (`_read_for_a_delete`).

    The methods are found by name and by what they run for, not by the code
    object Django defines, so a wrapper another package puts around one, a
    tracer for example, is stepped over.
    `tests/test_query_private_api.py` pins the names.
    """
    here = sys._getframe(1)
    frame = _statement(here)
    if frame is not None:
        compiler = frame.f_locals["self"]
        if isinstance(compiler.query,
                      (UpdateQuery, DeleteQuery, InsertQuery)):
            return "An UPDATE, DELETE or INSERT"
        frame = frame.f_back
        while frame is not None and not _asks(frame) and not (
                _running(frame, SQLCompiler,
                         "execute_sql", "execute_returning_sql")
                and frame.f_locals["self"] is not compiler):
            if _running(frame, SQLUpdateCompiler, "pre_sql_setup"):
                return "An UPDATE, DELETE or INSERT"
            frame = frame.f_back
    return "`delete()`" if _read_for_a_delete(here) else None


def picks_a_row_to_write() -> bool:
    """Whether what is being read can be the row that
    `QuerySet.update_or_create()` saves into.

    On a queryset of Django's own it is an ordinary locked `get()`, and then a
    `save()` by primary key: neither the query nor the statement differs from
    `qs.select_for_update().get()`, which is a read and stays served. So this
    asks the call stack whether an `update_or_create()` has no row yet. Until
    it has, every read of its model counts, by whatever way the read is
    reached: `get()` and `get_or_create()`, an override that calls neither or
    calls them on another queryset, a wrapper, a helper of the application's
    own iterable class. A read of another model counts only inside the loop
    that yields the rows. What is `_aside` does not count.

    Django's own method is told from an override of the same name by its
    locals; `tests/test_query_private_api.py` pins them. An override that is
    reached before Django's method does not call it for this read: it picks
    the row itself, or looks at the model before or after Django does. The
    stack does not tell these apart, so a read of the model from there counts
    for all of them.
    """
    frame: FrameType | None = sys._getframe(1)
    read: list[Any] = []
    while frame is not None and not _aside(frame):
        if _running(frame, models.QuerySet, "update_or_create"):
            # Django's own has its row once `created` is set. One of the
            # application's that got here without calling it does the picking
            # itself, and nothing says when it is done.
            if ("update_defaults" in frame.f_code.co_varnames
                    and "created" in frame.f_locals):
                return False
            model = frame.f_locals["self"].model
            return any(issubclass(one, model) or issubclass(model, one)
                       for one in read)
        if _asks(frame) or _running(frame, Query, "sql_with_params"):
            by = frame.f_locals["self"]
            # The nearest one is what reads. Further out only a loop over rows
            # matters, not a method that asks in passing.
            if isinstance(by, BaseIterable):
                by = getattr(by, "queryset", None)
                if by is not None:
                    read.append(by.model)
            elif not read or frame.f_code.co_name in ("_fetch_all", "_iterator"):
                read.append(by.model)
        frame = frame.f_back
    return False


def mark_unchecked(query: Any) -> None:
    """Give `query` the class that no write runs over.

    One that had it and lost it is a write selecting its rows (`writes`), and
    stays recognizable: Django resolves a `FilteredRelation` for it again.
    """
    if (getattr(query, "fieldseal_unchecked", False)
            and not isinstance(query, _UncheckedQuery)):
        return
    if type(query) is Query:
        query.__class__ = _UncheckedQuery
    # Never on a class from elsewhere: `writes` reads the mark without the
    # class as a write.
    if isinstance(query, _UncheckedQuery):
        query.fieldseal_unchecked = True


class _UncheckedQuery(Query):  # type: ignore[misc]
    """A `Query` with rows behind it that a blind index selected and nothing
    re-verified: it reads, and it does not write.

    `FieldsealQuerySet` refuses `update()` and `delete()` over such rows
    itself. This class is for the querysets that are not ours: one of a model
    with no encrypted column, filtered by a `.candidates()` queryset, or a
    plain `QuerySet` given that queryset's `query`. The mark goes on the outer
    `Query` when Django resolves the inner one for it, at every level, so it is
    there however deep the bucket stands.
    """

    fieldseal_unchecked = False

    @property
    def _refuses_writes(self) -> bool:
        return self.fieldseal_unchecked and not is_verifying(self)

    def resolve_expression(self, query: Any, *args: Any, **kwargs: Any) -> Any:
        if self._refuses_writes:
            mark_unchecked(query)
        return super().resolve_expression(query, *args, **kwargs)

    def chain(self, klass: Any = None) -> Any:
        # `QuerySet.update()`, before it opens a transaction.
        if klass is not None and issubclass(klass, UpdateQuery):
            if self._refuses_writes:
                refuse_unchecked_write("`update()`")
        return super().chain(klass)

    def clear_ordering(self, force: bool = False,
                       clear_default: bool = True) -> None:
        # `QuerySet.delete()`. Where the model has a cascade or a signal
        # receiver, Django reads the rows, as any read does, and deletes them
        # by primary key, so no statement shows that this is a delete. What
        # does is how `delete()` prepares its query: it turns both of these
        # off and then clears the ordering for good. Nothing else in Django
        # does the three together; `tests/test_query_private_api.py` pins it.
        if (force and clear_default and self._refuses_writes
                and self.__dict__.get("select_for_update") is False
                and self.__dict__.get("select_related") is False):
            refuse_unchecked_write("`delete()`")
        super().clear_ordering(force=force, clear_default=clear_default)

    def get_compiler(self, using: Any = None, connection: Any = None,
                     elide_empty: bool = True) -> Any:
        # Whatever is compiled passes here: a subquery, wherever it stands,
        # and the body of a CTE. The two checks above come first where the
        # mark was there in time, and leave the caller's transaction usable.
        if self._refuses_writes:
            method = (compiles_for_a_write()
                      or ("`update_or_create()`" if picks_a_row_to_write()
                          else None))
            if method is not None:
                refuse_unchecked_write(method)
        return super().get_compiler(using, connection, elide_empty)

    def as_sql(self, compiler: Any, connection: Any) -> Any:
        # Only a subquery compiles through here, for the statement around it.
        if self._refuses_writes and writes(compiler.query):
            refuse_unchecked_write("An UPDATE, DELETE or INSERT")
        return super().as_sql(compiler, connection)


class _VerifiedQuery(_UncheckedQuery):
    """The `Query` of a queryset of ours. With a filter on an encrypted column,
    only the queryset re-verifying its rows may execute it.

    `QuerySet(Model, query=lookup.query)`, and `.query = lookup.query` on a
    plain queryset, hand a filtered query to a class that never re-verifies.
    `FieldsealQuerySet` takes the obligations over with the query; a plain one
    has nowhere to put them, so the query refuses to run for it.

    Only execution is refused, on the compiler, and compiling into a statement
    that something else executes: `str(qs.query)` and other tools that ask for
    the SQL are not, and neither is `explain()`, which returns no rows.
    `update()` and `delete()` swap the class of the query, so they are refused
    where the lookup compiles (`fields._IndexedLookup._refuse_unrecorded`).
    """

    #: Set on the private copy `FieldsealQuerySet._reader` iterates.
    fieldseal_reading = False

    def get_compiler(self, using: Any = None, connection: Any = None,
                     elide_empty: bool = True) -> Any:
        compiler = super().get_compiler(using, connection, elide_empty)
        if (is_verifying(self) and not self.fieldseal_reading
                and not self.explain_info):
            compiler.execute_sql = _refuse_to_execute
            if connection is not None and not self.subquery:
                # Another statement is being built around this query, and that
                # one is executed. `SQLCompiler.get_combinator_sql` passes
                # `using` too: this is one side of a `union()` whose left side
                # is a queryset with no fieldseal layer. The other caller that
                # does is a filter on a window function, over a copy of this
                # query, and nothing serves that either. Without `using` it is
                # a package's own statement, such as django-cte's `WITH`.
                compiler.as_sql = (_refuse_to_embed if using is None
                                   else _refuse_to_combine)
        return compiler


    def as_sql(self, compiler: Any, connection: Any) -> Any:
        """Compiled into another statement, whose compiler Django passes.

        The one place where a subquery that returns an encrypted column can
        see what is done with it (#577): `annotate(e=Cast(Subquery(
        patients.values("email")), ...))` compares the envelopes.
        """
        if self.subquery and returned_column(self) is not None:
            refuse_ciphertext_use(compiler)
        return super().as_sql(compiler, connection)


def _refuse_to_execute(*args: Any, **kwargs: Any) -> Any:
    raise FieldsealNotSupported(
        "This query filters by an encrypted column, and the queryset running "
        "it does not re-verify its rows: it is a plain Django QuerySet that "
        "was given another queryset's `query`. Spec §7.5 re-verification "
        "runs in FieldsealQuerySet, so the spec §7.4 bucket would be served "
        "as the answer (spec §10.2). Assign the query to a queryset from the "
        "model's own manager (`qs = Model.objects.all(); qs.query = query`), "
        "which takes the re-verification over with it, or build it from "
        "`.candidates()` and take on §7.5 yourself."
    )


def _refuse_to_combine(*args: Any, **kwargs: Any) -> Any:
    raise FieldsealNotSupported(
        "A plain Django queryset combines a queryset filtered by an encrypted "
        "column with union(), intersection() or difference(). The combined "
        "statement is answered by the database, so spec §7.5 re-verification "
        "never sees the encrypted side: its spec §7.4 collisions would be "
        "served as matches or, under difference(), take rows out of the "
        "answer. Materialize the verified rows first (list(qs)) and combine "
        "in Python, or combine .candidates() and take on §7.5 yourself -- "
        "union() and intersection() only (spec §10.2)."
    )


def _refuse_to_embed(*args: Any, **kwargs: Any) -> Any:
    raise FieldsealNotSupported(
        "A queryset filtered by an encrypted column is compiled into another "
        "statement, such as a common table expression (django-cte's "
        "`CTE(queryset)`). The database answers that statement, so spec §7.5 "
        "re-verification never sees these rows: the spec §7.4 collisions "
        "would be read, counted or deleted through it, on a tenant-bound "
        "column another tenant's (spec §10.2). Materialize the verified "
        "primary keys first and build it from filter(pk__in=[...]), or put "
        "the encrypted filter on the outer queryset, or build it from "
        ".candidates() and take on §7.5 yourself."
    )


class _Obligation:
    """One encrypted-column predicate that SQL matched approximately.

    Targets are normalized at `filter()` time rather than per row: the query
    value is normalized once, every candidate row once, and `exact` and `in`
    then share one membership test. The `Encrypted` field is resolved once
    here too, not per row in `matches`.
    """

    __slots__ = ("field", "lookup", "normalized", "raw", "normalizer")

    def __init__(self, field: Any, lookup: str, normalized: frozenset[bytes],
                 raw: frozenset[bytes], normalizer: str) -> None:
        self.field = field
        self.lookup = lookup
        self.normalized = normalized
        #: Targets whose *normalization was refused* -- a `bucket` column's
        #: unindexable values (docs/09 §7.2). They share one index marker, so
        #: SQL cannot separate them and only a raw comparison can.
        self.raw = raw
        self.normalizer = normalizer

    def matches(self, value: Any) -> bool:
        from .codec import to_bytes

        if value is None:
            # NULL never equals an indexed target. A NULL row can only reach
            # a verifying result set through a precise `IS NULL` predicate,
            # which records no obligation in the first place.
            return False
        as_bytes = to_bytes(self.field.inner, value)
        normalized = _normalize_or_none(self.normalizer, as_bytes)
        if normalized is None:
            return as_bytes in self.raw
        return normalized in self.normalized


def _normalize_or_none(normalizer: str, value: bytes) -> bytes | None:
    """`None` when the normalizer refuses -- a bucketed unindexable value."""
    from fieldseal import normalize
    from fieldseal.errors import InvalidArgument

    try:
        return normalize(normalizer, value)
    except InvalidArgument:
        return None


def resolve_path(model: Any, key: str) -> tuple[Any, str, bool]:
    """Resolve `key` to `(terminal field, lookup name, crossed a relation)`.

    `email__in` is `(email, "in", False)`; `patient__email` walks the
    relation (forward or reverse) and is `(email, "exact", True)`. A part
    that is not a field on the model reached so far ends the walk and names
    the lookup; an unresolvable first part (an annotation, `pk`) returns no
    field and the path is not ours to judge. Module-level because the system
    checks (E009, W005) walk `Meta.ordering` and admin declarations with the
    same rules -- a second walker that drifted would let a declaration
    through that the queryset refuses at runtime.
    """
    parts = key.split("__")
    field: Any = None
    traversed = False
    i = 0
    while i < len(parts):
        try:
            f = model._meta.get_field(parts[i])
        except Exception:  # noqa: BLE001 - FieldDoesNotExist and friends
            break
        field = f
        i += 1
        if f.is_relation and f.related_model is not None and i < len(parts):
            model = f.related_model
            traversed = True
            continue
        break
    lookup = parts[i] if i < len(parts) else "exact"
    return field, lookup, traversed


def iter_reference_names(item: Any) -> Any:
    """The column paths an ordering or annotation item refers to.

    A name string yields itself with any `-`/`+` ordering prefix stripped
    (`"?"` -- random order -- refers to nothing); an expression yields the
    name of every `F(...)` leaf in its tree, which covers `F("email")`,
    `F("email").asc()`, `Lower("email")`, `Sum("age")` and their nestings.

    A `Lookup` is walked by its two operands rather than by
    `get_source_expressions`, which lists the right-hand side only when it
    has `as_sql` (`Lookup.rhs_is_direct_value`) -- and `F` has none, so
    `Exact(Value(v), F("email"))` hid the column it compares (#464).
    """
    from django.db.models import F
    from django.db.models.lookups import Lookup

    if isinstance(item, str):
        if item != "?":
            yield item.lstrip("-+")
        return
    stack = [item]
    while stack:
        node = stack.pop()
        if isinstance(node, F):
            yield node.name
            continue
        if isinstance(node, Lookup):
            stack.extend((node.lhs, node.rhs))
            continue
        getter = getattr(node, "get_source_expressions", None)
        if getter is not None:
            stack.extend(getter())


def _bare_column(expr: Any) -> Any:
    """The `Col` an annotation is a bare reference to, or None.

    `annotate(e=F("email"))`, `alias(...)` and `values(e=F("email"))` all
    store the resolved reference, a `Col` whose `target` is the field;
    `alias(f=F("e"))` stores the same `Col` again. Anything computed is not
    a bare reference and is judged by the walks that refuse computation.
    """
    from django.db.models.expressions import Col, Ref

    while isinstance(expr, Ref):
        expr = expr.source
    return expr if isinstance(expr, Col) else None


class FieldsealQuerySet(models.QuerySet):  # type: ignore[misc]
    """A queryset that re-verifies blind-index candidates (spec §7.5)."""

    #: Declared only so `--strict` can see it. Django owns the attribute and
    #: sets it in its own `__init__`; a bare annotation creates no class
    #: attribute and shadows nothing at runtime.
    _result_cache: list[Any] | None

    #: A blind index over a tenant-bound column answered a term here, so another
    #: tenant's row can be among the candidates (#556). On the class, so that a
    #: queryset pickled before the attribute existed still has it.
    _fieldseal_tenant_lookup = False

    #: Encrypted fields a `.candidates()` side of `&` or `|` filtered on while
    #: this queryset verifies: comparisons with no obligation, on purpose.
    #: `fields._IndexedLookup` refuses any other. On the class for the same
    #: reason.
    _fieldseal_opted_out: frozenset[Any] = frozenset()

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fieldseal_obligations: tuple[_Obligation, ...] = ()
        self._fieldseal_verify = True
        # True only inside `bulk_update`, which derives each index itself and
        # then reaches `update()` through Django with `Case` expressions for
        # the column and its index together (#240).
        self._fieldseal_indexes_derived = False
        # True only inside `update_or_create`, whose `get()` picks the row it
        # then writes to.
        self._fieldseal_picks_a_write = False
        # Marked at birth, not only on the first clone: the lookup layer
        # reads the mark's *absence* as "no queryset of ours owns this
        # query" and refuses ([#118] door 2), so a queryset that reaches SQL
        # without ever cloning must still carry it. Django has such paths --
        # `_disable_cloning()` on the prefetch descriptors makes `_chain()`
        # return `self` -- and an unmarked one would be refused for the
        # wrong reason.
        self._adopt_query()

    def _set_query(self, value: Any) -> None:
        models.QuerySet.query.fset(self, value)
        self._adopt_query()

    #: Django's property, with a setter that also takes over what the query's
    #: own queryset recorded. `qs.query = other.query` is how Django documents
    #: restoring a pickled query, and it left every obligation behind.
    query = models.QuerySet.query.setter(_set_query)

    def __getstate__(self) -> Any:
        # Version 0.4.0 reads this one off every queryset it copies. Without
        # it, a plain queryset cached by this version cannot be used by a
        # process that still runs, or was rolled back to, 0.4.0.
        return {**super().__getstate__(),
                "_fieldseal_indexed": bool(index_lookups(self._query))}

    def __setstate__(self, state: Any) -> None:
        super().__setstate__(state)
        # A queryset pickled by an earlier version kept its obligations to
        # itself; its query has to carry them to be read again.
        self._mark_query()

    def _adopt_query(self) -> None:
        """Take the re-verification state from the `Query` this queryset holds.

        `_mark_query` wrote it there. A `Query` no queryset of ours ever held
        has none: a new one starts clean, and one that already compares a
        blind index is refused here, since marking it would vouch for a filter
        nothing walked (`FieldsealQuerySet(Model, query=plain.query)`).
        """
        query = self._query
        if getattr(query, "fieldseal_verify", None) is None:
            if index_lookups(query):
                raise FieldsealNotSupported(
                    "This query filters by an encrypted column and was built "
                    "by a queryset with no fieldseal layer "
                    "(`Model._base_manager`, or a plain QuerySet). That "
                    "filter was never walked, so nothing recorded what spec "
                    "§7.5 has to re-verify, and the §7.4 bucket would be "
                    "served as the answer (spec §10.2, #118). Build the query "
                    f"from `{self.model.__name__}.objects`."
                )
            self._fieldseal_obligations = ()
            self._fieldseal_verify = True
            self._fieldseal_tenant_lookup = False
            self._fieldseal_opted_out = frozenset()
        else:
            # Defaults for a query pickled when `verify` was alone on it.
            # Its lookups then have no obligation, and are refused when they
            # compile.
            self._fieldseal_verify = query.fieldseal_verify
            self._fieldseal_obligations = getattr(
                query, "fieldseal_obligations", ())
            self._fieldseal_tenant_lookup = getattr(
                query, "fieldseal_tenant_lookup", False)
            self._fieldseal_opted_out = getattr(
                query, "fieldseal_opted_out", frozenset())
        self._mark_query()

    # -- cloning -----------------------------------------------------------
    #
    # Every chaining method funnels through `_clone`, which builds the copy
    # with `query=self.query.chain()`; `__init__` then takes the obligations
    # and flags off that query (`_adopt_query`). That is what makes
    # `filter(...).order_by(...)` keep its obligations. Missing it is the
    # failure that would return candidates from any chained queryset while the
    # unchained one verified.

    def _clone(self) -> FieldsealQuerySet:
        clone: FieldsealQuerySet = super()._clone()
        clone._fieldseal_indexes_derived = self._fieldseal_indexes_derived
        clone._fieldseal_picks_a_write = self._fieldseal_picks_a_write
        return clone

    def _mark_query(self) -> None:
        """Mirror the re-verification state onto `self.query`, where an
        *embedded* copy of this queryset can still be asked about it, and a
        queryset handed the query can take it over (`_adopt_query`).

        `filter(x__in=qs)` hands Django the queryset and Django calls its
        `resolve_expression`; `Exists(qs)` and `Subquery(qs)` take `qs.query`
        in their constructor and never touch the queryset again, so a mark
        that lived only on the queryset would be invisible to every
        expression route. `Query.clone()` copies `__dict__`, so the marks
        survive the clone `Subquery.__init__` takes.

        The *presence* of the marks carries a second fact, which is what
        `fields._IndexedLookup` reads at compile time: this `Query` belongs
        to a queryset that has the §7.5 layer. An unmarked `Query` is one no
        queryset of ours ever held -- `Model._base_manager` builds exactly
        that -- and compiling an encrypted equality there serves the §7.4
        bucket as the answer ([#118]). Note the asymmetry that makes the
        distinction work: `fieldseal_verify = False` is a caller opting out,
        and the attribute *missing* is nobody having opted in.

        The mark says a queryset of ours owns this `Query`. It does **not**
        say that queryset is the one answering the statement, and the two
        come apart at a subquery boundary, where the lookup compiles for the
        inner query and an enclosing statement fetches the rows.
        `_refuse_across_subquery_boundary` is the reader for that half; a
        mark alone was not enough, which the review round on [#121]
        measured.
        """
        # Not `self.query`: that applies a related manager's deferred filter,
        # whose instance is not there yet while its prefetched rows unpickle.
        query = self._query
        query.fieldseal_verify = self._fieldseal_verify
        query.fieldseal_obligations = self._fieldseal_obligations
        query.fieldseal_tenant_lookup = self._fieldseal_tenant_lookup
        query.fieldseal_opted_out = self._fieldseal_opted_out
        if type(query) in (Query, _UncheckedQuery):
            query.__class__ = _VerifiedQuery
        if (not is_verifying(query)
                and (not self._fieldseal_verify or self._fieldseal_opted_out)
                and index_lookups(query)):
            mark_unchecked(query)

    def _reader(self) -> Any:
        """This queryset with its own copy of the query, one that executes.

        A copy, so that `self.query`, which the caller can hand to a queryset
        that does not re-verify, never carries the permission, and so that two
        threads reading one queryset do not share it. Every use must pass the
        rows through `_matches`.
        """
        if not self._verifying:
            return self
        if _computes_over_rows(self.query):
            # The query came with both, or the caller added the window to it.
            self._refuse_window()
        if self.query.distinct_fields:
            self._refuse_distinct_on()  # The query came with both.
        query = self.query.clone()
        if query.is_sliced:
            raise FieldsealNotSupported(
                "This query filters by an encrypted column and was sliced "
                "before this queryset received it. The database applies the "
                "LIMIT to the rows whose index value matches, before spec "
                "§7.5 re-verification drops the collisions spec §7.4 "
                "mandates, so a collision can take the place of a match and "
                "the match is missing from the answer. Hand over the query "
                "unsliced and slice the verified rows in Python "
                "(`list(qs)[:n]`), or slice the `.candidates()` queryset and "
                "re-check its rows yourself."
            )
        query.fieldseal_reading = True
        reader = self.__class__.__new__(self.__class__)
        reader.__dict__.update(self.__dict__)
        reader._query = query
        return reader

    # -- the opt-out (docs/12 §3.2, decision C) ----------------------------

    def candidates(self) -> FieldsealQuerySet:
        """Return the raw index candidates, **unverified**.

        The escape hatch for callers who need SQL semantics -- pagination,
        `count()` pushed down, a `LIMIT` the database can honour. What comes
        back is a superset of the answer: spec §7.4 *mandates* collisions in a
        truncated index, so some rows will not hold the value asked for. The
        caller takes on §7.5.

        Every *verification* refusal below is lifted for a read, including
        the filter-time `Q` under OR: the SQL semantics they refuse are
        exactly what this method hands over. Four families are not lifted,
        because there is nothing meaningful to accept:

        - a **write** over the candidates -- `update()`, `delete()`,
          `bulk_update()`, `update_or_create()`, here or on a queryset this
          one is embedded in. The caller takes on §7.5 for rows they hold,
          and a write hands over a count, after it changed the rows that do
          not match: on a tenant-bound column another tenant's. Up to 0.4.1
          it ran. With no filter on an encrypted column there are no
          candidates, and a write runs as on any queryset;
        - **negation over an encrypted column** -- `exclude()`, a negated
          `Q`, and XOR, which is negation once expanded (G24, [#100], and
          spec §10.2). Bucket semantics are a coherent thing to accept for a
          filter, where they hand back *more* rows than the answer; they are
          not for an exclusion, where they hand back fewer and the missing
          ones are not recoverable from what came back. This method lifted
          it until G24 closed, and the `exclude()` message recommended it;
        - a **relation traversal** onto another model's encrypted column
          (refused at compile time for every queryset -- the opt-in there is
          the owning model's own `.candidates()`, embedded:
          `filter(rel__in=Owner.objects.filter(col=v).candidates())`);
        - the **G20 family** -- ordering, grouping, DISTINCT or aggregation
          over ciphertext -- where the database would be computing on bytes
          that carry no order or identity at all.
        """
        clone: FieldsealQuerySet = self._chain()
        clone._fieldseal_verify = False
        clone._mark_query()
        return clone

    @property
    def _verifying(self) -> bool:
        return bool(self._fieldseal_verify and self._fieldseal_obligations)

    # -- recording obligations --------------------------------------------

    def _filter_or_exclude(self, negate: bool, args: Any, kwargs: Any) -> Any:
        walked = self._encrypted_predicates(args, kwargs, negate)
        return self._record(super()._filter_or_exclude(negate, args, kwargs),
                            walked)

    def complex_filter(self, filter_obj: Any) -> Any:
        """Django's `complex_filter`, with the same walk `filter()` runs.

        **Not a convenience method that callers rarely type.** Django reaches
        it itself for `limit_choices_to`, at four of that feature's five
        sites -- `ForeignKey.validate`, `Field.get_choices`,
        `ForeignObjectRel.get_choices` and admin autocomplete -- so an
        ordinary `full_clean()` or a form choice list arrives here ([#118]).
        Two of those four are on `_base_manager`, which has no queryset of
        ours to override; `fields._IndexedLookup._refuse_unlayered` is the
        half of the fix that covers them.

        The dict form is already covered: Django's own body routes it
        through `_filter_or_exclude`. The `Q` form is not -- it calls
        `query.add_q` directly, going round the queryset layer entirely, so
        before this override `complex_filter(Q(email=v))` recorded no §7.5
        obligation, `complex_filter(~Q(email=v))` dropped the §7.4 bucket
        that G24 refuses, and `complex_filter(Q(email=v) | Q(...))` served
        candidates the OR refusal exists to stop. All three measured; all
        three served, silently, with nothing raised.

        The walk is `filter(Q(...))`'s exactly -- same entry arguments, same
        order relative to `super()`, which matters because `_q_obligations`
        materializes an `__in` iterable in place and Django consumes it
        again to compile.
        """
        if not isinstance(filter_obj, models.Q):
            return super().complex_filter(filter_obj)
        walked = self._q_obligations(filter_obj, None, None,
                                     self._fieldseal_verify)
        return self._record(super().complex_filter(filter_obj), walked)

    def _record(self, clone: Any,
                walked: list[_Obligation | _Bucketed]) -> Any:
        """Carry a walk's result onto the queryset the walk described.

        `clone` is whatever `super()` handed back and is not always a
        copy -- under `_disable_cloning()` (Django's prefetch descriptors)
        `_chain()` returns `self`, so this must read `self`'s obligations
        and write the result rather than mutate in place from a stale base.
        """
        found = [ob for ob in walked if isinstance(ob, _Obligation)]
        if found:
            # A projection applied *before* the filter (#467). `values()`
            # and the three others refuse on a verifying queryset, but a
            # queryset that projected first was not verifying yet, so the
            # projection went through and the obligation arrives after it.
            projected = self._projection_method(clone)
            if projected is not None:
                self._refuse_projection(projected, before_filter=True)
            if clone.query.distinct_fields:
                self._refuse_distinct_on()
            if _computes_over_rows(clone.query):
                self._refuse_window()
            # Reads before it writes even when `clone is self`: the tuple on
            # the right is built whole before the name is rebound.
            clone._fieldseal_obligations = (*self._fieldseal_obligations, *found)
        if walked:
            clone._fieldseal_tenant_lookup = self._fieldseal_tenant_lookup or any(
                w.field._is_tenant_bound() for w in walked)
        if walked or not clone._fieldseal_verify:
            # Under `.candidates()` a filter through a relation back to this
            # model compares the index too, and the walk reports nothing.
            clone._mark_query()
        return clone

    def _encrypted_predicates(self, args: Any, kwargs: Any,
                              negate: bool) -> list[_Obligation | _Bucketed]:
        """Record what `_fetch_all` must re-verify -- and refuse what neither
        this queryset nor its caller could put right.

        On a `.candidates()` queryset nothing is recorded and every
        *verification* refusal is lifted: an escape hatch that refuses the
        same things is not one. **One family is not lifted (G24, [#100]):**
        an encrypted term in a subtractive position, where a wider index
        bucket yields a *narrower* result. The hatch hands over §7.5, and
        §7.5 is a filter obligation -- a caller handed a superset can reach
        the answer by dropping rows, a caller handed an exclusion cannot
        reach it at all, because the rows are not there. So the walk runs in
        both modes; `verifying` decides how much of it applies.
        """
        verifying = self._fieldseal_verify
        # `filter(Exists(qs))` is a positional *expression*, not a `Q`, so the
        # `Q` walk below never sees it, and `Exists` keeps `qs.query` rather
        # than the queryset, so `resolve_expression` never sees it either.
        # Measured before this call existed: served, unverified, in both
        # directions.
        # A `Q` is read by its own walk, which knows more of the position.
        method = "exclude" if negate else "filter"
        self._refuse_embedded_index(
            [arg for arg in args if not isinstance(arg, models.Q)], kwargs,
            method)
        out: list[_Obligation | _Bucketed] = []
        for key in list(kwargs):
            ob = self._predicate(key, kwargs, negate, verifying)
            if ob is not None:
                out.append(ob)
        for arg in args:
            if not isinstance(arg, models.Q):
                self._refuse_expression_predicate(
                    arg, method, "as a positional argument")
                if negate:
                    self._refuse_bucket_operand(
                        f"exclude({type(arg).__name__}(...))", arg)
            # `exclude(Q(...))` enters the walk already negated on both
            # counts: verification cannot decide the row, and the row may not
            # be there to decide. The two are separate below.
            out.extend(self._q_obligations(
                arg, "negated" if negate else None,
                _NEGATED if negate else None, verifying))
        return out

    def _predicate(self, key: str, kwargs: dict[str, Any],
                   negate: bool,
                   verifying: bool) -> _Obligation | _Bucketed | None:
        """One keyword predicate: an obligation, a pass-through, or a raise.

        `kwargs` is taken whole rather than the value alone so that an
        `__in` iterable can be materialized *in place*: this method consumes
        it to build the obligation, and Django consumes it again to compile
        the SQL -- a generator handed to both would arrive at the second
        consumer exhausted.
        """
        from .fields import Encrypted

        field, lookup, traversed = self._resolve(key)
        value = kwargs[key]
        if negate:
            # Before the left-hand side is even known to be ours: the
            # operand can *be* a bucket without this predicate naming an
            # encrypted column at all (`exclude(pk__in=Owner.objects
            # .filter(enc=v).candidates())`).
            self._refuse_bucket_operand(f"exclude({key}=...)", value)
        if not isinstance(field, Encrypted):
            return None
        if lookup == "isnull" or (lookup == "exact" and value is None):
            # Served exactly by the envelope column (`IS [NOT] NULL`; Django
            # itself rewrites `exact=None` to `isnull`). No blind index is
            # touched, so there is no candidate set to verify and negation
            # loses nothing -- allowed in every combination.
            return None
        if negate:
            # Ahead of the traversal branch, and that ordering is the rule
            # rather than an accident: G24 scopes the refusal by *position*,
            # and a negated term is in one whoever owns the column. Checked
            # second, this fell through the `traversed` early return for
            # every path whose owner is the querying model -- a self-FK, an
            # MTI parent, `Patient.objects.candidates()
            # .exclude(visit__patient__email=v)` -- because the compile-time
            # backstop those rely on (`_refuse_cross_model`) passes there by
            # design. Measured before the reorder: served, collision row
            # dropped, nothing raised.
            self._refuse_subtractive(
                f"`exclude({key}=...)` is not available on an encrypted "
                "column.",
                self._bucket_absence(field, lookup, key),
            )
        if traversed:
            if verifying:
                self._refuse_traversal(key, field)
            # Not verifying: the lookup itself refuses this traversal on
            # every queryset it can (`_refuse_cross_model`), so leave the
            # message to the layer that owns it.
            return None
        if not verifying:
            # `.candidates()` has taken §7.5 off this queryset: nothing to
            # record, and every refusal below it is the caller's to accept.
            # The marker still goes back, for the tenant hint.
            return _Bucketed(field)
        if lookup == "in":
            value = kwargs[key] = list(value)
        return self._obligation(field, lookup, value, key)

    def _resolve(self, key: str) -> tuple[Any, str, bool]:
        field, lookup, traversed, alias = self._resolve_name(key)
        if alias is not None and lookup != "isnull":
            self._refuse_through_alias(key, alias, field)
        return field, lookup, traversed

    def _resolve_name(self, key: str) -> tuple[Any, str, bool, str | None]:
        """`resolve_path`, and the names this queryset's annotations bind.

        `resolve_path` knows model fields only, so `alias(e=F("email"))`
        made `e` "not ours" to every walk that judges a name: a predicate on
        it reached the blind index with no §7.5 obligation, and `order_by`,
        a byte-reading function, an aggregate `filter=` and a `When` all went
        through it while their direct forms were refused (#466). One lookup
        for all of them, so they cannot drift apart again. The fourth item
        is the annotation's name when the key went through one.
        """
        field, lookup, traversed = resolve_path(self.model, key)
        if field is not None:
            return field, lookup, traversed, None
        parts = key.split("__")
        col = _bare_column(self.query.annotations.get(parts[0]))
        if col is None:
            return field, lookup, traversed, None
        here = self.model._meta.concrete_model
        owner = col.target.model._meta.concrete_model
        crossed = not (owner is here or owner in here._meta.get_parent_list())
        return (col.target, parts[1] if len(parts) > 1 else "exact", crossed,
                parts[0])

    def _refuse_through_alias(self, key: str, alias: str, field: Any) -> None:
        """A predicate on an annotation bound to an encrypted or index
        column, other than `isnull` (#466).

        Refused rather than mapped onto the column, in every mode. Mapped,
        it would need the obligation, the negation and `OR` refusals, the
        traversal refusal and a row to verify against all to follow the
        name -- and a `values(e=F("email"))` row has no attribute to verify
        -- when the column's own name already does all of it.
        """
        from .fields import Encrypted, EncryptedIndex

        if isinstance(field, Encrypted):
            what = "the encrypted column"
            remedy = (f"Filter on the column by its own name "
                      f"(`{field.name}=...`), which is rewritten onto the "
                      "blind index and re-verified")
        elif isinstance(field, EncryptedIndex):
            what = "the blind-index column"
            remedy = (f"Filter on the encrypted column it indexes "
                      f"(`{field.source}=...`), which re-verifies")
        else:
            return
        raise FieldsealNotSupported(
            f"`{key}` filters through the alias {alias!r}, a name bound by "
            f"annotate(), alias() or values() to {what} "
            f"{field.model.__name__}.{field.name}. A predicate on that name "
            "compiles onto the blind index outside the walk that records "
            "spec §7.5 re-verification and refuses what it cannot verify, "
            "so a §7.4 collision would come back as a match and an "
            "exclusion would drop rows that belong in the answer (spec "
            f"§10.2, #466). {remedy}; the annotation can still select the "
            "decrypted value, and `isnull` through it is served."
        )

    def _refuse_expression_predicate(self, expr: Any, method: str,
                                     where: str) -> None:
        """A lookup expression given positionally, or inside a `Q`, that
        references an encrypted or blind-index column (#464).

        A keyword lookup asks the field for its lookup class, which is how
        `exact`/`in` reach the blind index and the rest are refused.
        `Exact(F("email"), v)` is Django's own class, built by the caller,
        and never asks: it compared the envelope column with `v`, sending
        the plaintext as a query parameter. Refused at `filter()` time, so
        no statement is built. `.candidates()` does not lift it -- this is
        not a verification refusal. A bare-column `IsNull` is served, as
        `col__isnull` is: it reads null-ness, which spec §10.2's
        NULL-preservation invariant makes exact.
        """
        from django.db.models import F
        from django.db.models.lookups import IsNull

        from .fields import Encrypted, EncryptedIndex

        if (isinstance(expr, IsNull) and isinstance(expr.lhs, F)
                and isinstance(expr.rhs, bool)):
            return
        cond = self._encrypted_condition_ref(expr)
        if cond is not None:
            self._refuse_ungoverned_condition(cond, method)
        for name in iter_reference_names(expr):
            field = self._resolve_name(name)[0]
            if isinstance(field, Encrypted):
                what = "the encrypted column"
                remedy = (f"Use the keyword form (`{method}({name}=...)` or "
                          f"`Q({name}=...)`), which is rewritten onto the "
                          "blind index and re-verified")
            elif isinstance(field, EncryptedIndex):
                what = "the blind-index column"
                remedy = (f"Filter on the encrypted column it indexes "
                          f"(`{field.source}=...`), which re-verifies the "
                          "bucket this comparison would serve as the answer")
            else:
                continue
            # The expression itself is not quoted: its operand is the
            # plaintext, and an exception message ends up in logs.
            raise FieldsealNotSupported(
                f"`{method}()` was given the lookup expression "
                f"{type(expr).__name__}(...) {where}, and it references "
                f"{what} {field.model.__name__}.{field.name} (as {name!r}). "
                "A lookup expression passed positionally is compiled with "
                "Django's own lookup class, which never asks the field, so the "
                "comparison runs against the stored bytes: the operand would "
                "go to the database as a query parameter -- and into its "
                "statement log, which spec §2.3 puts in scope -- and the "
                "answer would be wrong, in a negated position every row "
                f"(spec §10.2, #464). {remedy}. `IsNull(F(...), ...)` on a "
                "bare column is served. .candidates() does not lift this."
            )

    def _refuse_traversal(self, key: str, field: Any) -> None:
        owner = field.model.__name__
        raise FieldsealNotSupported(
            f"`{key}` reaches the encrypted column {owner}.{field.name} "
            "through a relation. The join would match its blind-index "
            "sibling, but spec §7.5 re-verification runs on the queryset "
            "that owns the encrypted column -- this one materializes "
            f"{self.model.__name__} rows and cannot decrypt the related "
            "column (nor decide a reverse traversal, where one row may "
            "relate to many). Serving the join unverified is the spec §10.2 "
            f"wrong answer. Filter {owner} directly instead and join on the "
            f"result: embed bucket semantics with "
            f"filter(...__in={owner}_qs.candidates()), or materialize "
            "verified primary keys and use filter(...__pk__in=[...])."
        )

    def _bucket_absence(self, field: Any, lookup: str,
                        key: str) -> str | None:
        """Why this predicate reaches no §7.4 bucket at all, or None.

        Both refusals below justify themselves with bucket mechanics -- an
        exclusion drops the whole bucket, an `OR` branch leaves a candidate
        undecidable -- and both run before `_obligation`, which is where the
        column is checked for actually having one. On a column with no
        `BlindIndex`, or under a lookup spec §7.1 keeps off the index, those
        justifications describe a bucket that is not there, and the remedy
        they prescribe (the positive `filter()`) is refused on its own
        account. The ordering is not the bug and reversing it would trade
        this for a worse one -- a caller told to run a schema migration for
        a shape that is refused with the index too -- so the *message* is
        what carries the fact.
        """
        if field.index is None and field.building:
            return (
                f"{field.model.__name__}.{field.name} has only building "
                "indexes, which are written on every write but never "
                "queried until the switch moves one into index= (spec §7.8), "
                "so there is no index column to compare against"
            )
        if field.index is None:
            # `field.model`, not `self.model`: `resolve_path` follows
            # relations, and this check deliberately runs *ahead* of the
            # traversal branch (the G24 reorder), so a traversed key reaches
            # here routinely. Named off the querying model,
            # `Visit.objects.exclude(patient__note=...)` reported
            # "Visit.note", which is not a column that exists -- the same
            # false-justification class this method was written to remove.
            # `_refuse_traversal` names the owner the same way.
            return (
                f"{field.model.__name__}.{field.name} declares no BlindIndex, "
                "so there is no index column to compare against and the "
                "randomized ciphertext matches nothing -- in either "
                "direction. Declaring one would not make this shape "
                "available either"
            )
        if lookup not in ("exact", "in"):
            return (
                f"spec §7.1 restricts a blind index to equality and "
                f"membership, so `{key}` reaches no index column at all. A "
                "lookup the index can serve would not make this shape "
                "available either"
            )
        return None

    def _refuse_subtractive(self, lead: str,
                            absent: str | None = None) -> None:
        """The one filter-time refusal `.candidates()` does not lift.

        Decided by G24 ([#100]) and normative in spec §10.2: the hatch hands
        the caller spec §7.5, and §7.5 is a *filter* obligation. Under
        `filter(...).candidates()` the caller holds a superset of the answer
        and can reach it by dropping rows; under an exclusion they hold a
        subset and cannot reach it at all, because the rows the database
        removed are not in what they were handed. Recommending the hatch for
        this shape -- which the `exclude()` message did until G24 closed --
        sends a caller following the error text onto semantics that differ
        in kind from the filter case, with nothing saying so.

        `absent` carries `_bucket_absence`'s answer: when the column has no
        bucket for this predicate, the paragraph below would be describing
        one that does not exist, so the refusal states the real reason
        first and keeps the G24 rule as the second half -- which is what
        stops the caller migrating for nothing.
        """
        if absent is not None:
            raise FieldsealNotSupported(
                f"{lead.rstrip('.')}: {absent}: an encrypted column in a "
                "subtractive position is refused over a blind index too, "
                "because the SQL excludes the whole §7.4 bucket and the "
                "rows it should have kept never reach the adapter for spec "
                "§7.5 re-verification to put back (spec §10.2, G24 "
                f"[#100]).{_NO_BUCKET_TAIL}"
            )
        raise FieldsealNotSupported(
            f"{lead} The SQL excludes the whole index bucket, and spec §7.4 "
            "mandates that the bucket holds rows whose value differs -- so "
            "the query drops rows it should have kept, and they never reach "
            "the adapter for §7.5 re-verification to put back. A filter's "
            "false positives are recoverable; an exclusion's false negatives "
            "are not. Fetch the matches with a positive filter() and exclude "
            "their primary keys. .candidates() does not lift this: it hands "
            "over §7.5, and no operation on an exclusion's own result "
            "restores a row the database already removed (spec §10.2, G24 "
            "[#100])."
        )

    def _refuse_bucket_operand(self, at: str, value: Any) -> None:
        """Refuse a §7.4 bucket used as the *operand* of a subtractive term.

        G24 scopes the refusal by position, and a subquery occupies one
        without the outer predicate naming an encrypted column:
        `exclude(pk__in=Patient.objects.filter(email=v).candidates())`
        subtracts the whole bucket, so the colliding rows §7.4 mandates are
        removed from the answer and are not among the ones the caller was
        handed. Measured before this refusal existed, on all of
        `exclude(pk__in=...)`, `exclude(rel__in=...)`, `filter(~Q(...))` and
        `difference(...)`: served, collision row dropped, nothing raised.

        It cannot live in `resolve_expression`, which is where the same
        embedding is otherwise caught: that method is handed the operand and
        not the position, so it cannot tell this from
        `filter(...__in=qs.candidates())` -- the shape three refusal
        messages recommend.
        """
        if _embedded_index_query(value, bucket_only=True) is None:
            return
        self._refuse_subtractive(
            f"`{at}` subtracts a queryset whose rows a blind index selected "
            "(`.candidates()`)."
        )

    def _q_obligations(self, node: Any, reason: str | None,
                       subtractive: str | None,
                       verifying: bool) -> list[_Obligation | _Bucketed]:
        """Walk a `Q`: a plain AND of positive terms records obligations
        exactly like keyword arguments; anything else refuses.

        Under OR (or negation), a candidate row may have been returned
        because the *other* branch matched, so dropping it on a failed
        encrypted-column check would remove a legitimate result --
        verification would have to evaluate the whole predicate in Python to
        be correct, which is a different and much larger feature. Under a
        pure AND every returned row must satisfy the encrypted term too, so
        per-term verification is exact. `reason` carries why an enclosing
        context is already unverifiable; it poisons everything beneath it.

        `subtractive` is tracked *separately* rather than read off `reason`,
        and for a reason the shapes make concrete: under
        `filter(Q(a=1) | ~Q(enc=v))` the enclosing OR sets `reason` first and
        poisons the subtree, so the inner negation would never be seen if the
        two shared one slot -- and that is the shape `.candidates()` must
        still refuse (G24, [#100]). One is "verification cannot decide this
        row"; the other is "the row is not here to decide".
        """
        from django.db.models import Q

        from .fields import Encrypted

        if not isinstance(node, Q):
            return []
        if node.negated:
            subtractive = subtractive or _NEGATED
            reason = reason or "negated"
        elif node.connector == Q.XOR:
            subtractive = subtractive or _XOR
            reason = reason or "XOR-combined"
        elif node.connector != Q.AND:
            reason = reason or f"{node.connector}-combined"
        out: list[_Obligation | _Bucketed] = []
        for i, child in enumerate(node.children):
            if isinstance(child, Q):
                out.extend(
                    self._q_obligations(child, reason, subtractive, verifying))
                continue
            if not isinstance(child, (tuple, list)) or len(child) != 2:
                # An expression child (`Q(Exists(qs))`), which carries the
                # same subquery hazard as a positional one, and the same
                # unrewritten lookup (#464).
                self._refuse_embedded_index((child,), {}, "filter")
                self._refuse_expression_predicate(child, "filter",
                                                  "inside a Q")
                if subtractive is not None:
                    self._refuse_bucket_operand(
                        f"Q({type(child).__name__}(...))", child)
                continue
            key, value = str(child[0]), child[1]
            if subtractive is not None:
                self._refuse_bucket_operand(f"Q({key}=...)", value)
            else:
                self._refuse_subtracted_index((value,), f"Q({key}=...)")
                self._refuse_unplaced_index(_unplaced(value, "operand"), "filter")
            field, lookup, traversed = self._resolve(key)
            if not isinstance(field, Encrypted):
                continue
            if lookup == "isnull" or (lookup == "exact" and value is None):
                continue  # precise on the envelope column; see _predicate
            if subtractive is not None:
                # Ahead of `traversed`, for the reason `_predicate` gives at
                # length: the position is the rule, not who owns the column.
                self._refuse_subtractive(
                    f"`Q({key}=...)` reaches an encrypted column through "
                    f"{subtractive}.",
                    self._bucket_absence(field, lookup, key),
                )
            if traversed:
                if verifying:
                    self._refuse_traversal(key, field)
                continue  # see `_predicate`: the lookup layer owns this one
            if not verifying:
                out.append(_Bucketed(field))
                continue
            if reason is not None:
                absent = self._bucket_absence(field, lookup, key)
                if absent is not None:
                    # Same correction as the subtractive one: "a candidate
                    # row may be present" describes a candidate set this
                    # column does not have, and splitting the term into its
                    # own filter() -- the remedy below -- is refused too.
                    raise FieldsealNotSupported(
                        f"`Q({key}=...)` reaches an encrypted column through "
                        f"an {reason.split('-')[0]} combination: {absent}: an "
                        "encrypted column under a combination spec §7.5 "
                        "cannot decide row by row is refused over a blind "
                        f"index too.{_NO_BUCKET_TAIL}"
                    )
                raise FieldsealNotSupported(
                    f"`Q({key}=...)` reaches an encrypted column through an "
                    f"{reason.split('-')[0]} combination. A candidate row may "
                    "be present because another branch matched, so spec §7.5 "
                    "re-verification cannot decide it without evaluating the "
                    "whole predicate in Python. Split the encrypted term "
                    "into its own filter() call, or use .candidates() and "
                    "take on §7.5 yourself."
                )
            if lookup == "in":
                # Materialized for the same double-consumption reason as in
                # `_predicate`; replacing the child also leaves the caller's
                # Q reusable where a generator would have made it single-use.
                value = list(value)
                node.children[i] = (key, value)
            out.append(self._obligation(field, lookup, value, key))
        return out

    def _obligation(self, field: Any, lookup: str, value: Any,
                    key: str) -> _Obligation:
        from .codec import to_bytes

        decl = field.index
        if decl is None and field.building:
            raise FieldsealNotSupported(
                f"`{key}` is not available: {self.model.__name__}."
                f"{field.name} has only building indexes, which are written "
                "on every write but never queried until the switch moves one "
                "into index= (spec §7.8; tools/backfill/PROCEDURE.md §13). "
                "Filter in Python after fetching, or finish the reindex and "
                "switch."
            )
        if decl is None:
            raise FieldsealNotSupported(
                f"`{key}` is not available: {self.model.__name__}."
                f"{field.name} declares no BlindIndex, so there is no index "
                "column to match against and the ciphertext is randomized -- "
                "a direct comparison matches nothing. Declare a BlindIndex "
                "and backfill, or filter in Python after fetching."
            )
        if lookup not in ("exact", "in"):
            raise FieldsealNotSupported(
                f"`{key}` is not available on an encrypted column: spec §7.1 "
                "restricts a blind index to equality and membership."
            )
        if lookup == "in":
            # SQL `IN` never matches NULL, and the compiled lookup drops None
            # the same way -- so a None target is dropped here too, not
            # tracked: no NULL row can arrive to be matched against it.
            targets = [v for v in value if v is not None]
        else:
            targets = [value]
        if lookup == "in" and not targets:
            # `__in=[]` matches nothing in SQL and must keep doing so.
            return _Obligation(field, lookup, frozenset(), frozenset(),
                               decl.normalize)
        normalized: set[bytes] = set()
        raw: set[bytes] = set()
        for v in targets:
            as_bytes = to_bytes(field.inner, v)
            n = _normalize_or_none(decl.normalize, as_bytes)
            if n is None:
                raw.add(as_bytes)
            else:
                normalized.add(n)
        return _Obligation(field, lookup, frozenset(normalized),
                           frozenset(raw), decl.normalize)

    # -- verification ------------------------------------------------------

    def _fetch_all(self) -> None:
        """Django's `_fetch_all`, with the §7.5 filter between materialization
        and prefetch.

        This mirrors `QuerySet._fetch_all` rather than calling it, so that
        candidates are dropped **before** `_prefetch_related_objects` runs and
        related objects are not fetched for rows that are about to be
        discarded. `tests/test_query_private_api.py` asserts the mirrored
        body still matches Django's, so an upstream change fails the build.
        """
        if self._result_cache is None:
            with naming_the_tenant_filter(self._fieldseal_tenant_lookup):
                rows: list[Any] = list(self._iterable_class(self._reader()))
            if self._verifying:
                rows = [row for row in rows if self._matches(row)]
            self._result_cache = rows
        if self._prefetch_related_lookups and not self._prefetch_done:
            self._prefetch_related_objects()

    def _matches(self, row: Any) -> bool:
        if not isinstance(row, models.Model):
            # A dict or tuple row from a values projection has no attribute
            # to read, so every obligation below would see `None` and drop
            # every row: an empty answer with nothing raised (#467).
            # `_record` refuses the projection at filter time; this is the
            # backstop for any route that changes the row shape without
            # passing through `values()` or `values_list()`.
            raise FieldsealNotSupported(
                "This queryset is filtered by an encrypted column and "
                "returns projected rows rather than model instances, so "
                "spec §7.5 re-verification has no decrypted value to check. "
                "Materialize the verified rows first and project in Python, "
                "or call .candidates() and take on §7.5 yourself."
            )
        for ob in self._fieldseal_obligations:
            if not ob.matches(getattr(row, ob.field.attname, None)):
                return False
        return True

    # -- methods that would otherwise answer about candidates --------------

    def count(self) -> int:
        """Correct rather than cheap.

        `QuerySet.count()` issues `SELECT COUNT(*)`, which counts the index
        bucket. Materializing and verifying is the only correct answer, and
        the cost is bounded by the bucket: spec §7.4 sizes the truncation so
        that `2 ≤ P·2^−b < √P`, so an equality lookup fetches a small multiple
        of its true match count by design. A hot value in a skewed column is
        the bad case, which is what §7.6's cardinality gate is for.
        """
        if self._verifying:
            return len(self)
        count: int = super().count()
        return count

    def exists(self) -> bool:
        """Short-circuits: the first verified match ends the scan."""
        if not self._verifying:
            exists: bool = super().exists()
            return exists
        cached = self._result_cache
        if cached is not None:
            return bool(cached)
        with naming_the_tenant_filter(self._fieldseal_tenant_lookup):
            for row in self._iterable_class(self._reader()):
                if self._matches(row):
                    return True
        return False

    def get(self, *args: Any, **kwargs: Any) -> Any:
        """Django's `get()`, without the candidate-sampling LIMIT.

        `QuerySet.get()` applies `LIMIT MAX_GET_RESULTS` (21) before
        materializing -- a window over the *candidate* rows, so a §7.4 bucket
        larger than the window can hold the true match beyond it and `get()`
        would raise `DoesNotExist` about a row that exists. Verified `get()`
        materializes the whole bucket instead; the cost bound is §7.4's, the
        same one `count()` relies on. `tests/test_query_private_api.py` pins
        that the limit is still why this override exists.
        """
        clone = self.filter(*args, **kwargs) if args or kwargs else self._chain()
        if self._fieldseal_picks_a_write and holds_unchecked_rows(clone.query):
            refuse_unchecked_write("`update_or_create()`")
        if not clone._verifying:
            return super().get(*args, **kwargs)
        if clone.query.can_filter() and not clone.query.distinct_fields:
            clone = clone.order_by()
        num = len(clone)
        if num == 1:
            cached = clone._result_cache
            assert cached is not None  # len() just materialized it
            return cached[0]
        if not num:
            raise self.model.DoesNotExist(
                f"{self.model._meta.object_name} matching query does not "
                "exist."
            )
        raise self.model.MultipleObjectsReturned(
            f"get() returned more than one {self.model._meta.object_name} "
            f"-- it returned {num}!"
        )

    def first(self) -> Any:
        return self._first_verified(reverse=False)

    def last(self) -> Any:
        return self._first_verified(reverse=True)

    def _first_verified(self, *, reverse: bool) -> Any:
        """`first()`/`last()` without slicing.

        Django implements both as `queryset[:1]`, which applies `LIMIT 1`
        before verification -- so a single colliding candidate makes `first()`
        return `None` while a match sits in the next row. Ordering is applied
        the way Django applies it and the scan stops at the first verified
        row.
        """
        if not self._verifying:
            return super().last() if reverse else super().first()
        qs = self
        if not self.ordered and self.query.default_ordering:
            qs = self.order_by("-pk" if reverse else "pk")
        elif reverse:
            qs = self.reverse()
        cached = qs._result_cache
        if cached is not None:
            return cached[0] if cached else None
        with naming_the_tenant_filter(qs._fieldseal_tenant_lookup):
            for row in qs._iterable_class(qs._reader()):
                if qs._matches(row):
                    return row
        return None

    def explain(self, *, format: Any = None, **options: Any) -> Any:
        """Returns no rows, so it runs on the copy that executes: a `Query`
        subclass of another package is refused where its lookup compiles."""
        return super(FieldsealQuerySet, self._reader()).explain(
            format=format, **options)

    def iterator(self, chunk_size: int | None = None) -> Any:
        """Streaming, minus the rows §7.5 drops.

        Django's `iterator()` deliberately bypasses `_fetch_all` (that is its
        point: no result cache), so without this override it would stream
        unverified candidates -- the one read path left doing so. The stream
        stays a stream; failing rows are dropped as they pass.
        """
        rows = super(FieldsealQuerySet, self._reader()).iterator(
            chunk_size=chunk_size)
        if self._fieldseal_tenant_lookup:
            rows = self._streamed(rows)
        if not self._verifying:
            return rows
        return (row for row in rows if self._matches(row))

    @staticmethod
    def _streamed(rows: Iterator[Any]) -> Iterator[Any]:
        with naming_the_tenant_filter(True):
            yield from rows

    async def aiterator(self, chunk_size: int = 2000) -> AsyncIterator[Any]:
        """`aiterator()` is the one async method not delegating to its sync
        twin (`aget`, `afirst`, `acount`... all wrap the overrides above), so
        it gets the same treatment as `iterator()` directly."""
        with naming_the_tenant_filter(self._fieldseal_tenant_lookup):
            async for row in super(
                    FieldsealQuerySet, self._reader()).aiterator(
                        chunk_size=chunk_size):
                if not self._verifying or self._matches(row):
                    yield row

    # -- refusals ----------------------------------------------------------

    def __getitem__(self, k: Any) -> Any:
        if (self._verifying and self._result_cache is None
                and isinstance(k, (int, slice))):
            raise FieldsealNotSupported(
                "Indexing or slicing a queryset filtered on an encrypted "
                "column is not available. Both compile to LIMIT/OFFSET, "
                "which the database applies before spec §7.5 "
                "re-verification drops collision rows -- so the page comes "
                "back short, the next page starts in the wrong place, and "
                "qs[0] can miss a match sitting behind a collision (the "
                "failure first() exists to avoid). Spec §7.5 states outright "
                "that pagination built directly on an indexed encrypted "
                "column is incorrect; the documented pattern is over-fetch → "
                "decrypt → filter → paginate: use .candidates() and paginate "
                "that yourself, or materialize with list(qs) and index in "
                "Python."
            )
        return super().__getitem__(k)

    def _refuse_sql_answered(self, method: str) -> None:
        raise FieldsealNotSupported(
            f"`{method}()` is not available on a queryset filtered by an "
            "encrypted column. It is answered by the database, which matched "
            "the index bucket -- and spec §7.4 mandates that the bucket holds "
            "rows whose value differs, so the statement would "
            + ("count rows that do not match."
               if method == "aggregate" else
               f"{method} rows that do not match.")
            + (" Materialize the verified rows first and aggregate them in "
               "Python, or use .candidates() if bucket semantics are what you "
               "want."
               if method == "aggregate" else
               " Materialize the verified rows first and act on their primary "
               "keys. .candidates() does not lift this: it is for reading.")
        )

    def aggregate(self, *args: Any, **kwargs: Any) -> Any:
        if self._verifying:
            self._refuse_sql_answered("aggregate")
        for expr in (*args, *kwargs.values()):
            self._check_computed_expression(expr, "aggregate")
        exprs = (*args, *kwargs.values())
        self._refuse_subtracted_index(exprs, "aggregate()")
        self._refuse_unplaced_index(
            [part for expr in exprs for part in _unplaced(expr, "aggregate")],
            "aggregate")
        self._refuse_named_bucket(args, kwargs)
        return super().aggregate(*args, **kwargs)

    def update(self, **kwargs: Any) -> int:
        self._refuse_write("update")
        self._refuse_unsafe_expressions(kwargs)
        # `annotate()` and `aggregate()` judged their expressions and
        # `update()` did not, so `update(x=Case(When(email=v, ...)))` matched
        # the §7.4 bucket and wrote to colliding rows (#466). An UPDATE has
        # no rows to re-verify, so the condition is refused, not verified,
        # and `.candidates()` does not lift it.
        for value in kwargs.values():
            if hasattr(value, "resolve_expression"):
                self._check_computed_expression(value, "update")
                # `update(ref=Subquery(qs.candidates().values(...)))`: the
                # value comes from a row nothing checked.
                if _embedded_index_query(value) is not None:
                    refuse_unchecked_write("`update()` with a value")
        if self._fieldseal_indexes_derived:
            self._mark_derived_indexes(kwargs)
        updated: int = super().update(**self._with_derived_indexes(kwargs))
        return updated

    def _refuse_write(self, method: str) -> None:
        if self._verifying:
            self._refuse_sql_answered(method)
        if holds_unchecked_rows(self.query):
            refuse_unchecked_write(f"`{method}()`")

    def update_or_create(self, *args: Any, **kwargs: Any) -> Any:
        """Django's, whose `get()` must not pick a row nothing checked.

        It saves the defaults into the row it finds, so
        `Model.objects.candidates().update_or_create(col=v, defaults=...)`
        wrote to a collision. A verifying queryset picks a verified one.
        """
        picking = self._chain()
        picking._fieldseal_picks_a_write = True
        return super(FieldsealQuerySet, picking).update_or_create(
            *args, **kwargs)

    def _mark_derived_indexes(self, kwargs: dict[str, Any]) -> None:
        """Mark the index-column expressions `bulk_update` built.

        `bulk_update` set each instance's index attribute to the derived
        value before Django built a `Case` from those attributes. The field's
        compile-time check refuses that `Case` on a plain manager, where the
        attribute is stale, so it has to be told this one is not. The mark
        goes on the expression, which Django carries into the parent table's
        UPDATE under multi-table inheritance, unlike anything on this query.
        """
        from .fields import DERIVED_MARK, index_siblings

        for siblings in index_siblings(self.model).values():
            for sibling in siblings:
                value = kwargs.get(sibling.attname, kwargs.get(sibling.name))
                if hasattr(value, "resolve_expression"):
                    setattr(value, DERIVED_MARK, True)

    def _refuse_unsafe_expressions(self, kwargs: dict[str, Any]) -> None:
        """Run the field's expression refusal before the statement starts.

        The field refuses the same expressions when the statement is
        compiled, but `QuerySet.update` compiles inside
        `mark_for_rollback_on_error`, so a refusal raised there leaves the
        caller's transaction unusable. Raised here, it is an ordinary error.
        """
        from django.core.exceptions import FieldDoesNotExist

        from .fields import Encrypted

        for name, value in kwargs.items():
            if not hasattr(value, "resolve_expression"):
                continue
            try:
                field = self.model._meta.get_field(name)
            except FieldDoesNotExist:
                continue
            if isinstance(field, Encrypted):
                field._assert_literal_expression(value)

    def _with_derived_indexes(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """Add the index value for each indexed encrypted column `update()`
        sets.

        `update()` never calls `pre_save`, which is where the index is
        derived on the `save()` path, so without this the statement wrote the
        new envelope and left the old index (#240).

        Setting the index column alone is left as it was: it is an explicit
        act on a non-editable column, and not the silent case. Setting both
        in one call is refused, because the two values can disagree and only
        the derived one is right.
        """
        from .fields import index_siblings

        if self._fieldseal_indexes_derived:
            return kwargs
        out = dict(kwargs)
        for source, siblings in index_siblings(self.model).items():
            if source not in kwargs:
                continue
            for sibling in siblings:
                if sibling.name in kwargs or sibling.attname in kwargs:
                    raise FieldsealNotSupported(
                        f"`update({source}=..., {sibling.name}=...)` sets an "
                        "encrypted column and its blind index in one call. "
                        f"The index is derived from {source!r} and written "
                        f"with it; drop {sibling.name!r}."
                    )
            value = kwargs[source]
            if hasattr(value, "resolve_expression"):
                raise FieldsealNotSupported(
                    f"`update({source}=<{type(value).__name__}>)` is not "
                    f"available: {self.model.__name__}.{source} carries a "
                    "blind index, which is derived from the value in Python, "
                    "and an expression has no value until the database "
                    "evaluates it. The statement would write the ciphertext "
                    "and leave the index as it was, so an equality lookup "
                    "would silently miss the row (spec §10.2). Pass the "
                    "value itself."
                )
            for sibling in siblings:
                out[sibling.name] = sibling.derive(value)
        return out

    def bulk_update(self, objs: Any, fields: Any,
                    batch_size: int | None = None) -> int:
        """`bulk_update`, writing each indexed column's index with it.

        Django's `bulk_update` reads each field's attribute off the instance
        and never calls `pre_save`, so the index column was either not in the
        statement or carried the instance's stale attribute (#240). Here the
        index is derived from each instance's current value, set on the
        instance, and added to the statement.

        Every index is derived before any instance is touched, and the
        instances are put back as they were if the write raises, so a
        derivation that refuses object N, or a call Django rejects, leaves
        no instance carrying an index that was never stored.
        """
        from django.core.exceptions import FieldDoesNotExist

        from .fields import Encrypted, index_siblings

        objs = tuple(objs)
        if objs:
            # Before Django's own `atomic()`, which `update()` would leave
            # marked for rollback.
            self._refuse_write("bulk_update")
        fields = list(fields)
        named = set(fields)
        # Django passes an attribute that is already an expression straight
        # into the statement. On an encrypted column that is refused here,
        # before anything runs: the field refuses it too, but from inside
        # `bulk_update`'s own `atomic()`, which would leave the caller's
        # transaction unusable. An unknown name is Django's to report.
        for name in fields:
            try:
                field = self.model._meta.get_field(name)
            except FieldDoesNotExist:
                continue
            if not isinstance(field, Encrypted):
                continue
            for obj in objs:
                value = getattr(obj, field.attname)
                if hasattr(value, "resolve_expression"):
                    raise FieldsealNotSupported(
                        f"`bulk_update()` found a {type(value).__name__} "
                        f"expression as {self.model.__name__}.{name} on an "
                        "instance. The column is encrypted, and its blind "
                        "index, where it has one, is derived from the value "
                        "in Python; an expression would reach the database "
                        "unencrypted and has no value to derive from "
                        "(spec §10.2). Assign the value itself."
                    )
        derived: list[tuple[Any, str, Any]] = []
        for source, siblings in index_siblings(self.model).items():
            if source not in named:
                continue
            for obj in objs:
                value = getattr(obj, source)
                for sibling in siblings:
                    derived.append(
                        (obj, sibling.attname, sibling.derive(value)))
            for sibling in siblings:
                if sibling.name not in named:
                    fields.append(sibling.name)
        missing = object()
        before = [(obj, attname, obj.__dict__.get(attname, missing))
                  for obj, attname, _ in derived]
        for obj, attname, value in derived:
            setattr(obj, attname, value)
        # Django's `bulk_update` ends in `update()` on a clone of this
        # queryset, which must not try to derive from the `Case` expressions.
        self._fieldseal_indexes_derived = True
        try:
            updated: int = super().bulk_update(
                objs, fields, batch_size=batch_size)
        except BaseException:
            for obj, attname, old in before:
                if old is missing:
                    obj.__dict__.pop(attname, None)
                else:
                    setattr(obj, attname, old)
            raise
        finally:
            self._fieldseal_indexes_derived = False
        return updated

    def bulk_create(self, objs: Any, batch_size: int | None = None,
                    ignore_conflicts: bool = False,
                    update_conflicts: bool = False,
                    update_fields: Any = None,
                    unique_fields: Any = None) -> Any:
        """`bulk_create`; on an upsert, the index is updated with its column.

        The insert half derives every index through `pre_save`. With
        `update_conflicts=True`, the conflict half sets only the columns
        `update_fields` names, so an indexed column named without its index
        would be updated alone (#240). The index column is added: its value
        comes from the same inserted row, where `pre_save` derived it.
        """
        from .fields import index_siblings

        # The parameters are named, not `*args, **kwargs`: Django accepts
        # them positionally, and a positional `update_fields` must not slip
        # past this.
        if update_fields:
            update_fields = list(update_fields)
            named = set(update_fields)
            for source, siblings in index_siblings(self.model).items():
                if source not in named:
                    continue
                for sibling in siblings:
                    if sibling.name not in named:
                        update_fields.append(sibling.name)
        return super().bulk_create(
            objs, batch_size=batch_size, ignore_conflicts=ignore_conflicts,
            update_conflicts=update_conflicts, update_fields=update_fields,
            unique_fields=unique_fields)

    def delete(self) -> Any:
        self._refuse_write("delete")
        return super().delete()

    def earliest(self, *fields: Any) -> Any:
        if self._verifying:
            self._refuse_limit_one("earliest")
        self._refuse_encrypted_get_latest("earliest", fields)
        return super().earliest(*fields)

    def latest(self, *fields: Any) -> Any:
        if self._verifying:
            self._refuse_limit_one("latest")
        self._refuse_encrypted_get_latest("latest", fields)
        return super().latest(*fields)

    def _refuse_distinct_on(self) -> None:
        raise FieldsealNotSupported(
            "`distinct(*fields)` is not available together with a filter on "
            "an encrypted column, in either order. DISTINCT ON keeps one row "
            "of each group in the database, before spec §7.5 re-verification "
            "drops collision rows, so where the row it keeps is a collision "
            "the match in that group is lost -- the failure first() exists "
            "to avoid, once per group. Materialize the verified rows and keep "
            "the first of each group in Python, or use .candidates() for "
            "bucket semantics. `distinct()` with no fields is served."
        )

    def _refuse_window(self) -> None:
        raise FieldsealNotSupported(
            "A window function (`Window(...)`) is not available together with "
            "a filter on an encrypted column, in either order. The database "
            "computes it over every row whose index value matches, before "
            "spec §7.5 re-verification drops the collisions spec §7.4 "
            "mandates: a count is too high, and a rank skips numbers. "
            "Materialize the verified rows and compute it in Python, or "
            "filter by their primary keys first "
            "(`Model.objects.filter(pk__in=[row.pk for row in rows])`). With "
            ".candidates() it is served, and covers the candidates."
        )

    def _refuse_limit_one(self, method: str) -> None:
        raise FieldsealNotSupported(
            f"`{method}()` is not available on a queryset filtered by an "
            "encrypted column: it is LIMIT 1 applied by the database before "
            "spec §7.5 re-verification drops collision rows -- the same "
            "failure first() exists to avoid, behind a different name. Use "
            ".order_by(field).first() (or .last()), which scan verified "
            "rows, or .candidates() for bucket semantics."
        )

    # -- ordering, grouping and computation over ciphertext (G20, #80) -----
    #
    # A different refusal family from the ones above. Those protect §7.5
    # re-verification, apply only while `_verifying`, and are lifted by
    # `.candidates()`. These refuse SQL that *reads envelope bytes* --
    # sorting, grouping, deduplicating, byte-reading aggregation -- which is
    # meaningless on every queryset, obligations or none, and
    # `.candidates()` does not lift them: bucket semantics are a meaningful
    # thing to accept for a filter; ciphertext order has no semantics to
    # accept. Measured before the refusals were written: MIN() over
    # ciphertext returns whichever envelope sorts first (decrypted cleanly,
    # presented as the minimum), GROUP BY returns one group per row under
    # keys that print identically, ORDER BY produces a stable-looking order
    # with no meaning. Plain non-distinct Count(field) reads no bytes and is
    # exempt (G23) -- see _is_exempt_plain_count.

    def order_by(self, *field_names: Any) -> Any:
        """Refuses ordering that would sort envelope bytes.

        Spec §7.10 lists ORDER BY over ciphertext as unsupported; §10.2
        requires refusing over degrading. The index *sibling* stays
        orderable -- deterministic, documented as meaningless, occasionally
        useful as a stable tiebreaker. What this method cannot see is
        `Meta.ordering`, which the SQL compiler applies directly without
        calling it -- system check E009 covers the declaration.
        """
        for item in field_names:
            hit = self._encrypted_ref(item)
            if hit is not None:
                self._refuse_ciphertext_order(hit, "order_by")
            cond = self._encrypted_condition_ref(item)
            if cond is not None:
                self._refuse_ungoverned_condition(cond, "order_by")
        return self._checked_for_windows(super().order_by(*field_names))

    def _checked_for_windows(self, clone: Any) -> Any:
        if self._verifying and _computes_over_rows(clone.query):
            self._refuse_window()
        return clone

    def distinct(self, *field_names: Any) -> Any:
        if field_names and self._verifying:
            self._refuse_distinct_on()
        for item in field_names:
            hit = self._encrypted_ref(item)
            if hit is not None:
                self._refuse_distinct_over_ciphertext(hit[1])
        if not field_names:
            name = self._encrypted_values_select()
            if name is not None:
                self._refuse_distinct_over_ciphertext(name)
        return super().distinct(*field_names)

    def annotate(self, *args: Any, **kwargs: Any) -> Any:
        self._refuse_ciphertext_computation(args, kwargs, "annotate")
        self._refuse_embedded_index(args, kwargs, "annotate")
        return self._checked_for_windows(super().annotate(*args, **kwargs))

    def alias(self, *args: Any, **kwargs: Any) -> Any:
        self._refuse_ciphertext_computation(args, kwargs, "alias")
        self._refuse_embedded_index(args, kwargs, "alias")
        return self._checked_for_windows(super().alias(*args, **kwargs))

    def _refuse_embedded_index(self, args: Any, kwargs: Any,
                               method: str) -> None:
        """Refuse `Exists(qs)` / `Subquery(qs)` over a blind-index queryset.

        `resolve_expression` catches the embedding on the one route where
        Django resolves the *queryset* (`filter(pk__in=qs)`). `Exists` and
        `Subquery` take `qs.query` in their constructor and never call it,
        so every expression route reached SQL unrefused in both directions --
        as an annotation, as a positional `filter()`/`exclude()` argument, as
        an expression child of a `Q`, and as a keyword operand.
        Measured before this walk existed:
        `annotate(has=Exists(Patient.objects.filter(email=v)))
        .filter(has=True)` served bucket matches as answers with no
        obligation recorded anywhere, and the `.candidates()` form under
        `.filter(has=False)` dropped the collision row -- G24's shape,
        arriving through an annotation.

        Refused in both directions rather than only the subtractive one,
        because an alias carries no position: `filter(has=True)` and
        `filter(has=False)` are the same annotation and this method cannot
        see which is coming. So the remedy it names is the one that is right
        either way -- materialize the verified rows and pass their primary
        keys. Per spec §10.2 it does not point at `.candidates()`, which
        would be the wrong answer for half the callers who followed it.
        """
        self._refuse_subtracted_index((*args, *kwargs.values()), f"{method}()")
        for expr in (*args, *kwargs.values()):
            query = _embedded_index_query(expr, expressions_only=True)
            if query is None:
                continue
            raise FieldsealNotSupported(
                f"`{method}()` embeds a queryset filtered by an encrypted "
                "column as a subquery (Exists, Subquery). The subquery runs "
                "entirely in the database, where spec §7.5 re-verification "
                "cannot run, so the annotation would be computed from "
                "unverified index candidates -- and the alias is then "
                "usable in a subtractive position (`filter(alias=False)`), "
                "where the §7.4 bucket removes rows that belong in the "
                "answer and nothing can put them back (spec §10.2, G24 "
                "[#100]). Materialize the verified rows first and annotate "
                "from their primary keys "
                "(Exists(Model.objects.filter(pk__in=[o.pk for o in qs])))."
            )
        # A bucket that an annotation holds is refused wherever it stands. One
        # that `filter()` is given has a position, unless something around it
        # decides.
        self._refuse_unplaced_index(
            [part for given, kind in ((args, "condition"),
                                      (kwargs.values(), "operand"))
             for expr in given for part in _unplaced(expr, kind)]
            if method in ("filter", "exclude") else (*args, *kwargs.values()),
            method)

    def _refuse_unplaced_index(self, exprs: Any, method: str) -> None:
        """Refuse a bucket in an expression that does not say how it is used.

        `annotate(has=Case(When(pk__in=bucket, then=1), default=0))` is right
        with `filter(has=1)` and drops rows with `filter(has=0)`, and the name
        cannot tell which is coming (#585). `annotate(has=Exists(bucket))` is
        refused for that reason, and this is the same question in a `Q`. In
        `filter()` the use is in the expression itself, `then=False` or
        `Exact(In(...), False)`, but as one of any number of forms.
        """
        for expr in exprs:
            if _embedded_index_query(expr, bucket_only=True) is None:
                continue
            raise FieldsealNotSupported(
                f"`{method}()` holds a queryset whose rows a blind index "
                "selected (`.candidates()`) inside an expression that does "
                "not say how it is used. Kept for its match, as by "
                "`filter(name=1)`, it brings the rows spec §7.4 adds; kept "
                "for the rest, as by `filter(name=0)`, `then=False`, a "
                "comparison with `False` or a subtraction of counts, it "
                "drops them from the answer, where nothing can put them back "
                "(spec §10.2, G24 [#100]). Materialize the verified rows "
                "first and use their primary keys "
                "(`When(pk__in=[row.pk for row in rows], ...)`), or put the "
                "candidates in a `filter()` of their own."
            )

    def _refuse_named_bucket(self, args: Any, kwargs: Any) -> None:
        """Refuse an aggregate that computes with another one over a bucket.

        `aggregate(b=Count("pk", filter=Q(pk__in=bucket)), c=Count("pk") -
        F("b"))` is the subtraction that is refused in one expression, spread
        over two. By itself the first is served, and the second holds only its
        name.

        Only an aggregate that comes after `b` can hold it. Django resolves
        them one by one and adds each name once its own is resolved, so before
        that, and inside `b` itself, the name is a field or an annotation, as
        in `aggregate(n=Count("pk"), pk=Count("pk", filter=...))`.

        With both `b` and `b__x` given, `F("b__x")` is the second and
        `Q(b__x=...)` a lookup on the first. The name alone does not say
        which, so it is refused.
        """
        exprs = dict(kwargs)
        for expr in args:
            try:
                exprs[expr.default_alias] = expr
            except (AttributeError, TypeError):
                return  # Django raises: it asks for a name.
        over: list[str] = []
        for alias, expr in exprs.items():
            for name in _names(expr):
                if any(name == held or name.startswith(f"{held}__")
                       for held in over):
                    raise FieldsealNotSupported(
                        f"`aggregate()` computes with `{name}`, which counts "
                        "or sums over a queryset whose rows a blind index "
                        "selected (`.candidates()`). Taken from another "
                        "number, the rows spec §7.4 adds to the match are "
                        "missing from the result, and nothing can put them "
                        "back (spec §10.2, G24 [#100]). Ask for the two "
                        "aggregates by name and compute with them in Python, "
                        "or materialize the verified rows first and use "
                        "their primary keys "
                        "(`filter=Q(pk__in=[row.pk for row in rows])`)."
                    )
            if _embedded_index_query(expr, bucket_only=True) is not None:
                over.append(alias)

    def _refuse_subtracted_index(self, exprs: Any, at: str) -> None:
        """Refuse a bucket that an expression negates, at any depth (#585).

        `exclude()` and `~Q` in a `filter()` were read, and the same `~Q` in
        the condition of a `When`, of an aggregate or of `annotate()` itself
        was not: `annotate(rest=Case(When(~Q(pk__in=bucket), then=1),
        default=0)).filter(rest=1)` lost the rows that only share the index
        value. Here the position is in the expression, so it needs no guess
        about what the name is used for later.
        """
        for expr in exprs:
            if _embedded_index_query(expr, bucket_only=True,
                                     subtracted_only=True) is not None:
                self._refuse_subtractive(
                    f"`{at}` negates, inside an expression, a queryset whose "
                    "rows a blind index selected (`.candidates()`)."
                )

    def _refuse_ciphertext_computation(self, args: Any, kwargs: Any,
                                       method: str) -> None:
        """Two hazards: an expression computing over an encrypted column,
        and an aggregate grouping by one (`values("email").annotate(...)`
        makes the values projection the GROUP BY)."""
        from django.db.models import F

        exprs = [*args, *kwargs.values()]
        for expr in exprs:
            if isinstance(expr, F):
                # A bare column reference only selects the column, and the
                # converter decrypts what comes back -- exact, so allowed.
                continue
            self._check_computed_expression(expr, method)
        if any(getattr(e, "contains_aggregate", False) for e in exprs):
            name = self._encrypted_values_select()
            if name is not None:
                self._refuse_ciphertext_grouping(name, method)

    def _refuse_projection_hazards(self, method: str,
                                   items: tuple[Any, ...]) -> None:
        """values()/values_list() hazards beyond projection itself.

        The projection alone is legitimate: the column comes back and the
        converter decrypts it. Refused here are (a) an expression argument
        that computes over the ciphertext, and (b) a projection under
        DISTINCT, where dedup runs on envelope bytes and removes nothing.
        """
        from django.db.models import F

        from .fields import Encrypted

        for item in items:
            if not isinstance(item, (str, F)):
                self._check_computed_expression(item, method)
        if not self.query.distinct:
            return
        names = [i for i in items if isinstance(i, str)]
        names += [i.name for i in items if isinstance(i, F)]
        if not items:
            names = [f.name for f in self.model._meta.concrete_fields]
        for name in names:
            field = self._resolve_name(name)[0]
            if isinstance(field, Encrypted):
                self._refuse_distinct_over_ciphertext(name)

    def _check_computed_expression(self, expr: Any, method: str) -> None:
        """The three hazards a computed expression can carry, most specific
        refusal first: reading envelope bytes; an encrypted column inside a
        condition the queryset's filter path never sees (an aggregate's
        `filter=`, a `When.condition`); and a `filter=` on the otherwise
        served plain count."""
        hit = self._encrypted_ref(expr)
        if hit is not None and not self._is_plain_count_shape(expr):
            self._refuse_ciphertext_compute(hit, method)
        cond = self._encrypted_condition_ref(expr)
        if cond is not None:
            self._refuse_ungoverned_condition(cond, method)
        if hit is not None and getattr(expr, "filter", None) is not None:
            self._refuse_filtered_count(hit, method)

    def _is_plain_count_shape(self, expr: Any) -> bool:
        """The G23 carve-out ([#89]): a plain, non-distinct COUNT of a bare
        column reads null-ness, never envelope bytes, and the spec §10.2
        NULL-preservation invariant makes it exact -- a value is stored as
        a non-NULL envelope and NULL stays NULL, so `COUNT(col)` over
        envelopes equals `COUNT(col)` over the plaintexts.

        Deliberately the bare shape only. `distinct=True` compares envelopes
        and counts rows; `Count(Length(...))` reads bytes through the inner
        function -- both fall back to the bytes refusal. A `filter=` is
        judged separately by `_check_computed_expression`, so its refusal can
        state its own (different) reason instead of a false bytes claim.
        """
        from django.db.models import Count, F

        if not isinstance(expr, Count) or getattr(expr, "distinct", False):
            return False
        sources = expr.get_source_expressions()
        if not sources or not isinstance(sources[0], F):
            return False
        return all(self._encrypted_ref(s) is None for s in sources[1:])

    def _encrypted_condition_ref(self, expr: Any) -> tuple[Any, str] | None:
        """The `(Encrypted field, path)` referenced inside a condition the
        queryset's filter path never sees, or None.

        An aggregate's `filter=` and a `When.condition` hold a `Q` that is
        resolved when the *expression* compiles, not when `.filter()` runs --
        so the lookup arrives without the §7.5 obligations and refusals this
        queryset attaches. Measured before this walk existed: an equality
        there compiled to an index-bucket match and was served unverified --
        `Count("created", filter=Q(email=...))` returned bucket counts and a
        `When(email=...)` branch fired on a bucket match, both silently.
        `iter_reference_names` cannot see any of it, because a `Q` is a tree
        of `(path, value)` tuples, not an expression.
        """
        from django.db.models import Q

        from .fields import Encrypted

        stack = [expr]
        conditions: list[Any] = []
        while stack:
            node = stack.pop()
            for attr in ("filter", "condition"):
                q = getattr(node, attr, None)
                if isinstance(q, Q):
                    conditions.append(q)
            getter = getattr(node, "get_source_expressions", None)
            if getter is not None:
                stack.extend(getter())
        while conditions:
            q = conditions.pop()
            for child in q.children:
                if isinstance(child, type(q)):
                    conditions.append(child)
                elif isinstance(child, tuple) and len(child) == 2:
                    field = self._resolve_name(str(child[0]))[0]
                    if isinstance(field, Encrypted):
                        return field, str(child[0])
                else:
                    hit = self._encrypted_ref(child)
                    if hit is not None:
                        return hit
        return None

    def _refuse_ungoverned_condition(self, hit: tuple[Any, str],
                                     method: str) -> None:
        field, name = hit
        raise FieldsealNotSupported(
            f"`{method}()` places a condition on the encrypted column "
            f"{field.model.__name__}.{field.name} inside an aggregate "
            "`filter=` or a `When(...)`. Conditions there are resolved when "
            "the expression compiles, outside the queryset's filter path "
            "where this adapter attaches its refusals and spec §7.5 "
            "obligations -- an equality here compiles to an index-bucket "
            "match that is never re-verified, so the database counts or "
            "branches on §7.4 collisions as if they were matches, silently. "
            "Measured, not hypothetical: before this refusal, "
            "Count(..., filter=Q(email=...)) returned bucket counts with "
            "nothing raised. Put the condition on the queryset "
            "(.filter(...)), where every lookup gets its governed treatment."
        )

    def _refuse_filtered_count(self, hit: tuple[Any, str],
                               method: str) -> None:
        field, name = hit
        raise FieldsealNotSupported(
            f"`{method}()` refuses Count({name!r}, filter=...). The count "
            "itself reads only null-ness and is served bare (spec §7.10's "
            "non-null-count row), but §10.2's carve-out is the plain shape "
            "only, and a `filter=` condition lives outside the queryset's "
            "governed filter path. Apply the condition to the queryset and "
            "count the bare column -- "
            f".filter(<condition>).aggregate(n=Count({name!r})) is the same "
            "count -- or materialize and count in Python."
        )

    def _encrypted_ref(self, item: Any) -> tuple[Any, str] | None:
        """The `(Encrypted field, path)` an ordering or expression item
        references, or None."""
        from .fields import Encrypted

        for name in iter_reference_names(item):
            field = self._resolve_name(name)[0]
            if isinstance(field, Encrypted):
                return field, name
        return None

    def _encrypted_values_select(self) -> str | None:
        from .fields import Encrypted

        # `values(e=F("email"))` puts `e` in `_fields` and not in
        # `values_select`, which holds model fields only (#466).
        names = (*(getattr(self.query, "values_select", ()) or ()),
                 *(self._fields or ()))
        for name in names:
            field = self._resolve_name(str(name))[0]
            if isinstance(field, Encrypted):
                return str(name)
        return None

    def _refuse_encrypted_get_latest(self, method: str,
                                     fields: tuple[Any, ...]) -> None:
        names: tuple[Any, ...] = fields
        if not names:
            latest_by = getattr(self.model._meta, "get_latest_by", None)
            if not latest_by:
                return
            names = (tuple(latest_by)
                     if isinstance(latest_by, (list, tuple))
                     else (latest_by,))
        for item in names:
            hit = self._encrypted_ref(item)
            if hit is not None:
                self._refuse_ciphertext_order(hit, method)
            cond = self._encrypted_condition_ref(item)
            if cond is not None:
                self._refuse_ungoverned_condition(cond, method)

    def _refuse_ciphertext_order(self, hit: tuple[Any, str],
                                 method: str) -> None:
        field, name = hit
        raise FieldsealNotSupported(
            f"`{method}({name!r})` is not available: "
            f"{field.model.__name__}.{field.name} stores a randomized "
            "envelope, so the database would sort by envelope bytes -- an "
            "order that is stable per row and means nothing, which is worse "
            "than failing because it looks deliberate. Spec §7.10 lists "
            "ORDER BY over ciphertext as unsupported; §10.2 requires "
            "refusing over degrading (G20). Materialize and sort in Python "
            "after decryption -- sorted(qs, key=...) -- order by a "
            "plaintext column, or order by the index sibling for a "
            "deterministic (and documented meaningless) tiebreaker."
        )

    def _refuse_ciphertext_compute(self, hit: tuple[Any, str],
                                   method: str) -> None:
        field, name = hit
        raise FieldsealNotSupported(
            f"`{method}()` references the encrypted column "
            f"{field.model.__name__}.{field.name} inside an expression that "
            "reads envelope bytes. Measured, not hypothetical: MIN() "
            "returns whichever envelope sorts first -- it decrypts cleanly "
            "and is presented as the minimum -- SUM() produces garbage the "
            "read path then misreports as NOT_CIPHERTEXT, COUNT(DISTINCT) "
            "counts envelopes rather than values, LENGTH() reports "
            "ciphertext size. Materialize the rows and compute in Python "
            "after decryption. (A plain, non-distinct "
            f"Count({name!r}) is served -- it reads null-ness, not bytes, "
            "and spec §7.10's non-null-count row makes it exact under the "
            "NULL-preservation invariant.)"
        )

    def _refuse_ciphertext_grouping(self, name: str, method: str) -> None:
        raise FieldsealNotSupported(
            f"`{method}()` would GROUP BY the encrypted column {name!r}, "
            "which is in this queryset's values() projection: every "
            "randomized envelope is its own group, so the aggregates come "
            "back wrong -- one group per row -- under group keys that "
            "decrypt and print identically. Group in Python after "
            "decryption (sort the decrypted values, then "
            "itertools.groupby), or group by a plaintext column."
        )

    def _refuse_distinct_over_ciphertext(self, name: str) -> None:
        raise FieldsealNotSupported(
            f"`distinct()` over the encrypted column {name!r} deduplicates "
            "nothing: a randomized suite writes a different envelope for "
            "every row, so each one is already distinct and rows holding "
            "the same value come back as duplicates -- silently. "
            "Deduplicate in Python after decryption, or apply distinct() "
            "to a plaintext projection."
        )

    def resolve_expression(self, *args: Any, **kwargs: Any) -> Any:
        """Refuses embedding as a subquery (`__in=qs`, `Subquery`, `Exists`).

        A subquery runs entirely inside the database, where §7.5
        re-verification cannot run, so it would hand the outer query
        unverified index candidates -- silently, since the outer query has no
        idea its operand was approximate.
        """
        if self._verifying:
            raise FieldsealNotSupported(
                "A queryset filtered by an encrypted column cannot be "
                "embedded as a subquery (`__in=qs`, Subquery, Exists): the "
                "subquery runs entirely in the database, where spec §7.5 "
                "re-verification cannot run, so the outer query would "
                "receive unverified index candidates. Materialize the "
                "verified rows first and pass their primary keys "
                "(filter(x__pk__in=[obj.pk for obj in qs])), or embed "
                "qs.candidates() in a positive filter() to accept bucket "
                "semantics -- a subtractive position is refused there too "
                "(spec §10.2, G24 [#100])."
            )
        return super().resolve_expression(*args, **kwargs)

    def _combinator_query(self, combinator: str, *other_qs: Any,
                          all: bool = False) -> Any:
        """Refuses `union`/`intersection`/`difference` on either side.

        The combined statement runs entirely in the database; the encrypted
        side contributes unverified candidates, and this queryset's
        obligations cannot be applied to rows the *other* side contributed --
        an AND-composition argument that only holds within one WHERE clause.
        Checked across every operand because `plain.union(verified)` embeds
        the verified side's SQL just as surely as `verified.union(plain)`.
        (`tests/test_query_private_api.py` pins that the three public methods
        still funnel through here.)

        `.candidates()` lifts this for `union` and `intersection` and not
        for `difference`, which is G24's rule applied to set operators
        rather than a second one: widen the bucket and a union or an
        intersection returns *more* rows, which §7.5 trims, while a
        difference returns fewer and the missing ones are not in the result
        to be put back.
        """
        for qs in (self, *other_qs):
            if is_verifying(qs.query):
                raise FieldsealNotSupported(
                    f"`{combinator}()` is not available with a queryset "
                    "filtered by an encrypted column: the combined statement "
                    "is answered by the database, so the encrypted side "
                    "would contribute unverified index candidates that spec "
                    "§7.5 re-verification never sees. Materialize the "
                    "verified rows first (list(qs)) and combine in Python, "
                    "or combine .candidates() and take on §7.5 yourself -- "
                    "union() and intersection() only, since difference() "
                    "subtracts the bucket rather than widening it."
                )
        if combinator == "difference":
            for qs in other_qs:
                self._refuse_bucket_operand("difference()", qs)
        combined = super()._combinator_query(combinator, *other_qs, all=all)
        if any(holds_unchecked_rows(qs.query) for qs in (self, *other_qs)):
            mark_unchecked(combined.query)
        return combined

    # -- `&`, `|` and `^` (#558) -------------------------------------------
    #
    # Django builds each from a clone of the *left* queryset and merges the
    # right one's WHERE into its `Query`. Everything this class keeps outside
    # the `Query` therefore came from the left side alone: `plain & lookup`
    # lost the right side's obligations and served the bucket, to reads,
    # `update()` and `delete()` alike, while `lookup | plain` applied the
    # left side's to rows the right side matched and dropped them.
    #
    # The rule is the one `_q_obligations` applies to the same operators
    # inside a `Q`: under AND every row satisfies both sides, so both sides'
    # obligations hold and are kept; under OR a row may be there because of
    # the other side, so no obligation can decide it and the combination is
    # refused, unless each filtered side is `.candidates()`; XOR subtracts,
    # so it is refused over a bucket too (G24, [#100]).
    #
    # `none()` on either side is Django's to answer, before any of this: it
    # returns one of the operands as it stands, which is exact for all three
    # operators, and `qs = Model.objects.none(); qs |= ...` is how a union is
    # usually started.

    def __and__(self, other: Any) -> Any:
        if self._is_djangos_to_answer(other):
            return super().__and__(other)
        self._ask_django_first("&", other)
        self._refuse_unlayered_operand("&", other)
        return self._carry_operands(super().__and__(other), other)

    def __or__(self, other: Any) -> Any:
        if self._is_djangos_to_answer(other):
            return super().__or__(other)
        self._ask_django_first("|", other)
        self._refuse_unlayered_operand("|", other)
        for qs in (self, other):
            if isinstance(qs, FieldsealQuerySet) and qs._verifying:
                raise FieldsealNotSupported(
                    "`|` is not available with a queryset filtered by an "
                    "encrypted column. A candidate row may be present "
                    "because the other side matched, so spec §7.5 "
                    "re-verification cannot decide it without evaluating "
                    "both filters in Python: keeping the check would drop "
                    "rows the other side matched, and dropping it would "
                    "serve §7.4 collisions as matches (spec §10.2, #558). "
                    "Two values of one column are one lookup, "
                    "filter(col__in=[a, b]). Otherwise materialize the "
                    "verified rows first and combine their primary keys "
                    "(other | Model.objects.filter(pk__in=[o.pk for o in "
                    "qs])), or combine .candidates() and take on §7.5 "
                    "yourself."
                )
        left: Any = self
        if not self.query.can_filter():
            # Django re-roots a sliced left side on `_base_manager`, a plain
            # queryset: the result would have no layer to carry the marks.
            left = self.__class__(model=self.model, using=self._db,
                                  hints=self._hints)
            if not self._fieldseal_verify:
                left = left.candidates()
            left = left.filter(pk__in=self.values("pk"))
        return self._carry_operands(
            super(FieldsealQuerySet, left).__or__(other), other)

    def __xor__(self, other: Any) -> Any:
        if not self._is_djangos_to_answer(other):
            self._ask_django_first("^", other)
            self._refuse_xor(other)
        return super().__xor__(other)

    def __rxor__(self, other: Any) -> Any:
        """`plain_django_queryset ^ self`.

        Python asks the right side first when its class derives from the
        left's. `&` and `|` need no such method: the result is a plain
        queryset, and the lookup layer refuses an encrypted filter on one
        (`fields._IndexedLookup._refuse_unlayered`). A bucket *embedded* in
        an operand (`cands[:n]`) passes that check, which is right for those
        two and not for XOR.
        """
        if not isinstance(other, models.QuerySet):
            return NotImplemented
        if not self._is_djangos_to_answer(other):
            self._ask_django_first("^", other)
            self._refuse_xor(other)
        return other.__xor__(self)

    def _ask_django_first(self, op: str, other: Any) -> None:
        """Django's own two refusals (a `union()` or a `values()` operand),
        before ours, which would name the wrong problem, and before `__or__`
        re-roots a sliced left side and hides what they read."""
        self._check_operator_queryset(other, op)
        self._merge_sanity_check(other)

    def _is_djangos_to_answer(self, other: Any) -> bool:
        """`none()`, which it answers alone, and what it refuses: another
        model's queryset, or no queryset at all."""
        return (not isinstance(other, models.QuerySet)
                or self.query.model is not other.query.model
                or isinstance(self, EmptyQuerySet)
                or isinstance(other, EmptyQuerySet))

    def _refuse_unlayered_operand(self, op: str, other: Any) -> None:
        """Refuse a plain Django queryset filtered by an encrypted column.

        On its own it is refused when it compiles (#118). Merged into this
        queryset its WHERE compiles under this queryset's marks and passes
        that check, with no obligation recorded and, for an `exclude()`,
        with G24's refusal never asked. A `.candidates()` queryset embedded in
        it counts: nobody read whether it is subtracted there.
        """
        if (isinstance(other, FieldsealQuerySet)
                or not index_lookups(other.query, embedded=True)):
            return
        raise FieldsealNotSupported(
            f"`{op}` combines this queryset with one that filters on an "
            "encrypted column, or on a queryset that does, and carries no "
            "fieldseal layer "
            "(`Model._base_manager`, or a QuerySet built directly). That "
            "filter was never walked, so nothing recorded what spec §7.5 "
            "has to re-verify, and the combination would serve the §7.4 "
            "bucket as the answer (spec §10.2, #558). Build that side from "
            f"`{self.model.__name__}.objects`" + (
                ", and for `|` from its .candidates() or from the primary "
                "keys of its verified rows." if op == "|" else ".")
        )

    def _refuse_xor(self, other: Any) -> None:
        if (index_lookups(self.query, embedded=True)
                or index_lookups(other.query, embedded=True)):
            self._refuse_subtractive(
                "`^` is not available with a queryset filtered by an "
                f"encrypted column: it is {_XOR}."
            )

    def _carry_operands(self, combined: Any, other: Any) -> Any:
        """Put on `combined` what both operands know; `self` is the left.

        A side under `.candidates()` contributes no obligation, whichever
        came first, `filter()` or `.candidates()`. The other side's still
        hold: nobody opted out of those. With none from either side the left
        side's `verify` flag stands, and `_fieldseal_opted_out` says which
        comparisons are bucketed under it.
        """
        sides = [qs for qs in (self, other)
                 if isinstance(qs, FieldsealQuerySet)]
        obligations = tuple(ob for qs in sides if qs._verifying
                            for ob in qs._fieldseal_obligations)
        if obligations:
            projected = self._projection_method(combined)
            if projected is not None:
                self._refuse_projection(projected, before_filter=True)
            if combined.query.select:
                # A queryset given a `values()` or `values_list()` query
                # (`qs.query = ...`) has no `_fields`. Django makes both
                # `values()` rows then.
                method = ("values" if other._fields is None
                          else self._projection_method(other))
                raise FieldsealNotSupported(
                    f"`{method}()` on the right of "
                    "`&` is not available with a queryset filtered by an "
                    "encrypted column. Django takes that side's columns and "
                    "not its row type, so spec §7.5 re-verification would "
                    "read rows built from the wrong columns, and drop the "
                    "matches. Remove it from the right side, materialize the "
                    "verified rows and pick the columns in Python."
                )
            if _computes_over_rows(combined.query):
                self._refuse_window()
            combined._fieldseal_verify = True
        combined._fieldseal_obligations = obligations
        combined._fieldseal_tenant_lookup = any(
            qs._fieldseal_tenant_lookup for qs in sides)
        combined._fieldseal_opted_out = frozenset().union(*(
            qs._fieldseal_opted_out if qs._fieldseal_verify
            else (node.lhs.output_field for node in index_lookups(qs.query))
            for qs in sides))
        combined._mark_query()
        return combined

    @staticmethod
    def _projection_method(qs: Any) -> str | None:
        """Which of the four projections `qs` carries, if any.

        `values()` and `values_list()` set `_fields` (an empty tuple for a
        bare `values()`, so the test is `is not None`); the iterable class
        tells the two apart. `only()` and `defer()` leave their mark in
        `query.deferred_loading`, whose default is `(frozenset(), True)`:
        "defer nothing". `only()` flips the flag to `False`; `defer()`
        keeps it and adds names. `defer(None)` restores the default.
        """
        if qs._fields is not None:
            if qs._iterable_class is ValuesIterable:
                return "values"
            return "values_list"
        names, defer = qs.query.deferred_loading
        if not defer:
            return "only"
        if names:
            return "defer"
        return None

    def _refuse_projection(self, method: str,
                           before_filter: bool = False) -> None:
        if before_filter:
            # #467: the projection came first, so this message is raised by
            # the filter. Order does not change what verification needs, and
            # `.candidates()` has to come before the filter to lift it.
            raise FieldsealNotSupported(
                f"Filtering by an encrypted column is not available after "
                f"`{method}()`, and the order of the two calls does not "
                "change that. Spec §7.5 re-verification needs the encrypted "
                "column's decrypted value for every candidate row, and the "
                "projection decides which columns come back: values() and "
                "values_list() rows carry no field to check, so every row "
                "would be dropped, and only()/defer() would fetch the "
                "deferred column again once per candidate. Filter first, "
                "materialize the verified rows and project in Python, or "
                "call .candidates() before the filter and take on §7.5 "
                "yourself."
            )
        raise FieldsealNotSupported(
            f"`{method}()` is not available on a queryset filtered by an "
            "encrypted column. Spec §7.5 re-verification needs the encrypted "
            "column's decrypted value for every candidate row, and this "
            "projection decides which columns come back -- so verification "
            "would be running against rows it cannot check. Materialize the "
            f"verified rows first and project in Python, or call {method}() "
            "on .candidates() and take on §7.5 yourself."
        )

    def values(self, *fields: Any, **expressions: Any) -> Any:
        if self._verifying:
            self._refuse_projection("values")
        self._refuse_projection_hazards(
            "values", (*fields, *expressions.values()))
        self._refuse_embedded_index(fields, expressions, "values")
        return super().values(*fields, **expressions)

    def values_list(self, *fields: Any, **kwargs: Any) -> Any:
        if self._verifying:
            self._refuse_projection("values_list")
        self._refuse_projection_hazards("values_list", fields)
        self._refuse_embedded_index(fields, {}, "values_list")
        return super().values_list(*fields, **kwargs)

    def only(self, *fields: Any) -> Any:
        if self._verifying:
            self._refuse_projection("only")
        return super().only(*fields)

    def defer(self, *fields: Any) -> Any:
        if self._verifying:
            self._refuse_projection("defer")
        return super().defer(*fields)


class FieldsealManager(models.Manager.from_queryset(FieldsealQuerySet)):  # type: ignore[misc]
    """The manager a model with an indexed encrypted column must use.

    Installed automatically when the model declares no manager of its own
    (see `apps.install_managers`); required by system check **E008** when it
    does, because the adapter must not silently replace a manager somebody
    wrote on purpose.
    """
