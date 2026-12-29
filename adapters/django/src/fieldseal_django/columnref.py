"""Refusing SQL that reads the envelope bytes, on every manager (#577).

`FieldsealQuerySet` refuses to order, group, compare or compute on an
encrypted column (G20, `docs/12` §3.2). A model with no encrypted column of
its own has Django's plain manager, and `Model._base_manager` is plain too, so
nothing there read the expressions of
`Referral.objects.annotate(e=Cast("patient__email", TextField()))
.exclude(e=v).delete()`. The database compared envelopes, and the DELETE took
the rows it was told to keep.

Every reference to the column goes through the field, though: Django builds it
with `Field.get_col()`. `EncryptedCol` is that reference, and when a compiler
turns one into SQL it reads the whole query the column is part of
(`_ciphertext_use`). So the check is on the column, one layer below the
managers, as `fields._IndexedLookup` is for equality.

A subquery is compiled by itself, so a column that a subquery returns cannot
tell whether the statement around it selects the value or computes on it. For
a subquery built from one of our querysets the `Query` can, because Django
hands it the outer compiler (`query._VerifiedQuery.as_sql`). For one built from
a plain queryset nothing can, and `docs/12` §3.2 lists what that leaves.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.db.models import Count, F
from django.db.models.expressions import Col, Ref, Subquery
from django.db.models.lookups import IsNull, Lookup
from django.db.models.sql import Query
from django.db.models.sql.subqueries import UpdateQuery

from .errors import FieldsealNotSupported


class EncryptedCol(Col):  # type: ignore[misc]
    """A reference to an encrypted column, as `Encrypted.get_col()` builds it.

    Not told where it stands: Django compiles a column the same way in a
    SELECT, inside `Cast(...)` and in an ORDER BY. The query it is compiled
    for is what says.
    """

    def __reduce__(self) -> Any:
        # Pickled as the call that builds it, so that a process still running
        # an earlier version can read a cached query: it gets Django's `Col`.
        return self.target.get_col, (self.alias, self.output_field)

    def __copy__(self) -> Any:
        # Not through `__reduce__`, which gives back the field's one
        # `cached_col`: Django copies an expression to set `is_summary` on the
        # copy, and set on that object it made every later aggregate over the
        # field raise (review of #591). This is the copy Django's `Col` gets.
        new = type(self).__new__(type(self))
        state: Any = self.__getstate__()
        new.__dict__.update(state)
        return new

    def __deepcopy__(self, memo: Any) -> Any:
        return self.__copy__()

    def as_sql(self, compiler: Any, connection: Any) -> tuple[str, Any]:
        refuse_ciphertext_use(compiler)
        sql, params = super().as_sql(compiler, connection)
        return str(sql), params


def refuse_ciphertext_use(compiler: Any) -> None:
    """Raise if the query `compiler` is for reads an encrypted column's bytes.

    Once per compiler: a SELECT of a whole model compiles a reference for each
    of its encrypted columns.
    """
    if getattr(compiler, "fieldseal_columns_read", False):
        return
    use = _ciphertext_use(compiler.query)
    if use is not None:
        _refuse(compiler.query, *use)
    compiler.fieldseal_columns_read = True


def returned_column(query: Any) -> Any:
    """The encrypted `Col` a subquery returns as its one value, or None."""
    returned = [*query.select, *query.annotation_select.values()]
    return _column(query, returned[0]) if len(returned) == 1 else None


def _ciphertext_use(query: Any) -> tuple[Any, str] | None:
    """The first encrypted column `query` does more with than return it, and
    where, or None."""
    for nodes, where, bare_ok in _positions(query):
        for node in nodes:
            col = _read_within(query, node, bare_ok)
            if col is not None:
                return col.target, where
    return _dedup_use(query)


def _positions(query: Any) -> Iterable[tuple[Iterable[Any], str, bool]]:
    """`(expressions, name for the message, whether the bare column is fine)`.

    Selecting the column is: the converter decrypts what comes back.
    """
    yield query.where.children, "a condition", False
    yield (join.filtered_relation.resolved_condition
           for join in query.alias_map.values()
           if getattr(join, "filtered_relation", None) is not None
           ), "a FilteredRelation condition", False
    yield query.select, "an expression", True
    yield query.annotation_select.values(), "an expression", True
    yield _ordering(query), "the ordering", False
    yield query.distinct_fields, "DISTINCT ON", False
    if isinstance(query, UpdateQuery):
        # A plain value is data: only an expression can read a column, and
        # the text "email" is not the field of that name.
        yield (value for _, _, value in query.values
               if hasattr(value, "resolve_expression")), "an update()", False


def _ordering(query: Any) -> Iterable[Any]:
    """What `SQLCompiler._order_by_pairs` will order by: names and
    expressions. `extra(order_by=...)` is raw SQL and not read."""
    if query.extra_order_by:
        return ()
    if query.order_by or not query.default_ordering:
        items = query.order_by
    else:
        meta = query.get_meta()
        items = meta.ordering if meta is not None else ()
    return [*items, *_related_orderings(query, items)]


def _related_orderings(query: Any, items: Iterable[Any],
                       seen: frozenset[Any] = frozenset()) -> Iterable[str]:
    """Ordering by a relation is ordering by the related model's own
    `Meta.ordering`: the names that adds."""
    from .query import iter_reference_names, resolve_path

    for item in items:
        if not isinstance(item, str) or item.lstrip("-+") in query.annotations:
            continue
        name = _through_filtered_relation(query, item.lstrip("-+"))
        field = resolve_path(query.model, name)[0]
        related = getattr(field, "related_model", None)
        if (related is None or related in seen
                or name.rpartition("__")[2] == getattr(field, "attname", "")):
            continue  # `patient_id` orders by the key itself
        names = [f"{name}__{inner}" for ordering in related._meta.ordering
                 for inner in iter_reference_names(ordering)]
        yield from names
        yield from _related_orderings(query, names, seen | {related})


def _through_filtered_relation(query: Any, name: str) -> str:
    """`p__email` as `patient__email`, after
    `annotate(p=FilteredRelation("patient", ...))`."""
    head, _, rest = name.partition("__")
    relation = getattr(query, "_filtered_relations", {}).get(head)
    return f"{relation.relation_name}__{rest}" if relation else name


def _column(query: Any, node: Any) -> Any:
    """The encrypted `Col` that `node` is a bare reference to, or None.

    A subquery that returns the column is one too. A name (an ordering,
    `DISTINCT ON`) and an unresolved `F` are looked up first among the
    annotations, as Django does.
    """
    from .fields import Encrypted
    from .query import resolve_path

    if isinstance(node, F):
        node = node.name
    if isinstance(node, str):
        name = node.lstrip("-+")
        annotation = query.annotations.get(name)
        if annotation is None:
            field = resolve_path(
                query.model, _through_filtered_relation(query, name))[0]
            return (Col(None, field) if isinstance(field, Encrypted)
                    else None)
        node = annotation
    node = _source(node)
    if isinstance(node, Subquery):  # `Exists` has dropped its columns
        node = node.query
    if isinstance(node, Query):
        return returned_column(node)
    return (node if isinstance(node, Col)
            and isinstance(node.target, Encrypted) else None)


def _read_within(query: Any, expression: Any, bare_ok: bool) -> Any:
    """The encrypted column whose bytes `expression` reads, or None.

    Two uses read whether the value is NULL and nothing else, and are exact
    under spec §10.2's NULL-preservation invariant: `IS NULL` and a plain,
    non-distinct `Count` (G23, #89).
    """
    from .fields import _IndexedLookup

    stack = [(expression, bare_ok)]
    while stack:
        node, bare = stack.pop()
        col = _column(query, node)
        if col is not None:
            if not bare:
                return col
            continue
        if isinstance(node, str):
            annotation = query.annotations.get(node.lstrip("-+"))
            if annotation is not None:
                stack.append((annotation, False))
            continue
        # What a subquery does inside is asked when it is compiled. An indexed
        # lookup reads the index column, and refuses for itself.
        if isinstance(node, (Query, Subquery, _IndexedLookup)):
            continue
        if isinstance(node, Ref):
            stack.append((node.source, bare))
            continue
        if isinstance(node, IsNull) and _column(query, node.lhs) is not None:
            continue
        if isinstance(node, Lookup):
            # `get_source_expressions` leaves out an unresolved `F` operand.
            children = [node.lhs, *(
                node.rhs if isinstance(node.rhs, (list, tuple))
                else (node.rhs,))]
            children = [c for c in children
                        if hasattr(c, "resolve_expression")]
        else:
            getter = getattr(node, "get_source_expressions", None)
            children = list(getter()) if getter is not None else []
            if (isinstance(node, Count) and not node.distinct and children
                    and _column(query, children[0]) is not None):
                children = children[1:]
        stack.extend((child, False) for child in children
                     if child is not None)
    return None


def _dedup_use(query: Any) -> tuple[Any, str] | None:
    """An encrypted column that tells rows apart in a GROUP BY or a DISTINCT.

    Two rows with one value hold two envelopes, so they stay two groups. It
    decides nothing when the row it comes from is named beside it, by a key of
    its own table or of a table that reaches it through to-one joins alone:
    `values("patient", "patient__email")`, or whole rows.
    """
    if query.group_by is None and not query.distinct:
        return None
    where = "GROUP BY" if query.group_by is not None else "DISTINCT"
    items = [*query.select, *query.annotation_select.values()]
    if isinstance(query.group_by, tuple):
        items += [query.annotations.get(item, item)
                  if isinstance(item, str) else item
                  for item in query.group_by]
    cols = [col for item in items if isinstance(col := _source(item), Col)]
    named = {(col.alias, col.target) for col in cols}
    if query.default_cols and query.model is not None:
        base = query.get_initial_alias()
        named |= {(base, field)
                  for field in query.model._meta.concrete_fields}
    for col in cols:
        if (_column(query, col) is not None
                and not _row_is_named(query, col, named)):
            return col.target, where
    return None


def _source(node: Any) -> Any:
    while isinstance(node, Ref):
        node = node.source
    return node


def _row_is_named(query: Any, col: Any, named: set[tuple[Any, Any]]) -> bool:
    alias, model = col.alias, col.target.model
    while alias is not None:
        if any(at == alias and field.unique and not field.null
               for at, field in named):
            return True
        parts = getattr(model._meta.pk, "fields", None)
        if parts and all((alias, part) in named for part in parts):
            return True  # a composite primary key
        join: Any = query.alias_map.get(alias)
        reached_by: Any = getattr(join, "join_field", None)
        if not (getattr(reached_by, "many_to_one", False)
                or getattr(reached_by, "one_to_one", False)):
            return False
        alias, model = join.parent_alias, reached_by.model
        if (alias, reached_by) in named:
            return True  # the foreign key itself
    return False


def _refuse(query: Any, field: Any, where: str) -> None:
    owner = field.model.__name__
    model = getattr(query.model, "__name__", owner)
    raise FieldsealNotSupported(
        f"A query on `{model}` makes the database read the stored bytes of "
        f"the encrypted column {owner}.{field.name}, in {where}. The column "
        "holds a randomized envelope, different for every write, so "
        "comparing, ordering, grouping or computing on it picks the wrong "
        "rows, and an update() or delete() would act on them; spec §10.2 "
        "requires raising instead (#577). This is refused on every manager, "
        "`_base_manager` and a related model's own included, and "
        "`.candidates()` does not lift it. Fetch the rows, compare the "
        "decrypted values in Python, and act on their primary keys: "
        f"`{model}.objects.filter(pk__in=[...])`. For an equality on an "
        f"indexed column, take the primary keys from `{owner}.objects"
        f".filter({field.name}=...)`, which re-verifies them. Returning the "
        "column, `__isnull` and a plain Count() of it are served."
    )
