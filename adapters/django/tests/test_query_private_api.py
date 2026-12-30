"""Pins on the private Django API `FieldsealQuerySet` depends on.

Decision C (`docs/12` §3.2) buys a safe default at the price of overriding
`_fetch_all`, which Django does not document as an extension point. The
failure mode of an upstream change is the worst one available: verification
silently stops happening and `filter()` starts returning collision rows, with
every other test still green because they exercise behaviour rather than
mechanism.

So each assumption is asserted here, against the installed Django, with a
message saying what to do. **A failure in this file is not a bug in this
file** -- it means Django moved and the L2 path needs re-verifying by hand.
"""

from __future__ import annotations

import inspect

import pytest
from django.db.models import QuerySet

from fieldseal_django.query import FieldsealManager, FieldsealQuerySet

from .models import Patient

pytestmark = pytest.mark.django_db


def test_fetch_all_still_exists_and_is_what_materializes():
    assert hasattr(QuerySet, "_fetch_all"), (
        "Django no longer defines QuerySet._fetch_all. The §7.5 "
        "re-verification hook is gone; find where results are materialized "
        "now, or L2 is returning unverified candidates."
    )


def test_fetch_all_body_still_matches_what_we_mirrored():
    """`FieldsealQuerySet._fetch_all` re-implements Django's rather than
    calling it, so that candidates are dropped *before* prefetch runs.

    That is only safe while Django's body is the two steps we mirrored. If
    upstream adds a third, ours silently skips it.
    """
    source = inspect.getsource(QuerySet._fetch_all)
    for fragment in (
        "self._result_cache is None",
        "self._result_cache = list(self._iterable_class(self))",
        "self._prefetch_related_lookups",
        "self._prefetch_done",
        "self._prefetch_related_objects()",
    ):
        assert fragment in source, (
            f"QuerySet._fetch_all no longer contains {fragment!r}. "
            "fieldseal_django.query.FieldsealQuerySet._fetch_all mirrors this "
            "method; re-read Django's version and update the mirror, or "
            "re-verification will run against the wrong rows -- or not at all."
        )
    # Nothing else should be in there. A third responsibility means the mirror
    # is now incomplete.
    body = [ln.strip() for ln in source.splitlines()[1:] if ln.strip()]
    assert len(body) <= 6, (
        "QuerySet._fetch_all has grown beyond the body this adapter mirrors:\n"
        + source
    )


def test_count_and_exists_still_bypass_the_result_cache():
    """The reason `count()`/`exists()` are overridden at all.

    If Django ever routes them through `_fetch_all`, the overrides become
    redundant rather than wrong -- but the reverse change, in a Django where
    they were routed and stopped being, is what this catches.
    """
    assert "get_count" in inspect.getsource(QuerySet.count)
    assert "has_results" in inspect.getsource(QuerySet.exists)


def test_first_and_last_are_still_implemented_by_slicing():
    """`first()`/`last()` are overridden because Django slices, and a slice
    applies LIMIT before verification."""
    for method in (QuerySet.first, QuerySet.last):
        assert "[:1]" in inspect.getsource(method), (
            "Django's first()/last() no longer slice. The override in "
            "fieldseal_django.query may now be unnecessary -- check before "
            "removing it, because the slice is what made it necessary."
        )


def test_filter_and_exclude_still_funnel_through_filter_or_exclude():
    """Obligations are recorded in `_filter_or_exclude`. If either public
    method stops routing there, encrypted-column predicates stop being
    recorded and verification silently does nothing."""
    for method in (QuerySet.filter, QuerySet.exclude):
        assert "_filter_or_exclude(" in inspect.getsource(method)


def test_complex_filter_still_splits_dict_from_q():
    """`FieldsealQuerySet.complex_filter` walks the `Q` form itself and hands
    the dict form straight to `super()`, on the strength of Django routing
    that branch into `_filter_or_exclude` -- and therefore into the same
    walk. If either half moves, one of the two forms silently stops
    recording obligations ([#118] door 1)."""
    source = inspect.getsource(QuerySet.complex_filter)
    assert "_filter_or_exclude(" in source, (
        "QuerySet.complex_filter no longer routes its dict form through "
        "_filter_or_exclude. FieldsealQuerySet.complex_filter relies on "
        "that for the dict form; walk it there too, or complex_filter("
        "{'col': v}) returns unverified index candidates."
    )
    assert "add_q(" in source, (
        "QuerySet.complex_filter no longer calls query.add_q for the Q "
        "form. Re-read it: FieldsealQuerySet.complex_filter overrides this "
        "method precisely because that call goes round the queryset layer."
    )


def test_the_mark_still_survives_query_clone_and_the_chain_subclass_swap():
    """`_mark_query` sets the pair on the `Query`, and `_IndexedLookup`
    reads it back at compile time -- across a `Query.clone()` it never
    performs itself (`Subquery.__init__` takes `qs.query` and clones it) and
    across the `chain(klass)` subclass swap that `.delete()`/`.update()` and
    the aggregation wrapper use.

    Only `_clone` re-applies the mark; nothing re-applies it on those paths,
    so they rest entirely on `Query.clone` copying `__dict__`. That was a
    comment until the lookup layer started refusing on the mark's absence:
    a dropped mark now fails **open** in exactly the direction [#118]
    exists to close, so it is pinned rather than commented (review round on
    [#121]).
    """
    from django.db.models.sql.subqueries import AggregateQuery, DeleteQuery

    qs = Patient.objects.filter(email="ada@example.com")
    made = [
        ("Query.clone()", qs.query.clone()),
        ("Query.chain()", qs.query.chain()),
        ("Query.chain(DeleteQuery)", qs.query.chain(DeleteQuery)),
        ("Query.chain(AggregateQuery)", qs.query.chain(AggregateQuery)),
    ]
    for how, query in made:
        assert getattr(query, "fieldseal_verify", None) is True, (
            f"{how} dropped Query.fieldseal_verify. "
            "fieldseal_django.fields._IndexedLookup refuses when that "
            "attribute is absent, so losing it here does not raise -- it "
            "makes the check pass and serves unverified index candidates. "
            "Re-apply the mark on this path (see _mark_query)."
        )
        assert query.fieldseal_obligations == qs._fieldseal_obligations, (
            f"{how} dropped Query.fieldseal_obligations; a queryset handed "
            "the query takes them from there (_adopt_query)."
        )

    # The watchdog for the assertions above: a Query that genuinely has no
    # mark is the thing being distinguished, and it must stay unmarked.
    assert not hasattr(QuerySet(Patient).query, "fieldseal_verify")


def test_subquery_wrappers_still_take_the_query_and_not_the_queryset():
    """Why the mark has to live on the `Query` at all, and why a second
    check reads it: `Exists`/`Subquery` keep `qs.query`, so no queryset
    method of ours runs for the inner side, and the lookup compiles for a
    query that is not the one fetching the rows."""
    from django.db.models import Exists

    qs = Patient.objects.filter(email="ada@example.com")
    inner = Exists(qs).query
    assert inner is not qs.query, (
        "Exists no longer clones the queryset's Query. Re-read "
        "_refuse_across_subquery_boundary: it assumes the inner query is a "
        "copy carrying the mark, and that `subquery` is set on it."
    )
    assert inner.subquery is True, (
        "Exists/Subquery no longer set Query.subquery. That flag is how "
        "_refuse_across_subquery_boundary tells an embedded verifying "
        "query from a top-level one; without it the boundary hole in "
        "[#121] reopens."
    )


def test_base_manager_is_still_a_plain_manager():
    """Why door 2 exists at all ([#118]).

    Django builds `_base_manager` as a plain `Manager` so its own internals
    are not filtered by a custom default manager -- which means the model
    that *owns* an encrypted column still has a queryset with no §7.5 layer
    on it, and `_IndexedLookup._refuse_unlayered` is the only thing between
    that queryset and the blind index. If this ever stops being true, that
    refusal may be refusing a shape Django now verifies.
    """
    assert not isinstance(Patient._base_manager, FieldsealManager)
    assert type(Patient._base_manager.all()) is QuerySet


def test_chaining_still_funnels_through_clone():
    """`_clone` is where the obligations are carried across `order_by`,
    `filter`, `using` and everything else that chains."""
    assert "self._clone()" in inspect.getsource(QuerySet._chain)


def test_the_obligations_actually_survive_a_representative_chain():
    """The behavioural half of the pin: the mechanism tests above can all pass
    while the wiring is broken, so this asserts the outcome."""
    qs = (Patient.objects.filter(email="ada@example.com")
          .order_by("pk")
          .using("default")
          .distinct())
    assert qs._fieldseal_obligations, (
        "obligations were lost while chaining; filter() results would be "
        "unverified candidates"
    )
    assert isinstance(qs, FieldsealQuerySet)


def test_get_still_samples_through_a_limit():
    """`get()` is overridden because Django's applies LIMIT MAX_GET_RESULTS
    before materializing -- a window over *candidates*, so a §7.4 bucket
    larger than the window can hide the true match past it."""
    source = inspect.getsource(QuerySet.get)
    assert "MAX_GET_RESULTS" in source and "set_limits" in source, (
        "Django's get() no longer samples through MAX_GET_RESULTS. The "
        "get() override in fieldseal_django.query may now be unnecessary -- "
        "check how get() materializes before removing it."
    )


def test_int_indexing_still_compiles_to_a_limit():
    """`qs[0]` is refused because Django compiles it to LIMIT k,1 before
    verification -- the same failure first() exists to avoid."""
    assert "set_limits(k, k + 1)" in inspect.getsource(QuerySet.__getitem__), (
        "Django's __getitem__ no longer applies set_limits(k, k + 1) for "
        "int indices. Re-read it and re-decide whether the int-index "
        "refusal in fieldseal_django.query is still needed."
    )


def test_earliest_still_applies_limit_one():
    assert "set_limits(high=1)" in inspect.getsource(QuerySet._earliest), (
        "Django's _earliest no longer applies LIMIT 1 in SQL. The "
        "earliest()/latest() refusals in fieldseal_django.query exist "
        "because of that limit; re-verify before relaxing them."
    )


def test_combinators_still_funnel_through_combinator_query():
    """The union/intersection/difference refusal lives in
    `_combinator_query`; if a public method stops routing there, an
    encrypted side would be combined unverified."""
    for method in (QuerySet.union, QuerySet.intersection, QuerySet.difference):
        assert "_combinator_query(" in inspect.getsource(method), (
            f"{method.__name__}() no longer routes through "
            "_combinator_query; the refusal in fieldseal_django.query is "
            "being bypassed and unverified candidates can be combined."
        )


def test_iterators_still_bypass_fetch_all():
    """`iterator()`/`aiterator()` are overridden because they stream from
    `_iterable_class` without `_fetch_all` -- if Django starts routing them
    through it, the overrides become redundant (verify, then simplify)."""
    for method in (QuerySet._iterator, QuerySet.aiterator):
        source = inspect.getsource(method)
        assert "_iterable_class" in source and "_fetch_all" not in source


def test_async_methods_still_delegate_to_the_sync_overrides():
    """Every other async method must keep wrapping its sync twin, because
    the sync methods are where verification lives. `aiterator` is the known
    exception and is overridden separately."""
    for name in ("aget", "afirst", "alast", "acount", "aexists",
                 "aearliest", "alatest", "aupdate", "adelete", "aaggregate"):
        source = inspect.getsource(getattr(QuerySet, name))
        assert f"sync_to_async(self.{name[1:]})" in source, (
            f"QuerySet.{name} no longer delegates to self.{name[1:]} via "
            "sync_to_async; it is bypassing the verifying override and "
            "needs one of its own in fieldseal_django.query."
        )


def test_meta_ordering_is_still_applied_inside_the_compiler():
    """E009 exists because `Meta.ordering` never passes through
    `QuerySet.order_by()` -- the compiler reads it directly, so the
    queryset-level G20 refusal cannot see it. If Django reroutes it, E009
    may become redundant and the runtime refusal sufficient."""
    from django.db.models.sql.compiler import SQLCompiler

    assert "meta.ordering" in inspect.getsource(SQLCompiler._order_by_pairs), (
        "SQLCompiler._order_by_pairs no longer reads meta.ordering; "
        "re-verify how Meta.ordering reaches the SQL and whether "
        "fieldseal.E009 still covers the only unguarded door."
    )


def test_earliest_still_reads_get_latest_by():
    """The earliest()/latest() overrides mirror Django's fallback to
    `Meta.get_latest_by` when no fields are passed; if Django stops reading
    it, the mirror should stop too."""
    assert "get_latest_by" in inspect.getsource(QuerySet._earliest)


def test_values_select_and_distinct_are_where_the_grouping_checks_look():
    """The G20 grouping/DISTINCT refusals read `query.values_select` (what a
    values() projection groups by) and `query.distinct`. Both are internal
    Query attributes; this pins that they still mean what the checks
    assume."""
    qs = Patient.objects.all().values("created")
    assert qs.query.values_select == ("created",), (
        "values() no longer records its projection in query.values_select; "
        "the GROUP BY-over-ciphertext refusal in fieldseal_django.query is "
        "reading the wrong place."
    )
    assert Patient.objects.all().query.distinct is False
    assert Patient.objects.all().distinct().query.distinct is True, (
        "distinct() no longer sets query.distinct; the DISTINCT-over-"
        "ciphertext refusal is reading the wrong place."
    )


def test_exact_none_is_still_rewritten_to_isnull():
    """`filter(field=None)` records no obligation because Django itself
    rewrites `exact=None` to `isnull`, which compiles to a *precise*
    `IS NULL` on the envelope column. If that rewrite disappears, None
    reaches EncryptedExact and the design must be revisited."""
    from django.db.models.sql.query import Query

    assert 'get_lookup("isnull")' in inspect.getsource(Query.build_lookup), (
        "Django's build_lookup no longer rewrites exact=None to isnull. "
        "The NULL-equality path in fieldseal_django.query._predicate "
        "leans on that rewrite; re-verify filter(field=None) end to end."
    )


def test_queryset_operators_still_merge_only_the_right_sides_query():
    """`&`, `|` and `^` are overridden (#558) because Django clones the left
    queryset and calls `query.combine` with the right one's `Query`. If any
    of them is built another way, re-check what the result carries: the
    override copies both sides' obligations onto whatever comes back."""
    for name in ("__and__", "__or__", "__xor__"):
        source = inspect.getsource(getattr(QuerySet, name))
        assert "._chain()" in source and "combined.query.combine(" in source, (
            f"QuerySet.{name} no longer clones the left side and combines "
            "the two queries. Re-read it against "
            "FieldsealQuerySet._carry_operands."
        )
        assert "isinstance(other, EmptyQuerySet)" in source, (
            f"QuerySet.{name} no longer answers none() by itself; "
            "FieldsealQuerySet._is_djangos_to_answer relies on it."
        )
    for name in ("__or__", "__xor__"):
        assert "_base_manager.filter(pk__in=" in inspect.getsource(
            getattr(QuerySet, name)), (
            f"QuerySet.{name} no longer re-roots a sliced side on "
            "_base_manager. FieldsealQuerySet.__or__ does that itself, to "
            "keep the marks; check whether it still has to."
        )
    assert not hasattr(QuerySet, "__rxor__"), (
        "QuerySet now defines __rxor__; FieldsealQuerySet.__rxor__ hides it."
    )


def test_a_where_clause_still_exposes_its_lookups():
    """`index_lookups` finds an encrypted comparison by walking
    `query.where` through `children` and `get_source_expressions()`."""
    from fieldseal_django.query import index_lookups

    email = Patient._meta.get_field("email")
    bucket = Patient.objects.filter(email="ada@example.com").candidates()
    joined = Patient.objects.candidates().filter(
        visit__patient__email="ada@example.com")
    nested = Patient.objects.filter(pk__in=bucket)
    union = Patient.objects.values("pk").union(bucket.values("pk"))

    def fields(query, **kwargs):
        return [node.lhs.output_field
                for node in index_lookups(query, **kwargs)]

    assert fields(bucket.query) == fields(joined.query) == [email]
    assert index_lookups(nested.query) == index_lookups(union.query) == []
    assert fields(nested.query, embedded=True) == [email]
    assert fields(union.query, embedded=True) == [email]
    assert not index_lookups(
        Patient.objects.filter(nickname=None).query, embedded=True)


def test_one_side_of_a_combined_statement_is_still_told_apart():
    """`_VerifiedQuery.get_compiler` knows it by being given both a database
    and a connection, by position."""
    from django.db.models.sql.compiler import SQLCompiler

    assert ("query.get_compiler(self.using, self.connection, self.elide_empty)"
            in inspect.getsource(SQLCompiler.get_combinator_sql))


def test_a_queryset_still_takes_its_query_in_two_places():
    """`_adopt_query` runs from `__init__` and from the `query` setter. A
    third way for Django to put a `Query` on a queryset would leave the
    obligations behind again."""
    source = inspect.getsource(QuerySet)
    assert source.count("self._query = ") == 2, (
        "QuerySet assigns self._query somewhere new. Call _adopt_query there."
    )
    assert isinstance(QuerySet.query, property) and QuerySet.query.fset


def test_rows_and_statements_still_run_through_the_compiler():
    """`_VerifiedQuery` refuses execution by replacing `execute_sql` on the
    compiler `get_compiler` returns, and leaves `str(query)` alone."""
    from django.db.models.query import ModelIterable
    from django.db.models.sql import Query
    from django.db.models.sql.compiler import SQLCompiler

    assert "get_compiler(using=db)" in inspect.getsource(ModelIterable.__iter__)
    assert "execute_sql(" in inspect.getsource(ModelIterable.__iter__)
    for method in (SQLCompiler.has_results, SQLCompiler.results_iter,
                   SQLCompiler.explain_query):
        assert "self.execute_sql(" in inspect.getsource(method)
    assert "execute_sql" not in inspect.getsource(Query.sql_with_params)
    assert "explain_info" in inspect.getsource(Query.explain)


def test_update_and_delete_still_swap_the_class_of_the_query():
    """Which drops `_VerifiedQuery`, and is why the lookup refuses to compile
    for those two classes."""
    assert "sql.UpdateQuery" in inspect.getsource(QuerySet.update)
    assert "sql.DeleteQuery" in inspect.getsource(QuerySet._raw_delete)


def test_only_delete_still_prepares_its_query_as_a_delete(monkeypatch):
    """`_UncheckedQuery.clear_ordering` knows `QuerySet.delete()` by it: both
    flags turned off on the query, then the ordering cleared, the default one
    too. A delete that reads its rows first shows itself nowhere else, so if
    `delete()` changes, deletes over `.candidates()` run again; if something
    else starts to do this, a read is refused."""
    from django.db.models import Count
    from django.db.models.sql import Query

    seen = []
    clear = Query.clear_ordering

    def watched(self, force=False, clear_default=True):
        seen.append(force and clear_default
                    and vars(self).get("select_for_update") is False
                    and vars(self).get("select_related") is False)
        return clear(self, force=force, clear_default=clear_default)

    monkeypatch.setattr(Query, "clear_ordering", watched)
    qs = QuerySet(Patient).order_by("pk")
    qs.filter(pk=0).delete()
    assert seen.count(True) == 1

    Patient.objects.create(email="ada@example.com")
    seen.clear()
    for read in (list, len, bool, QuerySet.count, QuerySet.exists,
                 QuerySet.first, QuerySet.last, QuerySet.in_bulk,
                 lambda q: q.latest("pk"), lambda q: q.reverse(),
                 lambda q: q.aggregate(Count("pk")),
                 lambda q: q.distinct().aggregate(Count("pk")),
                 lambda q: q[:3].aggregate(Count("pk")),
                 lambda q: list(q.order_by().union(q.order_by())),
                 lambda q: list(q.filter(pk__in=q)), lambda q: q[1:3].count(),
                 lambda q: list(q.dates("created", "year")),
                 lambda q: list(q.annotate(n=Count("visit")).filter(n=1)),
                 lambda q: q.contains(Patient(pk=1)),
                 lambda q: q.update(age=1)):
        for source in (qs, qs.select_related(None)):
            read(source.all())
    assert seen and not any(seen)


def test_update_still_chains_into_an_update_query_first():
    """`_UncheckedQuery.chain` refuses there, before `mark_for_rollback_on_error`
    would leave the caller's transaction unusable."""
    source = inspect.getsource(QuerySet.update)
    assert (source.index("self.query.chain(sql.UpdateQuery)")
            < source.index("mark_for_rollback_on_error"))


def test_a_subquery_is_still_resolved_for_and_compiled_into_the_outer_query():
    """`_UncheckedQuery` marks the outer query in the first and refuses a write
    in the second, so both have to be handed the outer one."""
    from django.db.models.sql import Query

    assert list(inspect.signature(Query.resolve_expression).parameters)[1] == "query"
    assert list(inspect.signature(Query.as_sql).parameters)[1] == "compiler"


def test_update_or_create_still_picks_its_row_with_get():
    """The flag `update_or_create` sets is read in `get()`."""
    assert ("self.select_for_update().get_or_create("
            in inspect.getsource(QuerySet.update_or_create))
    assert "self.get(**kwargs)" in inspect.getsource(QuerySet.get_or_create)


def test_a_write_still_compiles_below_the_method_that_runs_it():
    """`compiles_for_a_write` finds these methods, and two locals, on the call
    stack. If one goes, a write over a slice that a `.candidates()` queryset
    orders, or over a CTE, runs again on a model with no encrypted column."""
    from django.db.models.deletion import Collector
    from django.db.models.sql import compiler

    runs = {name for cls in vars(compiler).values() if inspect.isclass(cls)
            and cls.__module__ == compiler.__name__
            for name, method in vars(cls).items()
            if inspect.isfunction(method)
            and "cursor.execute(" in inspect.getsource(method)}
    assert runs - {"execute_returning_sql"} == {"execute_sql"}, (
        "A compiler runs its statement from somewhere else now."
    )
    source = inspect.getsource(compiler.SQLUpdateCompiler.pre_sql_setup)
    assert "query.get_compiler(self.using).execute_sql(MULTI)" in source
    assert "self.get_compiler(" in inspect.getsource(compiler.Query.as_sql)
    source = inspect.getsource(QuerySet.delete)
    assert "del_query = self._chain()" in source
    assert "collector.collect(del_query)" in source
    assert "if not objs:" in inspect.getsource(Collector.add)
    assert "self._fetch_all()" in inspect.getsource(QuerySet.__bool__)


def test_what_django_calls_aside_still_has_these_frames():
    """`_aside` tells a read made for something else from the write around it.
    If a name goes, such a read is refused; it lets no write through."""
    from django.db.backends.utils import CursorWrapper
    from django.db.models import Field, Model
    from django.db.models.query import prefetch_related_objects
    from django.db.models.sql import Query
    from django.db.models.sql.compiler import SQLCompiler
    from django.dispatch import Signal

    for method in (Signal.send, Signal.send_robust, Signal.asend,
                   Signal.asend_robust, Model.__init__,
                   SQLCompiler.apply_converters, Field.pre_save,
                   Field.get_db_prep_save, Field.get_db_prep_value,
                   CursorWrapper._execute_with_wrappers):
        assert method.__code__.co_varnames[0] == "self"
    assert Model.from_db.__func__.__code__.co_varnames[0] == "cls"
    assert "model_instances" in prefetch_related_objects.__code__.co_varnames
    # `str(query)` prints it, and nothing else in Django asks for this SQL.
    assert "self.sql_with_params()" in inspect.getsource(Query.__str__)


def test_update_or_create_still_has_no_row_until_created_is_set():
    """`picks_a_row_to_write` tells Django's method, and whether it has its
    row, by these locals. If one goes, `update_or_create()` of a plain queryset
    writes over `.candidates()` rows again."""
    from django.db.models import Model
    from django.db.models.query import resolve_callables

    method = QuerySet.update_or_create
    assert {"self", "update_defaults", "created"} <= set(
        method.__code__.co_varnames)
    assert method.__code__.co_name == "update_or_create"
    assert ("obj, created = self.select_for_update().get_or_create("
            in inspect.getsource(method))
    assert "self._iterable_class(self)" in inspect.getsource(QuerySet._fetch_all)
    assert "self._iterable_class(" in inspect.getsource(QuerySet._iterator)
    assert resolve_callables.__name__ == "resolve_callables"
    for save in (Model.save, Model.save_base):
        assert save.__code__.co_varnames[0] == "self"
