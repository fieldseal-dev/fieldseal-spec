"""A filtered `Query` that leaves the queryset it was built on, and the other
answers the database gives before spec §7.5 re-verification (`docs/12` §3.2).

`qs.query = other.query` is how Django documents restoring a pickled query. The
obligations were on the queryset and not on the query, so the queryset that
received it served the §7.4 bucket, to `update()` and `delete()` as well. The
rows are `test_combined_querysets.Rows`: 1 and 3 hold ada's address, 2 and 4
share its index value.
"""

from __future__ import annotations

import copy
import pickle
import threading

import pytest
from django.contrib.contenttypes.models import ContentType
from django.db import connection, transaction
from django.db.models import (
    BooleanField,
    Case,
    Count,
    Exists,
    F,
    FilteredRelation,
    Func,
    Manager,
    Max,
    OuterRef,
    Q,
    QuerySet,
    Subquery,
    When,
    Window,
)
from django.db.models.sql import AND, OR, Query
from fieldseal.errors import CommitmentInvalid

from fieldseal_django import FieldsealNotSupported, tenant_scope
from fieldseal_django.query import FieldsealQuerySet

from . import test_tenant_lookup as tenants
from .models import LoyaltyAccount, Patient, TenantTextInPlace, Visit
from .test_combined_querysets import (
    ADA,
    ALL,
    Rows,
    ada,
    given,
    joined_bucket,
    neo,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def rows():
    return Rows()


class Custom(FieldsealQuerySet):
    pass


def manager(queryset_class):
    made = Manager.from_queryset(queryset_class)()
    made.model = Patient
    return made


# -- a queryset of ours takes the obligations over -----------------------------

HANDED = {
    "assigned": lambda query: query,
    "pickled": lambda query: pickle.loads(pickle.dumps(query)),
    "clone()": lambda query: query.clone(),
    "chain()": lambda query: query.chain(),
    "deepcopy": copy.deepcopy,
}

TO = {
    "objects.all()": lambda q: given(Patient.objects.all(), q),
    "a filtered queryset": lambda q: given(neo(), q),
    "a .candidates() queryset": lambda q: given(neo().candidates(), q),
    "query=": lambda q: FieldsealQuerySet(Patient, query=q),
    "a from_queryset() manager": lambda q: given(manager(Custom).all(), q),
}


@pytest.mark.parametrize("to", TO.values(), ids=TO)
@pytest.mark.parametrize("hand", HANDED.values(), ids=HANDED)
def test_a_query_brings_its_obligations(rows, hand, to):
    def got():
        return to(hand(ada().query))

    assert rows.numbers(got()) == {1, 3}
    assert rows.numbers(got().iterator()) == {1, 3}
    assert rows.numbers(got().filter(pk__gt=rows.pk(1))) == {3}
    assert got().count() == 2
    assert not got().filter(pk=rows.pk(2)).exists()
    for act in (lambda qs: qs.delete(), lambda qs: qs.update(age=77)):
        with pytest.raises(FieldsealNotSupported):
            act(got())
        with pytest.raises(FieldsealNotSupported):
            act(got().filter(pk__gt=0))
    assert rows.left() == ALL


def test_a_candidates_query_stays_opted_out(rows):
    qs = given(Patient.objects.all(), ada().candidates().query)
    assert rows.numbers(qs) == {1, 2, 3, 4}
    with pytest.raises(FieldsealNotSupported):
        list(Patient.objects.exclude(pk__in=qs))


def test_a_query_without_a_lookup_leaves_nothing_behind(rows):
    """The receiving queryset's own obligations describe the query it had."""
    qs = given(ada(), rows.plain(2, 6).query)
    assert rows.numbers(qs) == {2, 6}
    assert qs.update(age=77) == 2
    assert rows.numbers(given(ada(), rows.base(2, 6).query)) == {2, 6}
    assert rows.numbers(given(Patient.objects.all(), rows.base(1).query)
                        .filter(email=ADA)) == {1}


@pytest.mark.parametrize("build", [
    lambda r: r.plain(2, 6) | ada().candidates(),
    lambda r: (r.plain(2) | ada().candidates()) | r.plain(6),
    lambda r: r.plain(6) | (r.plain(2) | ada().candidates()),
], ids=["|", "| twice", "nested on the right"])
def test_an_opted_out_side_stays_opted_out(rows, build):
    """No obligation is owed for it, wherever the combination goes next."""
    for qs in (build(rows), build(rows).filter(pk__gt=0),
               given(Patient.objects.all(), build(rows).query)):
        assert rows.numbers(qs) == {1, 2, 3, 4, 6}
        assert rows.numbers(qs.filter(email=ADA)) == {1, 3}
        with pytest.raises(FieldsealNotSupported):
            list(Patient.objects.exclude(pk__in=qs))


def test_a_later_filter_beside_an_opted_out_side_does_not_embed(rows):
    """Same column on both: the later one still has to be re-verified."""
    both = (rows.plain(2, 6) | ada().candidates()).filter(email=ADA)
    with pytest.raises(FieldsealNotSupported):
        list(rows.base(*ALL).filter(Exists(both.filter(pk=OuterRef("pk")))))


def test_the_tenant_hint_comes_with_the_query():
    value = tenants._store()
    with tenant_scope("a"):
        query = TenantTextInPlace.objects.filter(secret=value).query
        with pytest.raises(CommitmentInvalid) as e:
            list(given(TenantTextInPlace.objects.all(), query))
        tenants._named(e)


def test_a_values_query_is_restored_as_django_documents(rows):
    query = pickle.loads(pickle.dumps(rows.plain(1).values("email").query))
    assert list(given(Patient.objects.all(), query)) == [{"email": ADA}]


@pytest.mark.parametrize("project", [
    lambda qs: qs.values("email"), lambda qs: qs.values(),
    lambda qs: qs.values_list("pk", flat=True),
], ids=["values(field)", "values()", "values_list()"])
def test_the_refusal_names_a_restored_projection(rows, project):
    """It said `None()`: the method is not on the query, and Django gives
    `values()` rows for either one."""
    query = project(rows.plain(1, 2)).query
    for right in (given(Patient.objects.all(), query),
                  given(Patient.objects.all(),
                        pickle.loads(pickle.dumps(query))),
                  given(QuerySet(Patient), query),
                  given(Patient.objects.all(), query).defer("created"),
                  FieldsealQuerySet(Patient, query=query)):
        with pytest.raises(FieldsealNotSupported,
                           match=r"^\[\w+\] `values\(\)` on the right of `&`"):
            ada() & right


def test_two_threads_can_read_one_queryset(rows):
    """The permission to execute is on a copy made for each read."""
    qs = ada()
    reader = qs._reader()
    assert reader.query is not qs.query
    assert reader.query.fieldseal_reading
    assert not qs.query.fieldseal_reading
    list(qs)
    assert not qs.query.fieldseal_reading
    seen = []
    thread = threading.Thread(target=lambda: seen.append(
        qs._reader().query.fieldseal_reading))
    thread.start()
    thread.join()
    assert seen == [True]


# -- a queryset with no layer cannot run it ------------------------------------

PLAIN = {
    "query=": lambda q: QuerySet(Patient, query=q),
    "_base_manager": lambda q: given(Patient._base_manager.all(), q),
    "from_queryset(QuerySet)": lambda q: given(manager(QuerySet).all(), q),
}
RUN = {
    "list": list,
    "count": lambda qs: qs.count(),
    "exists": lambda qs: qs.exists(),
    "first": lambda qs: qs.first(),
    "iterator": lambda qs: list(qs.iterator()),
    "values": lambda qs: list(qs.values("pk")),
    "union": lambda qs: list(qs.union(Patient._base_manager.all())),
    "joined to ours": lambda qs: list(Patient.objects.all().union(qs)),
    "embedded": lambda qs: list(Patient.objects.filter(pk__in=qs)),
    "update": lambda qs: qs.update(age=77),
    "delete": lambda qs: qs.delete(),
}


@pytest.mark.parametrize("run", RUN.values(), ids=RUN)
@pytest.mark.parametrize("to", PLAIN.values(), ids=PLAIN)
def test_a_plain_queryset_cannot_run_a_verified_query(rows, to, run):
    for query in (ada().query, pickle.loads(pickle.dumps(ada().query))):
        # `update()` compiles inside `mark_for_rollback_on_error`.
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            run(to(query))
    lookup = ada()
    list(lookup)
    with pytest.raises(FieldsealNotSupported), transaction.atomic():
        run(to(lookup.query))
    assert rows.left() == ALL
    assert rows.numbers(to(ada().candidates().query)) == {1, 2, 3, 4}


def test_the_sql_and_the_plan_can_still_be_asked_for(rows):
    assert "email_bidx" in str(ada().query)
    assert ada().query.sql_with_params()
    assert ada().explain()
    assert QuerySet(Patient, query=ada().query).explain()


# -- a comparison nobody recorded ----------------------------------------------

UNRECORDED = {
    "query= from a plain queryset": lambda: FieldsealQuerySet(
        Patient, query=Patient._base_manager.filter(email=ADA).query),
    "query = from a plain queryset": lambda: given(
        Patient.objects.all(), Patient._base_manager.filter(email=ADA).query),
    "query = from a plain exclude()": lambda: given(
        Patient.objects.all(), Patient._base_manager.exclude(email=ADA).query),
    "add_q": lambda: _changed(
        Patient.objects.all(), lambda q: q.add_q(Q(email=ADA))),
    "add_q, negated": lambda: _changed(
        Patient.objects.all(), lambda q: q.add_q(~Q(email=ADA))),
    "add_q on a lookup by the same column": lambda: _changed(
        ada(), lambda q: q.add_q(~Q(email="bob@example.com"))),
    "add_q on a lookup by another column": lambda: _changed(
        neo(), lambda q: q.add_q(Q(email=ADA))),
    "combine": lambda: _changed(
        Patient.objects.all(), lambda q: q.combine(ada().query, AND)),
    "where": lambda: _changed(
        Patient.objects.all(), lambda q: setattr(q, "where", ada().query.where)),
}


def _changed(queryset, change):
    change(queryset.query)
    return queryset


@pytest.mark.parametrize("run", [
    list, lambda qs: qs.count(), lambda qs: list(qs.iterator()),
    lambda qs: qs.update(age=77), lambda qs: qs.delete(),
], ids=["list", "count", "iterator", "update", "delete"])
@pytest.mark.parametrize("build", UNRECORDED.values(), ids=UNRECORDED)
def test_an_unrecorded_comparison_is_refused(rows, build, run):
    with pytest.raises(FieldsealNotSupported) as e, transaction.atomic():
        run(build())
    assert ADA not in str(e.value)
    assert rows.left() == ALL


@pytest.mark.parametrize("take", [
    lambda q: given(Patient.objects.all(), q),
    lambda q: FieldsealQuerySet(Patient, query=q),
], ids=["assigned", "query="])
def test_a_plain_querysets_lookup_is_refused_when_it_is_handed_over(
        rows, take):
    with pytest.raises(FieldsealNotSupported, match="no fieldseal layer"):
        take(Patient._base_manager.filter(email=ADA).query)


def test_an_unrecorded_comparison_outside_the_where_is_refused(rows):
    comparison = ada().query.where.children[0]
    qs = _changed(Patient.objects.all(),
                  lambda q: q.add_annotation(comparison, "hit"))
    with pytest.raises(FieldsealNotSupported, match="never recorded"):
        list(qs)


@pytest.mark.parametrize("ours", [
    Patient.objects.all, ada, neo], ids=["plain", "lookup", "another column"])
def test_an_ordering_by_an_unverified_comparison_is_refused(rows, ours):
    """Django takes the right side's ordering, and a plain queryset's was
    never walked: the collisions sorted with the matches."""
    first = Case(When(email=ADA, then=0), default=1)
    with pytest.raises(FieldsealNotSupported):
        list(ours() & Patient._base_manager.order_by(first))


def test_djangos_private_writes_are_refused_too(rows):
    created = Patient._meta.get_field("created")
    for act in (lambda qs: qs._raw_delete("default"),
                lambda qs: qs._update([(created, None, None)])):
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            act(ada())
    assert rows.left() == ALL


def test_a_queryset_pickled_by_an_earlier_version(rows):
    """Its obligations are on the queryset, and its query has none."""
    old = ada()
    for name in ("obligations", "tenant_lookup", "opted_out"):
        delattr(old.query, f"fieldseal_{name}")
    vars(old).pop("_fieldseal_opted_out")
    state = {**vars(old), "_result_cache": None, "_django_version": None}
    restored = FieldsealQuerySet.__new__(FieldsealQuerySet)
    with pytest.warns(RuntimeWarning):
        restored.__setstate__(state)
    assert rows.numbers(restored) == {1, 3}
    assert rows.numbers(restored.filter(pk__gt=rows.pk(1))) == {3}


def test_a_query_pickled_by_an_earlier_version_is_refused(rows):
    query = ada().query
    for name in ("obligations", "tenant_lookup", "opted_out"):
        delattr(query, f"fieldseal_{name}")
    with pytest.raises(FieldsealNotSupported, match="pickled by an earlier"):
        list(given(Patient.objects.all(), query))


@pytest.mark.parametrize("load", [
    lambda: Patient.objects.prefetch_related("visit_set"),
    lambda: list(Patient.objects.prefetch_related("visit_set")),
    lambda: list(ada().prefetch_related("visit_set")),
], ids=["queryset", "rows", "rows of a lookup"])
def test_prefetched_rows_survive_pickling(rows, load):
    """A related manager's queryset holds its instance in a filter not yet
    applied, and unpickles before the instance does."""
    for patient in pickle.loads(pickle.dumps(load())):
        assert [visit.reason for visit in patient.visit_set.all()] == ["x"]
        assert patient.visit_set.filter(reason="x").count() == 1


def test_a_pickle_still_has_what_version_0_4_0_reads(rows):
    """It copies `_fieldseal_indexed` off every queryset it clones."""
    for qs, indexed in ((rows.plain(1), False), (ada(), True),
                        (_bucket(), True)):
        assert qs.__getstate__()["_fieldseal_indexed"] is indexed


def test_a_mixin_after_ours_still_sees_iterator():
    class Counting(QuerySet):
        calls = 0

        def iterator(self, chunk_size=None):
            type(self).calls += 1
            return super().iterator(chunk_size)

    class Both(FieldsealQuerySet, Counting):
        pass

    assert list(Both(Patient).iterator()) == []
    assert list(Both(Patient).filter(email=ADA).iterator()) == []
    assert Both.calls == 2


# -- statements Django builds with a bare `Query` ------------------------------

def test_an_update_through_a_parent_table_is_refused():
    """Django selects the rows of it with the query made a plain `Query`."""
    for email in (ADA, "grace@example.com"):
        LoyaltyAccount.objects.create(email=email)
    index = LoyaltyAccount.objects.filter(points=0).first().email_bidx
    LoyaltyAccount._base_manager.update(email_bidx=index)
    lookup = LoyaltyAccount.objects.filter(email=ADA)
    with pytest.raises(FieldsealNotSupported), transaction.atomic():
        QuerySet(LoyaltyAccount, query=lookup.query).update(points=5)
    assert not LoyaltyAccount.objects.filter(points=5).exists()


def test_a_joined_delete_is_refused_where_mysql_nests_it(rows, monkeypatch):
    features = type(connection.features)
    monkeypatch.setattr(features, "update_can_self_select", False)
    monkeypatch.setattr(features, "delete_can_self_reference_subquery", False)
    lookup = ada().filter(pk__in=Patient.objects.filter(pk__gt=0))
    with pytest.raises(FieldsealNotSupported), transaction.atomic():
        QuerySet(Patient, query=lookup.query)._raw_delete("default")
    assert rows.left() == ALL


def test_a_query_class_of_another_package(rows):
    """Its class is not ours to change, so the lookup is what refuses."""
    class Other(Query):
        pass

    lookup = FieldsealQuerySet(Patient, query=Other(Patient)).filter(email=ADA)
    assert type(lookup.query) is Other
    assert rows.numbers(lookup) == {1, 3}
    assert lookup.count() == 2 and lookup.exists()
    assert rows.numbers(lookup.iterator()) == {1, 3}
    assert lookup.explain()
    # Compiling it for its SQL looks the same as compiling it to run.
    with pytest.raises(FieldsealNotSupported):
        str(lookup.query)
    assert str(lookup.candidates().query)
    for run in (list, lambda qs: qs.count(), lambda qs: qs.update(age=77),
                lambda qs: qs.delete()):
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            run(QuerySet(Patient, query=lookup.query))
    assert rows.left() == ALL


@pytest.mark.parametrize("combinator", [
    "union", "intersection", "difference"])
def test_a_plain_left_side_cannot_combine_a_lookup(rows, combinator):
    """Its class never asks ours: the collisions were served, or subtracted."""
    for left in (Patient._base_manager.all(),
                 ContentType.objects.values_list("id")):
        for right in (ada(), QuerySet(Patient, query=ada().query)):
            both = getattr(left, combinator)(right)
            for read in (list, lambda qs: qs.count()):
                with pytest.raises(FieldsealNotSupported, match="combines"):
                    read(both)
    assert rows.numbers(Patient._base_manager.filter(pk=rows.pk(5)).union(
        ada().candidates())) == {1, 2, 3, 4, 5}


@pytest.mark.parametrize("change", [
    lambda q, r: q.combine(r.plain(5).query, OR),
    lambda q, r: q.where.add(r.plain(5).query.where, OR),
    lambda q, r: setattr(q, "where", type(q.where)([q.where], negated=True)),
], ids=["combine", "where.add", "negated"])
def test_a_lookup_ored_or_negated_on_its_query_is_refused(rows, change):
    """The re-check would drop rows that belong in the answer."""
    with pytest.raises(FieldsealNotSupported, match="OR-ed or negated"):
        list(_changed(ada(), lambda q: change(q, rows)))
    alone = _changed(ada(), lambda q: setattr(
        q, "where", type(q.where)([q.where], connector=OR)))
    assert rows.numbers(alone) == {1, 3}


READS = {
    "list": list, "len": len, "count": lambda qs: qs.count(),
    "exists": lambda qs: qs.exists(), "iterator": lambda qs: list(qs.iterator()),
    "explain": lambda qs: qs.explain(),
}


def _sliced(order, *limits):
    """A lookup's query, sliced by a queryset that refuses nothing."""
    plain = given(Patient._base_manager.all(), ada().query).order_by(order)
    return plain[slice(*limits)].query


@pytest.mark.parametrize("to", TO.values(), ids=TO)
@pytest.mark.parametrize("read", READS.values(), ids=READS)
def test_a_query_sliced_before_the_handover_is_refused(rows, read, to):
    """The last row is a collision: it took the only place, was dropped, and
    the answer was empty beside two matches."""
    for query in (_sliced("-pk", 1), _sliced("pk", 1, 3), _sliced("pk", 2),
                  pickle.loads(pickle.dumps(_sliced("-pk", 1)))):
        with pytest.raises(FieldsealNotSupported, match="sliced before"):
            read(to(query))


def _distinct_on(order, base=None):
    """A lookup's query, which a queryset that refuses nothing gave a
    `DISTINCT ON`. The bucket shares its index value, so it is one group."""
    plain = given(Patient._base_manager.all(), (base or ada()).query)
    return plain.order_by("email_bidx", order).distinct("email_bidx").query


@pytest.mark.parametrize("to", TO.values(), ids=TO)
@pytest.mark.parametrize("read", READS.values(), ids=READS)
def test_a_distinct_on_added_before_the_handover_is_refused(rows, read, to):
    """With `-pk` the row the database kept was a collision, was dropped, and
    the answer was empty beside two matches. The database has to know
    `DISTINCT ON` only where it is served."""
    for query in (_distinct_on("-pk"), _distinct_on("pk"),
                  pickle.loads(pickle.dumps(_distinct_on("-pk")))):
        with pytest.raises(FieldsealNotSupported, match=r"`distinct\(\*fields"):
            read(to(query))


@pytest.mark.skipif(not connection.features.can_distinct_on_fields,
                    reason="DISTINCT ON is PostgreSQL's")
def test_a_distinct_on_that_no_lookup_is_behind_is_served(rows):
    kept = given(Patient.objects.all(), _distinct_on("-pk", ada().candidates()))
    assert rows.numbers(kept) == {4}
    every = Patient._base_manager.order_by("nickname_bidx", "pk").distinct(
        "nickname_bidx").query
    assert len(given(Patient.objects.all(), every)) == len(
        set(Patient._base_manager.values_list("nickname_bidx")))


def test_a_slice_that_no_lookup_is_behind_is_served(rows):
    plain = Patient._base_manager.order_by("pk")[:2].query
    assert rows.numbers(given(Patient.objects.all(), plain)) == {1, 2}
    bucket = given(Patient.objects.all(), ada().candidates().query)
    assert rows.numbers(bucket.order_by("-pk")[:1]) == {4}
    unsliced = given(Patient.objects.all(), ada().order_by("-pk").query)
    assert rows.numbers(list(unsliced)[:1]) == {3}


def test_a_filter_on_a_window_keeps_its_own_refusal(rows):
    """Django compiles its inner query as it does one side of a `union()`.
    `annotate()` refuses the window itself (#632), so it is put on the query."""
    first = ada()
    first.query.add_annotation(Window(Count("pk")), "n")
    first = first.filter(n=1)
    with pytest.raises(FieldsealNotSupported, match="window function"):
        list(first)
    with pytest.raises(FieldsealNotSupported, match="inside a subquery"):
        str(first.query)


# -- a statement another package builds around the query ------------------------

class InCTE(Func):
    """`pk IN (WITH cte AS (<body>) SELECT id FROM cte)`.

    Compiles `body` as django-cte's `generate_cte_sql` does: when the statement
    around it compiles, with a connection and no `using`. A stand-in, so that
    the suite needs no third package; django-cte 5.0.1 was run by hand.
    """

    output_field = BooleanField()

    def __init__(self, body):
        super().__init__(F("pk"))
        self.body = body.query

    def as_sql(self, compiler, connection):
        pk, _ = compiler.compile(self.source_expressions[0])
        sql, params = self.body.get_compiler(
            connection=connection, elide_empty=True).as_sql()
        return f"{pk} IN (WITH cte AS ({sql}) SELECT id FROM cte)", params


def around(body):
    return QuerySet(body.model).filter(InCTE(body))


RUN = {
    "read": lambda qs: list(qs),
    "count": lambda qs: qs.count(),
    "values": lambda qs: list(qs.values_list("pk")),
    "update": lambda qs: qs.update(age=77),
    "delete": lambda qs: qs.delete(),
}


@pytest.mark.parametrize("run", RUN.values(), ids=RUN)
def test_a_lookup_in_another_statement_is_refused(rows, run):
    for body in (ada(), Patient.objects.filter(email__in=[ADA]),
                 rows.plain(1, 2) & ada(),
                 QuerySet(Patient, query=ada().query)):
        with pytest.raises(FieldsealNotSupported, match="another statement"), \
                transaction.atomic():
            run(around(body))
    assert rows.left() == ALL


def test_what_another_statement_may_hold(rows):
    """No lookup, one whose caller opted out, or a lookup around it."""
    assert rows.numbers(around(rows.plain(1, 2))) == {1, 2}
    assert around(rows.plain(1, 2)).update(age=77) == 2
    assert rows.numbers(around(ada().candidates())) == {1, 2, 3, 4}
    outside = given(Patient.objects.all(), around(rows.plain(1, 2)).query)
    assert rows.numbers(outside.filter(email=ADA)) == {1}
    around(rows.plain(1, 2)).delete()
    assert rows.left() == ALL - {1, 2}


# -- another tenant's row ------------------------------------------------------

@pytest.mark.parametrize("run", [
    lambda qs: qs.count(), lambda qs: list(qs.values_list("tenant")),
    lambda qs: qs.update(tenant="changed"), lambda qs: qs.delete(),
], ids=["count", "values", "update", "delete"])
def test_no_other_statement_reaches_another_tenant(run):
    value = tenants._store()
    with tenant_scope("a"):
        lookup = TenantTextInPlace.objects.filter(secret=value)
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            run(around(lookup))
    assert TenantTextInPlace.objects.filter(
        tenant="b").count() == tenants.EACH


@pytest.mark.parametrize("act", [
    lambda qs: qs.delete(), lambda qs: qs.update(tenant="changed"),
], ids=["delete", "update"])
@pytest.mark.parametrize("to", [
    lambda q: given(TenantTextInPlace.objects.all(), q),
    lambda q: given(TenantTextInPlace.objects.all(),
                    pickle.loads(pickle.dumps(q))),
    lambda q: QuerySet(TenantTextInPlace, query=q),
], ids=["assigned", "pickled", "plain"])
def test_no_handed_over_query_reaches_another_tenant(to, act):
    value = tenants._store()
    with tenant_scope("a"):
        lookup = TenantTextInPlace.objects.filter(secret=value)
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            act(to(lookup.query))
    assert TenantTextInPlace.objects.filter(
        tenant="b").count() == tenants.EACH


# -- DISTINCT ON ---------------------------------------------------------------

def test_distinct_on_is_refused_with_a_lookup(rows):
    """It keeps one row per group before the re-check: with 2 and 4 sorted
    first, the group's match was lost and nothing was raised."""
    both = Patient.objects.distinct("created")
    for build in (
            lambda: ada().distinct("created"),
            lambda: both.filter(email=ADA),
            lambda: both.filter(Q(email=ADA)),
            lambda: both.complex_filter(Q(email=ADA))):
        with pytest.raises(FieldsealNotSupported, match=r"distinct\(\*fields"):
            build()
    assert rows.numbers(ada().distinct()) == {1, 3}


@pytest.mark.skipif(connection.vendor != "postgresql",
                    reason="DISTINCT ON is PostgreSQL's")
def test_distinct_on_over_candidates_is_a_bucket(rows):
    created = Patient.objects.first().created
    Patient.objects.update(created=created)
    qs = ada().candidates().order_by("created", "-pk").distinct("created")
    assert rows.numbers(qs) == {4}


# -- a bucket below the operand ------------------------------------------------

def _bucket():
    return ada().candidates()


BELOW = {
    "one level": lambda: Patient.objects.filter(pk__in=_bucket()),
    "two levels": lambda: Patient.objects.filter(
        pk__in=Patient.objects.filter(pk__in=_bucket())),
    "in a union": lambda: Patient.objects.filter(pk=-1).values("pk").union(
        _bucket().values("pk")),
    "through a relation": joined_bucket,
    "in a related model": lambda: Patient.objects.filter(
        visit__in=Visit.objects.filter(patient__in=_bucket())),
}


@pytest.mark.parametrize("operand", BELOW.values(), ids=BELOW)
def test_a_bucket_is_found_below_the_operand(rows, operand):
    """Rows 2 and 4 belong in each answer, and were missing from it."""
    objects = Patient.objects
    for build in (
            lambda: objects.exclude(pk__in=operand()),
            lambda: objects.filter(~Q(pk__in=operand())),
            lambda: objects.candidates().exclude(pk__in=operand()),
            lambda: objects.values("pk").difference(operand().values("pk"))
            if not operand().query.combinator
            else objects.values("pk").difference(operand())):
        with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
            build()


def _picked(path="patient"):
    """The bucket's row for this one, or NULL, as a column."""
    return Subquery(_bucket().filter(pk=OuterRef(path)).values("pk")[:1])


def _visits(rows):
    # No encrypted layer, and no NULL in the column: visits 1 to 4.
    return Visit._base_manager.filter(patient__in=rows.pks[:4])


SELECTED = {
    "annotate().values()": lambda r: _visits(r).annotate(
        p=_picked()).values("p"),
    "values(p=...)": lambda r: _visits(r).values(p=_picked()),
    "values_list()": lambda r: _visits(r).annotate(
        p=_picked()).values_list("p"),
    "in a Case": lambda r: _visits(r).annotate(p=Case(
        When(patient__in=_bucket(), then=F("patient")), default=0)
        ).values("p"),
    "through an aggregate": lambda r: _visits(r).annotate(
        q=_picked()).values("patient").annotate(p=Max("q")).values("p"),
    "one level down": lambda r: Patient._base_manager.filter(
        pk__in=_visits(r).annotate(p=_picked()).values("p")).values("pk"),
    "in a union": lambda r: Patient._base_manager.filter(pk=-1).values(
        "pk").union(_visits(r).annotate(p=_picked()).values("p")),
}
#: The ordering picks the rows. SQLite has no slice under a set operation.
SLICED = {
    "expression": lambda r: Patient._base_manager.order_by(
        Exists(_bucket().filter(pk=OuterRef("pk"))).desc()
        ).values("pk")[:4],
    "alias": lambda r: Patient._base_manager.alias(z=Exists(
        _bucket().filter(pk=OuterRef("pk")))).order_by("-z").values("pk")[:4],
}


@pytest.mark.parametrize("operand", [*SELECTED.values(), *SLICED.values()],
                         ids=[*SELECTED, *SLICED])
def test_a_bucket_is_found_in_what_the_operand_returns(rows, operand):
    """Rows 2 and 4 belong in each answer (review of #569): no WHERE of the
    operand holds the bucket, a column or the ordering of a slice does."""
    objects = Patient.objects
    assert rows.numbers(objects.filter(pk__in=operand(rows))) == {1, 2, 3, 4}
    for build in (lambda: objects.exclude(pk__in=operand(rows)),
                  lambda: objects.filter(~Q(pk__in=operand(rows))),
                  lambda: objects.values("pk").difference(operand(rows))):
        with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
            build()


def _in_bucket(path="patient"):
    return Exists(_bucket().filter(pk=OuterRef(path)))


def _highest(visits, *order):
    """The highest patient of each group, and nothing of what made them."""
    return visits.annotate(p=Max("patient")).order_by(*order).values("p")


def _visited(**kwargs):
    """Patients with a visit, where the join itself asks for the bucket."""
    return Patient._base_manager.annotate(seen=FilteredRelation(
        "visit", condition=Q(_in_bucket("pk")))).filter(**kwargs)


VISITS = Visit._base_manager
#: What decides the groups is not in what the query returns (#570). Visits 1
#: to 4 are one group and 5 and 6 the other; the right answer for `exclude()`
#: is 1, 2, 4 and 5, and it was 1, 2, 3 and 5.
GROUPED = {
    "annotate().values()": lambda: _highest(
        VISITS.annotate(q=_in_bucket()).values("q")),
    "values(q=...)": lambda: _highest(VISITS.values(q=_in_bucket())),
    "values_list()": lambda: _highest(
        VISITS.annotate(q=_in_bucket()).values_list("q")),
    "beside a column": lambda: _highest(
        VISITS.annotate(q=_in_bucket()).values("reason_bidx", "q")),
    "Case": lambda: _highest(VISITS.annotate(q=Case(
        When(patient__in=_bucket(), then=1), default=0)).values("q")),
    "through an alias": lambda: _highest(
        VISITS.alias(z=_in_bucket()).annotate(q=F("z")).values("q")),
    "in a union": lambda: Patient._base_manager.filter(pk=-1).values(
        "pk").union(_highest(VISITS.annotate(q=_in_bucket()).values("q"))),
    "one level down": lambda: Patient._base_manager.filter(pk__in=_highest(
        VISITS.annotate(q=_in_bucket()).values("q"))).values("pk"),
}
#: The bucket is in the ON of a join. 2 and 4 were missing.
JOINED = {
    "the relation is there": lambda: _visited(
        seen__isnull=False).values("pk"),
    # Only by its query: `annotate()` of ours refuses the condition (#585).
    "of our own queryset": lambda: given(
        Patient.objects.all(), _visited(seen__isnull=False).query).values("pk"),
    "merged by |": lambda: (Patient.objects.filter(pk=-1) | given(
        Patient.objects.all(), _visited(seen__isnull=False).query)).values("pk"),
    "counted": lambda: _visited().annotate(
        n=Count("seen")).filter(n__gt=0).values("pk"),
    "one level down": lambda: Patient._base_manager.filter(
        pk__in=_visited(seen__isnull=False)).values("pk"),
}


@pytest.mark.parametrize("operand, served", [
    *((build, {4, 6}) for build in GROUPED.values()),
    *((build, {1, 2, 3, 4}) for build in JOINED.values()),
], ids=[*(f"grouped, {name}" for name in GROUPED),
        *(f"joined, {name}" for name in JOINED)])
def test_a_bucket_is_found_in_the_groups_and_the_joins(rows, operand, served):
    objects = Patient.objects
    assert rows.numbers(objects.filter(pk__in=operand())) == served
    for build in (lambda: objects.exclude(pk__in=operand()),
                  lambda: objects.filter(~Q(pk__in=operand())),
                  lambda: objects.values("pk").difference(operand())):
        with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
            build()


@pytest.mark.parametrize("operand", [
    # Not resolved before it compiles, so the condition is still a `Q`.
    lambda: Patient._base_manager.order_by(Case(
        When(pk__in=_bucket(), then=0), default=1), "pk").values("pk")[:2],
    # Only the ordering names the relation, so there is no join yet.
    lambda: _visited().order_by("-seen__pk").values("pk")[:2],
    # Django 5.2 adds the ordering to the groups.
    lambda: _highest(VISITS.values("reason_bidx"), Case(
        When(patient__in=_bucket(), then=1), default=0)),
    lambda: Case(When(pk__in=_bucket(), then=F("pk")), default=0),
    lambda: Subquery(GROUPED["annotate().values()"]()),
], ids=["slice by a Case", "slice by a joined relation", "groups by an ordering",
        "the operand is a Case", "the operand is a Subquery"])
def test_a_bucket_is_found_before_django_resolves_it(rows, operand):
    lookup = "pk" if isinstance(operand(), Case) else "pk__in"
    for build in (lambda: Patient.objects.exclude(**{lookup: operand()}),
                  lambda: Patient.objects.filter(~Q(**{lookup: operand()}))):
        with pytest.raises(FieldsealNotSupported):
            build()


@pytest.mark.skipif(connection.vendor != "postgresql",
                    reason="DISTINCT ON is PostgreSQL's")
def test_a_bucket_is_found_in_what_distinct_on_keeps(rows):
    operand = VISITS.order_by("reason_bidx", _in_bucket().asc()).distinct(
        "reason_bidx").values("patient")
    with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
        Patient.objects.exclude(pk__in=operand)


@pytest.mark.parametrize("inner", [
    lambda: VISITS.filter(patient=OuterRef("pk")).annotate(
        p=_picked()).values("p")[:1],
    lambda: GROUPED["annotate().values()"]().order_by("p")[:1],
    lambda: Patient._base_manager.order_by(
        _in_bucket("pk").desc(), "-pk").values("pk")[:1],
    lambda: _visited(seen__isnull=False).order_by("-pk").values("pk")[:1],
], ids=["returned", "grouped", "sliced", "joined"])
def test_a_subquery_that_reads_a_bucket_is_refused_as_an_annotation(
        rows, inner):
    """As `Subquery(bucket)` itself is: `exclude(top=F("pk"))` comes next."""
    for build in (lambda: Patient.objects.annotate(top=Subquery(inner())),
                  lambda: Patient.objects.alias(top=Subquery(inner())),
                  lambda: Patient.objects.filter(pk=Subquery(inner()))):
        with pytest.raises(FieldsealNotSupported, match="embeds a queryset"):
            build()


def test_a_bucket_that_groups_nothing_is_not_read(rows):
    """One group per row whatever the annotation says, and it is not
    returned."""
    noted = Patient._base_manager.annotate(
        q=_in_bucket("pk"), n=Count("visit")).filter(pk=rows.pk(1), n=1)
    assert rows.numbers(Patient.objects.exclude(
        pk__in=noted.values("pk"))) == {2, 3, 4, 5, 6}
    assert rows.numbers(noted ^ Patient.objects.all()) == {2, 3, 4, 5, 6}


def test_a_bucket_over_a_joined_row_does_group(rows):
    """5 has a visit on each side of 4's last one, so it is one group for the
    right answer and two for the bucket: `n=2` did not find it."""
    for number in (4, 5):
        VISITS.create(patient_id=rows.pk(number), reason="x")
    noted = Patient._base_manager.annotate(q=Exists(_bucket().filter(
        visit__pk__gte=OuterRef("visit__pk"))), n=Count("visit")).filter(n=2)
    with pytest.raises(FieldsealNotSupported, match=r"`\^` is not avail"):
        noted ^ Patient.objects.all()


def test_an_expression_with_a_place_of_its_own_is_still_served(rows):
    one = Subquery(_bucket().order_by("pk").values("pk")[:1])
    assert rows.numbers(Patient.objects.filter(Q(pk=one))) == {1}


def test_a_column_that_is_not_returned_is_not_read(rows):
    noted = _visits(rows).filter(patient=rows.pk(1)).annotate(p=_picked())
    assert rows.numbers(Patient.objects.exclude(
        pk__in=noted.values("patient"))) == {2, 3, 4, 5, 6}
    noted = Patient._base_manager.annotate(p=_picked("pk"))
    assert rows.numbers(rows.plain(1, 2) & noted) == {1, 2}
    assert rows.numbers(rows.plain(1, 2) ^ noted.filter(
        pk=rows.pk(1))) == {2}


@pytest.mark.parametrize("operand", [
    BELOW["one level"], BELOW["two levels"], joined_bucket,
], ids=["one level", "two levels", "through a relation"])
def test_an_expression_over_a_bucket_below_is_refused(rows, operand):
    """As `Exists` over the bucket itself is, in both positions: the name an
    annotation gives it says nothing about the position it is used in."""
    exists = Exists(operand().filter(pk=OuterRef("pk")))
    for build in (lambda: Patient.objects.exclude(exists),
                  lambda: Patient.objects.filter(exists),
                  lambda: Patient.objects.annotate(has=exists),
                  lambda: Patient.objects.alias(has=exists)):
        with pytest.raises(FieldsealNotSupported, match="embeds a queryset"):
            build()


@pytest.mark.parametrize("wrap", [list, tuple, set], ids=lambda t: t.__name__)
def test_a_bucket_inside_a_list_operand_is_refused(rows, wrap):
    """As the bare `Subquery` is. It took row 4 out of the answer."""
    one = Subquery(_bucket().order_by("-pk").values("pk")[:1])
    for build in (lambda: Patient.objects.exclude(pk=one),
                  lambda: Patient.objects.exclude(pk__in=wrap([one])),
                  lambda: Patient.objects.filter(~Q(pk__in=wrap([one]))),
                  lambda: Patient.objects.filter(pk__in=wrap([one]))):
        with pytest.raises(FieldsealNotSupported):
            build()
    assert rows.numbers(Patient.objects.exclude(
        pk__in=wrap([rows.pk(1), rows.pk(4)]))) == {2, 3, 5, 6}


def test_a_verified_operand_keeps_its_own_refusal(rows):
    """It is not a bucket, and the message must not call it one."""
    with pytest.raises(FieldsealNotSupported) as e:
        Patient.objects.exclude(pk__in=ada())
    assert "subtracts a queryset" not in str(e.value)


def test_what_stays_served_below_an_operand(rows):
    for name in ("one level", "two levels", "in a union", "through a relation"):
        assert rows.numbers(Patient.objects.filter(
            pk__in=BELOW[name]())) == {1, 2, 3, 4}
    null = Patient.objects.filter(nickname=None)
    nested = Patient.objects.filter(pk__in=null)
    assert rows.numbers(Patient.objects.exclude(pk__in=nested)) == ALL - {6}
    assert rows.numbers(Patient.objects.annotate(has=Exists(
        nested.filter(pk=OuterRef("pk")))).filter(has=False)) == ALL - {6}
    assert rows.numbers(Patient.objects.order_by(F("pk").desc())) == ALL
