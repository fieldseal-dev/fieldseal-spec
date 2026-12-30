"""No `update()` or `delete()` runs over rows a blind index selected and nothing
re-checked (0.5.0, `docs/12` §3.2).

`.candidates()` hands spec §7.5 to the caller. A read leaves the caller rows to
check; a write has changed the ones that do not match, another tenant's among
them, before there is anything to check. Up to 0.4.1 every route below ran
(GHSA-8j3g-9cp4-m55p, route A). The rows are `test_combined_querysets.Rows`: 1
and 3 hold ada's address, 2 and 4 share its index value.
"""

from __future__ import annotations

import contextlib
import functools
import pickle
import types

import pytest
from asgiref.sync import async_to_sync
from django.db import connection, transaction
from django.db.models import (
    CASCADE,
    BooleanField,
    Case,
    Count,
    Exists,
    FilteredRelation,
    Func,
    OuterRef,
    Prefetch,
    Q,
    QuerySet,
    Subquery,
    When,
)
from django.db.models.functions import Coalesce
from django.db.models.query import ModelIterable
from django.db.models.signals import (
    post_delete,
    post_init,
    pre_delete,
    pre_init,
    pre_save,
)
from django.db.models.sql import DeleteQuery, InsertQuery, Query, UpdateQuery
from django.db.models.sql.compiler import SQLCompiler, SQLUpdateCompiler
from django.dispatch import Signal
from django.utils import timezone

from fieldseal_django import FieldsealNotSupported, tenant_scope
from fieldseal_django.query import compiles_for_a_write

from . import test_tenant_lookup as tenants
from .models import (
    Account,
    LoyaltyAccount,
    Patient,
    Referral,
    TenantTextInPlace,
    Visit,
)
from .test_combined_querysets import (
    ADA,
    ALL,
    BOB,
    GRACE,
    Rows,
    ada,
    given,
    joined_bucket,
    neo,
)

pytestmark = pytest.mark.django_db

Doc = TenantTextInPlace


@pytest.fixture
def rows():
    made = Rows()
    for pk in made.pks:
        Referral.objects.create(patient_id=pk)
    return made


def bucket():
    return ada().candidates()


def stored():
    """Every column of the tables involved, as the database holds it."""
    out = []
    with connection.cursor() as cursor:
        for model in (Patient, Visit, Referral, Account, LoyaltyAccount):
            table = connection.ops.quote_name(model._meta.db_table)
            cursor.execute(f"SELECT * FROM {table} ORDER BY 1")
            out.append([tuple(bytes(v) if isinstance(v, memoryview) else v
                              for v in row) for row in cursor.fetchall()])
    return out


def refused(act, *said):
    before = stored()
    with pytest.raises(FieldsealNotSupported) as caught, transaction.atomic():
        act()
    assert stored() == before
    message = str(caught.value)
    for words in ("primary keys", *said):
        assert words in message
    return message


# -- a queryset of ours ----------------------------------------------------------

ACTS = {
    "delete": lambda qs: qs.delete(),
    "update": lambda qs: qs.update(age=77),
    "update of the filtered column": lambda qs: qs.update(email=BOB),
    "adelete": lambda qs: async_to_sync(qs.adelete)(),
    "aupdate": lambda qs: async_to_sync(qs.aupdate)(age=77),
    "_raw_delete": lambda qs: qs._raw_delete("default"),
    "_update": lambda qs: qs._update(
        [(Patient._meta.get_field("created"), None, timezone.now())]),
    "bulk_update": lambda qs: qs.bulk_update(
        [Patient(pk=pk, age=77) for pk in
         Patient.objects.values_list("pk", flat=True)], ["age"]),
    "update_or_create": lambda qs: qs.update_or_create(
        pk=Patient.objects.order_by("pk")[1].pk, defaults={"age": 77}),
    "aupdate_or_create": lambda qs: async_to_sync(qs.aupdate_or_create)(
        pk=Patient.objects.order_by("pk")[1].pk, defaults={"age": 77}),
}

OURS = {
    "filter().candidates()": lambda r: bucket(),
    "candidates().filter()": lambda r: Patient.objects.candidates().filter(
        email=ADA),
    "in": lambda r: Patient.objects.filter(email__in=[ADA, BOB]).candidates(),
    "with a plain term": lambda r: bucket().filter(pk__in=r.pks),
    "Q under OR": lambda r: Patient.objects.candidates().filter(
        Q(email=ADA) | Q(pk=r.pk(5))),
    "complex_filter": lambda r: Patient.objects.candidates().complex_filter(
        Q(email=ADA)),
    "a join back to itself": lambda r: joined_bucket(),
    "a joined term": lambda r: bucket().filter(visit__pk__gt=0),
    "plain | bucket": lambda r: r.plain(6) | bucket(),
    "plain & bucket": lambda r: Patient.objects.all() & bucket(),
    "bucket & plain Django": lambda r: bucket() & r.base(1, 2, 3, 4, 5),
    "select_for_update": lambda r: bucket().select_for_update(),
    "only pk": lambda r: bucket().only("pk"),
    "ordered": lambda r: bucket().order_by("pk"),
    "pickled": lambda r: pickle.loads(pickle.dumps(bucket())),
    "its query, assigned": lambda r: given(Patient.objects.all(), bucket().query),
    "its query, pickled": lambda r: given(
        Patient.objects.all(), pickle.loads(pickle.dumps(bucket().query))),
    "pk__in": lambda r: Patient.objects.filter(pk__in=bucket()),
    "pk__in, on .candidates()": lambda r: Patient.objects.candidates().filter(
        pk__in=bucket()),
    "pk__in of values()": lambda r: Patient.objects.filter(
        pk__in=bucket().values("pk")),
    "pk__in, two deep": lambda r: Patient.objects.filter(
        pk__in=Patient.objects.filter(pk__in=bucket())),
    "pk__in of a union": lambda r: Patient.objects.filter(
        pk__in=r.plain(6).values("pk").union(bucket().values("pk"))),
    "pk__in, in a Q": lambda r: Patient.objects.filter(
        Q(pk__in=bucket()) | Q(pk=r.pk(5))),
    "through a relation": lambda r: Patient.objects.filter(
        visit__in=Visit.objects.filter(patient__in=bucket())),
    # These two annotated by Django's own: ours refuses the condition (#585).
    "through a condition": lambda r: given(
        Patient.objects.all(), Patient._base_manager.annotate(found=Case(
            When(pk__in=bucket(), then=1), default=0)).filter(found=1).query),
    "through a FilteredRelation": lambda r: given(
        Patient.objects.all(), Patient._base_manager.annotate(
            seen=FilteredRelation("visit", condition=Q(Exists(
                bucket().filter(pk=OuterRef("pk")))))).filter(
                    seen__isnull=False).query),
}


@pytest.mark.parametrize("build", OURS.values(), ids=OURS)
@pytest.mark.parametrize("act", ACTS.values(), ids=ACTS)
def test_no_write_over_candidates(rows, act, build):
    refused(lambda: act(build(rows)))


# -- a queryset that is not ours -------------------------------------------------
#
# `Referral` has no encrypted column, so its manager is Django's. A delete of it
# is one statement, or, with a receiver connected, a read and then a delete by
# primary key.

@pytest.fixture(params=["in one statement", "after reading the rows"])
def receivers(request):
    if request.param == "in one statement":
        yield
        return

    def receiver(**kwargs):
        pass

    for signal in (pre_delete, post_delete):
        signal.connect(receiver, sender=Referral)
    yield
    for signal in (pre_delete, post_delete):
        signal.disconnect(receiver, sender=Referral)


PLAIN = {
    "patient__in": lambda r: Referral.objects.filter(patient__in=bucket()),
    "with a plain term": lambda r: Referral.objects.filter(
        pk__gt=0).filter(patient__in=bucket()),
    "with a join": lambda r: Referral.objects.filter(
        patient__in=bucket(), patient__created__isnull=False),
    "in a Q": lambda r: Referral.objects.filter(Q(pk=0) | Q(patient__in=bucket())),
    "values()": lambda r: Referral.objects.filter(patient__in=bucket().values("pk")),
    "two deep, ours between": lambda r: Referral.objects.filter(
        patient__in=Patient.objects.filter(pk__in=bucket())),
    "two deep, plain between": lambda r: Referral.objects.filter(
        pk__in=Referral.objects.filter(patient__in=bucket())),
    "a union, ours first": lambda r: Referral.objects.filter(
        patient__in=r.plain(6).values("pk").union(bucket().values("pk"))),
    "Subquery": lambda r: Referral.objects.filter(
        patient=Subquery(bucket().order_by("-pk").values("pk")[:1])),
    "Exists": lambda r: Referral.objects.filter(
        Exists(bucket().filter(pk=OuterRef("patient")))),
    "an annotation": lambda r: Referral.objects.annotate(
        found=Exists(bucket().filter(pk=OuterRef("patient")))).filter(found=True),
    "a FilteredRelation": lambda r: Referral.objects.annotate(
        seen=FilteredRelation("patient", condition=Q(Exists(
            bucket().filter(pk=OuterRef("patient")))))).filter(seen__isnull=False),
    "a condition": lambda r: Referral.objects.annotate(
        found=Case(When(patient__in=bucket(), then=1), default=0)).filter(found=1),
    "candidates on one side of |": lambda r: Referral.objects.filter(
        patient__in=r.plain(6) | bucket()),
    "ordered": lambda r: Referral.objects.filter(patient__in=bucket()).order_by("pk"),
    "pickled": lambda r: pickle.loads(pickle.dumps(
        Referral.objects.filter(patient__in=bucket()))),
}

PLAIN_ACTS = {
    "delete": lambda qs, r: qs.delete(),
    "update": lambda qs, r: qs.update(patient=r.pk(5)),
    "_raw_delete": lambda qs, r: qs._raw_delete("default"),
}


@pytest.mark.parametrize("build", PLAIN.values(), ids=PLAIN)
@pytest.mark.parametrize("act", PLAIN_ACTS.values(), ids=PLAIN_ACTS)
def test_no_write_on_a_model_with_no_encrypted_column(rows, receivers, act, build):
    refused(lambda: act(build(rows), rows))


def test_the_transaction_stays_usable(rows):
    """Refused before Django opens one of its own or marks the caller's."""
    writes = [
        lambda: bucket().delete(),
        lambda: bucket().update(age=77),
        lambda: bucket().bulk_update([Patient(pk=rows.pk(1), age=77)], ["age"]),
        lambda: ada().bulk_update([Patient(pk=rows.pk(1), age=77)], ["age"]),
        lambda: Visit.objects.update(patient=one()),
        lambda: Referral.objects.filter(patient__in=bucket()).delete(),
        lambda: Referral.objects.filter(patient__in=bucket()).update(
            patient=rows.pk(5)),
    ]
    with transaction.atomic():
        for write in writes:
            with pytest.raises(FieldsealNotSupported):
                write()
            assert Referral.objects.count() == 6


HANDED = {
    "QuerySet(Model, query=)": lambda q: QuerySet(Patient, query=q),
    "assigned": lambda q: given(Patient._base_manager.all(), q),
    "pickled": lambda q: QuerySet(Patient, query=pickle.loads(pickle.dumps(q))),
    "filtered again": lambda q: QuerySet(Patient, query=q).filter(pk__gt=0),
}


@pytest.mark.parametrize("hand", HANDED.values(), ids=HANDED)
@pytest.mark.parametrize("build", [
    lambda r: bucket(), lambda r: bucket().filter(visit__pk__gt=0),
    lambda r: joined_bucket(), lambda r: r.plain(6) | bucket(),
    lambda r: Patient.objects.filter(pk__in=bucket()),
], ids=["bucket", "joined", "back to itself", "one side of |", "embedded"])
@pytest.mark.parametrize("act", [ACTS[name] for name in (
    "delete", "update", "_raw_delete", "_update")],
    ids=["delete", "update", "_raw_delete", "_update"])
def test_no_write_by_a_plain_queryset_given_the_query(rows, act, build, hand):
    refused(lambda: act(hand(build(rows).query)))


class Statement:
    """What django-cte keeps beside a query for each `CTE()`. A stand-in, so
    that the suite needs no third package; 5.0.1 was run by hand."""

    def __init__(self, queryset):
        self.query = queryset.query


@pytest.mark.parametrize("act", [ACTS[name] for name in (
    "delete", "update", "bulk_update", "update_or_create")],
    ids=["delete", "update", "bulk_update", "update_or_create"])
def test_no_write_over_a_cte(rows, act):
    def joined(body):
        qs = Patient.objects.all()
        qs.query._with_ctes = (Statement(body),)
        return qs

    for build in (lambda: joined(bucket()),
                  lambda: joined(Patient.objects.filter(pk__in=bucket())),
                  lambda: joined(joined(bucket())),
                  lambda: Patient.objects.filter(pk__in=joined(bucket()))):
        refused(lambda b=build: act(b()))
    assert joined(rows.plain(1)).update(age=77) == 6


def in_the_bucket():
    return Exists(bucket().filter(pk=OuterRef("patient")))


# Row 4 holds another address and sorts first in each of these: it shares the
# index value, and no row that does has a higher key.
ORDERINGS = {
    "Subquery": lambda: Subquery(bucket().filter(
        pk=OuterRef("patient")).values("pk")[:1]).desc(nulls_last=True),
    "Exists": lambda: in_the_bucket().desc(),
    "a condition": lambda: Case(
        When(patient__in=bucket(), then=1), default=0).desc(),
    "a condition over Exists": lambda: Case(
        When(in_the_bucket(), then=1), default=0).desc(),
    "a function": lambda: Coalesce(Subquery(bucket().filter(
        pk=OuterRef("patient")).values("pk")[:1]), 0).desc(),
}

ORDERED_WRITES = {
    "delete": lambda qs, pk: qs.delete(),
    "update": lambda qs, pk: qs.update(patient=pk),
    "bulk_update": lambda qs, pk: qs.bulk_update(
        [qs.model(pk=row, patient_id=pk) for row in
         qs.model.objects.values_list("pk", flat=True)], ["patient"]),
}


@pytest.mark.parametrize("write", ORDERED_WRITES.values(), ids=ORDERED_WRITES)
@pytest.mark.parametrize("ordering", ORDERINGS.values(), ids=ORDERINGS)
def test_a_write_ordered_by_the_bucket(rows, receivers, ordering, write):
    """Reviews of #611. A queryset of ours walks the ordering of what it holds.
    A model with no encrypted column has Django's own, and Django resolves an
    ordering only when it compiles, so nothing marked the outer query, and the
    write ran: row 4 changed. It is refused while its statement is built, or
    while the rows of a delete are read. An ordering given a name first is
    resolved at once."""
    def first(model):
        return model.objects.filter(pk__in=model.objects.order_by(
            ordering(), "-patient").values("pk")[:1])

    def named(model):
        return model.objects.filter(pk__in=model.objects.annotate(
            key=in_the_bucket()).order_by("-key", "-patient").values("pk")[:1])

    assert rows.numbers(r.patient_id for r in first(Referral)) == {4}
    refused(lambda: write(first(Visit), rows.pk(6)))
    refused(lambda: write(named(Referral), rows.pk(6)))
    refused(lambda: write(first(Referral), rows.pk(6)))


def sliced(model=Referral):
    return model.objects.order_by(
        in_the_bucket().desc(), "-patient").values("pk")[:1]


SELECTED = {
    "Subquery": lambda: Referral.objects.filter(pk=Subquery(sliced())),
    "two deep": lambda: Referral.objects.filter(
        pk__in=Referral.objects.filter(pk__in=sliced())),
    "a union": lambda: Referral.objects.filter(
        pk__in=Referral.objects.filter(pk=-1).values("pk").union(
            Referral.objects.filter(pk__in=sliced()).values("pk"))),
    "Exists": lambda: Referral.objects.filter(Exists(Referral.objects.filter(
        pk=OuterRef("pk"), pk__in=sliced()))),
    "groups": lambda: Referral.objects.filter(
        patient__in=Referral.objects.values("patient").annotate(
            n=Count("pk")).order_by(Case(When(
                patient__in=bucket(), then=1), default=0).desc(), "-patient"
            ).values("patient")[:1]),
}


@pytest.mark.parametrize("build", SELECTED.values(), ids=SELECTED)
@pytest.mark.parametrize("act", PLAIN_ACTS.values(), ids=PLAIN_ACTS)
def test_no_write_over_a_slice_the_bucket_orders(rows, receivers, act, build):
    assert rows.numbers(r.patient_id for r in build()) == {4}
    refused(lambda: act(build(), rows))


def test_a_read_and_a_write_no_bucket_decides_still_run(rows, receivers):
    """Django drops an ordering that keeps every row, and a statement that is
    only read, or printed, is no write."""
    key = in_the_bucket().desc()
    chosen = Referral.objects.filter(pk__in=sliced())
    assert len(chosen) == chosen.count() == 1 and chosen.exists()
    assert "ORDER BY" in str(chosen.query) and chosen.explain()
    all_of_them = Referral.objects.filter(
        pk__in=Referral.objects.order_by(key).values("pk"))
    assert all_of_them.update(patient=rows.pk(5)) == 6
    assert Referral.objects.order_by(key).update(patient=rows.pk(6)) == 6
    assert Referral.objects.order_by(key).delete()[0] == 6


def test_a_receiver_may_read_while_checked_rows_are_deleted(rows):
    """The read belongs to the receiver, and not to the delete around it."""
    read = []

    def receiver(**kwargs):
        read.append(rows.numbers(r.patient_id for r in Referral.objects.filter(
            pk__in=sliced())))

    pre_delete.connect(receiver, sender=Referral)
    try:
        assert Referral.objects.filter(patient=rows.pk(6)).delete()[0] == 1
    finally:
        pre_delete.disconnect(receiver, sender=Referral)
    assert read == [{4}]


def test_a_receiver_may_ask_while_the_rows_are_fetched(rows, receivers):
    """`exists()` and `count()` fetch nothing of their own, so the nearest
    fetch on the stack is the delete's."""
    asked = []

    def receiver(sender, instance, **kwargs):
        of = Referral.objects.filter(pk=instance.pk, patient__in=bucket())
        asked.append((of.exists(), of.count()))

    post_init.connect(receiver, sender=Referral)
    try:
        assert Referral.objects.filter(patient=rows.pk(6)).delete()[0] == 1
    finally:
        post_init.disconnect(receiver, sender=Referral)
    assert set(asked) <= {(False, 0)}


#: A read of candidates, each asking Django for its rows in another way.
READS = {
    "list": lambda qs: list(qs),
    "len": lambda qs: len(qs),
    "exists": lambda qs: qs.exists(),
    "count": lambda qs: qs.count(),
    "get": lambda qs: qs.get(pk=qs.order_by("pk").values("pk")[:1]),
    "first": lambda qs: qs.first(),
    "iterator": lambda qs: list(qs.iterator()),
    "in_bulk": lambda qs: qs.in_bulk(),
    "aggregate": lambda qs: qs.aggregate(n=Count("pk")),
    "values_list": lambda qs: list(qs.values_list("pk", flat=True)),
    "explain": lambda qs: qs.explain(),
    "str": lambda qs: str(qs.query),
    "a queryset around it": lambda qs: list(Visit.objects.filter(patient__in=qs)),
    "count of one around it": lambda qs: Visit.objects.filter(
        patient__in=qs).count(),
    "str of one around it": lambda qs: str(
        Visit.objects.filter(patient__in=qs).query),
}


def _while_sending(ask):
    """`ask` runs once, from below the cursor of the next write."""
    def wrapper(execute, sql, *args):
        if sql.startswith(("INSERT", "UPDATE", "DELETE")) and not asked:
            asked.append(True)
            asked.append(ask())
        return execute(sql, *args)

    asked = []
    return connection.execute_wrapper(wrapper), asked


CLEAN = {
    "create": lambda r: Referral.objects.create(patient_id=r.pk(6)),
    "update": lambda r: Referral.objects.filter(
        patient=r.pk(6)).update(patient=r.pk(5)),
    "delete": lambda r: Referral.objects.filter(patient=r.pk(6)).delete(),
    "update_or_create": lambda r: Referral.objects.update_or_create(
        pk=Referral.objects.get(patient=r.pk(6)).pk,
        defaults={"patient_id": r.pk(5)}),
}


@pytest.mark.parametrize("read", READS.values(), ids=READS)
@pytest.mark.parametrize("write", CLEAN.values(), ids=CLEAN)
def test_a_read_made_while_a_write_is_sent_is_a_read(rows, read, write):
    """An audit that reads from an `execute_wrapper`. Django asks for the
    compiler of the read before the read has a statement, and the nearest one
    is the write's."""
    before = stored()
    sending, asked = _while_sending(lambda: read(bucket()))
    with sending:
        write(rows)
    assert len(asked) == 2 and stored() != before


@pytest.mark.parametrize("read", READS.values(), ids=READS)
@pytest.mark.parametrize("many", [False, True], ids=["create", "bulk_create"])
def test_a_read_made_while_an_insert_is_built_is_a_read(
        rows, monkeypatch, read, many):
    """`Field.pre_save()` runs inside the `INSERT`'s own `as_sql()`."""
    field = Referral._meta.get_field("patient")
    asked = []

    def pre_save(instance, add):
        asked.append(read(bucket()))
        return type(field).pre_save(field, instance, add)

    # Into the instance's own dict: undoing a `setattr()` there leaves the
    # method behind in some pytest versions, and it hides the class's.
    monkeypatch.setitem(vars(field), "pre_save", pre_save)
    if many:
        Referral.objects.bulk_create([Referral(patient_id=rows.pk(6))])
    else:
        Referral.objects.create(patient_id=rows.pk(6))
    assert asked and Referral.objects.count() == 7


def test_a_write_made_while_another_is_sent_is_refused(rows, receivers):
    """The inner statement is asked about, and not the clean one around it."""
    for act in (lambda qs: qs.delete(),
                lambda qs: qs.update(patient=rows.pk(5))):
        def ask(act=act):
            refused(lambda: act(Referral.objects.filter(pk__in=sliced())))
            refused(lambda: act(Referral.objects.filter(patient__in=bucket())))

        sending, asked = _while_sending(ask)
        with sending:
            Referral.objects.create(patient_id=rows.pk(6))
        assert len(asked) == 2


class Compiles(SQLCompiler):
    """Stands for one of Django's while it runs a statement: what it answers
    is what a bucket compiled into that statement would be told."""

    def __init__(self, query):
        self.query = query

    def execute_sql(self, *args, **kwargs):
        return compiles_for_a_write()

    execute_returning_sql = types.FunctionType(
        execute_sql.__code__.replace(co_name="execute_returning_sql"), globals())


class Updates(SQLUpdateCompiler):
    def __init__(self, select):
        self.select = select

    def pre_sql_setup(self, *args, **kwargs):
        return self.select.execute_sql()


@pytest.mark.parametrize("runs", ["execute_sql", "execute_returning_sql"])
def test_the_statement_says_whether_it_writes(runs):
    """Every kind Django runs, whichever method it runs it with."""
    for kind in (UpdateQuery, DeleteQuery, InsertQuery):
        assert getattr(Compiles(kind(Referral)), runs)() == (
            "An UPDATE, DELETE or INSERT")
    assert getattr(Compiles(Query(Referral)), runs)() is None


def test_a_select_run_to_build_an_update_is_part_of_it():
    assert Updates(Compiles(Query(Referral))).pre_sql_setup() == (
        "An UPDATE, DELETE or INSERT")


def _simple(method):
    def wrapper(self, *args, **kwargs):
        return method(self, *args, **kwargs)
    return wrapper


def _same_name(method):
    wrapper = functools.wraps(method)(_simple(method))
    wrapper.__code__ = wrapper.__code__.replace(co_name=method.__name__)
    return wrapper


def _with_a_helper(method):
    """What a tracer does: the frame that calls Django's method holds neither
    the queryset nor its arguments."""
    def span(call):
        with contextlib.nullcontext():
            return call()

    def wrapper(*args, **kwargs):
        return span(lambda: method(*args, **kwargs))
    return wrapper


WRAPPERS = {"simple": _simple, "the same name": _same_name,
            "with a helper": _with_a_helper}


@pytest.fixture(params=WRAPPERS.values(), ids=WRAPPERS)
def wrap(request, monkeypatch):
    def replace(owner, *names):
        for name in names:
            if hasattr(owner, name):
                monkeypatch.setattr(owner, name,
                                    request.param(getattr(owner, name)))
    return replace


@pytest.mark.parametrize("names", [
    ("delete",), ("_fetch_all",), ("execute_sql", "execute_returning_sql"),
    ("delete", "_fetch_all", "execute_sql", "execute_returning_sql")],
    ids=["delete", "_fetch_all", "execute_sql", "all"])
def test_a_wrapped_method_is_stepped_over(rows, receivers, wrap, names):
    """A package can replace a method of Django's by one that calls it. The
    write is refused through it as without it, and a clean one runs."""
    wrap(QuerySet, *(name for name in names if hasattr(QuerySet, name)))
    wrap(SQLCompiler, *(name for name in names if hasattr(SQLCompiler, name)))
    chosen = Referral.objects.filter(pk__in=sliced())
    refused(lambda: chosen.update(patient=rows.pk(6)))
    refused(lambda: Referral.objects.filter(pk__in=sliced()).delete())
    assert Referral.objects.filter(patient=rows.pk(6)).delete()[0] == 1


class ACopy(ModelIterable):
    def __iter__(self):
        plain = self.queryset._chain()
        plain._iterable_class = ModelIterable
        yield from plain


class ACopysIterable(ModelIterable):
    def __iter__(self):
        yield from ModelIterable(self.queryset._chain())


@pytest.mark.parametrize("iterable", [ACopy, ACopysIterable])
def test_rows_fetched_through_a_copy_are_still_the_deletes(
        rows, receivers, iterable):
    chosen = Referral.objects.filter(pk__in=sliced())
    chosen._iterable_class = iterable
    assert rows.numbers(r.patient_id for r in chosen._chain()) == {4}
    refused(chosen.delete)


def _passed_on(rows):
    yield from rows


def _a_copy(qs):
    plain = qs._chain()
    plain._iterable_class = ModelIterable
    return plain


def _model_rows(qs, rows):
    names = [field.attname for field in qs.model._meta.concrete_fields]
    for row in rows:
        yield qs.model.from_db(qs.db, names, row)


def _by_its_sql(qs):
    with connection.cursor() as cursor:
        cursor.execute(*qs.query.sql_with_params())
        yield from _model_rows(qs, cursor.fetchall())


class HasQueryset:
    """An iterable class need not be one of Django's."""

    def __init__(self, queryset, **kwargs):
        self.given = queryset

    def __iter__(self):
        return _passed_on(_a_copy(self.given))


#: How the iterable class of an application can get at the rows (review of
#: #631 found the first; each was tried on every write).
ITERATES = {
    "a helper": lambda it: _passed_on(ModelIterable.__iter__(it)),
    "helpers": lambda it: _passed_on(_passed_on(ModelIterable.__iter__(it))),
    "map": lambda it: map(lambda row: row, ModelIterable.__iter__(it)),
    "a copy": lambda it: iter(_a_copy(it.queryset)),
    "a copy, by a helper": lambda it: _passed_on(_a_copy(it.queryset)),
    "a copy's iterator()": lambda it: _a_copy(it.queryset).iterator(),
    "another queryset": lambda it: _passed_on(
        it.queryset.model._base_manager.filter(
            pk__in=_a_copy(it.queryset).values("pk"))),
    "a list of keys": lambda it: iter(it.queryset.model._base_manager.filter(
        pk__in=list(_a_copy(it.queryset).values_list("pk", flat=True)))),
    "its SQL": lambda it: _by_its_sql(it.queryset),
    "its compiler": lambda it: _model_rows(
        it.queryset, it.queryset.query.clone().get_compiler(
            it.queryset.db).results_iter()),
    "another model": lambda it: (
        referral for patient in Patient._base_manager.filter(
            pk__in=_a_copy(it.queryset).values("patient"))
        for referral in patient.referral_set.all()),
}
ITERABLES = {name: type("Iterates", (ModelIterable,), {"__iter__": iterate})
             for name, iterate in ITERATES.items()}
ITERABLES["a class of its own"] = HasQueryset
ITERABLES["a function"] = lambda qs, **kwargs: _passed_on(ModelIterable(qs))


def iterating(iterable):
    qs = Referral.objects.all()
    qs._iterable_class = iterable
    return qs


@pytest.mark.parametrize("iterable", ITERABLES.values(), ids=ITERABLES)
def test_a_delete_reads_through_any_iterable(rows, receivers, iterable):
    chosen = iterating(iterable).filter(pk__in=sliced())
    assert rows.numbers(r.patient_id for r in chosen._chain()) == {4}
    refused(chosen.delete)
    refused(lambda: async_to_sync(chosen.adelete)())
    assert iterating(iterable).filter(patient=rows.pk(6)).delete()[0] == 1


class Again(QuerySet):
    """Calls Django's method on another queryset than its own."""

    def delete(self):
        return super(Again, self.all()).delete()


def test_a_delete_called_on_another_queryset_is_refused(rows, receivers):
    refused(Again(Referral).filter(pk__in=sliced()).delete)
    assert Again(Referral).filter(patient=rows.pk(6)).delete()[0] == 1


class Flags(ModelIterable):
    """Looks at a bucket on the way, and picks no row by it."""

    def __iter__(self):
        flagged = set(Referral.objects.filter(
            patient__in=bucket()).values_list("pk", flat=True))
        for row in super().__iter__():
            row.flagged = row.pk in flagged
            yield row


def test_a_bucket_read_by_the_iterable_itself_is_refused(rows):
    """Nothing tells it from "another queryset" above, which yields what it
    reads. `docs/12` §3.2 says so, and what to do instead."""
    assert [r.flagged for r in iterating(Flags).order_by("patient")] == [
        True, True, True, True, False, False]
    sixth = iterating(Flags).filter(patient=rows.pk(6))
    assert sixth.update(patient=rows.pk(6)) == 1
    pre_delete.connect(_nothing, sender=Referral)
    try:
        refused(sixth.delete)
    finally:
        pre_delete.disconnect(_nothing, sender=Referral)


def _nothing(**kwargs):
    pass


@contextlib.contextmanager
def _signalled(ask, signal):
    def receiver(**kwargs):
        ask()

    signal.connect(receiver, sender=Referral)
    try:
        yield
    finally:
        signal.disconnect(receiver, sender=Referral)


@contextlib.contextmanager
def _patched(owner, name, value):
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(owner, name, value, raising=False)
        yield


def _constructed(ask):
    def __init__(self, *args, **kwargs):
        Django(self, *args, **kwargs)
        ask()

    Django = Referral.__init__
    return _patched(Referral, "__init__", __init__)


def _loaded(ask):
    def from_db(cls, *args, **kwargs):
        ask()
        return super(Referral, cls).from_db(*args, **kwargs)

    return _patched(Referral, "from_db", classmethod(from_db))


def _converted(ask):
    def from_db_value(self, value, expression, connection):
        ask()
        return value

    return _patched(type(Referral._meta.get_field("id")), "from_db_value",
                    from_db_value)


def _prepared(ask):
    kind = type(Referral._meta.get_field("id"))

    def get_db_prep_value(self, *args, **kwargs):
        ask()
        return super(kind, self).get_db_prep_value(*args, **kwargs)

    return _patched(kind, "get_db_prep_value", get_db_prep_value)


def _sent(ask):
    def wrapper(execute, *args):
        ask()
        return execute(*args)

    return connection.execute_wrapper(wrapper)


#: Where Django calls other code while it reads the rows of a write.
ASIDES = {
    "pre_init": lambda ask: _signalled(ask, pre_init),
    "post_init": lambda ask: _signalled(ask, post_init),
    "__init__()": _constructed,
    "from_db()": _loaded,
    "a converter": _converted,
    "a value's preparation": _prepared,
    "an execute_wrapper": _sent,
}

#: As READS, on the model that is written, and compiled by hand.
OTHER_READS = {
    **READS,
    "the same model": lambda qs: list(Referral.objects.filter(patient__in=qs)),
    "sql_with_params()": lambda qs: qs.query.sql_with_params(),
}


def _once(read):
    """`read`, not from inside itself, where it would never end."""
    def ask():
        if not reading:
            reading.append(True)
            try:
                read(bucket())
                done.append(True)
            finally:
                reading.clear()

    reading, done = [], []
    return ask, done


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
@pytest.mark.parametrize("aside", ASIDES.values(), ids=ASIDES)
def test_a_read_made_aside_while_a_delete_reads_its_rows(rows, aside, read):
    """And the write over the bucket is refused all the same."""
    ask, done = _once(read)
    with _signalled(_nothing, post_delete), aside(ask):
        assert iterating(ITERABLES["a helper"]).filter(
            patient=rows.pk(6)).delete()[0] == 1
        assert done
        refused(Referral.objects.filter(pk__in=sliced()).delete)


audited = Signal()


class Sends(ModelIterable):
    """Builds its own rows, and tells who listens about each."""

    def __iter__(self):
        for row in _a_copy(self.queryset).values():
            made = Referral(**row)
            audited.send(Referral, instance=made)
            yield made


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
def test_what_an_iterable_calls_through_django_is_aside(rows, read):
    """A signal of the application's own, and `__init__()` without
    `from_db()` around it."""
    for aside in (lambda ask: _signalled(ask, audited), _constructed):
        ask, done = _once(read)
        with transaction.atomic(), _signalled(_nothing, pre_delete), aside(ask):
            assert iterating(Sends).filter(
                patient=rows.pk(6)).delete()[0] == 1
            assert done
            refused(iterating(Sends).filter(pk__in=sliced()).delete)
            Referral.objects.create(patient_id=rows.pk(6))


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
def test_an_on_delete_callback_may_read(rows, monkeypatch, read):
    """`delete()` has its rows by then, and is still running."""
    asked = []

    def on_delete(collector, field, sub_objs, using):
        asked.append(read(bucket()))
        CASCADE(collector, field, sub_objs, using)

    monkeypatch.setattr(Referral._meta.get_field("patient").remote_field,
                        "on_delete", on_delete)
    assert Patient._base_manager.filter(pk=rows.pk(6)).delete()[0] == 3
    assert asked


@pytest.mark.parametrize("many", [False, True], ids=["create", "bulk_create"])
def test_a_field_may_print_a_query_while_an_insert_is_built(
        rows, monkeypatch, many):
    """By `sql_with_params()`, with no queryset on the stack."""
    kind = type(Referral._meta.get_field("patient"))
    asked = []

    def pre_save(self, instance, add):
        asked.append(bucket().query.sql_with_params())
        return super(kind, self).pre_save(instance, add)

    monkeypatch.setattr(kind, "pre_save", pre_save, raising=False)
    made = Referral(patient_id=rows.pk(6))
    if many:
        Referral.objects.bulk_create([made])
    else:
        made.save()
    assert asked


def test_a_prefetch_is_aside(rows):
    """It reads for the rows, once the rows are there."""
    sixth = Referral.objects.filter(patient=rows.pk(6)).prefetch_related(
        Prefetch("patient", bucket()))
    with _signalled(_nothing, pre_delete):
        assert sixth.delete()[0] == 1


class Inlined(Func):
    """Puts the SQL of another query into the statement by hand."""

    template = "EXISTS (%(inner)s)"

    def as_sql(self, compiler, connection, **context):
        sql, params = self.extra["query"].sql_with_params()
        return f"EXISTS ({sql})", params


def test_sql_with_params_in_an_expression_is_part_of_the_statement(rows):
    """`str(query)` prints, and this is what it calls. In Django nothing else
    does; an expression that does writes the SQL into the one around it."""
    of = Referral.objects.filter(patient__in=bucket())
    chosen = Referral.objects.filter(
        Inlined(query=of.values("pk").query, output_field=BooleanField()))
    assert chosen.count() == 6
    refused(chosen.delete)
    refused(lambda: chosen.update(patient=rows.pk(6)))
    with _signalled(_nothing, pre_delete):
        refused(chosen.delete)


class With:
    """What django-cte adds to a `Query`: the `WITH` before the statement, its
    body compiled when the statement is. A stand-in, so that the suite needs no
    third package; 5.0.1 was run by hand."""

    def get_compiler(self, *args, **kwargs):
        compiler = super().get_compiler(*args, **kwargs)
        compiler.__class__ = type("", (WithCompiler, type(compiler)), {})
        return compiler

    def chain(self, klass=None):
        clone = super().chain(klass)
        if not isinstance(clone, With):
            clone.__class__ = type("", (With, type(clone)), {})
        return clone


class WithCompiler:
    def as_sql(self, *args, **kwargs):
        body, first = self.query.body.get_compiler(
            connection=self.connection).as_sql()
        sql, params = super().as_sql(*args, **kwargs)
        return f"WITH cte AS ({body}) {sql}", (*first, *params)


@pytest.mark.parametrize("body", [
    lambda: bucket().values("pk"),
    lambda: Patient.objects.filter(pk__in=bucket()).values("pk"),
    lambda: Referral.objects.filter(patient__in=bucket()).values("patient"),
], ids=["the bucket", "over the bucket", "of a plain model"])
def test_no_write_joined_to_a_cte_over_the_bucket(rows, body):
    """Neither query learns of the other before the statement is compiled."""
    def joined(inner):
        qs = Referral.objects.extra(where=["patient_id IN (SELECT * FROM cte)"])
        qs.query.__class__ = type("", (With, type(qs.query)), {})
        qs.query.body = inner.query
        return qs

    def receiver(**kwargs):
        pass

    assert rows.numbers(r.patient_id for r in joined(body())) == {1, 2, 3, 4}
    assert joined(body()).count() == 4
    refused(lambda: joined(body()).update(patient=rows.pk(6)))
    refused(lambda: joined(body()).bulk_update(
        [Referral(pk=pk, patient_id=rows.pk(6)) for pk in
         Referral.objects.values_list("pk", flat=True)], ["patient"]))
    # In one statement Django builds the DELETE without the WITH, and the
    # database refuses it.
    pre_delete.connect(receiver, sender=Referral)
    try:
        refused(lambda: joined(body()).delete())
        assert joined(rows.plain(5).values("pk")).delete()[0] == 1
    finally:
        pre_delete.disconnect(receiver, sender=Referral)
    # SQLite counts no rows for an UPDATE that starts with WITH.
    joined(rows.plain(1).values("pk")).update(patient=rows.pk(6))
    assert Referral.objects.filter(patient=rows.pk(6)).count() == 2


# -- the value written -----------------------------------------------------------

def one():
    return Subquery(bucket().order_by("-pk").values("pk")[:1])


VALUES = {
    "update()": lambda r: Referral.objects.update(patient=one()),
    "update() of ours": lambda r: Visit.objects.update(patient=one()),
    "update() with a condition": lambda r: Referral.objects.update(
        patient=Case(When(patient__in=bucket(), then=r.pk(5)), default=r.pk(6))),
    "update() of ours, with a condition": lambda r: Visit.objects.update(
        patient=Case(When(patient__in=bucket(), then=r.pk(5)), default=r.pk(6))),
    "bulk_update()": lambda r: Referral.objects.bulk_update(
        [Referral(pk=pk, patient_id=one()) for pk in
         Referral.objects.values_list("pk", flat=True)], ["patient_id"]),
    "save()": lambda r: Referral(
        pk=Referral.objects.first().pk, patient_id=one()).save(),
    "create()": lambda r: Referral.objects.create(patient_id=one()),
}


@pytest.mark.parametrize("write", VALUES.values(), ids=VALUES)
def test_no_value_comes_from_an_unchecked_row(rows, write):
    refused(lambda: write(rows))


# -- a statement of Django's own that selects the rows first ---------------------

@pytest.mark.parametrize("write", [
    lambda qs: qs.update(points=5), lambda qs: qs.delete(),
    lambda qs: QuerySet(LoyaltyAccount, query=qs.query).update(points=5),
    lambda qs: QuerySet(LoyaltyAccount, query=qs.query).delete(),
    lambda qs: QuerySet(LoyaltyAccount, query=qs.query)._update(
        [(Account._meta.get_field("points"), Account, 5)]),
    lambda qs: Account.objects.filter(pk__in=qs.values("pk")).delete(),
    lambda qs: Account.objects.filter(pk__in=qs.values("pk")).update(points=5),
], ids=["update", "delete", "plain update", "plain delete", "plain _update",
        "the parent's delete", "the parent's update"])
def test_no_write_through_a_parent_table(write):
    for email in (ADA, GRACE):
        LoyaltyAccount.objects.create(email=email)
    index = LoyaltyAccount.objects.filter(points=0).first().email_bidx
    LoyaltyAccount._base_manager.update(email_bidx=index)
    found = LoyaltyAccount.objects.filter(email=ADA).candidates()
    assert found.count() == 2
    refused(lambda: write(found))


def test_no_joined_delete_where_mysql_nests_it(rows, monkeypatch):
    features = type(connection.features)
    monkeypatch.setattr(features, "update_can_self_select", False)
    monkeypatch.setattr(features, "delete_can_self_reference_subquery", False)
    for query in (bucket().filter(visit__pk__gt=0).query,
                  Patient.objects.filter(pk__in=bucket()).query):
        refused(lambda q=query: QuerySet(Patient, query=q)._raw_delete("default"))


# -- the row `update_or_create` finds --------------------------------------------

def test_update_or_create_writes_only_to_a_checked_row(rows):
    refused(lambda: Patient.objects.candidates().filter(pk=rows.pk(2)).update_or_create(
        email=ADA, defaults={"age": 77}), "update_or_create()")
    Patient.objects.filter(pk__lt=rows.pk(3)).update_or_create(
        email=ADA, defaults={"age": 77})
    assert rows.numbers(p for p in Patient.objects.all() if p.age == 77) == {1}
    # The other side of `&` opted out, so half of the filter is unchecked.
    refused(lambda: (neo().candidates() & ada()).update_or_create(
        pk=rows.pk(3), defaults={"age": 79}))
    # No candidates, so nothing to refuse, and a create is not a write to one.
    Patient.objects.candidates().update_or_create(
        pk=rows.pk(5), defaults={"age": 78})
    assert Patient.objects.get(pk=rows.pk(5)).age == 78
    found, created = bucket().get_or_create(pk=rows.pk(2))
    assert (found.pk, created) == (rows.pk(2), False)


# On a model with no encrypted column, and on a plain `QuerySet` given our
# query, Django's own `update_or_create()` runs. Row 2 is a collision.

def the_second(rows):
    return Referral.objects.get(patient_id=rows.pk(2)).pk


PICKS = {
    "the queryset": lambda r: Referral.objects.filter(
        patient__in=bucket()).update_or_create(
            pk=the_second(r), defaults={"patient_id": r.pk(6)}),
    "its async form": lambda r: async_to_sync(Referral.objects.filter(
        patient__in=bucket()).aupdate_or_create)(
            pk=the_second(r), defaults={"patient_id": r.pk(6)}),
    "the arguments": lambda r: Referral.objects.update_or_create(
        patient__in=bucket(), pk=the_second(r), defaults={"patient_id": r.pk(6)}),
    "create_defaults": lambda r: Referral.objects.filter(
        patient__in=bucket()).update_or_create(
            pk=the_second(r), defaults={"patient_id": r.pk(6)}, create_defaults={}),
    "two deep": lambda r: Referral.objects.filter(pk__in=Referral.objects.filter(
        patient__in=bucket())).update_or_create(
            pk=the_second(r), defaults={"patient_id": r.pk(6)}),
    "a slice": lambda r: Referral.objects.filter(
        patient__in=bucket()).order_by("-pk")[:1].update_or_create(
            defaults={"patient_id": r.pk(6)}),
    "a slice ordered by it": lambda r: Referral.objects.order_by(
        in_the_bucket().desc(), "-pk")[:1].update_or_create(
            defaults={"patient_id": r.pk(6)}),
    "a related manager": lambda r: Patient.objects.get(
        pk=r.pk(2)).referral_set.update_or_create(
            patient__in=bucket(), defaults={"patient_id": r.pk(6)}),
    "a related manager's queryset": lambda r: Patient.objects.get(
        pk=r.pk(2)).referral_set.filter(patient__in=bucket()).update_or_create(
            defaults={"patient_id": r.pk(6)}),
    "the base manager": lambda r: Patient._base_manager.filter(
        pk__in=bucket()).update_or_create(pk=r.pk(2), defaults={"age": 77}),
    "QuerySet(Model, query=)": lambda r: QuerySet(
        Patient, query=bucket().query).update_or_create(
            pk=r.pk(2), defaults={"age": 77}),
    "assigned": lambda r: given(
        Patient._base_manager.all(), bucket().query).update_or_create(
            pk=r.pk(2), defaults={"age": 77}),
    "an override of each step": lambda r: Stepped(Referral).filter(
        patient__in=bucket()).update_or_create(
            pk=the_second(r), defaults={"patient_id": r.pk(6)}),
}


class Stepped(QuerySet):
    """What an application's own queryset class puts between the steps."""

    def get(self, *args, **kwargs):
        return super().get(*args, **kwargs)

    def get_or_create(self, *args, **kwargs):
        return super().get_or_create(*args, **kwargs)

    def update_or_create(self, *args, **kwargs):
        return super().update_or_create(*args, **kwargs)


@pytest.mark.parametrize("write", PICKS.values(), ids=PICKS)
def test_update_or_create_of_djangos_own_writes_to_no_unchecked_row(rows, write):
    refused(lambda: write(rows), "update_or_create()")
    # Inside the savepoint `update_or_create()` opens, so the caller's
    # transaction is still usable.
    with pytest.raises(FieldsealNotSupported):
        write(rows)
    assert Referral.objects.count() == 6


ALL_STEPS = ("get", "get_or_create", "update_or_create", "_fetch_all")


@pytest.mark.parametrize("names", [*((name,) for name in ALL_STEPS), ALL_STEPS],
                         ids=[*ALL_STEPS, "all"])
def test_update_or_create_is_refused_through_wrapped_methods(rows, wrap, names):
    second = the_second(rows)
    wrap(QuerySet, *names)
    if len(names) > 1:
        wrap(SQLCompiler, "execute_sql", "execute_returning_sql")
    for write in PICKS.values():
        refused(lambda write=write: write(rows), "update_or_create()")
    # The same reads as below, and a write over checked rows, through them too.
    unchecked = Referral.objects.filter(patient__in=bucket())
    assert unchecked.get_or_create(pk=second)[1] is False

    def value():
        assert unchecked.get_or_create(pk=second)[1] is False
        assert unchecked.select_for_update().get(pk=second).pk == second
        return rows.pk(5)

    sixth = Referral.objects.filter(patient=rows.pk(6))
    assert sixth.update_or_create(defaults={"patient_id": value})[1] is False
    assert sixth.update_or_create(create_defaults={"patient_id": value})[1]


@pytest.mark.parametrize("read", READS.values(), ids=READS)
@pytest.mark.parametrize("signal", [post_init, pre_save])
def test_a_receiver_may_ask_while_update_or_create_runs(rows, read, signal):
    """`post_init` is sent while the row is being fetched, and an `exists()`
    fetches nothing of its own (review of #646)."""
    checked = Referral.objects.get(patient=rows.pk(6)).pk
    asked = []

    def receiver(**kwargs):
        asked.append(read(bucket()))

    signal.connect(receiver, sender=Referral)
    try:
        assert Referral.objects.update_or_create(
            pk=checked, defaults={"patient_id": rows.pk(5)})[1] is False
        assert Referral.objects.update_or_create(
            pk=checked + 1000, defaults={"patient_id": rows.pk(5)})[1]
        assert asked
        with pytest.raises(FieldsealNotSupported):
            PICKS["the queryset"](rows)
    finally:
        signal.disconnect(receiver, sender=Referral)
    assert Referral.objects.get(pk=checked).patient_id == rows.pk(5)


@pytest.mark.parametrize("give", [
    lambda manager, qs: manager.set(qs), lambda manager, qs: manager.add(*qs),
], ids=["set", "add"])
def test_a_related_manager_given_the_rows_is_a_residue(rows, give):
    """It has the rows, as a caller's own loop has. `docs/12` §3.2 says so."""
    fifth = Patient.objects.get(pk=rows.pk(5))
    give(fifth.referral_set, Referral.objects.filter(patient__in=bucket()))
    assert fifth.referral_set.count() >= 4
    checked = Referral.objects.filter(patient__in=list(ada()))
    assert not checked.exists()


@pytest.mark.parametrize("iterable", [ACopy, ACopysIterable])
def test_a_row_fetched_through_a_copy_is_still_the_one_picked(rows, iterable):
    unchecked = Referral.objects.filter(patient__in=bucket())
    unchecked._iterable_class = iterable
    refused(lambda: unchecked.update_or_create(
        pk=the_second(rows), defaults={"patient_id": rows.pk(6)}))


@pytest.mark.parametrize("iterable", ITERABLES.values(), ids=ITERABLES)
def test_update_or_create_reads_through_any_iterable(rows, iterable):
    second = the_second(rows)
    for over in (Referral.objects.filter(patient__in=bucket()),
                 Referral.objects.filter(pk__in=sliced())):
        for source in (over, over.order_by("-patient")[:1]):
            source._iterable_class = iterable
            picks = {} if source is not over else {
                "pk": over.order_by("-patient").values_list("pk")[:1]}
            refused(lambda source=source, picks=picks: source.update_or_create(
                **picks, defaults={"patient_id": rows.pk(6)}),
                "update_or_create()")
    unchecked = iterating(iterable).filter(patient__in=bucket())
    assert unchecked.get_or_create(pk=second)[1] is False
    assert unchecked.select_for_update().get(pk=second).pk == second
    assert iterating(iterable).filter(patient=rows.pk(6)).update_or_create(
        defaults={"patient_id": rows.pk(5)})[1] is False


class ByPatient(ModelIterable):
    def __iter__(self):
        yield from ITERATES["another model"](self)


def _overriding(**methods):
    """A queryset class with these methods."""
    return type("Overrides", (QuerySet,), methods)


#: How an application's queryset class can pick the row (review of #646 found
#: the second). Those after "update_or_create()" do not call Django's method.
OVERRIDES = {
    "get()": _overriding(get=lambda self, *a, **k: QuerySet.get(
        self.all(), *a, **k)),
    "get_or_create()": _overriding(
        get_or_create=lambda self, *a, **k: QuerySet.get_or_create(
            self.all(), *a, **k)),
    "update_or_create()": _overriding(
        update_or_create=lambda self, *a, **k: QuerySet.update_or_create(
            self.all(), *a, **k)),
    "first()": _overriding(get_or_create=lambda self, defaults=None, **k: (
        self.filter(**k).first(), False)),
    "an index": _overriding(get=lambda self, **k: self.filter(**k)[0]),
    "iterator()": _overriding(
        get=lambda self, **k: next(self.filter(**k).iterator())),
    "a loop": _overriding(
        get=lambda self, **k: next(_passed_on(self.filter(**k)))),
    "the base manager": _overriding(
        get=lambda self, **k: self.model._base_manager.get(
            pk=self.filter(**k).values("pk")[:1])),
    "a plain queryset": _overriding(get=lambda self, **k: QuerySet(
        self.model, query=self.filter(**k).query).get()),
    "an iterable, by hand": _overriding(get=lambda self, **k: next(iter(
        ByPatient(self.filter(**k))))),
    "a union": _overriding(get=lambda self, **k: list(
        self.filter(**k).union(self.none()))[0]),
}


@pytest.mark.parametrize("cls", OVERRIDES.values(), ids=OVERRIDES)
def test_update_or_create_is_refused_through_any_override(rows, cls):
    second = the_second(rows)
    refused(lambda: cls(Referral).filter(patient__in=bucket()).update_or_create(
        pk=second, defaults={"patient_id": rows.pk(6)}), "update_or_create()")
    assert cls(Referral).filter(patient__in=bucket()).get_or_create(
        pk=second)[0].pk == second
    assert cls(Referral).filter(patient=rows.pk(6)).update_or_create(
        defaults={"patient_id": rows.pk(5)})[1] is False


class Asks(QuerySet):
    """Looks at a bucket before Django picks the row."""

    look = None

    def get_or_create(self, *args, **kwargs):
        type(self).look()
        return super().get_or_create(*args, **kwargs)


def test_a_bucket_an_override_looks_at_first(rows):
    """Of another model, it cannot be the row. Of the same one it could be,
    as under "first()" above, so it is refused; `docs/12` §3.2 says so."""
    sixth = Asks(Referral).filter(patient=rows.pk(6))
    try:
        for read in READS.values():
            Asks.look = lambda read=read: read(bucket())
            assert sixth.update_or_create(
                defaults={"patient_id": rows.pk(6)})[1] is False
        Asks.look = Referral.objects.filter(patient__in=bucket()).exists
        refused(lambda: sixth.update_or_create(
            defaults={"patient_id": rows.pk(5)}))
        assert sixth.get_or_create()[1] is False
    finally:
        Asks.look = None
    flags = iterating(Flags).filter(patient=rows.pk(6))
    refused(lambda: flags.update_or_create(defaults={"patient_id": rows.pk(5)}))


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
@pytest.mark.parametrize("aside", ASIDES.values(), ids=ASIDES)
def test_a_read_made_aside_while_update_or_create_picks(rows, aside, read):
    ask, done = _once(read)
    second = the_second(rows)
    sixth = iterating(ITERABLES["a helper"]).filter(patient=rows.pk(6))
    with aside(ask):
        assert sixth.update_or_create(
            defaults={"patient_id": rows.pk(6)})[1] is False
        assert done
        refused(lambda: Referral.objects.filter(
            patient__in=bucket()).update_or_create(
                pk=second, defaults={"patient_id": rows.pk(6)}))
    assert sixth.prefetch_related(
        Prefetch("patient", bucket())).update_or_create(
            defaults={"patient_id": rows.pk(5)})[1] is False


def test_a_row_reached_from_its_parent_model_is_the_one_picked():
    for email in (ADA, GRACE):
        LoyaltyAccount.objects.create(email=email)
    index = LoyaltyAccount.objects.filter(points=0).first().email_bidx
    LoyaltyAccount._base_manager.update(email_bidx=index)
    found = LoyaltyAccount.objects.filter(email=ADA).candidates().values("pk")
    child = _overriding(get=lambda self, **k: Account.objects.filter(
        pk__in=found).last().loyaltyaccount)
    parent = _overriding(get=lambda self, **k: QuerySet(
        LoyaltyAccount).filter(pk__in=found).last())
    for qs in (child(LoyaltyAccount), parent(Account)):
        refused(lambda qs=qs: qs.update_or_create(defaults={"points": 5}),
                "update_or_create()")


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
def test_a_read_once_the_row_is_there_runs(rows, monkeypatch, read):
    """In an override after Django's method, in a setter that Django gives a
    default to, and in `save()`. A read of the same model in the override
    itself is the exception: one that picks the row there, without Django's
    method, looks no different (`test_an_update_or_create_of_its_own`)."""
    asked = []

    def ask():
        asked.append(read(bucket()))

    def after(self, **kwargs):
        result = QuerySet.update_or_create(self, **kwargs)
        if read is OTHER_READS["the same model"]:
            with pytest.raises(FieldsealNotSupported):
                ask()
            asked.append(None)
        else:
            ask()
        return result

    def save(self, *args, **kwargs):
        ask()
        super(Referral, self).save(*args, **kwargs)

    monkeypatch.setattr(Referral, "noted", property(
        lambda self: None, lambda self, value: ask()), raising=False)
    monkeypatch.setattr(Referral, "save", save)
    after.__code__ = after.__code__.replace(co_name="update_or_create")
    sixth = Referral.objects.get(patient=rows.pk(6)).pk
    assert _overriding(update_or_create=after)(Referral).update_or_create(
        pk=sixth, defaults={"patient_id": rows.pk(5), "noted": True})[1] is False
    assert len(asked) == 3
    assert Referral.objects.update_or_create(
        pk=sixth + 1000, defaults={"patient_id": rows.pk(5)})[1]
    assert len(asked) == 4


class Own(QuerySet):
    """What Django's method does, without calling it."""

    def update_or_create(self, defaults=None, **kwargs):
        obj, created = self.select_for_update().get_or_create(
            defaults, **kwargs)
        if not created:
            for name, value in defaults.items():
                setattr(obj, name, value)
            obj.save()
        return obj, created


class OwnByFirst(QuerySet):
    def update_or_create(self, defaults=None, **kwargs):
        obj = self.filter(**kwargs).first()
        for name, value in defaults.items():
            setattr(obj, name, value)
        obj.save()
        return obj, False


@pytest.mark.parametrize("cls", [Own, OwnByFirst],
                         ids=["get_or_create()", "first()"])
def test_an_update_or_create_of_its_own(rows, cls):
    """An application's method of that name which never calls Django's picks
    the row itself. It was refused by its name, then written when Django's
    method came to be known by its locals (review of #646 after the merge).
    Under another name it is the residue `docs/12` §3.2 states."""
    second = the_second(rows)
    for unchecked in (cls(Referral).filter(patient__in=bucket()),
                      cls(Referral).filter(pk__in=sliced())):
        refused(lambda unchecked=unchecked: unchecked.update_or_create(
            pk=second, defaults={"patient_id": rows.pk(6)}),
            "update_or_create()")
    sixth = Referral.objects.get(patient=rows.pk(6)).pk
    assert cls(Referral).update_or_create(
        pk=sixth, defaults={"patient_id": rows.pk(5)})[1] is False
    assert Referral.objects.get(pk=sixth).patient_id == rows.pk(5)


@pytest.mark.parametrize("read", OTHER_READS.values(), ids=OTHER_READS)
def test_a_callable_may_read_the_same_model(rows, read):
    """In `defaults`, for an existing row and for a new one."""
    def value():
        read(bucket())
        return rows.pk(5)

    sixth = Referral.objects.get(patient=rows.pk(6)).pk
    for pk, made in ((sixth, False), (sixth + 1000, True)):
        assert Referral.objects.update_or_create(
            pk=pk, defaults={"patient_id": value})[1] is made


def test_what_only_reads_beside_update_or_create_runs(rows):
    """The same `get()` alone, `get_or_create()`, and a read that something
    else makes while an `update_or_create()` over checked rows is running."""
    unchecked = Referral.objects.filter(patient__in=bucket())
    second = the_second(rows)
    before = stored()
    assert unchecked.select_for_update().get(pk=second).pk == second
    assert unchecked.get_or_create(pk=second)[1] is False
    assert Stepped(Referral).filter(patient__in=bucket()).get_or_create(
        pk=second)[1] is False
    assert QuerySet(Patient, query=bucket().query).select_for_update().get(
        pk=rows.pk(2)).pk == rows.pk(2)
    assert stored() == before

    read = []

    def look():
        read.append(unchecked.select_for_update().get(pk=second).pk)
        read.append(unchecked.select_for_update().get_or_create(pk=second)[0].pk)
        read.append(len(unchecked.select_for_update()) and second)

    def receiver(**kwargs):
        look()

    def value():
        look()
        return rows.pk(5)

    checked = Referral.objects.get(patient_id=rows.pk(6)).pk
    pre_save.connect(receiver, sender=Referral)
    try:
        Referral.objects.update_or_create(
            pk=checked, defaults={"patient_id": value})
        assert Referral.objects.update_or_create(
            pk=checked + 1000, defaults={"patient_id": rows.pk(5)})[1]
    finally:
        pre_save.disconnect(receiver, sender=Referral)
    assert set(read) == {second} and len(read) == 9
    assert Referral.objects.get(pk=checked).patient_id == rows.pk(5)


# -- what still runs -------------------------------------------------------------

def test_a_write_with_no_encrypted_filter_runs(rows):
    """`.candidates()` with nothing to be a candidate of."""
    opted = Patient.objects.candidates()
    assert opted.filter(pk=rows.pk(1)).update(age=77) == 1
    assert opted.filter(nickname=None).update(age=77) == 1
    assert opted.filter(nickname__isnull=True).delete()[0]
    assert (rows.plain(1, 2) | opted.filter(pk=rows.pk(3))).update(age=77) == 3
    assert Referral.objects.filter(
        patient__in=opted.filter(pk=rows.pk(1))).delete()[0] == 1
    assert rows.left() == ALL - {6}


def test_every_read_runs_as_before(rows):
    found = {1, 2, 3, 4}
    for qs in (bucket(), Patient.objects.filter(pk__in=bucket()),
               QuerySet(Patient, query=bucket().query),
               bucket().select_for_update()):
        assert rows.numbers(qs) == found
        assert qs.count() == 4
        assert qs.exists()
        assert qs.order_by("pk").first().pk == rows.pk(1)
        assert rows.numbers(qs.values_list("pk", flat=True)) == found
        assert rows.numbers(qs.order_by("pk")[1:3]) == {2, 3}
        assert qs.aggregate(n=Count("pk")) == {"n": 4}
        assert len(qs.in_bulk()) == 4
    assert rows.numbers(rows.plain(6).union(bucket())) == found | {6}
    outer = Referral.objects.filter(patient__in=bucket())
    assert outer.count() == 4 and outer.exists() and len(outer) == 4
    assert outer.aggregate(n=Count("pk")) == {"n": 4}
    assert outer.annotate(n=Count("patient__visit")).filter(n=1).count() == 4
    assert outer.order_by("pk").distinct().count() == 4


def test_a_check_restored_on_a_query_that_had_a_bucket(rows):
    """A lookup beside the bucket is still re-verified, and still refused to a
    plain queryset."""
    for both in (Patient.objects.filter(pk__in=bucket()).filter(nickname="neo"),
                 neo().filter(pk__in=bucket())):
        assert rows.numbers(both) == {1, 2}
        refused(both.delete)
        with pytest.raises(FieldsealNotSupported, match="does not re-verify"):
            list(QuerySet(Patient, query=both.query))


def test_the_way_out_the_message_names(rows):
    checked = ada()
    Patient.objects.filter(pk__in=[row.pk for row in checked]).delete()
    assert rows.left() == {2, 4, 5, 6}


def test_a_verified_lookup_no_longer_points_at_candidates(rows):
    for write in (lambda: ada().update(age=77), lambda: ada().delete(),
                  lambda: ada().bulk_update([Patient(pk=1)], ["age"])):
        assert "does not lift this" in refused(write)
    with pytest.raises(FieldsealNotSupported, match="or use .candidates"):
        ada().aggregate(n=Count("pk"))


# -- another tenant's row --------------------------------------------------------

@pytest.mark.parametrize("mine", [{}, {"tenant": "a"}],
                         ids=["without the filter", "with the filter"])
@pytest.mark.parametrize("to", [
    lambda qs: qs,
    lambda qs: Doc.objects.filter(pk__in=qs),
    lambda qs: QuerySet(Doc, query=qs.query),
], ids=["itself", "embedded", "plain"])
@pytest.mark.parametrize("act", [
    lambda qs: qs.delete(), lambda qs: qs.update(tenant="changed"),
], ids=["delete", "update"])
def test_no_write_reaches_another_tenant(act, to, mine):
    value = tenants._store()
    with tenant_scope("a"):
        found = Doc.objects.filter(secret=value, **mine).candidates()
        assert found.count() == 2 - len(mine)
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            act(to(found))
    assert Doc.objects.filter(tenant="a").count() == 2
    assert Doc.objects.filter(tenant="b").count() == tenants.EACH
