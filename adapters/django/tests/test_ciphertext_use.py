"""#577: a query that makes the database read an encrypted column's bytes is
refused on every manager, not only on `FieldsealManager`.

`Referral` has no encrypted column, so its `objects` is Django's own manager
and nothing of this package walks its expressions. Before the fix the database
compared envelopes there: the `Cast` case below deleted the row it was told to
keep, and none of the others raised.
"""

from __future__ import annotations

import copy
import pickle

import pytest
from django.db import connection, models, transaction
from django.db.models import (
    BinaryField,
    Case,
    Count,
    Exists,
    ExpressionWrapper,
    F,
    FilteredRelation,
    Max,
    OuterRef,
    Q,
    Subquery,
    TextField,
    Value,
    When,
    Window,
)
from django.db.models.expressions import Col
from django.db.models.functions import (
    Cast,
    Coalesce,
    Concat,
    Length,
    RowNumber,
)
from django.db.models.lookups import Exact, IsNull
from django.test.utils import CaptureQueriesContext, isolate_apps

from fieldseal_django.columnref import EncryptedCol
from fieldseal_django.errors import FieldsealNotSupported

from .models import LegacyTwoColumn, Patient, Referral, Visit

pytestmark = pytest.mark.django_db

ADA, GRACE = "ada@example.com", "grace@example.com"


@pytest.fixture
def rows():
    people = [Patient.objects.create(email=e) for e in (ADA, GRACE, GRACE)]
    for p in people:
        Referral.objects.create(patient=p)
        Visit.objects.create(patient=p, reason="r")
    return people


def _email_of(manager):
    return manager.filter(pk=OuterRef("patient")).values("email")[:1]


#: Each picks rows of a model by the encrypted column of the related Patient.
PICKS = {
    "cast, excluded": lambda M: M.annotate(
        e=Cast("patient__email", TextField())).exclude(e=ADA),
    "cast, filtered": lambda M: M.alias(
        e=Cast("patient__email", BinaryField())).filter(e=ADA.encode()),
    "coalesce": lambda M: M.annotate(
        e=Coalesce("patient__email", Value(b""),
                   output_field=BinaryField())).exclude(e=ADA.encode()),
    "case branch": lambda M: M.annotate(
        e=Case(When(pk__gt=0, then=F("patient__email")),
               output_field=BinaryField())).exclude(e=ADA.encode()),
    "wrapper": lambda M: M.annotate(
        e=ExpressionWrapper(F("patient__email"), output_field=BinaryField())
    ).exclude(e=ADA.encode()),
    "length": lambda M: M.annotate(
        e=Length("patient__email")).filter(e__gt=1),
    "positional lookup": lambda M: M.filter(
        Exact(F("patient__email"), Value(ADA.encode()))),
    "positional lookup, reversed": lambda M: M.filter(
        Exact(Value(ADA.encode(), output_field=BinaryField()),
              F("patient__email"))),
    "ordered slice": lambda M: M.filter(
        pk__in=M.order_by("patient__email").values("pk")[:1]),
    "ordered slice, descending": lambda M: M.filter(
        pk__in=M.order_by("-patient__email").values("pk")[:1]),
    "ordered slice, by an expression": lambda M: M.filter(
        pk__in=M.order_by(F("patient__email").desc()).values("pk")[:1]),
    "ordered slice, by an alias": lambda M: M.filter(
        pk__in=M.alias(e=F("patient__email")).order_by("e")
        .values("pk")[:1]),
    "ordered slice, by a computed alias": lambda M: M.filter(
        pk__in=M.alias(e=Length("patient__email")).order_by("e")
        .values("pk")[:1]),
    "window": lambda M: M.filter(
        pk__in=M.annotate(r=Window(
            RowNumber(), order_by=F("patient__email").asc()))
        .filter(r=1).values("pk")),
    "outer reference": lambda M: M.filter(Exists(
        Referral.objects.annotate(z=Value(ADA.encode(),
                                          output_field=BinaryField()))
        .filter(z=OuterRef("patient__email")))),
    "computed subquery": lambda M: M.annotate(
        e=Cast(Subquery(_email_of(Patient.objects)), BinaryField())
    ).exclude(e=ADA.encode()),
    "membership in a subquery": lambda M: M.exclude(
        patient__in=Patient.objects.values("email")),
}
MANAGERS = {
    "a model with no encrypted column": lambda: Referral.objects,
    "_base_manager": lambda: Visit._base_manager,
}


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize("pick", PICKS)
@pytest.mark.parametrize("act", ["read", "delete", "update"])
def test_picking_rows_by_the_stored_bytes_is_refused(rows, manager, pick, act):
    M = MANAGERS[manager]()
    before = sorted(M.values_list("pk", "patient"))
    with CaptureQueriesContext(connection) as sent:
        with pytest.raises(FieldsealNotSupported) as e, transaction.atomic():
            qs = PICKS[pick](M)
            if act == "read":
                list(qs)
            elif act == "delete":
                qs.delete()
            else:
                qs.update(patient=rows[0])
    message = str(e.value)
    assert "Patient.email" in message and ADA not in message
    assert sorted(M.values_list("pk", "patient")) == before
    # Refused before the statement is sent, so the value in it is not either.
    assert not [q["sql"] for q in sent.captured_queries if "email" in q["sql"]]


READS = {
    "ordering": lambda M: M.order_by("patient__email"),
    "ordering by a selected alias": lambda M: M.annotate(
        e=F("patient__email")).order_by("-e"),
    "ordering by a subquery": lambda M: M.order_by(
        Subquery(_email_of(Patient.objects))),
    "reversed": lambda M: M.order_by("patient__email").reverse(),
    "concat": lambda M: M.annotate(
        e=Concat("patient__email", Value(b"x"), output_field=BinaryField())),
    "distinct": lambda M: M.values("patient__email").distinct(),
    "distinct alias": lambda M: M.values(e=F("patient__email")).distinct(),
    "distinct count": lambda M: [
        M.values("patient__email").distinct().count()],
    "group": lambda M: M.values("patient__email").annotate(n=Count("pk")),
    "group by an alias": lambda M: M.values(e=F("patient__email")).annotate(
        n=Count("pk")),
    "group, not returned": lambda M: M.values("patient__email").annotate(
        n=Count("pk")).values("n"),
    "max": lambda M: [M.aggregate(m=Max("patient__email"))],
    "count distinct": lambda M: [
        M.aggregate(n=Count("patient__email", distinct=True))],
    "filtered relation": lambda M: M.annotate(
        p=FilteredRelation("patient", condition=Q(patient__pk__gt=0))
    ).order_by("p__email"),
}


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize("read", READS)
def test_reads_answered_from_the_stored_bytes_are_refused(rows, manager, read):
    with pytest.raises(FieldsealNotSupported, match=r"Patient\.email"):
        list(READS[read](MANAGERS[manager]()))


@pytest.mark.skipif(connection.vendor != "postgresql",
                    reason="DISTINCT ON is PostgreSQL's")
def test_distinct_on_is_refused(rows):
    with pytest.raises(FieldsealNotSupported, match="DISTINCT ON"):
        list(Referral.objects.distinct("patient__email"))


def test_copying_the_stored_bytes_into_another_column_is_refused(rows):
    for value in (F("email"), Subquery(Patient.objects.values("email")[:1])):
        with pytest.raises(FieldsealNotSupported), transaction.atomic():
            Patient._base_manager.update(created=value)


@pytest.mark.parametrize("text", ["email", "-email", "age", "hello"])
def test_a_value_that_reads_like_a_field_name_is_written(text):
    """Review of #611: a plain string written by `update()` was looked up as a
    field name, so the text "email" was refused as a read of that column."""
    row = LegacyTwoColumn.objects.create(email_legacy="x")
    with transaction.atomic():
        assert LegacyTwoColumn.objects.filter(
            email__isnull=True).update(email_legacy=text) == 1
    row.refresh_from_db()
    assert row.email_legacy == text


@isolate_apps("tests")
def test_a_plain_models_own_ordering_is_refused(rows):
    """`Meta.ordering` never passes a queryset method, and E009 checks the
    models that have an encrypted column."""
    class Ordered(models.Model):
        patient = models.ForeignKey(Patient, on_delete=models.CASCADE)

        class Meta:
            app_label = "tests"
            db_table = Referral._meta.db_table
            ordering = ["patient__email"]

    with pytest.raises(FieldsealNotSupported, match="the ordering"):
        list(Ordered.objects.all())
    assert Ordered.objects.count() == 3
    assert len(Ordered.objects.order_by("pk")) == 3


@isolate_apps("tests")
def test_a_related_models_ordering_is_read_too(rows):
    """Ordering by a relation applies the related model's `Meta.ordering`."""
    class Listed(models.Model):
        patient = models.ForeignKey(Patient, on_delete=models.CASCADE)

        class Meta:
            app_label = "tests"
            managed = False
            db_table = Referral._meta.db_table
            ordering = ["patient__email"]

    class Holder(models.Model):
        listed = models.ForeignKey(Listed, on_delete=models.CASCADE,
                                   db_column="id", primary_key=True)

        class Meta:
            app_label = "tests"
            managed = False
            db_table = Referral._meta.db_table

    with pytest.raises(FieldsealNotSupported, match="the ordering"):
        list(Holder.objects.order_by("listed"))
    whole = Holder.objects.select_related("listed__patient")
    for key in ("listed__pk", "listed_id"):
        assert len(whole.order_by(key)) == 3


class TestWhatIsServed:
    """Returning the column, and what reads null-ness alone."""

    @pytest.fixture(params=MANAGERS)
    def M(self, request, rows):
        return MANAGERS[request.param]()

    def test_the_column_is_returned_and_decrypted(self, M):
        want = [ADA, GRACE, GRACE]
        qs = M.order_by("pk")
        assert [r.patient.email for r in qs.select_related("patient")] == want
        assert list(qs.values_list("patient__email", flat=True)) == want
        assert [r.e for r in qs.annotate(e=F("patient__email"))] == want
        assert [r.e for r in qs.annotate(
            e=Subquery(_email_of(Patient.objects)))] == want
        assert [r.e for r in qs.annotate(
            e=Subquery(_email_of(Patient._base_manager)))] == want

    def test_null_tests_are_exact(self, M):
        assert M.filter(patient__email__isnull=False).count() == 3
        assert M.filter(patient__nickname__isnull=True).count() == 3
        assert M.filter(IsNull(F("patient__email"), False)).count() == 3
        assert len(M.order_by(IsNull(F("patient__email"), True), "pk")) == 3
        assert M.filter(patient__nickname__isnull=True).update(
            patient=M.first().patient_id) == 3
        assert M.filter(patient__email__isnull=False).delete()[0] == 3

    def test_a_plain_count_is_exact(self, M):
        assert M.aggregate(a=Count("patient__email"),
                           b=Count("patient__nickname")) == {"a": 3, "b": 0}
        assert M.aggregate(n=Count(
            "patient__email", filter=Q(patient__pk__gt=0))) == {"n": 3}

    def test_a_group_or_a_distinct_that_names_the_row_too(self, M):
        """One group per patient is right when the patient is in the key."""
        M.create(patient=M.order_by("pk").first().patient)
        want = [(ADA, 2), (GRACE, 1), (GRACE, 1)]
        for key in ("patient", "patient__pk", "patient__created"):
            qs = (M.values(key, "patient__pk", "patient__email")
                  .annotate(n=Count("pk")).order_by("patient__pk"))
            assert [(r["patient__email"], r["n"]) for r in qs] == want
        assert len(M.values("patient", "patient__email").distinct()) == 3
        assert len(M.values("pk", "patient__email").distinct()) == 4
        assert len(M.select_related("patient").distinct()) == 4
        qs = M.select_related("patient").annotate(n=Count("patient__visit"))
        assert sorted(r.patient.email for r in qs) == [ADA, ADA, GRACE, GRACE]

    def test_a_to_many_join_does_not_name_the_row(self, rows):
        """The outer key repeats for each row the join reaches."""
        qs = Patient._base_manager.values("pk", "visit__reason")
        assert len(qs) == 3
        with pytest.raises(FieldsealNotSupported, match=r"Visit\.reason"):
            list(qs.distinct())
        assert len(Patient._base_manager.values(
            "visit__pk", "visit__reason").distinct()) == 3

    def test_membership_in_a_subquery_of_keys(self, M):
        qs = M.filter(patient__in=Patient.objects.values("pk"))
        assert qs.count() == 3
        # `Exists` returns no column, whatever the subquery selects.
        assert len(M.select_related("patient").filter(Exists(
            Patient.objects.filter(pk=OuterRef("patient"))
            .values("email")))) == 3


class TestWhatNothingCanSee:
    """Pinned so that a Django that makes one visible is noticed. `docs/12`
    §3.2 lists them."""

    def test_a_plain_subquery_computed_on_by_a_plain_query(self, rows):
        qs = Referral.objects.annotate(e=Cast(
            Subquery(_email_of(Patient._base_manager)), BinaryField()))
        assert qs.exclude(e=ADA.encode()).count() == 3  # 2 is right

    @pytest.mark.skipif(connection.vendor == "postgresql",
                        reason="PostgreSQL 16 has no max(bytea)")
    def test_an_aggregate_over_a_slice(self, rows):
        found = Referral.objects.all()[:3].aggregate(m=Max("patient__email"))
        assert found["m"] in (ADA, GRACE)  # the largest envelope's value


class TestTheReference:
    def test_every_reference_django_builds_is_ours(self):
        field = Patient._meta.get_field("email")
        table = Patient._meta.db_table
        assert type(field.get_col(table)) is EncryptedCol
        assert field.get_col(table) is field.cached_col
        assert type(field.get_col("T3")) is EncryptedCol
        assert type(field.get_col("T3").relabeled_clone(
            {"T3": "U3"})) is EncryptedCol
        assert field.get_col("T3") == field.get_col("T3")
        assert type(Patient._meta.get_field("created").get_col(table)) is Col

    def test_a_pickled_query_keeps_the_check_and_names_no_new_class(self, rows):
        """A process still on an earlier version reads what this one cached."""
        qs = Referral.objects.values("patient__email")
        raw = pickle.dumps(qs.query)
        assert b"EncryptedCol" not in raw and b"columnref" not in raw
        for query in (pickle.loads(raw), copy.deepcopy(qs.query)):
            again = Referral.objects.values("patient__email")
            again.query = query
            assert len(again) == 3
            with pytest.raises(FieldsealNotSupported):
                list(again.distinct())

    def test_an_aggregate_given_the_column_leaves_the_fields_own_alone(
            self, rows):
        """Django marks a copy of the column as part of an aggregate. The copy
        was the object every query of the field shares, so each later count
        raised `FieldError: 'e' is an aggregate` until the process ended."""
        field = Patient._meta.get_field("email")
        col = field.get_col(Patient._meta.db_table)
        assert Patient.objects.aggregate(n=Count(col)) == {"n": 3}
        assert not field.cached_col.is_summary
        assert Patient.objects.annotate(e=F("email")).aggregate(
            n=Count("e")) == {"n": 3}

    @pytest.mark.parametrize("alias", [None, "T3"])
    @pytest.mark.parametrize("copied", [copy.copy, copy.deepcopy])
    def test_a_copy_is_an_object_of_its_own(self, copied, alias):
        field = Patient._meta.get_field("email")
        col = field.get_col(alias or Patient._meta.db_table)
        new = copied(col)
        assert new is not col and type(new) is EncryptedCol
        assert new == col and hash(new) == hash(col)
        assert (new.alias, new.target, new.output_field) == (
            col.alias, field, field)
        new.is_summary = True
        assert not col.is_summary and not field.cached_col.is_summary

    @pytest.mark.parametrize("alias", [None, "T3"])
    def test_a_copy_is_pickled_as_the_column_is(self, alias):
        """As the call to `Field.get_col`, which every version has."""
        col = Patient._meta.get_field("email").get_col(
            alias or Patient._meta.db_table)
        new = copy.copy(col)
        assert new.__reduce__() == col.__reduce__()
        raw = pickle.dumps(new)
        assert b"EncryptedCol" not in raw and b"columnref" not in raw
        again = pickle.loads(raw)
        assert type(again) is EncryptedCol
        assert (again.alias, again.target, again.output_field) == (
            col.alias, col.target, col.output_field)

