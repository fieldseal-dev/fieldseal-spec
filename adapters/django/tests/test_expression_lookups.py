"""#464 and #466: lookups that reached an encrypted column round the side.

**#464.** Keyword lookups (`filter(email=v)`) are compiled through the
field's own `get_lookup`, which rewrites `exact`/`in` onto the blind index
and refuses the rest. A *positional* lookup expression
(`filter(Exact(F("email"), v))`), or one inside a `Q`, is built from
Django's own lookup class and never asks the field: it compiled to a
comparison of the envelope column against the plaintext, which went to the
database as a query parameter -- and into its statement log, which spec §2.3
puts in scope. The rows came back wrong too: `[]` for a filter, every row
for an exclusion.

**#466.** A name that `annotate()`/`alias()` binds to an encrypted column
(`alias(e=F("email"))`) was "not ours" to every walk that judges a name,
because those walks looked at model fields only. Filtering through it
reached the blind index with no §7.5 obligation, so a §7.4 collision came
back as a match, and an exclusion dropped the row that should have stayed.
The same blind spot let `order_by`, a byte-reading function, an aggregate
`filter=` and a `When(...)` through. Separately, `update()` never judged a
`When` condition in its values, so `update(x=Case(When(email=v, ...)))`
wrote to a colliding row -- and an `update()` has no rows to re-verify.

Every refusal here is raised before any SQL runs, so nothing reaches the
database; `TestNothingReachesTheDatabase` asserts that directly.
"""

from __future__ import annotations

import pytest
from django.db import connection
from django.db.models import (
    BooleanField,
    Case,
    Count,
    F,
    IntegerField,
    Q,
    Value,
    When,
)
from django.db.models.functions import Length, Lower
from django.db.models.lookups import (
    Exact,
    GreaterThan,
    IContains,
    In,
    IsNull,
)
from django.test.utils import CaptureQueriesContext

from fieldseal_django.errors import FieldsealNotSupported

from .models import Patient, Visit
from .test_l2 import _forge_collision

pytestmark = pytest.mark.django_db

ADA = "ada@example.com"


@pytest.fixture
def rows():
    return [
        Patient.objects.create(email=ADA, note="a", age=36),
        Patient.objects.create(email="grace@example.com", note="g", age=45,
                               nickname="gh"),
        Patient.objects.create(email="alan@example.com", note="t", age=41),
    ]


@pytest.fixture
def collided(rows):
    """rows[1] shares rows[0]'s index value: a §7.4 bucket of two."""
    _forge_collision(onto=rows[1], like=rows[0])
    return rows


def _bidx(row):
    return Patient.objects.get(pk=row.pk).email_bidx


# -- #464: positional lookup expressions --------------------------------------

POSITIONAL = {
    "exact": lambda: Exact(F("email"), ADA),
    "reversed": lambda: Exact(Value(ADA), F("email")),
    "icontains": lambda: IContains(F("email"), "ada"),
    "greater-than": lambda: GreaterThan(F("email"), "a"),
    "in": lambda: In(F("email"), [ADA]),
    "no-index column": lambda: Exact(F("note"), "a"),
    "computed lhs": lambda: Exact(Lower(F("email")), ADA),
}


class TestPositionalLookupsAreRefused:
    """Each shape from the issue's table, through each entry point."""

    @pytest.mark.parametrize("make", POSITIONAL.values(), ids=POSITIONAL)
    def test_filter(self, rows, make):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(make())

    @pytest.mark.parametrize("make", POSITIONAL.values(), ids=POSITIONAL)
    def test_exclude(self, rows, make):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.exclude(make())

    @pytest.mark.parametrize("make", POSITIONAL.values(), ids=POSITIONAL)
    def test_inside_a_q(self, rows, make):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(Q(make()))
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(~Q(make()))
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(Q(make()) | Q(pk=rows[2].pk))

    def test_complex_filter(self, rows):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.complex_filter(Q(Exact(F("email"), ADA)))

    def test_get(self, rows):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.get(Exact(F("email"), ADA))

    def test_candidates_does_not_lift_it(self, rows):
        """Not a verification refusal: the plaintext would still be sent."""
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.candidates().filter(Exact(F("email"), ADA))

    def test_a_relation_traversal(self, rows):
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Visit.objects.filter(Exact(F("patient__email"), ADA))

    def test_through_an_alias(self, rows):
        """Manuel's correction 1: the alias resolved to nothing."""
        with pytest.raises(FieldsealNotSupported):
            Patient.objects.alias(e=F("email")).filter(Exact(F("e"), ADA))

    def test_on_the_index_column(self, collided):
        """Case B: served the unverified bucket, although
        `email_bidx__exact` is refused."""
        b = _bidx(collided[0])
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(Exact(F("email_bidx"), b))
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(Q(Exact(F("email_bidx"), b)))
        with pytest.raises(FieldsealNotSupported, match="positional"):
            Patient.objects.filter(Exact(Value(b), F("email_bidx")))

    def test_a_when_condition_inside_a_positional_case(self, rows):
        cond = Case(When(email=ADA, then=Value(True)), default=Value(False),
                    output_field=BooleanField())
        with pytest.raises(FieldsealNotSupported):
            Patient.objects.filter(cond)


class TestWhatStaysServed:
    def test_isnull_on_a_bare_encrypted_column(self, rows):
        """Manuel's correction 1: `IS NULL` reads the envelope column's own
        null-ness and is exact, as the keyword form `nickname__isnull` is."""
        null = Patient.objects.filter(IsNull(F("nickname"), True))
        assert {p.pk for p in null} == {rows[0].pk, rows[2].pk}
        not_null = Patient.objects.filter(Q(IsNull(F("nickname"), False)))
        assert [p.pk for p in not_null] == [rows[1].pk]
        assert ({p.pk for p in Patient.objects.exclude(
            IsNull(F("nickname"), True))} == {rows[1].pk})

    def test_isnull_on_the_index_column(self, rows):
        null = Patient.objects.filter(IsNull(F("nickname_bidx"), True))
        assert {p.pk for p in null} == {rows[0].pk, rows[2].pk}

    def test_positional_lookups_on_plain_columns(self, rows):
        found = Patient.objects.filter(Exact(F("pk"), rows[1].pk))
        assert [p.pk for p in found] == [rows[1].pk]
        found = Patient.objects.filter(email=ADA).filter(
            GreaterThan(F("pk"), 0))
        assert [p.pk for p in found] == [rows[0].pk]

    def test_keyword_lookups_are_unchanged(self, collided):
        found = Patient.objects.filter(email=ADA)
        assert [p.pk for p in found] == [collided[0].pk]


class TestNothingReachesTheDatabase:
    """The issue's harm is the plaintext in the statement and its log, so
    assert on the SQL, not only on the exception."""

    @pytest.mark.parametrize("make", POSITIONAL.values(), ids=POSITIONAL)
    def test_no_statement_is_sent(self, rows, make):
        with CaptureQueriesContext(connection) as ctx:
            with pytest.raises(FieldsealNotSupported):
                list(Patient.objects.filter(make()))
            with pytest.raises(FieldsealNotSupported):
                list(Patient.objects.exclude(make()))
        assert ctx.captured_queries == []


# -- #466: names bound by annotate()/alias() ----------------------------------


class TestFilteringThroughAnAnnotation:
    """The issue's table, with a forced collision. Every row used to reach
    the blind index with no obligation recorded."""

    @pytest.mark.parametrize("bind", ["annotate", "alias"])
    @pytest.mark.parametrize("pred", [
        lambda: {"e": ADA},
        lambda: {"e__in": [ADA]},
        lambda: {"e__exact": ADA},
    ], ids=["exact", "in", "exact-explicit"])
    def test_filter_is_refused(self, collided, bind, pred):
        qs = getattr(Patient.objects, bind)(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(**pred())
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(Q(**pred()))

    def test_count_and_get(self, collided):
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(e=ADA).count()
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.get(e=ADA)

    def test_values_expression(self, collided):
        with pytest.raises(FieldsealNotSupported, match="alias"):
            list(Patient.objects.values(e=F("email")).filter(e=ADA))

    def test_exclusions(self, collided):
        """Used to return `[]`: the row that should stay was dropped."""
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.exclude(e=ADA)
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(~Q(e=ADA))

    def test_candidates_does_not_lift_it(self, collided):
        qs = Patient.objects.candidates().alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(e=ADA)

    def test_a_chained_alias(self, collided):
        qs = Patient.objects.alias(e=F("email")).alias(f=F("e"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(f=ADA)

    def test_through_a_relation(self, collided):
        qs = Visit.objects.alias(e=F("patient__email"))
        with pytest.raises(FieldsealNotSupported, match="alias"):
            qs.filter(e=ADA)

    def test_the_direct_form_still_verifies(self, collided):
        found = Patient.objects.annotate(e=F("email")).filter(email=ADA)
        assert [(p.pk, p.e) for p in found] == [(collided[0].pk, ADA)]


class TestWhatAnAnnotationMayStillDo:
    def test_a_bare_annotation_selects_the_decrypted_value(self, rows):
        got = {p.pk: p.e for p in Patient.objects.annotate(e=F("email"))}
        assert got[rows[0].pk] == ADA

    def test_isnull_through_an_alias(self, rows):
        found = Patient.objects.alias(n=F("nickname")).filter(n__isnull=False)
        assert [p.pk for p in found] == [rows[1].pk]

    def test_an_alias_of_a_plain_column(self, rows):
        found = Patient.objects.alias(k=F("pk")).filter(k=rows[2].pk)
        assert [p.pk for p in found] == [rows[2].pk]

    def test_ordering_by_an_alias_of_the_index_column(self, rows):
        assert len(Patient.objects.alias(b=F("email_bidx")).order_by("b")) == 3

    def test_a_plain_count(self, rows):
        assert Patient.objects.aggregate(n=Count("email"))["n"] == 3


class TestTheOtherRefusalsSeeTheAlias:
    """Manuel's comment on #466: with only the filter refused, these four
    still went through an alias while their direct forms were refused."""

    def test_aggregate_filter(self, collided):
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="encrypted column"):
            qs.aggregate(n=Count("pk", filter=Q(e=ADA)))

    def test_when_condition(self, collided):
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="When"):
            qs.annotate(h=Case(When(e=ADA, then=Value(1)), default=Value(0),
                               output_field=IntegerField()))

    def test_order_by(self, rows):
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="envelope"):
            qs.order_by("e")
        with pytest.raises(FieldsealNotSupported, match="envelope"):
            qs.order_by(F("e").desc())

    def test_byte_reading_function(self, rows):
        qs = Patient.objects.alias(e=F("email"))
        with pytest.raises(FieldsealNotSupported, match="envelope bytes"):
            qs.annotate(h=Length("e"))

    def test_distinct_and_grouping_over_a_values_expression(self, rows):
        with pytest.raises(FieldsealNotSupported, match="distinct"):
            Patient.objects.values(e=F("email")).distinct()
        with pytest.raises(FieldsealNotSupported, match="GROUP BY"):
            Patient.objects.values(e=F("email")).annotate(n=Count("pk"))


# -- #466: update() with a condition on an encrypted column -------------------


class TestUpdateWithACondition:
    """`update()` has no rows to re-verify, so the condition is refused,
    not verified. Case A updated the colliding row."""

    def test_when_on_an_encrypted_column_is_refused(self, collided):
        before = {p.pk: p.created for p in Patient.objects.all()}
        stamp = before[collided[2].pk]
        with pytest.raises(FieldsealNotSupported, match="When"):
            Patient.objects.update(created=Case(
                When(email=ADA, then=Value(stamp)), default=F("created")))
        with pytest.raises(FieldsealNotSupported, match="When"):
            Patient.objects.update(created=Case(
                When(email=ADA, then=F("created")), default=F("created")))
        assert {p.pk: p.created for p in Patient.objects.all()} == before

    def test_through_an_alias_and_on_candidates(self, collided):
        with pytest.raises(FieldsealNotSupported, match="When"):
            Patient.objects.alias(e=F("email")).update(created=Case(
                When(e=ADA, then=F("created")), default=F("created")))
        with pytest.raises(FieldsealNotSupported, match="When"):
            Patient.objects.candidates().update(created=Case(
                When(email=ADA, then=F("created")), default=F("created")))

    def test_a_positional_condition(self, collided):
        with pytest.raises(FieldsealNotSupported):
            Patient.objects.update(created=Case(
                When(Exact(F("email"), ADA), then=F("created")),
                default=F("created")))

    def test_a_condition_on_a_plain_column_is_served(self, rows):
        stamp = Patient.objects.get(pk=rows[2].pk).created
        n = Patient.objects.update(created=Case(
            When(pk=rows[0].pk, then=Value(stamp)), default=F("created")))
        assert n == 3
        assert Patient.objects.get(pk=rows[0].pk).created == stamp

    def test_bulk_update_is_unaffected(self, collided):
        objs = list(Patient.objects.order_by("pk"))
        objs[0].email = "ada2@example.com"
        objs[1].age = 50
        Patient.objects.bulk_update(objs, ["email", "age"])
        assert [p.pk for p in Patient.objects.filter(
            email="ada2@example.com")] == [objs[0].pk]
