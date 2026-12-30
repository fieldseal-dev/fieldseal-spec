"""A `.candidates()` queryset inside an expression (#585, `docs/12` §3.2).

`filter()` and `exclude()` read the position of a bucket in their own `Q`. The
same `Q` can stand in an expression: the condition of a `When`, of an
aggregate, of a `FilteredRelation`, or an annotation by itself. A query that
then keeps "the rest" lost the rows that only share the index value, with
nothing raised. The rows are `test_combined_querysets.Rows`: 1 and 3 hold
ada's address, 2 and 4 are collisions, so the rest is 2, 4, 5 and 6, and each
query below gave 5 and 6.
"""

from __future__ import annotations

import pytest
from django.core.exceptions import FieldError
from django.db import connection
from django.db.models import (
    BooleanField,
    Case,
    Count,
    Exists,
    ExpressionWrapper,
    F,
    FilteredRelation,
    Func,
    Max,
    Min,
    OuterRef,
    Q,
    Subquery,
    Sum,
    Value,
    When,
)
from django.db.models.functions import Coalesce, NullIf
from django.db.models.lookups import Exact, In

from fieldseal_django import FieldsealNotSupported

from .models import Patient, Referral
from .test_combined_querysets import Rows, ada

pytestmark = pytest.mark.django_db

objects = Patient.objects


@pytest.fixture
def rows():
    return Rows()


def bucket():
    return ada().candidates()


def picked():
    return Exists(bucket().filter(pk=OuterRef("pk")))


def member():
    """A lookup built by hand, which holds the queryset as a plain value."""
    return In(F("pk"), bucket().values("pk"))


def flag(condition):
    return Case(When(condition, then=1), default=0)


def refused(act, *said):
    with connection.execute_wrapper(_nothing_is_sent):
        with pytest.raises(FieldsealNotSupported) as caught:
            act()
    message = str(caught.value)
    for words in ("primary keys", *said):
        assert words in message
    assert ".candidates() does not lift this" in message or "embeds" in message


def _nothing_is_sent(*args):
    raise AssertionError("a statement was sent")


#: The expression negates the bucket itself.
NEGATED = {
    "~Q": lambda: ~Q(pk__in=bucket()),
    "~Q beside another term": lambda: Q(pk__gt=0) & ~Q(pk__in=bucket()),
    "~Q under OR": lambda: Q(pk=0) | ~Q(pk__in=bucket()),
    "a negated group": lambda: ~(Q(pk__gt=0) & Q(pk__in=bucket())),
    "XOR": lambda: Q(pk__gt=0) ^ Q(pk__in=bucket()),
    "~Q over values()": lambda: ~Q(pk__in=bucket().values("pk")),
    "~Q over a queryset that holds one": lambda: ~Q(
        pk__in=objects.filter(pk__in=bucket())),
    "~Q over a list": lambda: ~Q(pk__in=[Subquery(
        bucket().filter(pk=OuterRef("pk")).values("pk"))]),
    "~Exists": lambda: ~picked(),
    "~Q over Exists": lambda: ~Q(picked()),
    "a negated lookup": lambda: ~member(),
    "~Q over a lookup": lambda: ~Q(member()),
    "~Q on the right of a lookup": lambda: Exact(
        Value(True), ~Q(pk__in=bucket())),
    "XOR on the right of a lookup": lambda: Exact(
        Value(True), Q(pk__gt=0) ^ Q(pk__in=bucket())),
}

#: Where a condition can stand. Each keeps the rows the condition is true for.
PLACES = {
    "Case": lambda c: objects.annotate(rest=flag(c)).filter(rest=1),
    "Case, alias()": lambda c: objects.alias(rest=flag(c)).filter(rest=1),
    "Case, values()": lambda c: objects.values("pk", rest=flag(c)).filter(rest=1),
    "Case in a function": lambda c: objects.annotate(
        rest=Coalesce(flag(c), 0)).filter(rest=1),
    "Case in a Case": lambda c: objects.annotate(
        rest=flag(Q(Case(When(c, then=True), default=False,
                         output_field=BooleanField())))).filter(rest=1),
    "ExpressionWrapper": lambda c: objects.annotate(rest=ExpressionWrapper(
        c, output_field=BooleanField())).filter(rest=True),
    "an aggregate": lambda c: objects.annotate(
        n=Count("visit", filter=c)).filter(n=1),
    "filter(Case)": lambda c: objects.filter(Case(
        When(c, then=True), default=False, output_field=BooleanField())),
    "filter(col=Case)": lambda c: objects.filter(
        pk=Case(When(c, then=F("pk")), default=0)),
    "filter(Q(col=Case))": lambda c: objects.filter(
        Q(pk=Case(When(c, then=F("pk")), default=0))),
    "a lookup": lambda c: objects.filter(Exact(Value(True), c)),
    "filter(Q(Case))": lambda c: objects.filter(Q(Case(
        When(c, then=True), default=False, output_field=BooleanField()))),
    "on .candidates()": lambda c: objects.candidates().annotate(
        rest=flag(c)).filter(rest=1),
}


@pytest.mark.parametrize("place", PLACES.values(), ids=PLACES)
@pytest.mark.parametrize("condition", NEGATED.values(), ids=NEGATED)
def test_a_bucket_negated_in_an_expression_is_refused(rows, condition, place):
    refused(lambda: list(place(condition())))


@pytest.mark.parametrize("condition", NEGATED.values(), ids=NEGATED)
def test_a_bare_annotation_and_an_aggregate_over_it(rows, condition):
    refused(lambda: objects.annotate(rest=condition()))
    refused(lambda: objects.aggregate(n=Count("pk", filter=condition())),
            "`aggregate()` negates")
    refused(lambda: objects.aggregate(n=Sum(flag(condition()))),
            "`aggregate()` negates")


@pytest.mark.parametrize("build", [
    lambda: objects.annotate(has=flag(Q(picked()))).filter(has=0),
    lambda: objects.annotate(has=flag(Q(pk=0) | Q(picked()))).filter(has=0),
    lambda: objects.annotate(has=Q(picked())).filter(has=False),
    lambda: objects.annotate(has=flag(Q(pk=Subquery(bucket().filter(
        pk=OuterRef("pk")).values("pk"))))).filter(has=0),
    lambda: objects.annotate(seen=FilteredRelation(
        "visit", condition=Q(picked()))).filter(seen__isnull=True),
    lambda: objects.annotate(seen=FilteredRelation("visit", condition=Q(
        visit__pk__gt=0) & Q(picked()))).filter(seen__isnull=True),
], ids=["Q(Exists)", "under OR", "annotate(Q(Exists))", "Q(col=Subquery)",
        "FilteredRelation", "FilteredRelation beside a term"])
def test_a_wrapped_exists_is_refused_as_a_bare_one(rows, build):
    """`annotate(has=Exists(bucket))` is refused in every position, because the
    name says nothing about where it is used. A `Q` around it hid it."""
    refused(lambda: list(build()), "embeds a queryset")


@pytest.mark.parametrize("build", [
    lambda: objects.exclude(member()),
    lambda: objects.filter(~member()),
    lambda: objects.filter(~Q(member())),
    lambda: objects.filter(Q(pk__gt=0) ^ Q(member())),
    lambda: objects.exclude(Q(member())),
], ids=["exclude", "~", "~Q", "XOR", "exclude(Q)"])
def test_a_lookup_built_by_hand_is_read_too(rows, build):
    """Its right side is not one of its source expressions before Django
    resolves it, so `exclude(In(F("pk"), bucket))` went through."""
    refused(lambda: list(build()))


# -- what stays served ---------------------------------------------------------

def test_a_positive_condition_keeps_the_bucket(rows):
    found = {1, 2, 3, 4}
    assert rows.numbers(objects.filter(member())) == found
    assert rows.numbers(objects.filter(Q(pk=Subquery(bucket().filter(
        pk=OuterRef("pk")).values("pk")[:1])))) == found
    assert objects.aggregate(n=Count("pk", filter=Q(pk__in=bucket()))) == {"n": 4}
    assert objects.aggregate(n=Count("pk", filter=picked())) == {"n": 4}


def test_an_ordering_drops_no_row(rows):
    for key in (flag(~Q(pk__in=bucket())), (~picked()).asc(), flag(Q(picked()))):
        assert len(objects.order_by(key)) == 6


def test_a_negation_with_no_bucket_is_served(rows):
    """`.candidates()` with no filter on an encrypted column has none, and
    neither have the verified primary keys the message asks for."""
    for operand in (objects.candidates().filter(pk__in=rows.pks[:2]),
                    rows.pks[:2], rows.plain(1, 2), rows.base(1, 2)):
        rest = objects.annotate(r=flag(~Q(pk__in=operand))).filter(r=1)
        assert rows.numbers(rest) == {3, 4, 5, 6}
    checked = [row.pk for row in ada()]
    assert rows.numbers(objects.annotate(
        r=flag(~Q(pk__in=checked))).filter(r=1)) == {2, 4, 5, 6}
    assert objects.aggregate(
        n=Count("pk", filter=~Q(pk__in=checked))) == {"n": 4}


# -- an expression that does not say how it is used ----------------------------

def plain():
    return Q(pk__in=bucket())


UNPLACED = {
    "Case": lambda: objects.annotate(has=flag(plain())),
    "Case, the other way round": lambda: objects.annotate(
        has=Case(When(plain(), then=0), default=1)),
    "Case, alias()": lambda: objects.alias(has=flag(plain())),
    "Case, values()": lambda: objects.values("pk", has=flag(plain())),
    "a Q": lambda: objects.annotate(has=plain()),
    "a lookup": lambda: objects.annotate(has=member()),
    "an aggregate": lambda: objects.annotate(n=Count("visit", filter=plain())),
    "filter(Case)": lambda: objects.filter(Case(
        When(plain(), then=False), default=True, output_field=BooleanField())),
    "filter(col=Case)": lambda: objects.filter(
        pk=Case(When(plain(), then=0), default=F("pk"))),
    "filter(Q(col=Case))": lambda: objects.filter(
        Q(pk=Case(When(plain(), then=0), default=F("pk")))),
    "aggregate(Sum(Case))": lambda: objects.aggregate(n=Sum(flag(plain()))),
    "filter(= False)": lambda: objects.filter(Exact(member(), False)),
    "filter(a Q = False)": lambda: objects.filter(Exact(plain(), False)),
    "filter(False =)": lambda: objects.filter(Exact(Value(False), plain())),
    "filter(= False) in a Q": lambda: objects.filter(
        Q(pk=0) | Q(Exact(member(), False))),
    "filter(a function)": lambda: objects.filter(Func(
        member(), template="NOT (%(expressions)s)",
        output_field=BooleanField())),
    "filter(a wrapped function)": lambda: objects.filter(ExpressionWrapper(
        Coalesce(member(), False), output_field=BooleanField())),
    "filter(col=a lookup)": lambda: objects.filter(pk=member()),
    "filter(col=a Q)": lambda: objects.filter(pk=plain()),
    "a count minus a count": lambda: objects.aggregate(
        n=Count("pk") - Count("pk", filter=plain())),
    "a count with = False": lambda: objects.aggregate(
        n=Count("pk", filter=Exact(member(), False))),
    "a count of a condition": lambda: objects.aggregate(
        n=Count(NullIf(member(), Value(False)))),
}


@pytest.mark.parametrize("build", UNPLACED.values(), ids=UNPLACED)
def test_a_condition_that_only_its_use_would_place_is_refused(rows, build):
    """`filter(has=1)` was right and `filter(has=0)` gave 5 and 6."""
    with pytest.raises(FieldsealNotSupported, match="does not say how it is"):
        build()


NAMED = {
    "c = count - F(b)": {"c": lambda: Count("pk") - F("b")},
    "c = F(a) - F(b)": {"a": lambda: Count("pk"), "c": lambda: F("a") - F("b")},
    "by a function": {"c": lambda: Coalesce("b", 0)},
    "by a Case": {"c": lambda: Case(When(b=0, then=1), default=0)},
    "by a Case with a lookup": {
        "c": lambda: Case(When(b__gt=0, then=0), default=1)},
    "by a Case over a Q": {
        "c": lambda: Case(When(Q(pk=0) | Q(b=0), then=1), default=0)},
    "by a comparison": {"c": lambda: Exact(F("b"), 0)},
    "by a comparison's right side": {"c": lambda: Exact(Value(0), F("b"))},
    "in a Q's value": {"c": lambda: Case(When(Q(pk=F("b")), then=1), default=0)},
    "two steps away": {"c": lambda: F("b") + 0, "d": lambda: Count("pk") - F("c")},
}


@pytest.mark.parametrize("more", NAMED.values(), ids=NAMED)
def test_an_aggregate_that_computes_with_one_over_a_bucket_is_refused(rows, more):
    """`c = Count("pk") - F("b")` gave 2 for 4: the subtraction refused in one
    expression, spread over two (review of #634)."""
    built = {name: build() for name, build in more.items()}
    for first in (Count("pk", filter=plain()), Count("pk", filter=member()),
                  Coalesce(Sum("pk", filter=plain()), 0)):
        with pytest.raises(FieldsealNotSupported, match="computes with `"):
            objects.aggregate(b=first, **built)
        with pytest.raises(FieldError, match="Cannot resolve keyword 'b'"):
            objects.aggregate(**built, b=first)


def test_a_positional_aggregate_over_a_bucket_has_no_name(rows):
    with pytest.raises(TypeError, match="require an alias"):
        objects.aggregate(Count("pk", filter=plain()), c=Count("pk"))
    with pytest.raises(FieldsealNotSupported, match="computes with `b`"):
        objects.aggregate(Count("pk"), b=Count("pk", filter=plain()),
                          c=F("pk__count") - F("b"))


def test_a_name_used_before_the_aggregate_is_the_field(rows):
    """Django resolves the aggregates in order, so `pk` in the first is the
    column, whatever the second is called (review of #634)."""
    over = {name: Count("pk", filter=plain())
            for name in ("pk", "visit", "created")}
    for first, second in (
        ({"n": Count("pk")}, "pk"),
        ({"n": Count("visit")}, "visit"),
        ({"n": Count("visit__pk")}, "visit"),
        ({"n": Count("pk", filter=Q(pk__gt=0))}, "pk"),
        ({"n": Count("pk") - Count("visit"), "m": F("n") + 0}, "visit"),
        ({}, "pk"),
    ):
        found = objects.aggregate(**first, **{second: over[second]})
        assert found == {**objects.aggregate(**first), second: 4}
    assert objects.aggregate(
        n=Min("created__year"), created=over["created"])["created"] == 4


@pytest.mark.parametrize("name", ["pk", "visit"])
def test_a_name_used_after_the_aggregate_is_the_aggregate(rows, name):
    """The same two the other way round, and a positional one, which comes
    after every keyword."""
    over = {name: Count("pk", filter=plain())}
    for later in (Count("pk") - F(name), Count(name),
                  Count("created", filter=Q(**{f"{name}__gt": 0}))):
        with pytest.raises(FieldsealNotSupported, match=f"computes with `{name}"):
            objects.aggregate(**over, n=later)
        with pytest.raises(FieldsealNotSupported, match=f"computes with `{name}"):
            objects.aggregate(first=Count("age"), **over, n=later)
    with pytest.raises(FieldsealNotSupported, match=f"computes with `{name}`"):
        objects.aggregate(Count(name), **over)


def test_a_positional_aggregate_takes_the_place_of_its_keyword(rows):
    """Django puts it where a keyword of its name stood, so it can come first,
    and what the keyword held is not asked for."""
    assert objects.aggregate(
        Count("pk"), pk__count=Count("visit"), pk=Count("pk", filter=plain())
    ) == {"pk__count": 6, "pk": 4}
    assert objects.aggregate(
        Count("pk"), pk__count=Count("pk", filter=plain()),
        n=Count("visit") - F("pk__count")) == {"pk__count": 6, "n": 0}


def test_a_name_that_two_aggregates_could_be_is_refused(rows):
    """`F("b__gt")` is the second and `Q(b__gt=5)` compares the first, which
    counts 4 for a match of 2."""
    given = {"b": Count("pk", filter=plain()), "b__gt": Count("visit")}
    for later in (Case(When(b__gt=5, then=1), default=0), F("b__gt") + 0):
        with pytest.raises(FieldsealNotSupported, match="computes with `b__gt`"):
            objects.aggregate(**given, n=later)


def test_aggregates_beside_one_over_a_bucket_are_served(rows):
    """Asked for by name, and computing with each other but not with it."""
    assert objects.aggregate(
        b=Count("pk", filter=plain()), a=Count("pk"), v=Count("visit"),
        d=F("a") - F("v"), top=Max("pk")) == {
            "b": 4, "a": 6, "v": 6, "d": 0, "top": rows.pk(6)}
    assert objects.annotate(b=F("pk")).aggregate(
        n=Count("pk", filter=plain()), low=Min("b")) == {
            "n": 4, "low": rows.pk(1)}
    checked = [row.pk for row in ada()]
    assert objects.aggregate(b=Count("pk", filter=Q(pk__in=checked)),
                             c=Count("pk") - F("b")) == {"b": 2, "c": 4}


def test_the_message_names_the_method_that_was_called(rows):
    for name in ("values", "values_list"):
        with pytest.raises(FieldsealNotSupported, match=rf"`{name}\(\)` holds"):
            getattr(objects, name)(flag(plain()))


def test_a_bucket_with_a_position_is_served(rows):
    found = {1, 2, 3, 4}
    wrapped = ExpressionWrapper(plain(), output_field=BooleanField())
    for condition in (plain(), member(), wrapped, Q(member()),
                      Q(pk=0) | plain(), Q(pk__gt=0) & Q(wrapped)):
        assert rows.numbers(objects.filter(condition)) == found
        assert objects.aggregate(n=Count("pk", filter=condition)) == {"n": 4}
    assert objects.aggregate(n=Coalesce(Sum("pk", filter=plain()), 0)) == {
        "n": sum(rows.pks[:4])}
    assert objects.aggregate(all=Count("pk"), ada=Count("pk", filter=plain())
                             ) == {"all": 6, "ada": 4}


def test_the_ways_out_the_message_names(rows):
    checked = [row.pk for row in ada()]
    has = objects.annotate(has=flag(Q(pk__in=checked)))
    assert rows.numbers(has.filter(has=1)) == {1, 3}
    assert rows.numbers(has.filter(has=0)) == {2, 4, 5, 6}
    assert rows.numbers(objects.filter(pk__in=bucket()).annotate(
        has=flag(Q(pk__gt=0)))) == {1, 2, 3, 4}


# -- what is still not read ----------------------------------------------------

def test_a_model_with_no_encrypted_column_is_a_residue(rows):
    """Django's own queryset builds it, and nobody reads the position."""
    for pk in rows.pks:
        Referral.objects.create(patient_id=pk)
    rest = Referral.objects.annotate(
        rest=flag(~Q(patient__in=bucket()))).filter(rest=1)
    assert rows.numbers(r.patient_id for r in rest) == {5, 6}


def test_a_plain_manager_of_the_model_is_a_residue(rows):
    """The same, on the model itself, and inside a queryset of ours too."""
    rest = Patient._base_manager.annotate(has=flag(plain())).filter(has=0)
    assert rows.numbers(rest) == {5, 6}
    assert rows.numbers(objects.filter(pk__in=rest)) == {5, 6}
