"""`&`, `|` and `^` between querysets (#558, `docs/12` §3.2).

Django builds the result from the left queryset and merges only the right
one's SQL, so whatever `FieldsealQuerySet` keeps outside the SQL came from the
left side alone. Every pair below is therefore run in both orders.

The rows, with both index values forged so that each lookup's bucket holds
rows it does not match:

    ==  =====  ========  ================  ===================
    #   email  nickname  email=ada bucket  nickname=neo bucket
    ==  =====  ========  ================  ===================
    1   ada    neo       match             match
    2   grace  neo       collision         match
    3   ada    trinity   match             collision
    4   grace  trinity   collision         collision
    5   bob    neo                         match
    6   bob    NULL
    ==  =====  ========  ================  ===================
"""

from __future__ import annotations

import asyncio
import operator

import pytest
from asgiref.sync import sync_to_async
from django.db import connection, transaction
from django.db.models import (
    Case,
    Count,
    Exists,
    FilteredRelation,
    Max,
    OuterRef,
    Q,
    QuerySet,
    When,
)
from fieldseal.errors import CommitmentInvalid

from fieldseal_django import FieldsealNotSupported, tenant_scope
from fieldseal_django.query import FieldsealQuerySet

from . import test_tenant_lookup as tenants
from .models import Patient, TenantTextInPlace, Visit

pytestmark = pytest.mark.django_db

ADA, GRACE, BOB = "ada@example.com", "grace@example.com", "bob@example.com"
AND, OR, XOR = operator.and_, operator.or_, operator.xor
ALL = {1, 2, 3, 4, 5, 6}


class Rows:
    """The six rows, spoken of by their number above."""

    def __init__(self) -> None:
        made = [Patient.objects.create(email=email, nickname=nickname)
                for email, nickname in (
                    (ADA, "neo"), (GRACE, "neo"), (ADA, "trinity"),
                    (GRACE, "trinity"), (BOB, "neo"), (BOB, None))]
        self.pks = [row.pk for row in made]
        like = Patient.objects.get(pk=self.pks[0])
        self.plain(2, 4).update(email_bidx=like.email_bidx)
        self.plain(3, 4).update(nickname_bidx=like.nickname_bidx)
        for row in made:
            Visit.objects.create(patient=row, reason="x")

    def pk(self, number: int) -> int:
        return self.pks[number - 1]

    def numbers(self, found) -> set[int]:
        return {self.pks.index(getattr(row, "pk", row)) + 1 for row in found}

    def left(self) -> set[int]:
        return self.numbers(Patient.objects.values_list("pk", flat=True))

    def plain(self, *numbers: int):
        return Patient.objects.filter(pk__in=[self.pk(n) for n in numbers])

    def base(self, *numbers: int):
        return Patient._base_manager.filter(
            pk__in=[self.pk(n) for n in numbers])


@pytest.fixture
def rows():
    return Rows()


def ada():
    return Patient.objects.filter(email=ADA)


def neo():
    return Patient.objects.filter(nickname="neo")


def given(queryset, query):
    queryset.query = query
    return queryset


def joined_bucket():
    """A bucket reached through a relation back onto the model itself."""
    return Patient.objects.candidates().filter(visit__patient__email=ADA)


READS = {
    "list": list,
    "iterator": lambda qs: list(qs.iterator()),
    "in_bulk": lambda qs: list(qs.in_bulk().values()),
}


# -- `&` -----------------------------------------------------------------------

BOTH_SIDES = {
    "plain & lookup": (lambda r: (r.plain(1, 2, 6), ada()), {1}),
    "all & lookup": (lambda r: (Patient.objects.all(), ada()), {1, 3}),
    "lookup & plain": (lambda r: (ada(), r.plain(1, 2, 6)), {1}),
    "lookup & lookup": (lambda r: (ada(), neo()), {1}),
    "lookup & lookup, other column first": (lambda r: (neo(), ada()), {1}),
    "lookup & lookup, no common row": (
        lambda r: (ada(), Patient.objects.filter(email=GRACE)), set()),
    "plain & in": (
        lambda r: (r.plain(1, 2, 5),
                   Patient.objects.filter(email__in=[ADA, BOB])), {1, 5}),
    "lookup & plain Django": (lambda r: (ada(), r.base(1, 2, 6)), {1}),
    "null & lookup": (
        lambda r: (Patient.objects.filter(nickname__isnull=False), ada()),
        {1, 3}),
}


@pytest.mark.parametrize("read", READS.values(), ids=READS)
@pytest.mark.parametrize("sides, expected", BOTH_SIDES.values(),
                         ids=BOTH_SIDES)
def test_and_reads_only_rows_that_match_both_sides(
        rows, sides, expected, read):
    a, b = sides(rows)
    assert rows.numbers(read(a & b)) == expected


@pytest.mark.parametrize("sides, expected", BOTH_SIDES.values(),
                         ids=BOTH_SIDES)
def test_and_counts_only_rows_that_match_both_sides(rows, sides, expected):
    a, b = sides(rows)
    assert (a & b).count() == len(expected)
    assert (a & b).exists() is bool(expected)
    first = (a & b).order_by("-pk").first()
    assert rows.numbers([first] if first else []) == set(
        sorted(expected)[-1:])


@pytest.mark.django_db(transaction=True)
def test_and_streams_only_rows_that_match_both_sides(rows):
    async def read():
        found = [row async for row in
                 (rows.plain(1, 2, 6) & ada()).aiterator()]
        # On the worker thread that ran the query, whose connection would
        # otherwise keep the test database from being removed.
        await sync_to_async(lambda: connection.close())()
        return found

    assert rows.numbers(asyncio.run(read())) == {1}


def test_and_get_does_not_find_a_collision(rows):
    both = rows.plain(1, 2) & ada()
    assert both.get().pk == rows.pk(1)
    with pytest.raises(Patient.DoesNotExist):
        both.get(pk=rows.pk(2))


def test_and_in_place_and_chained(rows):
    qs = rows.plain(1, 2, 3, 4)
    qs &= ada()
    qs &= neo()
    assert rows.numbers(qs.order_by("pk")) == {1}
    assert rows.numbers(qs.filter(pk__gt=0)) == {1}


def test_and_leaves_its_operands_as_they_were(rows):
    plain, lookup = rows.plain(1, 2), ada()
    list(plain & lookup)
    assert rows.numbers(plain) == {1, 2}
    assert plain.count() == 2
    assert rows.numbers(lookup) == {1, 3}


@pytest.mark.parametrize("sides", [s for s, _ in BOTH_SIDES.values()],
                         ids=BOTH_SIDES)
@pytest.mark.parametrize("act", [
    lambda qs: qs.update(age=77),
    lambda qs: qs.delete(),
    lambda qs: qs.aggregate(n=Count("pk")),
    lambda qs: qs[:1],
    lambda qs: qs.values("pk"),
    lambda qs: qs.only("pk"),
    lambda qs: qs.latest("created"),
    lambda qs: list(Patient.objects.filter(pk__in=qs)),
    lambda qs: list(Patient.objects.exclude(pk__in=qs)),
    lambda qs: list(Patient.objects.all().difference(qs)),
], ids=["update", "delete", "aggregate", "slice", "values", "only", "latest",
        "embedded", "excluded", "difference"])
def test_and_refuses_what_a_lookup_refuses(rows, sides, act):
    a, b = sides(rows)
    with pytest.raises(FieldsealNotSupported):
        act(a & b)
    assert rows.left() == ALL
    assert not [p for p in Patient.objects.all() if p.age == 77]


@pytest.mark.parametrize("project, name", [
    (lambda qs: qs.only("pk"), "only"),
    (lambda qs: qs.defer("email"), "defer"),
])
def test_and_refuses_a_projection_on_the_left(rows, project, name):
    """The same rule as `only(...).filter(email=...)` (#467)."""
    with pytest.raises(FieldsealNotSupported, match=rf"`{name}\(\)`"):
        project(rows.plain(1, 2)) & ada()


@pytest.mark.parametrize("project, name", [
    (lambda qs: qs.values("created"), "values"),
    (lambda qs: qs.values(), "values"),
    (lambda qs: qs.values_list("created", "pk"), "values_list"),
])
def test_and_refuses_a_projection_on_the_right(rows, project, name):
    """Django takes its columns and not its row type: `[]`, though 1 matches."""
    for right in (rows.plain(1, 2), rows.base(1, 2)):
        with pytest.raises(FieldsealNotSupported) as e:
            ada() & project(right)
        assert f"`{name}()` on the right of `&`" in str(e.value)
        # Not a remedy here: Django cannot build those rows either.
        assert ".candidates()" not in str(e.value)


# -- `|` -----------------------------------------------------------------------

ONE_VERIFIED = {
    "plain, lookup": lambda r: (r.plain(1, 6), ada()),
    "nothing, lookup": lambda r: (Patient.objects.filter(pk=-1), ada()),
    "plain Django, sliced; lookup": lambda r: (
        r.plain(1, 6).order_by("pk")[:1], ada()),
    "lookup, lookup": lambda r: (ada(), neo()),
    "lookup, the same lookup": lambda r: (ada(), ada()),
    "lookup, candidates": lambda r: (ada(), neo().candidates()),
    "lookup, sliced candidates": lambda r: (ada(), neo().candidates()[:2]),
}


@pytest.mark.parametrize("swap", [False, True], ids=["as is", "swapped"])
@pytest.mark.parametrize("sides", ONE_VERIFIED.values(), ids=ONE_VERIFIED)
def test_or_is_refused_with_a_lookup_on_either_side(rows, sides, swap):
    a, b = sides(rows)
    if swap:
        a, b = b, a
    with pytest.raises(FieldsealNotSupported, match=r"`\|` is not available"):
        a | b


def test_or_names_what_to_write_instead(rows):
    """Each remedy the message gives, run."""
    with pytest.raises(FieldsealNotSupported) as e:
        rows.plain(6) | ada()
    message = str(e.value)
    assert "filter(col__in=[a, b])" in message
    assert "pk__in=[o.pk for o in qs]" in message
    assert ".candidates()" in message
    assert ADA not in message
    assert rows.numbers(
        Patient.objects.filter(email__in=[ADA, BOB])) == {1, 3, 5, 6}
    verified = Patient.objects.filter(pk__in=[o.pk for o in ada()])
    assert rows.numbers(rows.plain(6) | verified) == {1, 3, 6}
    assert rows.numbers(
        rows.plain(6) | ada().candidates()) == {1, 2, 3, 4, 6}


def test_or_without_a_blind_index_is_served(rows):
    assert rows.numbers(rows.plain(1, 2) | rows.plain(2, 6)) == {1, 2, 6}
    null = Patient.objects.filter(nickname=None)
    assert rows.numbers(null | rows.plain(1)) == {1, 6}
    assert rows.numbers(rows.plain(1) | null) == {1, 6}


@pytest.mark.parametrize("op", [OR, XOR], ids=["|", "^"])
def test_a_union_started_from_none_keeps_the_lookup(rows, op):
    """`qs = Model.objects.none(); qs |= ...`: Django hands back the other
    operand, so its own checks still hold."""
    for combined in (op(Patient.objects.none(), ada()),
                     op(ada(), Patient.objects.none())):
        assert rows.numbers(combined) == {1, 3}
        with pytest.raises(FieldsealNotSupported):
            combined.delete()
    assert not (Patient.objects.none() & ada())
    assert not (ada() & neo().none())


# -- `^` -----------------------------------------------------------------------

@pytest.mark.parametrize("swap", [False, True], ids=["as is", "swapped"])
@pytest.mark.parametrize("filtered", [
    ada,
    lambda: ada().candidates(),
    lambda: ada().candidates().order_by("pk")[:3],
    joined_bucket,
    lambda: Patient.objects.filter(pk__in=ada().candidates()),
    lambda: Patient.objects.filter(
        pk__in=Patient.objects.values("pk").union(
            ada().candidates().values("pk"))),
], ids=["lookup", "candidates", "sliced candidates", "joined candidates",
        "embedded candidates", "embedded union"])
def test_xor_is_refused_over_a_blind_index(rows, filtered, swap):
    """XOR subtracts, so `.candidates()` does not lift it (G24)."""
    for plain in (rows.plain(1, 2, 6), rows.base(1, 2, 6)):
        a, b = (filtered(), plain) if swap else (plain, filtered())
        with pytest.raises(FieldsealNotSupported, match=r"`\^` is not avail"):
            a ^ b


def picked(path="pk"):
    return Exists(ada().candidates().filter(pk=OuterRef(path)))


#: No WHERE of these compares a blind index, and it still decides their rows
#: (#570). The first gave 3, 4, 5 and 6 against `all()`, for 2, 4, 5 and 6.
CHOSEN = {
    "slice": lambda m: m.order_by(picked().desc(), "pk")[:2],
    "rest of a slice": lambda m: m.order_by(picked().desc(), "pk")[2:],
    "slice by a Case": lambda m: m.order_by(Case(
        When(pk__in=ada().candidates(), then=0), default=1), "pk")[:2],
    # Always built by Django's own: ours refuses the condition (#585).
    "filtered relation": lambda m: given(m.all(), Patient._base_manager.annotate(
        seen=FilteredRelation("visit", condition=Q(picked()))).filter(
            seen__isnull=False).query),
    "groups below": lambda m: m.filter(pk__in=Visit._base_manager.annotate(
        q=picked("patient")).values("q").annotate(
            p=Max("patient")).values("p")),
}


@pytest.mark.parametrize("swap", [False, True], ids=["as is", "swapped"])
@pytest.mark.parametrize("chosen", CHOSEN.values(), ids=CHOSEN)
def test_xor_is_refused_when_a_bucket_decides_the_rows(rows, chosen, swap):
    for manager in (Patient._base_manager, Patient.objects):
        for plain in (Patient.objects.all(), rows.plain(1, 2, 6)):
            a, b = plain, chosen(manager)
            if swap:
                a, b = b, a
            with pytest.raises(FieldsealNotSupported,
                               match=r"`\^` is not avail"):
                a ^ b


@pytest.mark.parametrize("swap", [False, True], ids=["as is", "swapped"])
def test_xor_is_refused_when_a_slice_is_ordered_by_an_alias(rows, swap):
    """Only a plain queryset can hold the alias: ours refuses it."""
    a, b = rows.plain(1, 2, 6), Patient._base_manager.alias(
        z=picked()).order_by("-z", "pk")[:2]
    with pytest.raises(FieldsealNotSupported, match=r"`\^` is not avail"):
        b ^ a if swap else a ^ b


def test_or_with_a_plain_slice_that_a_bucket_decides(rows):
    """Ascending, it keeps the rows that are *not* in the bucket: 5 and 6 for
    2 and 4. Our own queryset is served, and stays known as a bucket."""
    order = picked().asc(), "pk"
    with pytest.raises(FieldsealNotSupported, match="no fieldseal layer"):
        rows.plain(6) | Patient._base_manager.order_by(*order)[:2]
    both = rows.plain(1) | Patient.objects.order_by(*order)[:2]
    assert rows.numbers(both) == {1, 5, 6}
    with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
        Patient.objects.exclude(pk__in=both)


def test_xor_without_a_blind_index_is_served(rows):
    assert rows.numbers(rows.plain(1, 2) ^ rows.plain(2, 6)) == {1, 6}
    assert rows.numbers(rows.base(1, 2) ^ rows.plain(2, 6)) == {1, 6}
    assert rows.numbers(rows.plain(1, 2) ^ rows.base(2, 6)) == {1, 6}


# -- `.candidates()` on a side -------------------------------------------------

def test_a_lookup_stays_verified_beside_candidates(rows):
    """Calling `.candidates()` on one side opts that side out, not the other,
    in either order and whether `.candidates()` came before the filter."""
    late, early = ada().candidates(), Patient.objects.candidates().filter(
        email=ADA)
    for bucket in (late, early):
        for both in (bucket & neo(), neo() & bucket):
            assert rows.numbers(both) == {1, 2}
            assert both.count() == 2
            with pytest.raises(FieldsealNotSupported):
                both.delete()
            with pytest.raises(FieldsealNotSupported):
                both.update(age=77)
            assert rows.numbers(both.candidates()) == {1, 2, 3, 4}
    assert rows.numbers(joined_bucket() & neo()) == {1, 2}
    assert rows.numbers(Patient.objects.candidates() & ada()) == {1, 3}
    assert rows.left() == ALL


BUCKETS = {
    "plain & candidates": (
        lambda r: r.plain(1, 2, 6) & ada().candidates(), {1, 2}),
    "candidates & plain": (
        lambda r: ada().candidates() & r.plain(1, 2, 6), {1, 2}),
    "candidates & candidates": (
        lambda r: ada().candidates() & neo().candidates(), {1, 2, 3, 4}),
    "plain & joined": (lambda r: r.plain(1, 2, 6) & joined_bucket(), {1, 2}),
    "plain | candidates": (
        lambda r: r.plain(1, 6) | ada().candidates(), {1, 2, 3, 4, 6}),
    "candidates | plain": (
        lambda r: ada().candidates() | r.plain(1, 6), {1, 2, 3, 4, 6}),
    "candidates | candidates": (
        lambda r: ada().candidates() | neo().candidates(), {1, 2, 3, 4, 5}),
    "plain | joined": (
        lambda r: r.plain(6) | joined_bucket(), {1, 2, 3, 4, 6}),
    "plain | sliced": (
        lambda r: r.plain(6) | ada().candidates().order_by("pk")[:2],
        {1, 2, 6}),
    "sliced | plain": (
        lambda r: ada().candidates().order_by("pk")[:2] | r.plain(6),
        {1, 2, 6}),
    "sliced plain | candidates": (
        lambda r: r.plain(5, 6).order_by("pk")[:1] | ada().candidates(),
        {1, 2, 3, 4, 5}),
    "sliced joined | plain": (
        lambda r: joined_bucket().order_by("pk")[:2] | r.plain(6), {1, 2, 6}),
    "sliced (plain | candidates) | plain": (
        lambda r: (r.plain(6) | ada().candidates()).order_by("pk")[:2]
        | r.plain(5), {1, 2, 5}),
    "(sliced | plain) & plain": (
        lambda r: (ada().candidates().order_by("pk")[:2] | r.plain(6))
        & r.plain(1, 2, 5), {1, 2}),
    "sliced | candidates": (
        lambda r: neo().candidates().order_by("-pk")[:1] | ada().candidates(),
        {1, 2, 3, 4, 5}),
}


@pytest.mark.parametrize("build, expected", BUCKETS.values(), ids=BUCKETS)
def test_candidates_combine_as_buckets(rows, build, expected):
    """What `.candidates()` hands over, and everywhere a bucket may not go."""
    both = build(rows)
    assert isinstance(both, FieldsealQuerySet)
    assert rows.numbers(both) == expected
    assert both.count() == len(expected)
    assert both.distinct().count() == both.all()[:9].count() == len(expected)
    assert rows.numbers(Patient.objects.filter(pk__in=both)) == expected
    assert rows.numbers(rows.base(*ALL).filter(pk__in=both)) == expected
    with pytest.raises(FieldsealNotSupported):
        list(Patient.objects.exclude(pk__in=both))
    with pytest.raises(FieldsealNotSupported):
        list(Patient.objects.filter(pk__gt=0).difference(both))
    with pytest.raises(FieldsealNotSupported):
        both ^ rows.plain(1)


@pytest.mark.parametrize("build", [
    lambda r: Patient.objects.all() & ada().candidates(),
    lambda r: ada().candidates() & Patient.objects.all(),
    lambda r: r.plain(1) | ada().candidates(),
], ids=["plain & candidates", "candidates & plain", "|"])
def test_a_plain_manager_still_subtracts_a_bucket(rows, build):
    """The residue `docs/12` §3.2 states: nobody of ours reads the position,
    whether the operand is `.candidates()` or a combination with it."""
    assert rows.numbers(rows.base(*ALL).exclude(
        pk__in=ada().candidates())) == {5, 6}
    assert rows.numbers(rows.base(*ALL).exclude(pk__in=build(rows))) == {5, 6}
    with pytest.raises(FieldsealNotSupported):
        Patient.objects.exclude(pk__in=build(rows))


def test_a_sliced_left_side_keeps_djangos_own_refusals(rows):
    """Re-rooted on our class before Django looked, a sliced `union()` went
    through, and with it a bucket no later `exclude()` saw."""
    union = rows.plain(6).union(ada().candidates()).order_by("pk")[:3]
    with pytest.raises(TypeError, match="combined queryset"):
        union | rows.plain(5)
    with pytest.raises(TypeError, match="same values"):
        Patient.objects.values("pk")[:1] | rows.plain(6)
    assert rows.numbers(rows.plain(5, 6).order_by("pk")[:1]
                        | rows.plain(1)) == {1, 5}


@pytest.mark.parametrize("build", [
    lambda r: Patient.objects.all() & neo().candidates(),
    lambda r: r.plain(6) | neo().candidates(),
    lambda r: r.plain(6)[:1] | neo().candidates(),
], ids=["&", "|", "sliced |"])
def test_a_later_filter_is_verified_as_on_the_left_side(rows, build):
    """`.candidates()` on the right does not turn verification off for what
    is filtered afterwards, as it did not before #558."""
    assert rows.numbers(build(rows).filter(email=ADA)) == {1, 3}


@pytest.mark.parametrize("build", [
    lambda r: ada().candidates() | r.plain(6),
    lambda r: ada().candidates().order_by("pk")[:4] | r.plain(6),
    lambda r: ada().candidates() & r.plain(1, 2, 3, 4),
], ids=["|", "sliced |", "&"])
def test_a_later_filter_is_a_bucket_too_after_candidates_on_the_left(
        rows, build):
    assert rows.numbers(build(rows).filter(nickname="neo")) == {1, 2, 3, 4}


# -- a side with no fieldseal layer --------------------------------------------

@pytest.mark.parametrize("op", [AND, OR, XOR], ids=["&", "|", "^"])
@pytest.mark.parametrize("unlayered", [
    lambda: Patient._base_manager.filter(email=ADA),
    lambda: Patient._base_manager.exclude(email=ADA),
    lambda: Patient._base_manager.filter(visit__patient__email=ADA),
    lambda: QuerySet(Patient).filter(email__in=[ADA]),
], ids=["filter", "exclude", "joined", "QuerySet"])
def test_an_encrypted_filter_of_a_plain_queryset_is_refused(
        rows, unlayered, op):
    """Alone it is refused when it compiles (#118). On the right of a
    `FieldsealQuerySet` it compiled under that one's marks, and passed."""
    for ours in (Patient.objects.all(), ada().candidates()):
        with pytest.raises(FieldsealNotSupported):
            list(op(ours, unlayered()))
        with pytest.raises(FieldsealNotSupported):
            list(op(unlayered(), ours))


@pytest.mark.parametrize("op", [AND, OR, XOR], ids=["&", "|", "^"])
@pytest.mark.parametrize("unlayered", [
    lambda b: Patient._base_manager.filter(pk__in=b),
    lambda b: Patient._base_manager.exclude(pk__in=b),
    lambda b: Patient._base_manager.filter(~Exists(b.filter(pk=OuterRef("pk")))),
], ids=["filter", "exclude", "Exists"])
def test_a_bucket_embedded_in_a_plain_queryset_is_refused(rows, unlayered, op):
    """The `exclude()` was served without rows 2 and 4, and the `filter()`
    left no mark that the result is a bucket."""
    for ours in (Patient.objects.all(), rows.plain(6), ada().candidates()):
        with pytest.raises(FieldsealNotSupported):
            op(ours, unlayered(ada().candidates()))


@pytest.mark.parametrize("build", [
    lambda r, b: Patient.objects.all() & Patient.objects.filter(pk__in=b),
    lambda r, b: Patient.objects.filter(pk__in=b) & Patient.objects.all(),
    lambda r, b: r.plain(2) | Patient.objects.filter(pk__in=b),
], ids=["&", "& swapped", "|"])
def test_a_combination_that_embeds_a_bucket_is_one(rows, build):
    both = build(rows, ada().candidates())
    assert rows.numbers(both) == {1, 2, 3, 4}
    assert rows.numbers(Patient.objects.filter(pk__in=both)) == {1, 2, 3, 4}
    with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
        list(Patient.objects.exclude(pk__in=both))
    with pytest.raises(FieldsealNotSupported, match="subtracts a queryset"):
        list(Patient.objects.difference(both))


@pytest.mark.parametrize("op", [AND, OR], ids=["&", "|"])
@pytest.mark.parametrize("act", [
    list, lambda qs: qs.count(), lambda qs: qs.update(age=77),
    lambda qs: qs.delete()], ids=["list", "count", "update", "delete"])
def test_a_plain_queryset_on_the_left_is_refused(rows, op, act):
    # `update()` compiles inside `mark_for_rollback_on_error`.
    with pytest.raises(FieldsealNotSupported), transaction.atomic():
        act(op(rows.base(1, 2, 6), ada()))
    assert rows.left() == ALL


@pytest.mark.parametrize("op", [AND, OR, XOR], ids=["&", "|", "^"])
def test_other_operands_are_djangos_to_refuse(rows, op):
    with pytest.raises((TypeError, AttributeError)):
        op(rows.plain(1), 3)
    with pytest.raises(TypeError):
        op(rows.plain(1), Visit.objects.all())
    for ours in (ada(), ada().candidates(), rows.plain(1)):
        with pytest.raises(TypeError, match="different base models"):
            op(ours, Visit.objects.all())
        for union in (Patient.objects.union(rows.plain(1)),
                      Patient._base_manager.filter(email=ADA).union(
                          rows.base(1))):
            with pytest.raises(TypeError, match="combined queryset"):
                op(ours, union)
            with pytest.raises(TypeError, match="combined queryset"):
                op(union, ours)
    with pytest.raises(TypeError):
        op(None, rows.plain(1))


# -- the tenant hint (#556) ----------------------------------------------------

@pytest.mark.parametrize("swap", [False, True], ids=["as is", "swapped"])
def test_the_tenant_hint_follows_the_lookup(swap):
    value = tenants._store()
    with tenant_scope("a"):
        sides = [TenantTextInPlace.objects.all(),
                 TenantTextInPlace.objects.filter(secret=value)]
        a, b = reversed(sides) if swap else sides
        with pytest.raises(CommitmentInvalid) as e:
            list(a & b)
        tenants._named(e)
        mine = TenantTextInPlace.objects.filter(tenant="a")
        a, b = (sides[1], mine) if swap else (mine, sides[1])
        assert [row.secret for row in a & b] == [value]


def test_the_tenant_hint_follows_sliced_candidates():
    """The one read a union of buckets makes over a tenant-bound column."""
    value = tenants._store()
    with tenant_scope("a"):
        bucket = TenantTextInPlace.objects.filter(secret=value).candidates()
        nothing = TenantTextInPlace.objects.filter(pk=-1)
        for both in (bucket[:99] | nothing, nothing | bucket[:99]):
            with pytest.raises(CommitmentInvalid) as e:
                list(both)
            tenants._named(e)
