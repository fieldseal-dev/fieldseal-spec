"""A window function beside a lookup (`docs/12` §3.2).

The database computes it over every row whose index value matches, and spec
§7.5 re-verification drops the collisions afterwards. The rows are
`test_combined_querysets.Rows`: 1 and 3 hold ada's address, and 2 and 4 share
its index value, so a count over the lookup said 4 on each of 2 rows.
"""

from __future__ import annotations

import pytest
from django.db.models import (
    Case,
    Count,
    F,
    OuterRef,
    Q,
    Subquery,
    When,
    Window,
)
from django.db.models.functions import Coalesce, Lag, Rank, RowNumber

from fieldseal_django import FieldsealNotSupported

from .models import Patient, Visit
from .test_combined_querysets import ADA, Rows, ada
from .test_query_handover import given

pytestmark = pytest.mark.django_db

objects = Patient.objects


@pytest.fixture
def rows():
    return Rows()


def total():
    return Window(Count("pk"))


WINDOWS = {
    "a count": total,
    "a partition": lambda: Window(Count("pk"), partition_by="nickname_bidx"),
    "a row number": lambda: Window(RowNumber(), order_by="pk"),
    "a rank": lambda: Window(Rank(), order_by="created"),
    "the row before": lambda: Window(Lag("pk"), order_by="pk"),
    "in a sum": lambda: total() + 1,
    "in a function": lambda: Coalesce(total(), 0),
    "in a condition": lambda: Case(When(pk__gt=0, then=total()), default=0),
}

SHAPES = {
    "after the lookup": lambda w: ada().annotate(n=w),
    "before the lookup": lambda w: objects.annotate(n=w).filter(email=ADA),
    "before a lookup in a Q": lambda w: objects.annotate(n=w).filter(
        Q(email__in=[ADA])),
    "before complex_filter": lambda w: objects.annotate(n=w).complex_filter(
        Q(email=ADA)),
    "alias()": lambda w: ada().alias(n=w),
    "through a name": lambda w: objects.alias(w=w).annotate(
        n=F("w")).filter(email=ADA),
    "order_by()": lambda w: ada().order_by(w),
    "order_by() before": lambda w: objects.order_by(w).filter(email=ADA),
    "on the left of &": lambda w: objects.annotate(n=w) & ada(),
    "ordering the right of &": lambda w: ada() & objects.order_by(w),
    "from a query": lambda w: given(
        objects.all(), Patient._base_manager.annotate(n=w).query).filter(email=ADA),
}


@pytest.mark.parametrize("shape", SHAPES.values(), ids=SHAPES)
@pytest.mark.parametrize("window", WINDOWS.values(), ids=WINDOWS)
def test_a_window_beside_a_lookup_is_refused(rows, window, shape):
    with pytest.raises(FieldsealNotSupported, match="A window function") as e:
        list(shape(window()))
    assert ADA not in str(e.value)


def test_the_two_ways_out_the_message_names(rows):
    checked = objects.filter(pk__in=[row.pk for row in ada()])
    assert [row.n for row in checked.annotate(n=total())] == [2, 2]
    bucket = ada().candidates().annotate(n=total())
    assert [row.n for row in bucket] == [4, 4, 4, 4]


def test_a_window_with_no_lookup_is_served(rows):
    assert {row.n for row in objects.annotate(n=total())} == {6}
    null = objects.filter(nickname=None).annotate(n=total())
    assert [row.n for row in null] == [1]


@pytest.mark.parametrize("read", [
    list, len, lambda qs: qs.count(), lambda qs: qs.exists(),
    lambda qs: list(qs.iterator()), lambda qs: qs.in_bulk(),
], ids=["list", "len", "count", "exists", "iterator", "in_bulk"])
def test_a_query_that_holds_both_is_refused_when_it_is_read(rows, read):
    """No method of ours saw the window: a plain queryset, or the caller, put
    it on the query."""
    plain = given(Patient._base_manager.all(), ada().query).annotate(n=total())
    added = ada()
    added.query.add_annotation(total(), "n")
    for qs in (given(objects.all(), plain.query), added):
        with pytest.raises(FieldsealNotSupported, match="window function"):
            read(qs)


def test_a_window_over_the_rows_of_a_subquery_is_served(rows):
    """It counts the visits of one patient, and no other row of the lookup."""
    visits = Subquery(Visit.objects.filter(patient=OuterRef("pk")).annotate(
        w=total()).values("w")[:1])
    for found in (ada().annotate(n=visits),
                  objects.annotate(n=visits).filter(email=ADA)):
        assert rows.numbers(found) == {1, 3}
        assert {row.n for row in found} == {1}


def test_an_ordering_that_was_replaced_does_not_count(rows):
    found = objects.order_by(total()).order_by("pk").filter(email=ADA)
    assert rows.numbers(found) == {1, 3}


def test_an_aggregate_of_each_row_is_served(rows):
    found = ada().annotate(n=Count("visit"))
    assert rows.numbers(found) == {1, 3} and {row.n for row in found} == {1}
