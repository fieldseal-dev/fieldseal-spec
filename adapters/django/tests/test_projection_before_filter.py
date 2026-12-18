"""#467: a projection *before* an encrypted filter is refused, as after one.

`filter(email=v).values("pk")` was refused, because `values()` checks for
§7.5 obligations. `values("pk").filter(email=v)` was not: the projection ran
on a queryset with no obligations yet, and re-verification then read the
encrypted field off dict or tuple rows, found nothing, and dropped every
row. The caller got `[]`, `0`, `False`, `None` or `DoesNotExist`, with
nothing raised. `only()` and `defer()` returned the right rows in that order,
at one extra query per candidate to fetch the deferred column back; they are
refused too, so that the order of two calls does not change the answer and
`docs/12` §3.2's table holds as written.
"""

from __future__ import annotations

import pytest
from django.db.models.query import ValuesIterable

from fieldseal_django.errors import FieldsealNotSupported

from .models import Patient

pytestmark = pytest.mark.django_db

ADA = "ada@example.com"


@pytest.fixture
def rows():
    return [
        Patient.objects.create(email=ADA, note="a", age=36),
        Patient.objects.create(email="grace@example.com", note="g", age=45),
    ]


PROJECTIONS = {
    "values": (lambda qs: qs.values("pk"), "values"),
    "values_with_field": (lambda qs: qs.values("pk", "email"), "values"),
    "values_bare": (lambda qs: qs.values(), "values"),
    "values_list": (lambda qs: qs.values_list("pk"), "values_list"),
    "values_list_flat": (lambda qs: qs.values_list("pk", flat=True),
                         "values_list"),
    "values_list_named": (lambda qs: qs.values_list("pk", named=True),
                          "values_list"),
    "only": (lambda qs: qs.only("pk"), "only"),
    "only_with_field": (lambda qs: qs.only("pk", "email"), "only"),
    "defer": (lambda qs: qs.defer("email"), "defer"),
    "defer_other": (lambda qs: qs.defer("note"), "defer"),
}

FILTERS = {
    "filter": lambda qs: qs.filter(email=ADA),
    "filter_in": lambda qs: qs.filter(email__in=[ADA]),
    "get": lambda qs: qs.get(email=ADA),
    "complex_filter": lambda qs: qs.complex_filter({"email": ADA}),
}


@pytest.mark.parametrize("project", PROJECTIONS.values(), ids=PROJECTIONS)
@pytest.mark.parametrize("apply", FILTERS.values(), ids=FILTERS)
def test_projection_then_filter_refuses(rows, project, apply):
    projection, method = project
    with pytest.raises(FieldsealNotSupported) as e:
        apply(projection(Patient.objects.all()))
    assert f"`{method}()`" in str(e.value)
    assert "order of the two calls" in str(e.value)


@pytest.mark.parametrize("project", PROJECTIONS.values(), ids=PROJECTIONS)
def test_filter_then_projection_still_refuses(rows, project):
    projection, method = project
    with pytest.raises(FieldsealNotSupported) as e:
        projection(Patient.objects.filter(email=ADA))
    assert f"`{method}()`" in str(e.value)


@pytest.mark.parametrize("project", PROJECTIONS.values(), ids=PROJECTIONS)
def test_candidates_before_the_filter_lifts_it(rows, project):
    projection, _ = project
    qs = projection(Patient.objects.all()).candidates().filter(email=ADA)
    assert qs.count() >= 1
    assert len(list(qs)) >= 1


@pytest.mark.parametrize("project", PROJECTIONS.values(), ids=PROJECTIONS)
def test_a_projection_with_no_encrypted_filter_is_untouched(rows, project):
    projection, _ = project
    qs = projection(Patient.objects.all()).filter(pk=rows[0].pk)
    assert len(list(qs)) == 1
    # `IS NULL` on the envelope column records no obligation either.
    assert projection(Patient.objects.all()).filter(
        email__isnull=False).count() == 2


@pytest.mark.parametrize("project", [
    lambda qs: qs.defer("email"),
    lambda qs: qs.only("pk"),
], ids=["defer", "only"])
def test_defer_none_is_not_a_projection(rows, project):
    """`defer(None)` clears `only()` too, which is the way out docs/12 gives
    a model whose default manager defers a column."""
    found = project(Patient.objects.all()).defer(None).filter(email=ADA)
    assert [p.pk for p in found] == [rows[0].pk]


def test_a_projected_row_reaching_verification_raises(rows):
    """The backstop in `_matches`: whatever route changes the row shape
    without passing through `values()` or `values_list()`, verification
    raises rather than reading `None` off every row and dropping it. The
    route is simulated here with the iterable class `values()` installs."""
    qs = Patient.objects.filter(email=ADA)._chain()
    qs._iterable_class = ValuesIterable
    with pytest.raises(FieldsealNotSupported) as e:
        list(qs)
    assert "projected rows" in str(e.value)
    qs = Patient.objects.filter(email=ADA)._chain()
    qs._iterable_class = ValuesIterable
    with pytest.raises(FieldsealNotSupported):
        qs.exists()


def test_the_unprojected_filter_still_answers(rows):
    assert [p.pk for p in Patient.objects.filter(email=ADA)] == [rows[0].pk]
    assert Patient.objects.filter(email=ADA).count() == 1
