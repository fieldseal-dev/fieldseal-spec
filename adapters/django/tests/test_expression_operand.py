"""An expression as the operand of a lookup or a write on an encrypted column (#468).

`codec.to_bytes` rendered whatever it was given. For `filter(email=F("nickname"))`
the index value in the SQL was the hash of the text
`"Col(tests_patient, tests.Patient.nickname)"`, and the query returned `[]` with
no error; `filter(email=Value("ada@example.com"))` missed a row that exists the
same way. An index cannot compare two columns and the core cannot encrypt an
expression, so the codec refuses one. Every hashing and encrypting path
reaches it, and each test here pins one of those paths.
"""

from __future__ import annotations

import pytest
from django.db import connection
from django.db.models import F, Q, Value
from django.db.models.functions import Lower

from fieldseal_django import codec
from fieldseal_django.errors import FieldsealNotSupported

from .models import Patient

pytestmark = pytest.mark.django_db

SECRET = "ada@example.com"


@pytest.fixture
def ada() -> Patient:
    # Both columns hold the same value, so a comparison of the two columns,
    # had one been possible, would have matched this row.
    return Patient.objects.create(email=SECRET, nickname=SECRET, note=SECRET)


def _refused(make) -> FieldsealNotSupported:
    with pytest.raises(FieldsealNotSupported) as e:
        list(make())
    # This refusal and not another one: the codec's.
    assert "an expression (" in str(e.value)
    # Spec §9: the refusal never carries a value.
    assert SECRET not in str(e.value)
    return e.value


EXPRESSIONS = {
    "F": lambda: F("nickname"),
    "Value": lambda: Value(SECRET),
    "function": lambda: Lower("nickname"),
}


@pytest.mark.parametrize("make_expr", EXPRESSIONS.values(), ids=EXPRESSIONS)
class TestIndexedLookup:
    def test_exact(self, ada, make_expr):
        _refused(lambda: Patient.objects.filter(email=make_expr()))

    def test_exact_inside_a_q(self, ada, make_expr):
        # AND, which is served; an OR over an encrypted term is refused
        # before the operand is looked at.
        _refused(lambda: Patient.objects.filter(
            Q(email=make_expr()) & Q(pk__gt=0)))

    def test_in_list(self, ada, make_expr):
        _refused(lambda: Patient.objects.filter(email__in=[make_expr()]))

    def test_in_list_with_a_literal_beside_it(self, ada, make_expr):
        _refused(lambda: Patient.objects.filter(
            email__in=["grace@example.com", make_expr()]))

    def test_candidates(self, ada, make_expr):
        _refused(lambda: Patient.objects.filter(email=make_expr()).candidates())

    def test_get(self, ada, make_expr):
        _refused(lambda: [Patient.objects.get(email=make_expr())])


def test_value_refusal_says_to_pass_the_plain_value(ada):
    err = _refused(lambda: Patient.objects.filter(email=Value(SECRET)))
    assert "plain value" in str(err)


def test_the_plain_value_still_matches(ada):
    """The remedy the message gives."""
    assert list(Patient.objects.filter(email=SECRET)) == [ada]
    assert list(Patient.objects.filter(email__in=[SECRET])) == [ada]


class TestCodecAndFieldPaths:
    """The paths below the query layer, called directly, so a later change
    to the query layer cannot route around the codec unnoticed."""

    @pytest.mark.parametrize("make_expr", EXPRESSIONS.values(), ids=EXPRESSIONS)
    def test_codec_refuses_an_expression(self, make_expr):
        field = Patient._meta.get_field("email")
        with pytest.raises(FieldsealNotSupported, match=r"an expression \("):
            codec.to_bytes(field.inner, make_expr())

    @pytest.mark.parametrize("name", ["email", "note", "age"])
    def test_every_logical_type_refuses(self, name):
        field = Patient._meta.get_field(name)
        with pytest.raises(FieldsealNotSupported, match=r"an expression \("):
            codec.to_bytes(field.inner, F("nickname"))

    def test_index_operand(self):
        """`index_operand` passes a `str` on a string column straight
        through; an expression is not a `str`, so it reaches the codec."""
        field = Patient._meta.get_field("email")
        with pytest.raises(FieldsealNotSupported, match=r"an expression \("):
            field.index_operand(F("nickname"))

    def test_get_db_prep_value(self):
        """The encrypting path: an expression must not be sealed as its
        text."""
        field = Patient._meta.get_field("email")
        with pytest.raises(FieldsealNotSupported, match=r"an expression \("):
            field.get_db_prep_value(Value(SECRET), connection)

    def test_index_column_derive(self):
        """The index sibling's own derivation, used by `update()` and
        `bulk_update()`."""
        sibling = Patient._meta.get_field("email_bidx")
        with pytest.raises(FieldsealNotSupported, match=r"an expression \("):
            sibling.derive(F("nickname"))
