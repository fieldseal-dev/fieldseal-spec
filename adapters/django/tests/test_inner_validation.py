"""The inner field's validation through `full_clean()` (#476).

`Encrypted(inner)` promises that the inner field keeps its validation. The
form path always kept it, because `formfield()` returns the inner field's
form field; `full_clean()` did not, because Django runs a model field's own
`validators` and `validate()`, and the outer field had neither. On `dev` at
e67cfcc `Patient(email="not-an-email").full_clean()` passed, and so did an
address past `EmailField`'s 254 characters.
"""

from __future__ import annotations

import pytest
from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import EmailValidator, MaxLengthValidator
from django.db import models

from fieldseal_django import Encrypted

from .models import Patient

pytestmark = pytest.mark.django_db

#: 312 characters: past the inner `EmailField`'s default `max_length` of 254.
LONG_EMAIL = "a" * 300 + "@example.com"


def _patient(**overrides: object) -> Patient:
    """A `Patient` whose other fields all pass, so an error names one field."""
    values: dict[str, object] = {
        "email": "ada@example.com", "note": "", "age": 36, "nickname": "ada"}
    values.update(overrides)
    return Patient(**values)


def _errors(patient: Patient) -> dict[str, list[str]]:
    with pytest.raises(ValidationError) as e:
        patient.full_clean()
    return e.value.message_dict


class TestFullClean:
    def test_a_valid_patient_passes(self):
        _patient().full_clean()

    def test_an_invalid_email_is_refused(self):
        assert list(_errors(_patient(email="not-an-email"))) == ["email"]

    def test_an_email_past_the_inner_max_length_is_refused(self):
        errors = _errors(_patient(email=LONG_EMAIL))
        assert list(errors) == ["email"]
        assert any("254" in m for m in errors["email"])

    def test_a_char_value_past_the_inner_max_length_is_refused(self):
        errors = _errors(_patient(nickname="n" * 101))
        assert list(errors) == ["nickname"]
        assert any("100" in m for m in errors["nickname"])

    def test_a_blank_value_is_refused_where_the_inner_field_is_not_blank(self):
        errors = _errors(_patient(email=""))
        assert list(errors) == ["email"]

    def test_a_blank_value_passes_where_the_inner_field_is_blank(self):
        _patient(note="").full_clean()

    def test_none_passes_on_a_nullable_column(self):
        # `null` and `blank` are the outer field's: `note` is `null=True` on
        # the outer field only, and the inner `TextField` is not nullable.
        field = Patient._meta.get_field("note")
        assert field.null and not field.inner.null
        assert field.clean(None, _patient()) is None

    def test_the_unindexable_refusal_keeps_its_wording(self):
        """The inner check runs after the §10.2 one, so a value both refuse
        gets the §10.2 message, not the inner field's."""
        errors = _errors(_patient(nickname="͸" * 101))
        assert list(errors) == ["nickname"]
        assert not any("100" in m for m in errors["nickname"])


class TestTheValidatorsList:
    """`validators` is what DRF's `ModelSerializer` and other code built on a
    model field read; it was empty."""

    def test_it_carries_the_inner_fields_validators(self):
        kinds = {type(v) for v in Patient._meta.get_field("email").validators}
        assert {EmailValidator, MaxLengthValidator} <= kinds

    def test_a_validator_passed_to_the_outer_field_still_runs(self):
        def no_q(value: str) -> None:
            if "q" in value:
                raise ValidationError("no q")

        field = Encrypted(models.CharField(max_length=10), validators=[no_q],
                          column_uuid="018f3c2e-0000-7000-8000-0000000004f6")
        assert field.validators[-1] is no_q
        assert MaxLengthValidator in {type(v) for v in field.validators}
        with pytest.raises(ValidationError, match="no q"):
            field.clean("q", None)
        with pytest.raises(ValidationError):
            field.clean("x" * 11, None)
        assert field.clean("ok", None) == "ok"


class TestTheInnerValidate:
    def test_inner_choices_hold(self):
        field = Encrypted(
            models.CharField(max_length=5, choices=[("a", "A"), ("b", "B")]),
            column_uuid="018f3c2e-0000-7000-8000-0000000004f7")
        assert field.clean("a", None) == "a"
        with pytest.raises(ValidationError) as e:
            field.clean("c", None)
        assert e.value.code == "invalid_choice"

    def test_a_non_editable_field_is_not_validated_by_the_inner_field(self):
        field = Encrypted(
            models.CharField(max_length=5, choices=[("a", "A")]),
            editable=False,
            column_uuid="018f3c2e-0000-7000-8000-0000000004f8")
        assert field.clean("c", None) == "c"


class TestTheFormPathIsUnchanged:
    """The form already validated through the inner form field; adding the
    model-side check must not report one error twice."""

    def test_a_model_form_reports_the_email_error_once(self):
        class PatientForm(forms.ModelForm):
            class Meta:
                model = Patient
                fields = ["email", "note", "age", "nickname"]

        form = PatientForm(data={"email": LONG_EMAIL, "note": "", "age": 36,
                                 "nickname": "ada"})
        assert not form.is_valid()
        assert list(form.errors) == ["email"]
        assert len(form.errors["email"]) == len(set(form.errors["email"]))


class TestTheInnerErrorMessages:
    """`Field.run_validators` swaps a validator's message for the running
    field's `error_messages[code]`. The outer field runs the inner
    validators, so it needs the inner field's messages (#476 review)."""

    def _field(self, inner: models.Field, **kwargs: object) -> Encrypted:
        return Encrypted(inner, column_uuid="018f3c2e-0000-7000-8000-0000000004f9",
                         **kwargs)

    def _messages(self, field: models.Field, value: object) -> list[str]:
        with pytest.raises(ValidationError) as e:
            field.clean(value, None)
        return e.value.messages

    def test_a_custom_invalid_message_on_the_inner_field_is_used(self):
        inner = models.EmailField(error_messages={"invalid": "Bad email, custom."})
        assert self._messages(inner, "nope") == ["Bad email, custom."]
        assert self._messages(self._field(inner), "nope") == ["Bad email, custom."]

    def test_a_custom_max_length_message_on_the_inner_field_is_used(self):
        inner = models.CharField(max_length=3,
                                 error_messages={"max_length": "Too long, custom."})
        assert self._messages(self._field(inner), "abcd") == ["Too long, custom."]

    def test_a_custom_blank_message_on_the_inner_field_is_used(self):
        inner = models.CharField(max_length=3,
                                 error_messages={"blank": "Fill it in, custom."})
        assert self._messages(self._field(inner), "") == ["Fill it in, custom."]

    def test_a_message_passed_to_the_outer_field_wins(self):
        inner = models.EmailField(error_messages={"invalid": "Inner."})
        field = self._field(inner, error_messages={"invalid": "Outer."})
        assert self._messages(field, "nope") == ["Outer."]

    def test_the_inner_messages_stay_out_of_the_migration(self):
        inner = models.EmailField(error_messages={"invalid": "Bad email, custom."})
        _, _, _, kwargs = self._field(inner).deconstruct()
        assert "error_messages" not in kwargs
