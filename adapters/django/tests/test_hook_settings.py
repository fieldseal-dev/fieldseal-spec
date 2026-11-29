"""`FIELDSEAL["ON_WARNING"]` and `FIELDSEAL["METRICS"]` (#306 item 2).

The core's two client hooks (`docs/09` §2, built in the Python core by
#223), passed to `Fieldseal(...)` as they are. Also pinned here: the system
check's routing of a failed client build, which these settings made more
likely to be wrong -- a refused hook, like a refused `WRITE_SUITE`, used to be
reported as E003, "the core refused an index declaration".
"""

from __future__ import annotations

import contextlib
import warnings

import pytest
from django.conf import settings
from django.test import override_settings
from fieldseal.errors import (
    FieldsealWarning,
    NotCiphertext,
    ReadModeWarning,
    StaticKeyProviderWarning,
)

from fieldseal_django.apps import build_client, get_client, reset_client
from fieldseal_django.errors import FieldsealConfigurationError
from fieldseal_django.signals import plaintext_read_counts

from .models import Patient
from .test_checks import _client, _model_declarations
from .test_index_check_review import _mti_models
from .test_plaintext_read_signal import patient, plant


def _ids(issues):
    return sorted(i.id for i in issues)


def _issues(apps=None):
    from fieldseal_django.checks import check_fieldseal

    return check_fieldseal(apps=apps)


@contextlib.contextmanager
def fieldseal(**changes):
    """The test settings with `changes` applied, and a client built from
    them on first use."""
    cfg = {**settings.FIELDSEAL, **changes}
    try:
        with override_settings(FIELDSEAL=cfg):
            reset_client()
            yield
    finally:
        reset_client()


class Recorder:
    """A `METRICS` object with both methods."""

    def __init__(self):
        self.plaintext_reads = 0
        self.decrypt_errors: list[str] = []

    def plaintext_read(self):
        self.plaintext_reads += 1

    def decrypt_error(self, code):
        self.decrypt_errors.append(code)


# -- ON_WARNING --------------------------------------------------------------


def test_on_warning_receives_the_static_key_provider_warning_instead_of_warnings():
    got: list[FieldsealWarning] = []
    with fieldseal(ON_WARNING=got.append), \
            warnings.catch_warnings(record=True) as shown:
        warnings.simplefilter("always")
        get_client()
    assert [type(w) for w in got] == [StaticKeyProviderWarning]
    assert not [w for w in shown if issubclass(w.category, FieldsealWarning)]


def test_on_warning_receives_the_read_mode_warning():
    got: list[FieldsealWarning] = []
    with fieldseal(ON_WARNING=got.append, READ_MODE="permissive"):
        get_client()
    assert [type(w) for w in got] == [ReadModeWarning,
                                     StaticKeyProviderWarning]


def test_an_on_warning_that_raises_escalates_at_build_and_is_E010():
    """docs/09 §8.2: a raising handler makes the warning a hard failure."""
    def escalate(w):
        raise w

    with fieldseal(ON_WARNING=escalate):
        with pytest.raises(StaticKeyProviderWarning):
            build_client()
        ids = _ids(_issues())
    assert "fieldseal.E010" in ids
    assert "fieldseal.E003" not in ids


def test_a_non_callable_on_warning_is_E007_not_E003():
    """The core refuses it (`CONFIGURATION_ERROR`); the adapter does not
    repeat the rule, and the check reports it as configuration."""
    with fieldseal(ON_WARNING="log"):
        issues = _issues()
    assert "fieldseal.E003" not in _ids(issues)
    [e007] = [i for i in issues if i.id == "fieldseal.E007"]
    assert "on_warning must be a callable" in e007.msg


# -- METRICS -----------------------------------------------------------------


@pytest.mark.django_db
def test_metrics_receives_decrypt_errors_by_code():
    pk = patient(note="seen")
    plant(pk, "note", b"legacy note")
    m = Recorder()
    with fieldseal(METRICS=m, READ_MODE="strict"):
        with pytest.raises(NotCiphertext):
            Patient.objects.get(pk=pk)
    assert m.decrypt_errors == ["NOT_CIPHERTEXT"]
    assert m.plaintext_reads == 0


@pytest.mark.django_db
@pytest.mark.filterwarnings("ignore::fieldseal.errors.ReadModeWarning")
def test_metrics_plaintext_reads_equal_the_per_field_counts():
    """#306's question about #246: the two count the same reads at the same
    point, so with the adapter as the client's only reader the hook's calls,
    the core's `plaintext_reads` and the per-field counts agree. Neither
    feeds the other."""
    pks = [patient(note="seen", age=36) for _ in range(3)]
    plant(pks[0], "note", b"legacy one")
    plant(pks[1], "note", b"legacy two")
    plant(pks[1], "age", b"36")
    m = Recorder()
    with fieldseal(METRICS=m, READ_MODE="permissive"):
        assert len(list(Patient.objects.filter(pk__in=pks))) == 3
        counts = plaintext_read_counts()
        assert m.plaintext_reads == 3
        assert get_client().plaintext_reads == 3
        assert sum(counts.values()) == 3
    assert m.decrypt_errors == []


def test_a_metrics_class_instead_of_an_instance_is_E007_not_E003():
    with fieldseal(METRICS=Recorder):
        issues = _issues()
    assert "fieldseal.E003" not in _ids(issues)
    assert "fieldseal.E007" in _ids(issues)


# -- with FIELDSEAL["CLIENT"] -----------------------------------------------


@pytest.mark.parametrize("key, value", [
    ("ON_WARNING", lambda w: None),
    ("METRICS", Recorder()),
])
def test_a_hook_with_a_supplied_client_is_refused(key, value):
    """`build_client` returns a supplied client without reading other keys,
    so the hook would change nothing, silently."""
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={"CLIENT": client, key: value}):
        with pytest.raises(FieldsealConfigurationError,
                           match=f"{key}.*cannot be combined"):
            build_client()
        issues = _issues()
    [e007] = [i for i in issues if i.id == "fieldseal.E007"]
    assert key in e007.msg and "cannot be combined" in e007.msg


@pytest.mark.parametrize("key, value", [
    ("KEY_PROVIDER", lambda: None),
    ("READ_MODE", "strict"),
    ("ALLOWED_SUITES", {0xFF01}),
    ("WRITE_SUITE", 0xFF01),
    ("ARM_PROVISIONAL_SUITES", True),
])
def test_a_client_setting_with_a_supplied_client_is_refused(key, value):
    """#322: the same rule as the hooks. `READ_MODE = "strict"` beside a
    client built `permissive` read plaintext while the settings said
    strict."""
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={"CLIENT": client, key: value}):
        with pytest.raises(FieldsealConfigurationError,
                           match=f"{key}.*cannot be combined"):
            build_client()
        issues = _issues()
    [e007] = [i for i in issues if i.id == "fieldseal.E007"]
    assert key in e007.msg and "cannot be combined" in e007.msg


def test_every_ignored_key_is_named_at_once():
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={**settings.FIELDSEAL, "CLIENT": client}):
        with pytest.raises(FieldsealConfigurationError) as e:
            build_client()
    for key in ("KEY_PROVIDER", "READ_MODE", "ALLOWED_SUITES", "WRITE_SUITE",
                "ARM_PROVISIONAL_SUITES"):
        assert key in str(e.value)


def test_the_warm_keys_with_a_supplied_client_pass():
    """The adapter reads these itself, whoever built the client."""
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={
            "CLIENT": client, "WARM_ON_READY": False, "WARM_TENANTS": []}):
        assert build_client() is client
        ids = _ids(_issues())
    assert "fieldseal.E007" not in ids


def test_a_client_setting_that_is_not_a_client_is_E007_not_E003():
    with override_settings(FIELDSEAL={"CLIENT": lambda: object()}):
        ids = _ids(_issues())
    assert "fieldseal.E007" in ids
    assert "fieldseal.E003" not in ids


# -- the check's routing ----------------------------------------------------


def test_a_write_suite_outside_allowed_suites_is_E007_not_E003():
    """The pre-existing misroute #310 listed: a refused client configuration
    read "the core refused an index declaration"."""
    with fieldseal(WRITE_SUITE=0x0001):
        issues = _issues()
    assert "fieldseal.E003" not in _ids(issues)
    [e007] = [i for i in issues if i.id == "fieldseal.E007"]
    assert "write_suite must be in allowed_suites" in e007.msg


def _bad_index_apps(**index):
    """An isolated registry with one model, `Bad`, whose `BlindIndex` takes
    `index` over a valid declaration."""
    from django.db import models
    from django.test.utils import isolate_apps

    from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta

    from .models import COL_EMAIL, TABLE_PATIENT

    with isolate_apps("tests") as apps:
        class Bad(models.Model):
            email = Encrypted(
                models.EmailField(), column_uuid=COL_EMAIL,
                index=BlindIndex(**{"suite_id": 0xFF01,
                                    "projected_population": 100_000,
                                    **index}))
            email_bidx = Encrypted.index_column("email")

            fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

    return apps


def test_an_index_refused_by_the_core_is_still_E003_with_a_bad_setting():
    """Both wrong: the index is reported, under E003. The configuration
    follows once the index is fixed, one refusal at a time."""
    apps = _bad_index_apps(truncate_bits=63)
    with fieldseal(METRICS=Recorder):
        issues = _issues(apps)
    [e003] = [i for i in issues if i.id == "fieldseal.E003"]
    assert "Bad.email (BlindIndex 'exact')" in e003.msg
    assert "fieldseal.E007" not in _ids(issues)


@pytest.mark.parametrize("key, value", [
    ("READ_MODE", "strict"),
    ("METRICS", Recorder()),
])
def test_an_index_refused_by_the_core_is_still_E003_beside_a_client(
        key, value):
    """#322: a setting combined with `CLIENT` is refused before the build,
    and that refusal must not hide a model declaration the core refuses."""
    apps = _bad_index_apps(truncate_bits=63)
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={"CLIENT": client, key: value}):
        issues = _issues(apps)
    [e003] = [i for i in issues if i.id == "fieldseal.E003"]
    assert "Bad.email (BlindIndex 'exact')" in e003.msg
    assert "fieldseal.E007" not in _ids(issues)


def test_a_declaration_whose_validation_raises_TypeError_is_E003():
    """The core refuses the configuration first, so the check re-validates
    the declarations inside its handler. An unhashable `normalize` raises
    `TypeError` there, not `ConfigurationError`, and `manage.py check` must
    still report rather than crash."""
    apps = _bad_index_apps(normalize=["nfc-casefold-v1"])
    with fieldseal(METRICS=Recorder):
        issues = _issues(apps)
    [e003] = [i for i in issues if i.id == "fieldseal.E003"]
    assert "Bad.email (BlindIndex 'exact')" in e003.msg


def test_a_client_that_fails_over_a_model_declaration_is_E003_not_E007():
    """A CLIENT callable that passes the models' declarations is refused by
    the core over the model's index. That is E003's condition, as E006 would
    report it had the client built, and the message names the field."""
    apps = _bad_index_apps(truncate_bits=63)
    with override_settings(
            FIELDSEAL={"CLIENT": lambda: _client(_model_declarations(apps))}):
        issues = _issues(apps)
    [e003] = [i for i in issues if i.id == "fieldseal.E003"]
    assert "Bad.email (BlindIndex 'exact')" in e003.msg
    assert "fieldseal.E007" not in _ids(issues)


def test_an_inherited_index_is_no_E003_when_a_client_fails():
    """With CLIENT, two model declarations of one index are no fault (E006
    compares by key), so a CLIENT that fails for its own reason is E007
    alone."""
    apps, _, _ = _mti_models()
    with override_settings(FIELDSEAL={"CLIENT": lambda: object()}):
        ids = _ids(_issues(apps))
    assert "fieldseal.E007" in ids
    assert "fieldseal.E003" not in ids


def test_an_on_warning_that_raises_stops_warm_on_ready():
    """`docs/12` §7: with WARM_ON_READY the client is built in `ready()`, and
    the escalated warning stops the process there. Any other warming failure
    warns and continues, and before #310's review this one did too, reading
    as a KMS failure."""
    from fieldseal_django.apps import FieldsealConfig

    def escalate(w):
        raise w

    with fieldseal(ON_WARNING=escalate, WARM_ON_READY=True,
                   WARM_TENANTS=["t1"]):
        app = FieldsealConfig.create("fieldseal_django")
        with pytest.raises(StaticKeyProviderWarning):
            app._warm_on_ready()


def test_a_key_combined_with_a_client_stops_warm_on_ready():
    """#322 review: the refusal is no transient condition, so it stops the
    process in `ready()` instead of warning that warming failed and
    pointing at the key service."""
    from fieldseal_django.apps import FieldsealConfig

    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={
            "CLIENT": client, "READ_MODE": "strict",
            "WARM_ON_READY": True, "WARM_TENANTS": ["t1"]}):
        app = FieldsealConfig.create("fieldseal_django")
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            with pytest.raises(FieldsealConfigurationError,
                               match="READ_MODE.*cannot be combined"):
                app._warm_on_ready()


def test_an_unknown_key_beside_a_client_is_still_E007_first():
    """#322 review: only the combination refusal defers to a refused index.
    An unknown key is E007 with or without `CLIENT`."""
    apps = _bad_index_apps(truncate_bits=63)
    client = _client(_model_declarations())
    with override_settings(FIELDSEAL={"CLIENT": client, "READMODE": "x"}):
        issues = _issues(apps)
    [e007] = [i for i in issues if i.id == "fieldseal.E007"]
    assert "READMODE" in e007.msg
    assert "fieldseal.E003" not in _ids(issues)


def test_an_index_inherited_through_multi_table_inheritance_is_still_E003():
    """Two declarations of one index, which the core refuses when it
    registers them. `docs/12` §6 lists it under E003."""
    apps, _, _ = _mti_models()
    issues = _issues(apps)
    [e003] = [i for i in issues if i.id == "fieldseal.E003"]
    assert "duplicate index declaration" in e003.msg
    assert "MtiChild.email" in e003.msg and "MtiParent.email" in e003.msg
