"""The backfill frontend's `clear` job and its check (#333).

`tools/backfill/PROCEDURE.md` §14 is the job, §14.5 the check, and §9 items
8 and 9 the texts it prints. Each test that runs a shared scenario cites its
id in its name (`test_bf46_...`), as in `test_backfill.py`, whose helpers
these share.

The rows are written by the application through the ORM, under each row's
own tenant, so every declared index (A serving, B building) holds a value
before a run, as it does in a deployment whose scope is being shredded.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import itertools
import json
import unicodedata

import pytest
from django.conf import settings
from django.db import connection
from django.test import override_settings

from fieldseal_django import tenant_scope
from fieldseal_django.apps import reset_client
from fieldseal_django.backfill import BackfillError, clear, config, encrypt, state
from fieldseal_django.backfill.report import (
    CLEAR_END,
    CLEAR_START,
    NO_ROW_IN_SCOPE,
    NO_STATE_TABLE,
)
from tests.models import (
    ReindexDoc,
    ReindexTenant,
    TenantBinaryInPlace,
    TenantMixed,
    TenantTextInPlace,
    TenantUuidInPlace,
)

from .backfill_cutoff import drive_cut_off
from .test_backfill import (
    CLEAR_EXAMPLE,
    CLEAR_HASH,
    FAST,
    RAMP_KILL,
    Kill,
    all_raw,
    assert_no_leak,
    command,
    drive,
    permissive,  # noqa: F401 - a fixture
    plant,
    raw,
    state_dump,
    state_tables,  # noqa: F401 - the autouse fixture
)
from .test_backfill_reindex import b_changed, column_hex, plant_run, runs, table
from .test_backfill_reindex import go as reindex_go
from .test_backfill_reindex import seed as reindex_seed
from .test_backfill_reindex import values as reindex_values

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

INDEXES = ("secret_bidx", "secret_next")


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """Run times one second apart, as in `test_backfill_reindex`."""
    start = dt.datetime(2026, 11, 30, tzinfo=dt.UTC)
    ticks = itertools.count()
    monkeypatch.setattr(state, "now", lambda: (
        start + dt.timedelta(seconds=next(ticks))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"))


# -- helpers --

def seed(rows):
    """`(tenant, value)` rows of `ReindexTenant`, each written by the
    application under its own tenant, so A and B are both set. A None tenant
    is written under 9 and then cleared: its index values stay."""
    keys = []
    for tenant, value in rows:
        with tenant_scope(str(9 if tenant is None else tenant)):
            obj = ReindexTenant.objects.create(
                tenant=9 if tenant is None else tenant, region=7,
                secret=value)
        if tenant is None:
            plant(ReindexTenant, obj.pk, "tenant", None)
        keys.append(obj.pk)
    return keys


def two_tenants():
    ones = [f"one-{i:02d}@clear.example" for i in range(12)]
    twos = [f"two-{i:02d}@clear.example" for i in range(5)]
    keys = seed([(1, v) for v in ones] + [(1, None)]
                + [(2, v) for v in twos] + [(None, "none@clear.example")])
    return ones, twos, keys[:13], keys[13:18], keys[18]


def begin(model=ReindexTenant, columns=None, tenant="tenant", **scope):
    p = encrypt.clear_plan(model, columns, tenant, **scope)
    return p, encrypt.new_run(p)


def go(model=ReindexTenant, columns=None, tenant="tenant", **kwargs):
    scope = {k: kwargs.pop(k) for k in ("scope", "scope_hex", "all_rows")
             if k in kwargs}
    p, run = begin(model, columns, tenant, **scope)
    return drive(p, run, **kwargs)


def resume(run_id, **kwargs):
    from django.apps import apps as django_apps

    scope = {k: kwargs.pop(k) for k in ("scope", "scope_hex") if k in kwargs}
    run = state.load_run(connection, run_id)
    p = encrypt.plan_for(run, list(django_apps.get_models()), **scope)
    return drive(p, run, resumed=True, **kwargs)


def check(model=ReindexTenant, columns=None, tenant="tenant", **scope):
    p = encrypt.clear_plan(model, columns, tenant, check=True, **scope)
    return clear.check(p, FAST)


def clear_command(*args, model="tests.ReindexTenant"):
    return command("clear", model, "--rows-per-second", "100000",
                   "--batch-size", "10", *args)


def report_of(out):
    return json.loads(out.splitlines()[-1])


def rows_of(model, keys, columns):
    return {k: tuple(raw(model, k, c) for c in columns) for k in keys}


def lookup(value, tenant):
    with tenant_scope(str(tenant)):
        return [o.pk for o in ReindexTenant.objects.filter(secret=value)]


# -- BF-46: one tenant's rows --

def test_bf46_clear_one_tenant_clears_its_rows_and_nothing_else():
    ones, twos, scope_keys, other_keys, none_key = two_tenants()
    before = table(ReindexTenant)
    assert all(raw(ReindexTenant, k, c) is not None
               for k in scope_keys[:12] for c in INDEXES)
    assert lookup(ones[0], 1) == [scope_keys[0]]

    outcome = go(scope="1")

    run = outcome.run
    assert run.status == "complete"
    # Every row is selected once; only the scope's values are counted.
    assert run.rows_scanned == 13
    assert (run.values_written, run.values_null, run.values_current,
            run.values_anomalous, run.values_failed) == (12, 1, 0, 0, 0)
    after = table(ReindexTenant)
    for column in INDEXES:
        for key in scope_keys:
            assert after[column][key] is None
        for key in [*other_keys, none_key]:
            assert after[column][key] == before[column][key]
    # No envelope and no other column changed.
    for column in ("secret", "tenant", "region", "id"):
        assert after[column] == before[column]
    # Lookups in the scope stop finding its rows; the other tenant's do not.
    assert all(lookup(v, 1) == [] for v in ones)
    assert [lookup(v, 2) for v in twos] == [[k] for k in other_keys]
    # The scope's values still decrypt: the envelopes are untouched.
    with tenant_scope("1"):
        assert ReindexTenant.objects.get(pk=scope_keys[0]).secret == ones[0]
    document = json.loads(run.config)
    assert document["job"] == "clear" and document["write_suite"] is None
    assert document["scope"] == hashlib.sha256(b"1").hexdigest()
    assert [i["index_id"] for i in document["columns"][0]["indexes"]] == [
        "exact", "exact2"]


def test_bf46_a_second_run_finds_every_value_current():
    _, _, scope_keys, _, _ = two_tenants()
    go(scope="1")
    before = table(ReindexTenant)

    again = go(scope="1").run

    assert (again.values_written, again.values_current,
            again.values_null) == (0, 12, 1)
    assert table(ReindexTenant) == before


def test_bf46_the_command_prints_its_texts_and_needs_the_flag():
    ones, twos, *_ = two_tenants()
    before = (table(ReindexTenant), runs())

    out, _, error = clear_command("--tenant", "tenant", "--scope", "1")

    assert error is not None and "--acknowledge-lookups-end" in str(error)
    assert out.rstrip("\n") == CLEAR_START
    assert (table(ReindexTenant), runs()) == before

    out, _, error = clear_command("--tenant", "tenant", "--scope", "1",
                                  "--acknowledge-lookups-end")

    assert error is None
    lines = out.splitlines()
    assert "\n".join(lines[-1 - len(CLEAR_END.splitlines()):-1]) == CLEAR_END
    assert any(line.startswith("prefilter: an equality on tenant")
               for line in lines)
    document = report_of(out)
    assert document["scope_cleared"] is True
    assert document["values_written"] == 12
    assert_no_leak(out, ReindexTenant, ones + twos,
                   ["secret", "secret_bidx", "secret_next"])
    # The tenant is not printed: `config` holds its digest only.
    assert '"scope":"' + hashlib.sha256(b"1").hexdigest() + '"' in out


def test_bf46_rows_with_an_empty_or_null_text_tenant_are_in_no_scope():
    def make(tenant, value):
        with tenant_scope(tenant or "x"):
            obj = TenantTextInPlace.objects.create(tenant=tenant or "x",
                                                   secret=value)
        if tenant in ("", None):
            plant(TenantTextInPlace, obj.pk, "tenant", tenant)
        return obj.pk

    acme = make("acme", "a@x.example")
    empty = make("", "e@x.example")
    null = make(None, "n@x.example")
    before = all_raw(TenantTextInPlace, "secret_bidx")

    outcome = go(TenantTextInPlace, scope="acme")

    after = all_raw(TenantTextInPlace, "secret_bidx")
    assert outcome.run.values_written == 1
    assert after[acme] is None
    assert after[empty] == before[empty] and after[null] == before[null]
    with pytest.raises(BackfillError, match="empty"):
        encrypt.clear_plan(TenantTextInPlace, None, "tenant", scope="")


# -- BF-47: every row --

def test_bf47_all_rows_clears_every_declared_index():
    rows = reindex_values(14)
    reindex_seed(rows=rows + [None], fill_b=True)
    before = table()

    outcome = go(ReindexDoc, tenant=None, all_rows=True)

    after = table()
    assert outcome.run.status == "complete"
    for column in ("email_bidx", "email_next", "handle_bidx", "handle_next"):
        assert set(after[column].values()) == {None}
    for column in ("email", "handle", "id"):
        assert after[column] == before[column]
    assert outcome.run.values_written == 28
    assert outcome.run.values_null == 2
    assert json.loads(outcome.run.config)["scope"] is None
    assert not ReindexDoc.objects.filter(email=rows[0]).exists()


def test_bf47_the_command_takes_all_rows():
    reindex_seed(rows=reindex_values(3), fill_b=True)

    out, _, error = clear_command("--all-rows", "--acknowledge-lookups-end",
                                  model="tests.ReindexDoc")

    assert error is None
    assert report_of(out)["values_written"] == 6
    assert "prefilter: none" in out


# -- BF-48: kill and resume --

def test_bf48_killed_and_resumed_with_its_tenant_ends_as_a_whole_run():
    ones, twos, scope_keys, other_keys, none_key = two_tenants()
    before = table(ReindexTenant)
    p, run = begin(scope="1")

    def die(seq):
        if seq == RAMP_KILL:
            raise Kill

    with pytest.raises(Kill):
        drive(p, run, limits=encrypt.Limits(batch_size=5,
                                            rows_per_second=100_000),
              hooks=encrypt.Hooks(between_batches=die))
    first = state.load_run(connection, run.run_id)
    # Batches of 1, 2 and 4 rows, all in the scope.
    assert first.status == "running" and first.values_written == 7

    outcome = resume(run.run_id, scope="1",
                     limits=encrypt.Limits(batch_size=5,
                                           rows_per_second=100_000))

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 12
    after = table(ReindexTenant)
    for column in INDEXES:
        assert all(after[column][k] is None for k in scope_keys)
        assert all(after[column][k] == before[column][k]
                   for k in [*other_keys, none_key])


def test_bf48_a_resume_naming_another_tenant_or_none_is_refused():
    two_tenants()
    p, run = begin(scope="1")
    with pytest.raises(Kill):
        drive(p, run, limits=encrypt.Limits(batch_size=5,
                                            rows_per_second=100_000),
              hooks=encrypt.Hooks(between_batches=lambda s: (_ for _ in ())
                                  .throw(Kill)))
    before = (table(ReindexTenant), state_dump())

    with pytest.raises(BackfillError, match=r"Differs: scope\."):
        resume(run.run_id, scope="2")
    with pytest.raises(BackfillError, match="--scope"):
        resume(run.run_id)

    assert (table(ReindexTenant), state_dump()) == before
    out, _, error = command("resume", run.run_id, "--scope", "2")
    assert error is not None and "scope" in str(error)
    out, _, error = command("resume", run.run_id, "--scope", "1",
                            "--rows-per-second", "100000")
    assert error is None and report_of(out)["status"] == "complete"


def test_bf48_a_resume_of_an_all_rows_run_naming_a_tenant_is_refused():
    reindex_seed(rows=reindex_values(12), fill_b=True)
    p, run = begin(ReindexDoc, tenant=None, all_rows=True)
    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(
            between_batches=lambda s: (_ for _ in ()).throw(Kill)))

    with pytest.raises(BackfillError, match="no tenant"):
        resume(run.run_id, scope="1")

    assert resume(run.run_id).run.status == "complete"


def test_another_job_takes_no_scope_on_resume():
    reindex_seed(rows=reindex_values(12))
    p = encrypt.reindex_plan(ReindexDoc, [("email", "exact2")], None)
    run = encrypt.new_run(p)
    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(
            between_batches=lambda s: (_ for _ in ()).throw(Kill)))

    with pytest.raises(BackfillError, match="no scope"):
        resume(run.run_id, scope="1")


# -- BF-49: refusals at start --

@pytest.mark.parametrize("model, tenant, scope, match", [
    # Columns that mix tenant-bound and not.
    (TenantMixed, "tenant", {"scope": "1"}, "one kind of scope"),
    # A tenant-bound column with --all-rows, or with no tenant.
    (ReindexTenant, "tenant", {"all_rows": True}, "--all-rows would clear"),
    (ReindexTenant, "tenant", {}, "names no tenant to clear"),
    (ReindexTenant, None, {"scope": "1"}, "names no tenant column"),
    # A column that is not tenant-bound with a tenant, or without --all-rows.
    (ReindexDoc, None, {"scope": "1"}, "Drop --scope"),
    (ReindexDoc, None, {}, "--all-rows"),
    # A tenant that is not in the column's rendering.
    (ReindexTenant, "tenant", {"scope": "01"}, "decimal"),
    (ReindexTenant, "tenant", {"scope_hex": "01"}, "not --scope-hex"),
])
def test_bf49_a_start_is_refused(model, tenant, scope, match):
    reindex_seed(rows=reindex_values(2), fill_b=True)
    seed([(1, "a@x.example")])
    before = (table(), table(ReindexTenant), runs())

    with pytest.raises(BackfillError, match=match):
        begin(model, None, tenant, **scope)

    assert (table(), table(ReindexTenant), runs()) == before


def test_bf49_two_tenant_columns_cannot_be_named():
    """Not applicable to this frontend: one `--tenant` names one field for
    every tenant-bound column of a run, so a run with two tenant columns
    cannot be expressed. A stored run that records two is refused on resume
    by the check every job shares (`plan_for`)."""
    out, _, error = clear_command("--tenant", "tenant", "--tenant", "region",
                                  "--scope", "1")
    assert error is not None
    assert runs() == (0, 0)


def test_bf49_a_readonly_client_is_refused_and_the_check_is_not():
    seed([(1, "a@x.example")])
    cfg = dict(settings.FIELDSEAL)
    cfg["READ_MODE"] = "readonly"
    try:
        with override_settings(FIELDSEAL=cfg):
            reset_client()
            with pytest.raises(BackfillError, match="readonly"):
                begin(scope="1")
            result = check(scope="1")
            assert result.columns[0].index_values == {"exact": 1,
                                                      "exact2": 1}
    finally:
        reset_client()
    assert runs() == (0, 0)


def test_bf49_an_index_without_its_column_is_refused(monkeypatch):
    field = ReindexTenant._meta.get_field("secret")
    (b,) = field.building
    monkeypatch.setattr(field, "building",
                        [b, type(b)(**{**b.__dict__, "index_id": "exact3"})]
                        if hasattr(b, "__dict__") else [b])
    reset_client()
    try:
        if field.building == [b]:
            pytest.skip("the declaration cannot be copied here")
        with pytest.raises(BackfillError, match="exact3"):
            encrypt.clear_plan(ReindexTenant, None, "tenant", scope="1")
    finally:
        monkeypatch.undo()
        reset_client()


# -- BF-50, BF-51: the prefilter --

def _text_rows():
    keys = {}
    for tenant in ("acme", "Acme", "ACME"):
        with tenant_scope(tenant):
            keys[tenant] = TenantTextInPlace.objects.create(
                tenant=tenant, secret=f"{tenant}@x.example").pk
    return keys


def test_bf50_rows_a_prefilter_lets_through_are_skipped_bytewise():
    """A case-insensitive comparison, as a `_ci` or nondeterministic
    collation would make: the prefilter is replaced by one, and the rows of
    the other tenants it lets through are compared byte for byte."""
    keys = _text_rows()
    before = all_raw(TenantTextInPlace, "secret_bidx")
    p, run = begin(TenantTextInPlace, scope="acme")
    q = connection.ops.quote_name
    p = dataclasses.replace(
        p, scope_where=(f"LOWER({q('tenant')}) = %s", ["acme"]))

    outcome = drive(p, run)

    after = all_raw(TenantTextInPlace, "secret_bidx")
    assert outcome.run.rows_scanned == 3
    assert outcome.run.values_written == 1
    assert sum(c["values_written"] + c["values_current"] + c["values_null"]
               for c in outcome.column_counts.values()) == 1
    assert after[keys["acme"]] is None
    assert after[keys["Acme"]] == before[keys["Acme"]]
    assert after[keys["ACME"]] == before[keys["ACME"]]


def test_bf51_rows_a_prefilter_misses_are_found_by_the_check():
    _, _, scope_keys, _, _ = two_tenants()
    p, run = begin(scope="1")
    q = connection.ops.quote_name
    missed = scope_keys[3]
    p = dataclasses.replace(
        p, scope_where=(p.scope_where[0] + f" AND {q('id')} <> %s",
                        [*p.scope_where[1], missed]))

    outcome = drive(p, run)

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 11
    assert all(raw(ReindexTenant, missed, c) is not None for c in INDEXES)
    result = check(scope="1")
    assert not result.at_gate
    assert result.columns[0].index_values == {"exact": 1, "exact2": 1}


def test_a_uuid_tenant_stored_in_either_form_is_in_the_scope():
    """The Django prefilter matches both forms a UUID is stored in as text
    (§14.2): Django writes 32 hex digits on SQLite, and a row written by
    something else may hold the hyphenated form."""
    import uuid

    tenant, other = uuid.UUID(int=0xA1), uuid.UUID(int=0xB2)
    keys = []
    for t in (tenant, tenant, other):
        with tenant_scope(str(t)):
            keys.append(TenantUuidInPlace.objects.create(
                tenant=t, secret="u@x.example").pk)
    if connection.vendor == "sqlite":
        plant(TenantUuidInPlace, keys[1], "tenant", str(tenant))
        assert raw(TenantUuidInPlace, keys[0], "tenant") == tenant.hex

    outcome = go(TenantUuidInPlace, scope=str(tenant))

    # No index is declared, so there is nothing to clear; both rows of the
    # scope are counted, and the other tenant's is not.
    assert outcome.run.values_current == 2
    assert outcome.run.rows_scanned == 2
    assert check(TenantUuidInPlace, scope=tenant.hex).columns[0].values == 2


def test_a_tenant_that_is_a_prefix_of_another_is_its_own_scope():
    """Tenants 1 and 12: membership is the whole rendering, never a prefix.
    The check takes no prefilter, so it is the membership test alone; the
    run is given one that lets both tenants through."""
    ones = seed([(1, "p1@x.example"), (1, "p2@x.example")])
    twelves = seed([(12, "q1@x.example")])

    result = check(scope="1")

    assert result.columns[0].values == 2
    assert result.columns[0].index_values == {"exact": 2, "exact2": 2}
    p, run = begin(scope="1")
    q = connection.ops.quote_name
    p = dataclasses.replace(
        p, scope_where=(f"{q('tenant')} IN (%s, %s)", [1, 12]))
    outcome = drive(p, run)
    assert outcome.run.values_written == 2
    assert all(raw(ReindexTenant, k, c) is None for k in ones for c in INDEXES)
    assert all(raw(ReindexTenant, k, c) is not None
               for k in twelves for c in INDEXES)


def test_a_binary_tenant_is_named_in_hex():
    keys = []
    for t in (b"\x00t1", b"\x00t2"):
        with tenant_scope(t):
            keys.append(TenantBinaryInPlace.objects.create(
                tenant=t, secret="b@x.example").pk)

    outcome = go(TenantBinaryInPlace, scope_hex="007431")

    assert outcome.run.values_written == 1
    assert raw(TenantBinaryInPlace, keys[0], "secret_bidx") is None
    assert raw(TenantBinaryInPlace, keys[1], "secret_bidx") is not None
    with pytest.raises(BackfillError, match="--scope-hex"):
        encrypt.clear_plan(TenantBinaryInPlace, None, "tenant", scope="t1")


# -- BF-52: the check --

def test_bf52_the_check_after_a_run_is_at_its_gate():
    ones, twos, scope_keys, *_ = two_tenants()
    go(scope="1")
    before = (table(ReindexTenant), runs(), state_dump())

    out, _, error = clear_command("--tenant", "tenant", "--scope", "1",
                                  "--check")

    assert error is None
    document = report_of(out)
    assert document["at_gate"] is True and document["all_rows"] is False
    (column,) = document["columns"]
    assert (column["values"], column["null"], column["envelopes"],
            column["not_envelopes"]) == (13, 1, 12, 0)
    assert column["index_values"] == {"exact": 0, "exact2": 0}
    assert (table(ReindexTenant), runs(), state_dump()) == before
    assert "declared index columns only" in out
    assert_no_leak(out, ReindexTenant, ones + twos,
                   ["secret", "secret_bidx", "secret_next"])


def test_bf52_the_check_before_a_run_counts_the_index_values():
    two_tenants()
    before = (table(ReindexTenant), runs())

    out, _, error = clear_command("--tenant", "tenant", "--scope", "1",
                                  "--check")

    assert error is not None and "not at the gate" in str(error)
    assert report_of(out)["columns"][0]["index_values"] == {
        "exact": 12, "exact2": 12}
    assert (table(ReindexTenant), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf52_plaintext_in_the_scope_is_not_at_the_gate():
    _, _, scope_keys, other_keys, _ = two_tenants()
    go(scope="1")
    plant(ReindexTenant, scope_keys[2], "secret", b"plain@x.example")
    # Plaintext in another tenant's rows is not this scope's.
    plant(ReindexTenant, other_keys[0], "secret", b"other@x.example")

    result = check(scope="1")

    assert not result.at_gate
    (column,) = result.columns
    assert (column.not_envelopes, column.envelopes) == (1, 11)
    assert column.index_values == {"exact": 0, "exact2": 0}


def test_bf52_an_application_write_after_a_clear_is_found():
    ones, _, scope_keys, _, _ = two_tenants()
    go(scope="1")
    with tenant_scope("1"):
        obj = ReindexTenant.objects.get(pk=scope_keys[4])
        obj.secret = "rewritten@x.example"
        obj.save()

    result = check(scope="1")

    assert not result.at_gate
    assert result.columns[0].index_values == {"exact": 1, "exact2": 1}
    # A second run clears it.
    assert go(scope="1").run.values_written == 1
    assert check(scope="1").at_gate


def test_bf52_the_check_takes_no_prefilter(monkeypatch):
    two_tenants()
    seen = []
    real = encrypt.cursor.select_batch

    def spy(*args, **kwargs):
        seen.append(kwargs.get("where"))
        return real(*args, **kwargs)

    monkeypatch.setattr(clear.cursor, "select_batch", spy)
    result = check(scope="1")
    assert seen and set(seen) == {None}
    assert result.rows_scanned == 19


# -- BF-53: earlier runs --

def test_bf53_a_reindex_run_after_a_clear_run_under_another_declaration():
    reindex_seed(rows=reindex_values(4), fill_b=True)
    with b_changed():
        first = go(ReindexDoc, tenant=None, all_rows=True)
    assert first.run.values_written == 8

    # Without §14.6, `exact2`'s truncate_bits would differ from the clear
    # run's and refuse this start (BF-43).
    outcome = reindex_go()

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 4


def test_bf53_a_clear_run_after_a_reindex_run_under_another_declaration():
    reindex_seed(rows=reindex_values(4))
    with b_changed():
        assert reindex_go().run.values_written == 4

    outcome = go(ReindexDoc, tenant=None, all_rows=True)

    assert outcome.run.status == "complete"


# -- BF-54: per-column counts --

def _sums_agree(run_id):
    run = state.load_run(connection, run_id)
    columns = state.load_column_counts(connection, run_id)
    for count in state.VALUE_COUNTS:
        assert sum(c[count] for c in columns.values()) == getattr(run, count)


def test_bf54_two_columns_killed_and_resumed_keep_their_sums():
    keys = reindex_seed(rows=reindex_values(23) + [None, None], fill_b=True)
    plant(ReindexDoc, keys[3], "email_bidx", None)
    plant(ReindexDoc, keys[3], "email_next", None)          # current
    p, run = begin(ReindexDoc, tenant=None, all_rows=True)
    checks: list[int] = []

    def inside(_seq):
        _sums_agree(run.run_id)
        checks.append(1)

    def between(seq):
        _sums_agree(run.run_id)
        if seq == 1:
            raise Kill

    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(before_commit=inside,
                                          between_batches=between))
    _sums_agree(run.run_id)

    outcome = resume(run.run_id, hooks=encrypt.Hooks(
        before_commit=inside,
        between_batches=lambda s: _sums_agree(run.run_id)))

    _sums_agree(run.run_id)
    assert len(checks) >= 3
    columns = outcome.column_counts
    assert columns[column_hex("email")] == {
        "values_written": 22, "values_current": 1, "values_null": 2,
        "values_anomalous": 0, "values_failed": 0}
    assert columns[column_hex("handle")]["values_written"] == 23
    assert columns[column_hex("handle")]["values_null"] == 2


def test_bf54_a_batch_killed_before_commit_moves_no_count():
    reindex_seed(rows=reindex_values(5), fill_b=True)
    p, run = begin(ReindexDoc, tenant=None, all_rows=True)
    before = table()

    def die(_seq):
        raise Kill

    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(before_commit=die))
    assert state.load_column_counts(connection, run.run_id) == {
        column_hex("email"): dict.fromkeys(state.VALUE_COUNTS, 0),
        column_hex("handle"): dict.fromkeys(state.VALUE_COUNTS, 0)}
    assert table() == before


# -- BF-55: the tenant column, against earlier runs --

def _earlier_encrypt_run():
    """A complete version-4 `encrypt` run that wrote the column bound to
    `tenant`, as a deployment that converted the table has."""
    p = encrypt.clear_plan(ReindexTenant, None, "tenant", scope="1",
                           check=True)
    document = {**p.config, "job": "encrypt"}
    del document["scope"]
    return plant_run(ReindexTenant, document,
                     {p.config["columns"][0]["column_uuid"]: 5})


def test_bf55_a_tenant_column_other_than_the_earlier_runs_is_refused():
    """Every row's region is 7: naming it as the tenant column would clear
    both tenants' index values, and leave nothing of the scope meant."""
    two_tenants()
    earlier = _earlier_encrypt_run()
    before = (table(ReindexTenant), runs())

    with pytest.raises(BackfillError, match="tenant column other than") as no:
        begin(tenant="region", scope="7")
    assert earlier in str(no.value) and ".tenant" in str(no.value)
    with pytest.raises(BackfillError, match="tenant column other than"):
        check(tenant="region", scope="7")
    out, _, error = clear_command("--tenant", "region", "--scope", "7",
                                  "--acknowledge-lookups-end")
    assert error is not None and earlier in str(error)
    out, _, error = clear_command("--tenant", "region", "--scope", "7",
                                  "--check")
    assert error is not None and earlier in str(error)

    assert (table(ReindexTenant), runs()) == before
    # The column the earlier run recorded starts.
    assert go(scope="1").run.values_written == 12


def test_bf55_a_version_1_run_recorded_no_tenant_and_is_skipped():
    two_tenants()
    earlier = _earlier_encrypt_run()
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {state.RUNS} SET procedure_version = 1 "
                    "WHERE run_id = %s", [earlier])

    p, run = begin(tenant="region", scope="7")

    assert run.status == "running"


def test_bf55_a_column_an_earlier_run_never_wrote_binds_nothing():
    two_tenants()
    earlier = _earlier_encrypt_run()
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {state.COLUMNS} SET values_written = 0 "
                    "WHERE run_id = %s", [earlier])
        cur.execute(f"UPDATE {state.RUNS} SET values_written = 0 "
                    "WHERE run_id = %s", [earlier])

    result = check(tenant="region", scope="7")
    assert result.rows_in_scope == 19 and result.earlier_runs_compared


def _drop_state_tables(*names):
    with connection.cursor() as cur:
        for name in names or (state.RUNS, state.FAILURES, state.COLUMNS):
            cur.execute(f"DROP TABLE {name}")


def test_bf55_the_check_on_a_database_that_never_ran_a_backfill():
    """No state table: no run was recorded, so there is no tenant column to
    compare, and the check counts the scope rather than raising a database
    error. It creates no table."""
    two_tenants()
    _drop_state_tables()
    before = table(ReindexTenant)

    result = check(tenant="tenant", scope="2")
    out, _, error = clear_command("--tenant", "tenant", "--scope", "2",
                                  "--check")

    assert result.rows_in_scope == 5 and not result.at_gate
    assert report_of(out)["rows_in_scope"] == 5
    # The skipped comparison is said, in the text and in the JSON.
    assert not result.earlier_runs_compared
    assert NO_STATE_TABLE in out
    assert report_of(out)["earlier_runs_compared"] is False
    # The gate does not hold: the command's refusal, not a database error.
    assert error is not None and "not at the gate" in str(error)
    assert table(ReindexTenant) == before
    assert state.has_no_tables(connection)


def test_bf55_a_check_with_the_state_tables_says_it_compared():
    two_tenants()

    out, _, _ = clear_command("--tenant", "tenant", "--scope", "2",
                              "--check")

    assert NO_STATE_TABLE not in out
    assert report_of(out)["earlier_runs_compared"] is True


@pytest.mark.skipif(connection.vendor != "postgresql",
                    reason="PostgreSQL only")
def test_bf55_state_tables_off_the_search_path_are_said_not_found():
    """Tables the check cannot see read as no run recorded, and the
    comparison that would have refused is skipped: the report says so, so a
    script gating a shred on it can tell (§14.6)."""
    two_tenants()
    _earlier_encrypt_run()
    with pytest.raises(BackfillError, match="tenant column other than"):
        check(tenant="region", scope="7")
    with connection.cursor() as cur:
        cur.execute("CREATE SCHEMA fieldseal_hidden")
        for name in (state.RUNS, state.FAILURES, state.COLUMNS):
            cur.execute(f"ALTER TABLE {name} SET SCHEMA fieldseal_hidden")
    try:
        out, _, _ = clear_command("--tenant", "region", "--scope", "7",
                                  "--check")
        assert NO_STATE_TABLE in out
        assert report_of(out)["earlier_runs_compared"] is False
    finally:
        with connection.cursor() as cur:
            cur.execute("DROP SCHEMA fieldseal_hidden CASCADE")


def test_bf55_the_check_with_some_state_tables_missing_names_init():
    two_tenants()
    _drop_state_tables(state.COLUMNS)

    with pytest.raises(BackfillError, match="fieldseal_backfill init"):
        check(tenant="tenant", scope="2")
    _, _, error = clear_command("--tenant", "tenant", "--scope", "2",
                                "--check")
    assert error is not None and "fieldseal_backfill init" in str(error)


# -- BF-56: a scope no row is in --

def test_bf56_a_mistyped_scope_is_named_and_said_apart():
    two_tenants()
    before = (table(ReindexTenant), runs())

    out, _, error = clear_command("--tenant", "tenant", "--scope", "11",
                                  "--check")

    assert error is None
    document = report_of(out)
    digest = hashlib.sha256(b"11").hexdigest()
    assert document["scope"] == digest and document["rows_in_scope"] == 0
    assert document["at_gate"] is True
    assert digest in out.splitlines()[1]
    assert NO_ROW_IN_SCOPE in out
    assert (table(ReindexTenant), runs()) == before

    out, _, error = clear_command("--tenant", "tenant", "--scope", "11",
                                  "--acknowledge-lookups-end")
    assert error is None
    assert "This run found no value of the scope." in out
    assert report_of(out)["scope_cleared"] is True


def test_bf56_a_text_tenant_in_another_normalization_is_no_row():
    nfc = unicodedata.normalize("NFC", "caf\u00e9")
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfc != nfd
    with tenant_scope(nfc):
        TenantTextInPlace.objects.create(tenant=nfc, secret="c@x.example")

    meant = check(TenantTextInPlace, scope=nfc)
    other = check(TenantTextInPlace, scope=nfd)

    assert meant.rows_in_scope == 1 and not meant.at_gate
    assert other.rows_in_scope == 0 and other.at_gate
    assert other.scope == hashlib.sha256(nfd.encode()).hexdigest()


def test_the_check_names_the_scope_when_rows_are_in_it():
    two_tenants()
    out, _, _ = clear_command("--tenant", "tenant", "--scope", "1", "--check")
    assert NO_ROW_IN_SCOPE not in out
    assert report_of(out)["rows_in_scope"] == 13
    assert hashlib.sha256(b"1").hexdigest() in out


# -- BF-17: the third worked example --

def test_bf17_the_clear_worked_example():
    """BF-17's third part, for a frontend that implements `clear`: every
    declared index is recorded, `write_suite` is null, and `scope` is the
    digest of the tenant's `tenant_id`."""
    assert CLEAR_HASH == (
        "e1db657cc66b6f8547dea57c808e66c1bf6323a4eb918c28bf2d015d2be317ad")
    assert hashlib.sha256(CLEAR_EXAMPLE.encode("ascii")).hexdigest() \
        == CLEAR_HASH

    class Field:
        column_uuid = bytes.fromhex("018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f")
        logical_type = "string"
        storage = "binary"
        indexes = (type("D", (), {"index_id": "exact"}),
                   type("D", (), {"index_id": "exact2"}))

    class Exact:
        index_id = "exact"
        idf = "argon2id"
        argon2 = type("P", (), {"memory_kib": 19456, "time_cost": 2})
        normalize = "nfc-casefold-v1"
        truncate_bits = 24
        on_unindexable = "refuse"
        suite_id = 0xFF02
        index_key_version = 1

    class Exact2:
        index_id = "exact2"
        idf = "hmac-sha512"
        argon2 = None
        normalize = "nfc-casefold-v1"
        truncate_bits = 16
        on_unindexable = "bucket"
        suite_id = 0xFF02
        index_key_version = 1

    table_uuid = bytes.fromhex("018f3c2e7a1b7c3d8e4f5a6b7c8d9e00")
    prefix = f"{table_uuid.hex()}/{Field.column_uuid.hex()}"
    built = config.build(
        job="clear", table_uuid=table_uuid, write_suite=None,
        cursor=[("id", "int")],
        targets=[(Field, None, {"column": "tenant_id", "type": "int"})],
        indexes={f"{prefix}/exact": Exact, f"{prefix}/exact2": Exact2},
        scope=hashlib.sha256(b"4182").hexdigest())

    assert config.serialize(built) == CLEAR_EXAMPLE
    assert config.digest(config.serialize(built)) == CLEAR_HASH


# -- BF-64: a batch cut off at `batch_seconds` ---------------------------------

def test_bf64_a_clear_batch_cut_off_leaves_its_rest_for_the_next(
        monkeypatch):
    # Tenant 2's rows lie among tenant 1's, in the cut-off batch's range.
    rows = [(1, f"one-{i:02d}@clear.example") for i in range(39)]
    rows.insert(33, (1, None))
    for at in (5, 20, 34, 38):
        rows.insert(at, (2, f"two-{at:02d}@clear.example"))
    keys = seed(rows)
    before = table(ReindexTenant)
    p, run = begin(scope="1")

    outcome, _ = drive_cut_off(monkeypatch, p, run)

    done = outcome.run
    assert done.status == "complete"
    scope = [k for k, (tenant, _) in zip(keys, rows, strict=True)
             if tenant == 1]
    others = [k for k, (tenant, _) in zip(keys, rows, strict=True)
              if tenant == 2]
    assert len(scope) == 40
    # Every row of the scope is scanned once, and each value counted once.
    assert done.rows_scanned == len(scope)
    assert (done.values_written, done.values_null, done.values_current,
            done.values_anomalous, done.values_failed) == (39, 1, 0, 0, 0)
    after = table(ReindexTenant)
    for column in INDEXES:
        assert all(after[column][k] is None for k in scope)
        assert all(after[column][k] == before[column][k] for k in others)
    assert after["secret"] == before["secret"]
