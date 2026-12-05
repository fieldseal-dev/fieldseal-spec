"""The backfill frontend's `reindex` job and its sample check (#328).

`tools/backfill/PROCEDURE.md` §13 is the job, §13.5 the sample check, and §4
the comparison with earlier runs as version 4 has it. Each test that runs a
shared scenario cites its id in its name (`test_bf33_...`), as in
`test_backfill.py`, whose helpers these share.

The rows a `reindex` run fills are made the way a deployment has them: the
application writes each row through the ORM, which derives A and B, and B is
then set back to NULL with raw SQL, as if the row were written before B was
declared. "The switch" (§13.4) is made by moving the declarations on the
live field, `index=B, building=[A]`, as the deployment's own change would;
every index column of these models states its `index_id`, so each keeps
storing its own index across it.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import itertools
import json
import random
import uuid

import pytest
from django.db import connection

from fieldseal_django import tenant_scope
from fieldseal_django.apps import get_client, reset_client
from fieldseal_django.backfill import BackfillError, encrypt, sample, state
from fieldseal_django.backfill.report import REINDEX_END
from tests.models import ReindexDoc, ReindexRefuse, ReindexTenant

from .backfill_cutoff import drive_cut_off
from .test_backfill import (
    FAST,
    RAMP_KILL,
    RAMP_KILLED,
    Kill,
    all_raw,
    assert_no_leak,
    command,
    drive,
    in_thread,
    kill_after_batch,
    permissive,  # noqa: F401 - a fixture
    plant,
    raw,
    resume,
    state_dump,
    state_tables,  # noqa: F401 - the autouse fixture
)

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

#: Unassigned in Unicode 17.0.0, so `nfc-casefold-v1` cannot index it.
UNASSIGNED = "͸"

EMAIL = [("email", "exact2")]


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """Run times one second apart: the state tables keep whole seconds, and
    the comparison orders runs and reads "started after" by them (§4)."""
    start = dt.datetime(2026, 11, 29, tzinfo=dt.UTC)
    ticks = itertools.count()
    monkeypatch.setattr(state, "now", lambda: (
        start + dt.timedelta(seconds=next(ticks))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"))


# -- helpers ------------------------------------------------------------------

def values(n, tag="row"):
    return [f"{tag}-{i:03d}@reindex.example" for i in range(n)]


def seed(model=ReindexDoc, rows=None, *, fill_b=False):
    """Rows written by the application, then B set back to NULL: the rows
    written before B was declared. `rows` are `email` values (or None)."""
    keys = []
    for value in rows:
        obj = model.objects.create(email=value, handle=value)
        keys.append(obj.pk)
    if not fill_b:
        with connection.cursor() as cur:
            cur.execute(f"UPDATE {model._meta.db_table} "
                        "SET email_next = NULL, handle_next = NULL")
    return keys


def seed_tenant(rows):
    """`(tenant, value)` rows, each written under its own tenant, then B set
    back to NULL; a None tenant is written under 1 and then cleared."""
    keys = []
    for tenant, value in rows:
        with tenant_scope(str(tenant or 1)):
            obj = ReindexTenant.objects.create(tenant=tenant or 1,
                                               region=7, secret=value)
        if tenant is None:
            plant(ReindexTenant, obj.pk, "tenant", None)
        keys.append(obj.pk)
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {ReindexTenant._meta.db_table} "
                    "SET secret_next = NULL")
    return keys


def reference(model, source, index_id, value):
    """What the core derives for `value` under the declaration `index_id`,
    under whatever tenant is bound."""
    field = model._meta.get_field(source)
    ctx = field.fieldseal_context().for_index(index_id)
    return bytes(get_client().blind_index(field.index_operand(value), ctx))


def begin(model, targets, tenant=None):
    p = encrypt.reindex_plan(model, targets, tenant)
    return p, encrypt.new_run(p)


def go(model=ReindexDoc, targets=EMAIL, tenant=None, **kwargs):
    p, run = begin(model, targets, tenant)
    return drive(p, run, **kwargs)


def reindex_command(*args, model="tests.ReindexDoc"):
    return command("reindex", model, "--rows-per-second", "100000",
                   "--batch-size", "10", *args)


def final_first(out):
    """The first line of the final report, after §9 item 3's start lines."""
    lines = out.splitlines()
    at = next(i for i, line in enumerate(lines)
              if line.startswith("replication-lag throttling"))
    return lines[at + 1]


def report_of(out):
    return json.loads(out.splitlines()[-1])


def assert_reindex_end(out):
    """§9 item 7, verbatim, as the last lines before the JSON line."""
    lines = out.splitlines()
    assert "\n".join(lines[-1 - len(REINDEX_END.splitlines()):-1]) \
        == REINDEX_END


def runs():
    with connection.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) FROM {state.RUNS}")
        runs_n = cur.fetchone()[0]
        cur.execute(f"SELECT COUNT(*) FROM {state.COLUMNS}")
        return runs_n, cur.fetchone()[0]


def table(model=ReindexDoc):
    names = [f.column for f in model._meta.concrete_fields]
    return {name: all_raw(model, name) for name in names}


def column_hex(name, model=ReindexDoc):
    return model._meta.get_field(name).column_uuid.hex()


@contextlib.contextmanager
def switched(model=ReindexDoc, *names):
    """§13.4's switch: B serves, A is kept building."""
    with contextlib.ExitStack() as stack:
        mp = stack.enter_context(pytest.MonkeyPatch.context())
        for name in names or ("email",):
            field = model._meta.get_field(name)
            a, (b,) = field.index, field.building
            mp.setattr(field, "index", b)
            mp.setattr(field, "building", [a])
        reset_client()
        stack.callback(reset_client)
        yield


@contextlib.contextmanager
def declared(model, name, *, index=None, building=None):
    """The column's declarations replaced, for the length of the block."""
    field = model._meta.get_field(name)
    with pytest.MonkeyPatch.context() as mp:
        if index is not None:
            mp.setattr(field, "index", index)
        if building is not None:
            mp.setattr(field, "building", building)
        reset_client()
        try:
            yield field
        finally:
            mp.undo()
            reset_client()


def b_changed(model=ReindexDoc, name="email"):
    field = model._meta.get_field(name)
    (b,) = field.building
    return declared(model, name,
                    building=[dataclasses.replace(b, truncate_bits=13)])


# -- BF-33, BF-34: the job ----------------------------------------------------

def test_bf33_reindex_fills_b_and_the_switch_finds_every_row():
    rows = values(25)
    keys = seed(rows=rows + [None])
    before = table()
    with switched():
        # Before the run, a lookup through B misses: the rows have none.
        assert not ReindexDoc.objects.filter(email=rows[0]).exists()

    out, _, error = reindex_command("--target", "email=exact2")

    assert error is None
    assert_reindex_end(out)
    report = report_of(out)
    assert report["status"] == "complete" and report["index_complete"]
    assert (report["values_written"], report["values_null"],
            report["values_failed"]) == (25, 1, 0)
    after = table()
    for name in before:
        if name != "email_next":
            assert after[name] == before[name], name
    for value, pk in zip(rows, keys, strict=False):
        assert raw(ReindexDoc, pk, "email_next") == reference(
            ReindexDoc, "email", "exact2", value)
    assert raw(ReindexDoc, keys[-1], "email_next") is None
    with switched():
        for value, pk in zip(rows, keys, strict=False):
            assert [o.pk for o in ReindexDoc.objects.filter(email=value)] \
                == [pk]


def test_bf33_a_first_index_on_a_column_that_already_holds_envelopes():
    """§13's third case, through the same job: the run's target is the only
    index the run touches, and the other column's B stays NULL."""
    keys = seed(rows=values(5))
    outcome = go()
    assert outcome.run.values_written == 5
    assert all(v is None for v in all_raw(ReindexDoc, "handle_next").values())
    assert all(v is not None for v in all_raw(ReindexDoc, "email_next").values())
    assert len(keys) == 5


def test_bf34_a_killed_run_resumes_and_a_new_run_writes_nothing():
    rows = values(25)
    keys = seed(rows=rows)
    p, run = begin(ReindexDoc, EMAIL)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(RAMP_KILL))
    reached = {k: v for k, v in all_raw(ReindexDoc, "email_next").items()
               if v is not None}
    assert len(reached) == RAMP_KILLED

    outcome = resume(run.run_id)

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 25 and outcome.resumed
    assert outcome.process_rows == 25 - RAMP_KILLED
    after = all_raw(ReindexDoc, "email_next")
    assert {k: after[k] for k in reached} == reached
    for value, pk in zip(rows, keys, strict=True):
        assert after[pk] == reference(ReindexDoc, "email", "exact2", value)

    again = go()
    assert again.run.values_written == 0
    assert again.run.values_current == 25
    assert all_raw(ReindexDoc, "email_next") == after


# -- BF-33, BF-45 on a `base64` column -------------------------------------------

@pytest.fixture
def base64_doc(monkeypatch):
    """`ReindexDoc`'s `email` as a `storage="base64"` column: the stored
    envelope is text, `T` is its decoding (§6.2), and the run reads it back
    through the same `from_db_value` the application does.

    Declared under `isolate_apps`, as `test_backfill`'s base64 in-place test
    is: a project model would raise `fieldseal.W003`, which the project's
    own clean `check` forbids. Its indexes reach the client's registry by
    adding its fields to the walk the registry is built from."""
    from django.db import models
    from django.test.utils import isolate_apps

    from fieldseal_django import Encrypted, FieldsealMeta
    from fieldseal_django import apps as fieldseal_apps
    from tests.models import _hmac_index

    with isolate_apps("tests"):
        class ReindexText(models.Model):
            email = Encrypted(
                models.CharField(max_length=100),
                storage="base64",
                column_uuid="018f3c2e-0000-7000-8000-000000328011",
                null=True,
                index=_hmac_index("exact", 15),
                building=[_hmac_index("exact2", 14)],
            )
            email_bidx = Encrypted.index_column("email", index_id="exact")
            email_next = Encrypted.index_column("email", index_id="exact2")
            fieldseal = FieldsealMeta(
                table_uuid="018f3c2e-0000-7000-8000-000000328010")

            class Meta:
                db_table = "tests_reindex_base64"

    walk = fieldseal_apps.iter_encrypted_fields

    def with_text(registry=None):
        return walk(registry) + [(ReindexText,
                                  ReindexText._meta.get_field("email"))]

    monkeypatch.setattr(fieldseal_apps, "iter_encrypted_fields", with_text)
    reset_client()
    with connection.schema_editor() as editor:
        editor.create_model(ReindexText)
    try:
        yield ReindexText
    finally:
        with connection.schema_editor() as editor:
            editor.delete_model(ReindexText)
        monkeypatch.undo()
        reset_client()


def seed_text(model, rows):
    keys = [model.objects.create(email=value).pk for value in rows]
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {model._meta.db_table} SET email_next = NULL")
    return keys


def test_bf33_on_a_base64_column(base64_doc):
    rows = values(12)
    keys = seed_text(base64_doc, rows + [None])
    envelopes = all_raw(base64_doc, "email")
    a_values = all_raw(base64_doc, "email_bidx")
    assert all(isinstance(v, str) for v in envelopes.values() if v)

    outcome = go(base64_doc)

    assert outcome.run.status == "complete"
    assert (outcome.run.values_written, outcome.run.values_null,
            outcome.run.values_failed) == (12, 1, 0)
    assert all_raw(base64_doc, "email") == envelopes
    assert all_raw(base64_doc, "email_bidx") == a_values
    for value, pk in zip(rows, keys, strict=False):
        assert raw(base64_doc, pk, "email_next") == reference(
            base64_doc, "email", "exact2", value)
    with switched(base64_doc):
        for value, pk in zip(rows, keys, strict=False):
            assert [o.pk for o in base64_doc.objects.filter(email=value)] \
                == [pk]


def test_bf45_on_a_base64_column(base64_doc):
    rows = values(10)
    keys = seed_text(base64_doc, rows)
    assert go(base64_doc).run.values_written == 10
    plant(base64_doc, keys[4], "email_next",
          reference(base64_doc, "email", "exact2", rows[0]))
    before = all_raw(base64_doc, "email_next")

    p = encrypt.reindex_plan(base64_doc, EMAIL, check=True)
    (target,) = sample.run(p, 100, FAST).targets

    assert (target.eligible, target.sampled, target.matched,
            target.mismatched, target.failed) == (10, 10, 9, 1, {})
    assert all_raw(base64_doc, "email_next") == before


# -- BF-35: a changed declaration ----------------------------------------------

def test_bf35_resume_with_a_member_of_b_changed_is_refused():
    seed(rows=values(25))
    p, run = begin(ReindexDoc, EMAIL)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(1))
    before = (table(), state.load_run(connection, run.run_id))

    with b_changed():
        with pytest.raises(BackfillError) as refused:
            resume(run.run_id)

    member = f"columns[{column_hex('email')}].indexes[exact2].truncate_bits"
    assert member in str(refused.value)
    assert (table(), state.load_run(connection, run.run_id)) == before


def test_bf35_a_new_run_after_abandon_under_a_changed_b_is_refused():
    seed(rows=values(25))
    p, run = begin(ReindexDoc, EMAIL)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(1))
    assert state.abandon(connection, run.run_id)
    before = (table(), runs())

    with b_changed():
        with pytest.raises(BackfillError) as refused:
            begin(ReindexDoc, EMAIL)

    message = str(refused.value)
    assert run.run_id in message and "(abandoned)" in message
    assert (f"columns[{column_hex('email')}].indexes[exact2].truncate_bits"
            in message)
    assert "new index_id" in message
    assert (table(), runs()) == before


# -- BF-36, BF-41: classification ----------------------------------------------

@pytest.mark.usefixtures("permissive")
def test_bf36_null_anomalous_and_stale_index():
    null, legacy, stale, fine = seed(rows=[None, "x@reindex.example",
                                           None, "y@reindex.example"])
    plant(ReindexDoc, legacy, "email", b"legacy-plaintext")
    plant(ReindexDoc, stale, "email_next", b"\x00\x01")
    before = table()

    outcome = go()

    run = outcome.run
    assert (run.values_null, run.values_anomalous, run.values_failed,
            run.values_written) == (1, 1, 1, 1)
    assert outcome.failures_by_code == {"STALE_INDEX": 1}
    after = table()
    for name in before:
        if name != "email_next":
            assert after[name] == before[name]
    assert {k: v for k, v in after["email_next"].items() if k != fine} == {
        k: v for k, v in before["email_next"].items() if k != fine}


@pytest.mark.usefixtures("permissive")
def test_bf36_the_report_says_the_index_is_not_complete():
    (stale,) = seed(rows=[None])
    plant(ReindexDoc, stale, "email_next", b"\x00\x01")
    out, _, error = reindex_command("--target", "email=exact2")
    assert error is None
    assert final_first(out).startswith("The index is NOT complete")
    # §9 item 7 at the end of every run, a run with a failure included.
    assert_reindex_end(out)
    report = report_of(out)
    assert report["index_complete"] is False
    assert "fully_converted" not in report


@pytest.mark.usefixtures("permissive")
def test_bf36_anomalies_alone_leave_the_index_complete():
    """§9 item 4: for `reindex`, the anomalies are counts only."""
    (legacy,) = seed(rows=["x@reindex.example"])
    plant(ReindexDoc, legacy, "email", b"legacy-plaintext")
    out, _, error = reindex_command("--target", "email=exact2")
    assert error is None
    assert "NOT" not in final_first(out)
    report = report_of(out)
    assert report["index_complete"] and report["values_anomalous"] == 1


def test_bf41_a_value_b_refuses_is_invalid_argument_and_the_run_goes_on():
    ok = ReindexRefuse.objects.create(name="plain@reindex.example").pk
    bad = ReindexRefuse.objects.create(name="later@reindex.example").pk
    # The application's write derives B, which refuses this value, so the
    # row is one written before B was declared: its envelope is the
    # adapter's own, and A buckets the value (`docs/09` §7.2).
    field = ReindexRefuse._meta.get_field("name")
    value = f"ada{UNASSIGNED}@reindex.example"
    plant(ReindexRefuse, bad, "name",
          field.get_db_prep_value(value, connection))
    serving = ReindexRefuse._meta.get_field("name_bidx").derive(value)
    plant(ReindexRefuse, bad, "name_bidx", serving)
    for pk in (ok, bad):
        plant(ReindexRefuse, pk, "name_next", None)

    outcome = go(ReindexRefuse, [("name", "exact2")])

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"INVALID_ARGUMENT": 1}
    assert outcome.run.values_written == 1
    assert raw(ReindexRefuse, bad, "name_next") is None
    assert raw(ReindexRefuse, ok, "name_next") is not None
    assert ReindexRefuse.objects.get(pk=bad).name == value


# -- BF-37: tenants ----------------------------------------------------------

def test_bf37_each_b_is_derived_under_its_own_rows_tenant():
    rows = [(1, "shared@t.example"), (2, "shared@t.example"),
            (1, "one@t.example"), (2, "two@t.example"),
            (None, "nobody@t.example")]
    keys = seed_tenant(rows)

    with tenant_scope("9"):
        outcome = go(ReindexTenant, [("secret", "exact2")], "tenant")

    assert outcome.run.values_written == 4
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 1}
    assert raw(ReindexTenant, keys[4], "secret_next") is None
    with switched(ReindexTenant, "secret"):
        for (tenant, value), pk in zip(rows, keys, strict=True):
            if tenant is None:
                continue
            with tenant_scope(str(tenant)):
                assert raw(ReindexTenant, pk, "secret_next") == reference(
                    ReindexTenant, "secret", "exact2", value)
                assert pk in [o.pk for o in
                              ReindexTenant.objects.filter(secret=value)]
            with tenant_scope(str(3 - tenant)):
                assert pk not in [o.pk for o in
                                  ReindexTenant.objects.filter(secret=value)]


def test_bf37_a_tenant_bound_target_needs_a_tenant_column():
    seed_tenant([(1, "one@t.example")])
    with pytest.raises(BackfillError, match="names no tenant column"):
        encrypt.reindex_plan(ReindexTenant, [("secret", "exact2")])


# -- BF-38: the application writes during a batch --------------------------------

def test_bf38_an_application_update_to_a_selected_row_is_not_lost():
    keys = seed(rows=values(5))
    target = keys[2]
    fresh = "fresh@reindex.example"
    box: dict = {}

    def interleave(rows):
        # Batches of 1, 2 and 2 rows: the one that selects the target.
        if target not in [row.key for row in rows]:
            return
        box["thread"], box["result"] = in_thread(
            lambda: ReindexDoc.objects.filter(pk=target).update(email=fresh))
        box["thread"].join(0.75)
        box["blocked"] = box["thread"].is_alive()

    outcome = go(hooks=encrypt.Hooks(after_select=interleave))
    box["thread"].join(60)

    assert "error" not in box["result"]
    assert box["blocked"]
    assert outcome.run.status == "complete"
    assert ReindexDoc.objects.get(pk=target).email == fresh
    assert raw(ReindexDoc, target, "email_bidx") == reference(
        ReindexDoc, "email", "exact", fresh)
    assert raw(ReindexDoc, target, "email_next") == reference(
        ReindexDoc, "email", "exact2", fresh)


# -- BF-39: refusals at start and on resume --------------------------------------

@pytest.mark.parametrize(("targets", "match"), [
    ([("email", "exact")], "serves"),
    ([("email", "nope")], "declares no index 'nope'"),
    ([("email", "exact2"), ("email", "exact")], "two targets on one column"),
], ids=["serving", "undeclared", "two-targets"])
def test_bf39_refused_starts_create_no_run_row(targets, match):
    seed(rows=values(3))
    before = (table(), runs())
    with pytest.raises(BackfillError, match=match):
        begin(ReindexDoc, targets)
    args = [a for column, index_id in targets
            for a in ("--target", f"{column}={index_id}")]
    _, _, error = reindex_command(*args)
    assert error is not None and match in str(error)
    assert (table(), runs()) == before


def test_bf39_a_resume_whose_target_now_serves_lookups_is_refused():
    seed(rows=values(25))
    p, run = begin(ReindexDoc, EMAIL)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(1))
    before = (table(), state.load_run(connection, run.run_id))

    with switched():
        with pytest.raises(BackfillError, match="serves lookups"):
            resume(run.run_id)
        _, _, error = command("resume", run.run_id)
    assert error is not None and "serves lookups" in str(error)
    assert (table(), state.load_run(connection, run.run_id)) == before


def test_bf39_a_malformed_target_is_refused():
    _, _, error = reindex_command("--target", "email")
    assert error is not None and "FIELD=INDEX_ID" in str(error)
    assert runs() == (0, 0)


# -- BF-40, BF-43: the comparison with earlier runs --------------------------------

def plant_run(model, document, written, *, job="encrypt", status="complete",
              failed=0, version=4):
    """A terminal run's state, planted: `written` values per column hex."""
    text = encrypt.config.serialize(document)
    at = state.now()
    run = state.Run(
        run_id=str(uuid.uuid4()),
        procedure_version=version, job=job,
        table_uuid=document["table_uuid"], running_table_uuid=None,
        table_name=model._meta.db_table,
        config_hash=encrypt.config.digest(text), config=text, status=status,
        batch_seq=1, cursor_value=None, rows_scanned=sum(written.values()),
        values_written=sum(written.values()), values_current=0,
        values_null=0, values_anomalous=0, values_failed=failed,
        started_at=at, updated_at=at,
        completed_at=at if status == "complete" else None, frontend="test")
    state.insert_run(connection, run, list(written))
    with connection.cursor() as cur:
        for uuid_hex, n in written.items():
            cur.execute(
                f"UPDATE {state.COLUMNS} SET values_written = %s, "
                "values_failed = %s WHERE run_id = %s AND column_uuid = %s",
                [n, failed, run.run_id, uuid_hex])
    return run.run_id


def encrypt_config(*, without=(), model=ReindexDoc, columns=("email",)):
    """The live `encrypt` config of `columns`, with the indexes `without`
    names left out: the config of a run made before they were declared."""
    document = json.loads(encrypt.plan(model, list(columns), {}).config_text)
    for column in document["columns"]:
        column["indexes"] = [i for i in column["indexes"]
                             if i["index_id"] not in without]
    return document


def legacy_rows(n, tag="legacy"):
    """Rows whose `email` holds legacy plaintext bytes, for an in-place
    `encrypt` run (the application's write is replaced with raw bytes)."""
    keys = []
    for i in range(n):
        pk = ReindexDoc.objects.create().pk
        plant(ReindexDoc, pk, "email", f"{tag}-{i:03d}@x.example".encode())
        keys.append(pk)
    return keys


def encrypt_go(**kwargs):
    p = encrypt.plan(ReindexDoc, ["email"], {})
    warnings: list[str] = []
    run = encrypt.new_run(p, warnings.append)
    return drive(p, run, **kwargs), warnings


# -- BF-57: the index-key version -------------------------------------------

def _with_key_version(document, version):
    """`document` with every index element's `index_key_version` set to
    `version`, or left out where `version` is None."""
    for column in document["columns"]:
        for index in column["indexes"]:
            index.pop("index_key_version", None)
            if version is not None:
                index["index_key_version"] = version
    return document


@pytest.mark.usefixtures("permissive")
def test_bf57_a_run_under_another_index_key_version_refuses_a_new_run():
    """§4: the version selects the key every index value is derived under,
    so one that changed under the same `index_id` is a difference."""
    earlier = plant_run(ReindexDoc, _with_key_version(encrypt_config(), 2),
                        {column_hex("email"): 5}, version=5)
    legacy_rows(2)
    before = (table(), runs())

    with pytest.raises(BackfillError) as refused:
        encrypt_go()

    message = str(refused.value)
    assert earlier in message
    assert (f"columns[{column_hex('email')}].indexes[exact]"
            ".index_key_version") in message
    assert (table(), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf57_a_version_4_run_recorded_no_index_key_version_and_reads_as_1():
    plant_run(ReindexDoc, _with_key_version(encrypt_config(), None),
              {column_hex("email"): 5})
    legacy_rows(2)

    outcome, _ = encrypt_go()

    assert outcome.run.values_written == 2


@pytest.mark.usefixtures("permissive")
def test_bf57_a_version_5_run_without_the_member_is_a_difference():
    plant_run(ReindexDoc, _with_key_version(encrypt_config(), None),
              {column_hex("email"): 5}, version=5)
    legacy_rows(2)

    with pytest.raises(BackfillError, match=r"index_key_version"):
        encrypt_go()


def test_bf57_a_resume_under_another_index_key_version_is_refused():
    seed(rows=values(12))
    p, run = begin(ReindexDoc, EMAIL, None)
    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(
            between_batches=lambda s: (_ for _ in ()).throw(Kill)))
    document = _with_key_version(json.loads(run.config), 2)
    text = encrypt.config.serialize(document)
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {state.RUNS} SET config = %s, config_hash = %s "
                    "WHERE run_id = %s",
                    [text, encrypt.config.digest(text), run.run_id])
    before = (table(), state_dump())

    with pytest.raises(BackfillError) as refused:
        resume(run.run_id)

    assert (f"columns[{column_hex('email')}].indexes[exact2]"
            ".index_key_version") in str(refused.value)
    assert (table(), state_dump()) == before


@pytest.mark.usefixtures("permissive")
def test_bf40_an_added_index_that_does_not_serve_starts_with_a_note():
    earlier = plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
                        {column_hex("email"): 5})
    keys = legacy_rows(3)

    outcome, warnings = encrypt_go()

    assert outcome.run.values_written == 3
    (note,) = warnings
    assert note.startswith("note:") and "'exact2'" in note
    assert "email" in note and earlier in note
    for i, pk in enumerate(keys):
        value = f"legacy-{i:03d}@x.example"
        assert raw(ReindexDoc, pk, "email_bidx") == reference(
            ReindexDoc, "email", "exact", value)
        assert raw(ReindexDoc, pk, "email_next") == reference(
            ReindexDoc, "email", "exact2", value)


@pytest.mark.usefixtures("permissive")
def test_bf40_an_added_index_that_serves_is_refused():
    """The earlier run converted under A alone; B now serves, and every row
    that run converted has no value in it."""
    earlier = plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
                        {column_hex("email"): 5})
    legacy_rows(3)
    before = (table(), runs())

    with switched():
        with pytest.raises(BackfillError) as refused:
            encrypt_go()

    message = str(refused.value)
    assert earlier in message
    assert (f"columns[{column_hex('email')}].indexes[exact2] (added since "
            "the recorded run, and it serves lookups)") in message
    assert "reindex" in message
    assert (table(), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf40_an_added_serving_index_filled_by_a_reindex_run_starts():
    """The exception: a `reindex` run of B on the column, started after the
    earlier run ended, completed with no failure in the column."""
    plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
              {column_hex("email"): 5})
    seed(rows=values(4))
    filled = go()
    assert filled.run.status == "complete"
    assert filled.run.values_failed == 0
    legacy_rows(2)

    with switched():
        outcome, _ = encrypt_go()

    assert outcome.run.values_written == 2


@pytest.mark.usefixtures("permissive")
def test_bf40_a_version_4_reindex_run_lifts_the_refusal_too():
    """A reindex run recorded under version 4, when the job appeared, fills
    the index as a version-5 one does (§12): a table switched to the index
    under version 4 is not refused by a version-5 `encrypt`."""
    plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
              {column_hex("email"): 5})
    seed(rows=values(4))
    filled = go()
    assert filled.run.status == "complete"
    with connection.cursor() as c:
        c.execute(f"UPDATE {state.RUNS} SET procedure_version = 4 "
                  "WHERE run_id = %s", [filled.run.run_id])
    legacy_rows(2)

    with switched():
        outcome, _ = encrypt_go()

    assert outcome.run.values_written == 2


@pytest.mark.usefixtures("permissive")
def test_bf40_a_reindex_run_with_a_failure_does_not_lift_the_refusal():
    earlier = plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
                        {column_hex("email"): 5})
    (stale,) = seed(rows=[None])
    plant(ReindexDoc, stale, "email_next", b"\x00\x01")
    assert go().run.values_failed == 1

    with switched():
        with pytest.raises(BackfillError) as refused:
            encrypt_go()
    assert earlier in str(refused.value)


@pytest.mark.usefixtures("permissive")
def test_bf40_a_reindex_run_that_started_before_the_earlier_run_ended():
    """Filled before the earlier run converted its rows, so it filled none
    of them: the refusal stands."""
    seed(rows=values(2))
    assert go().run.status == "complete"
    earlier = plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
                        {column_hex("email"): 5})
    with switched():
        with pytest.raises(BackfillError) as refused:
            encrypt_go()
    assert earlier in str(refused.value)


@pytest.mark.usefixtures("permissive")
def test_bf40_a_changed_declaration_under_the_same_index_id_is_refused():
    earlier = plant_run(ReindexDoc, encrypt_config(),
                        {column_hex("email"): 5})
    legacy_rows(2)
    before = (table(), runs())
    with b_changed():
        with pytest.raises(BackfillError) as refused:
            encrypt_go()
    message = str(refused.value)
    assert earlier in message
    assert (f"columns[{column_hex('email')}].indexes[exact2].truncate_bits"
            in message)
    assert "new index_id" in message
    assert (table(), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf40_an_index_removed_and_declared_again_starts_with_a_warning():
    first = plant_run(ReindexDoc, encrypt_config(),
                      {column_hex("email"): 5})
    gap = plant_run(ReindexDoc, encrypt_config(without={"exact2"}),
                    {column_hex("email"): 5})
    legacy_rows(2)

    outcome, warnings = encrypt_go()

    assert outcome.run.values_written == 2
    (warning,) = [w for w in warnings if w.startswith("warning:")]
    assert first in warning and gap in warning
    assert "'exact2'" in warning and "email" in warning


@pytest.mark.usefixtures("permissive")
def test_bf40_a_removed_index_is_not_a_difference():
    plant_run(ReindexDoc, encrypt_config(), {column_hex("email"): 5})
    legacy_rows(2)
    field = ReindexDoc._meta.get_field("email")
    with declared(ReindexDoc, "email", building=[]):
        # Its index column stays, and no longer has a declaration to derive
        # under: the deployment removes both together (§13.4). Here only the
        # comparison is under test.
        p = encrypt.plan(ReindexDoc, ["email"], {})
        run = encrypt.new_run(p)
    assert run.status == "running"
    assert field.building


@pytest.mark.usefixtures("permissive")
def test_bf43_a_reindex_run_after_an_encrypt_run_that_wrote_b_otherwise():
    document = encrypt_config()
    for index in document["columns"][0]["indexes"]:
        if index["index_id"] == "exact2":
            index["truncate_bits"] = 13
    earlier = plant_run(ReindexDoc, document, {column_hex("email"): 5})
    seed(rows=values(2))
    before = (table(), runs())
    with pytest.raises(BackfillError) as refused:
        begin(ReindexDoc, EMAIL)
    message = str(refused.value)
    assert earlier in message
    assert (f"columns[{column_hex('email')}].indexes[exact2].truncate_bits"
            in message)
    assert (table(), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf43_an_encrypt_run_after_a_reindex_run_that_wrote_b_otherwise():
    seed(rows=values(3))
    with b_changed():
        first = go()
    assert first.run.values_written == 3
    legacy_rows(2)
    before = (table(), runs())
    with pytest.raises(BackfillError) as refused:
        encrypt_go()
    message = str(refused.value)
    assert first.run.run_id in message and "a reindex run" in message
    assert (f"columns[{column_hex('email')}].indexes[exact2].truncate_bits"
            in message)
    assert (table(), runs()) == before


@pytest.mark.usefixtures("permissive")
def test_bf43_a_reindex_run_naming_another_tenant_column():
    keys = seed_tenant([(1, "one@t.example"), (2, "two@t.example")])
    p = encrypt.plan(ReindexTenant, ["secret"], {}, "tenant")
    document = json.loads(p.config_text)
    earlier = plant_run(ReindexTenant, document,
                        {column_hex("secret", ReindexTenant): 2})
    before = (table(ReindexTenant), runs())
    with pytest.raises(BackfillError) as refused:
        begin(ReindexTenant, [("secret", "exact2")], "region")
    message = str(refused.value)
    assert earlier in message
    assert f"columns[{column_hex('secret', ReindexTenant)}].tenant" in message
    assert (table(ReindexTenant), runs()) == before
    assert len(keys) == 2


# -- BF-42: a writer that does not derive B ----------------------------------------

def test_bf42_a_new_run_finds_a_row_written_behind_the_first():
    seed(rows=values(5))
    assert go().run.values_written == 5
    inserted = ReindexDoc.objects.create(email="late@reindex.example").pk
    plant(ReindexDoc, inserted, "email_next", None)
    nulled = ReindexDoc.objects.order_by("pk").first().pk
    plant(ReindexDoc, nulled, "email", None)
    plant(ReindexDoc, nulled, "email_bidx", None)

    out, _, error = reindex_command("--target", "email=exact2")

    assert error is None
    report = report_of(out)
    assert report["values_written"] == 1
    assert report["failures_by_code"] == {"STALE_INDEX": 1}
    assert final_first(out).startswith("The index is NOT complete")
    assert_reindex_end(out)
    assert raw(ReindexDoc, inserted, "email_next") == reference(
        ReindexDoc, "email", "exact2", "late@reindex.example")


# -- BF-44: per-column counts --------------------------------------------------

def _sums_agree(run_id):
    run = state.load_run(connection, run_id)
    columns = state.load_column_counts(connection, run_id)
    for count in state.VALUE_COUNTS:
        assert sum(c[count] for c in columns.values()) == getattr(run, count)


@pytest.mark.usefixtures("permissive")
def test_bf44_two_columns_killed_and_resumed_keep_their_sums():
    keys = seed(rows=values(23) + [None, None])
    plant(ReindexDoc, keys[3], "email", b"legacy")          # anomalous
    plant(ReindexDoc, keys[24], "handle_next", b"\x00\x01")  # stale
    targets = [("email", "exact2"), ("handle", "exact2")]
    p, run = begin(ReindexDoc, targets)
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
    assert columns[column_hex("email")]["values_written"] == 22
    assert columns[column_hex("email")]["values_anomalous"] == 1
    assert columns[column_hex("email")]["values_null"] == 2
    assert columns[column_hex("handle")]["values_written"] == 23
    assert columns[column_hex("handle")]["values_failed"] == 1
    assert columns[column_hex("handle")]["values_null"] == 1


def test_bf44_a_batch_killed_before_commit_moves_no_count():
    seed(rows=values(5))
    p, run = begin(ReindexDoc, [("email", "exact2"), ("handle", "exact2")])

    def die(_seq):
        raise Kill

    before = table()
    with pytest.raises(Kill):
        drive(p, run, hooks=encrypt.Hooks(before_commit=die))
    assert state.load_column_counts(connection, run.run_id) == {
        column_hex("email"): dict.fromkeys(state.VALUE_COUNTS, 0),
        column_hex("handle"): dict.fromkeys(state.VALUE_COUNTS, 0)}
    assert state.load_run(connection, run.run_id).values_written == 0
    assert table() == before


# -- BF-45: the sample check ---------------------------------------------------

def test_bf45_the_sample_check_finds_a_planted_index_value():
    rows = values(12, tag="zebra-secret")
    keys = seed(rows=rows, fill_b=True)
    planted = reference(ReindexDoc, "email", "exact2", rows[0])
    plant(ReindexDoc, keys[5], "email_next", planted)
    before = (table(), runs(), state_dump())

    out, _, error = reindex_command("--target", "email=exact2", "--check")

    # A mismatch exits non-zero, after the whole report.
    assert "1 mismatch(es) and 0 failure(s)" in str(error)
    assert_no_leak(str(error), ReindexDoc, rows, ["email"])
    document = report_of(out)
    (target,) = document["targets"]
    assert (target["envelopes"], target["eligible"], target["sampled"],
            target["matched"], target["mismatched"], target["failed_by_code"],
            target["gone"]) == (12, 12, 12, 11, 1, {}, 0)
    assert document["n"] == 1000 and "reservoir" in document["method"]
    assert (table(), runs(), state_dump()) == before
    assert_no_leak(out, ReindexDoc, rows + ["zebra-secret"],
                   ["email", "email_bidx", "email_next"])


def test_bf45_a_clean_check_exits_zero():
    seed(rows=values(4), fill_b=True)
    out, _, error = reindex_command("--target", "email=exact2", "--check",
                                    "--sample", "3")
    assert error is None
    (target,) = report_of(out)["targets"]
    assert (target["sampled"], target["matched"], target["gone"]) == (3, 3, 0)


def test_bf45_a_check_that_compared_nothing_proves_nothing():
    # This frontend reads no row again, so it never has a gone row; the
    # report and the exit still follow §13.5 for a result that has them.
    from fieldseal_django.backfill.report import sample_lines

    gone = sample.TargetResult(column="email", index_id="exact2",
                               envelopes=3, eligible=3, gone=3)
    text = "\n".join(sample_lines(sample.SampleResult(
        n=3, method="m", rows_scanned=5, targets=[gone])))
    assert gone.compared_nothing
    assert "so nothing was compared: this proves nothing" in text
    assert json.loads(text.splitlines()[-1])["targets"][0]["gone"] == 3
    empty = sample.TargetResult(column="email", index_id="exact2")
    assert not empty.compared_nothing
    compared = sample.TargetResult(column="email", index_id="exact2",
                                   envelopes=3, eligible=3, sampled=2,
                                   matched=2, gone=1)
    assert not compared.compared_nothing
    unindexed = sample.TargetResult(column="email", index_id="exact2",
                                    envelopes=3)
    assert unindexed.compared_nothing


def test_bf45_a_sample_of_zero_is_refused_by_the_command():
    """`--sample 0` reaches the check's refusal (§13.5); it is not
    replaced by the default."""
    seed(rows=values(4), fill_b=True)
    out, _, error = reindex_command("--target", "email=exact2", "--check",
                                    "--sample", "0")
    assert error is not None
    assert "at least 1" in str(error)
    assert "targets" not in out


def test_bf45_envelopes_with_no_index_value_exit_non_zero():
    """#411: a column holding envelopes, none with a value in the target
    index, compared nothing; that is not a pass, and it says to run
    reindex first."""
    seed(rows=values(4))
    out, _, error = reindex_command("--target", "email=exact2", "--check")
    assert error is not None
    assert "run reindex first" in str(error)
    assert "this proves nothing about the index. Run reindex first." in out
    (target,) = report_of(out)["targets"]
    assert (target["envelopes"], target["eligible"], target["sampled"],
            target["gone"]) == (4, 0, 0, 0)


def test_bf45_a_column_with_no_envelope_exits_zero():
    """#411: with no envelope in the column, switching it loses no lookup,
    so a check that compared nothing there exits zero, and says why."""
    seed(rows=[None, None])
    out, _, error = reindex_command("--target", "email=exact2", "--check")
    assert error is None
    assert "the column holds no envelope" in out
    (target,) = report_of(out)["targets"]
    assert (target["envelopes"], target["eligible"], target["sampled"]) \
        == (0, 0, 0)


def test_bf66_is_not_applicable():
    """BF-66 changes sampled rows between the pass and a second read. This
    frontend compares the `T` bytes its pass selected beside `I`, one read
    (§13.5), and reads no row again, so no row is ever gone: BF-66 is not
    applicable (§10), and every report says gone 0."""
    seed(rows=values(5), fill_b=True)
    out, _, error = reindex_command("--target", "email=exact2", "--check")
    assert error is None
    (target,) = report_of(out)["targets"]
    assert (target["sampled"], target["matched"], target["gone"]) == (5, 5, 0)


def test_sample_without_check_is_refused_and_writes_nothing():
    seed(rows=values(4))
    before = (table(), runs())
    out, _, error = reindex_command("--target", "email=exact2",
                                    "--sample", "3")
    assert "--sample is an option of the sample check" in str(error)
    assert (table(), runs()) == before


def test_bf45_the_sample_is_uniform_and_bounded():
    seed(rows=values(30), fill_b=True)
    p = encrypt.reindex_plan(ReindexDoc, EMAIL, check=True)
    result = sample.run(p, 7, FAST, rng=random.Random(5))
    (target,) = result.targets
    assert (target.eligible, target.sampled, target.matched) == (30, 7, 7)
    assert result.rows_scanned == 30


def test_bf45_every_eligible_row_can_be_sampled(monkeypatch):
    """Uniform, not the first N: over many seeds, each of 30 eligible rows
    is drawn about N/30 of the time, the last rows as often as the first.
    With 600 draws of 7, each row's count has mean 140 and a standard
    deviation near 10; the bounds are some six of them away."""
    keys = seed(rows=values(30), fill_b=True)
    p = encrypt.reindex_plan(ReindexDoc, EMAIL, check=True)
    drawn = []
    compare = sample._compare

    def recording(p, row, i, target):
        drawn.append(row.key)
        return compare(p, row, i, target)

    monkeypatch.setattr(sample, "_compare", recording)
    for seed_value in range(600):
        sample.run(p, 7, FAST, rng=random.Random(seed_value))

    counts = {key: drawn.count(key) for key in keys}
    assert len(drawn) == 600 * 7
    assert min(counts.values()) >= 80 and max(counts.values()) <= 200
    later = sum(counts[k] for k in keys[7:]) / len(keys[7:])
    first = sum(counts[k] for k in keys[:7]) / 7
    assert 0.8 < later / first < 1.25


def test_bf45_a_mismatch_past_the_first_n_rows_is_found():
    """Through the report alone: a planted mismatch in the last row, which a
    sample of the first N rows would never reach, is found under some seed
    and missed under others."""
    rows = values(30)
    keys = seed(rows=rows, fill_b=True)
    plant(ReindexDoc, keys[-1], "email_next",
          reference(ReindexDoc, "email", "exact2", rows[0]))
    p = encrypt.reindex_plan(ReindexDoc, EMAIL, check=True)
    found = [sample.run(p, 7, FAST, rng=random.Random(s)).targets[0]
             .mismatched for s in range(40)]
    assert set(found) == {0, 1}


def test_bf45_the_sample_check_takes_a_serving_target_and_strict_reads():
    """It writes nothing, so a serving index and any read mode are fine."""
    seed(rows=values(3), fill_b=True)
    p = encrypt.reindex_plan(ReindexDoc, [("email", "exact")], check=True)
    (target,) = sample.run(p, 10, FAST).targets
    assert target.matched == 3


def test_bf45_a_tenant_bound_sample_reads_under_each_rows_tenant():
    seed_tenant([(1, "one@t.example"), (2, "two@t.example")])
    assert go(ReindexTenant, [("secret", "exact2")], "tenant").run \
        .values_written == 2
    p = encrypt.reindex_plan(ReindexTenant, [("secret", "exact2")], "tenant",
                             check=True)
    (target,) = sample.run(p, 10, FAST).targets
    assert (target.matched, target.mismatched) == (2, 0)
    # A wrong tenant column shows as failures (§13.5): each value is read
    # under a tenant that is not its row's, and does not decrypt.
    p = encrypt.reindex_plan(ReindexTenant, [("secret", "exact2")], "region",
                             check=True)
    (target,) = sample.run(p, 10, FAST).targets
    assert (target.matched, target.mismatched) == (0, 0)
    assert sum(target.failed.values()) == 2


# -- BF-16: nothing leaks --------------------------------------------------------

@pytest.mark.usefixtures("permissive")
def test_bf16_a_reindex_run_prints_and_stores_no_value():
    rows = values(12, tag="zebra-secret")
    keys = seed(rows=rows)
    plant(ReindexDoc, keys[2], "email", b"zebra-secret-legacy")
    plant(ReindexDoc, keys[4], "email", None)
    plant(ReindexDoc, keys[4], "email_bidx", None)
    plant(ReindexDoc, keys[4], "email_next", b"\x00\x01")
    ran = reindex_command("--target", "email=exact2")
    again = reindex_command("--target", "email=exact2")
    assert report_of(ran[0])["values_failed"] == 1
    text = "\n".join(str(part) for result in (ran, again) for part in result)
    assert_no_leak(text, ReindexDoc, rows + ["zebra-secret"],
                   ["email", "email_bidx", "email_next"])


# -- BF-64: a batch cut off at `batch_seconds` ---------------------------------

def test_bf64_a_reindex_batch_cut_off_leaves_its_rest_for_the_next(
        monkeypatch):
    rows = values(40)
    keys = seed(rows=rows)
    p, run = begin(ReindexDoc, EMAIL)

    outcome, _ = drive_cut_off(monkeypatch, p, run)

    done = outcome.run
    assert done.status == "complete"
    assert done.rows_scanned == 40
    assert (done.values_written, done.values_current, done.values_null,
            done.values_anomalous, done.values_failed) == (40, 0, 0, 0, 0)
    # Every row has the index the current function gives, none skipped.
    for value, pk in zip(rows, keys, strict=True):
        assert raw(ReindexDoc, pk, "email_next") == reference(
            ReindexDoc, "email", "exact2", value)
