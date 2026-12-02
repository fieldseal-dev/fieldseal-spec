"""The backfill frontend's `rotate` job.

`tools/backfill/PROCEDURE.md` §7 is the job and §9 item 2 the text it prints
at the end of every run. Each test that runs a shared scenario cites its id
in its name (`test_bf11_...`), as in `test_backfill.py`, whose helpers these
share.

The rows are written by the application through the ORM, so every value is
an envelope the adapter wrote and every index holds its value. The key
versions come from `Versions`, a test provider with two DEKs under two key
ids: the old one is the suite's `StaticKeyProvider` key, so a value the rest
of the suite writes is a value under the old key here.

**Stale suite.** This build performs one suite: `0xFF02` is registered and
has no backend (gap G7), so no envelope under a second suite can be written
or decrypted here. BF-11's stale-suite value is therefore shown the way
BF-05's changed write suite is: the client reports `0xFF02` as its write
suite, every `0xFF01` envelope is then not under the write suite, and the
job must rotate it although its key id is the write key id.
"""

from __future__ import annotations

import base64
import contextlib
import itertools
import json

import pytest
from django.apps import apps as django_apps
from django.conf import settings
from django.db import connection
from django.test import override_settings
from fieldseal import read_header
from fieldseal.errors import FieldsealError, KeyUnavailable
from fieldseal.keyprovider import StaticKeyProvider

from fieldseal_django import tenant_scope
from fieldseal_django.apps import get_client, reset_client
from fieldseal_django.backfill import BackfillError, encrypt, state
from fieldseal_django.backfill.report import NOT_ROTATED, ROTATE_END
from tests.models import LegacyInPlace, TenantInPlace

from .backfill_cutoff import drive_cut_off
from .test_backfill import (
    PROCEDURE,
    RAMP_KILL,
    RAMP_KILLED,
    RESERVED,
    Kill,
    all_raw,
    assert_no_leak,
    batches_for,
    command,
    drive,
    emails,
    kill_after_batch,
    other_write_suite,
    plant,
    raw,
    resume,
    state_dump,
    state_tables,  # noqa: F401 - the autouse fixture
)
from .test_backfill_reindex import (
    base64_doc,  # noqa: F401 - a fixture
    plant_run,
)

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

OLD = settings.KEY_ID
NEW = bytes(range(16, 32))
NEWER = bytes(range(32, 48))
DEKS = {OLD: settings.DEK, NEW: bytes(range(64, 96)),
        NEWER: bytes(range(96, 128))}


class Versions:
    """A key provider with three key versions, one of them active.

    Every scope is served the same keys, as `StaticKeyProvider` serves them,
    and its index keys are the suite's, so the blind indexes are the ones
    the rest of the suite derives. `decryption_keys` serves every version it
    still holds; `destroy` drops one. `flapping` makes the write key id
    alternate between two versions from one call to the next, which is a
    provider whose key id depends on something the context does not carry
    (PROCEDURE §7.2).
    """

    def __init__(self) -> None:
        self.deks = dict(DEKS)
        self.active = OLD
        self.flapping: itertools.cycle[bytes] | None = None
        self._static = StaticKeyProvider(
            key_id=OLD, tenant_dek=settings.DEK,
            tenant_index_key=settings.INDEX_KEY)

    def encryption_key(self, ctx):
        if ctx.purpose != "encrypt":
            return self._static.encryption_key(ctx)
        key_id = self.active if self.flapping is None else next(self.flapping)
        return self.deks[key_id], key_id

    def decryption_keys(self, header):
        dek = self.deks.get(bytes(header.key_id))
        return [] if dek is None else [dek]

    def index_key(self, ctx, version):
        return self._static.index_key(ctx, version)

    def destroy(self, key_id: bytes) -> None:
        del self.deks[key_id]


@pytest.fixture
def keys():
    provider = Versions()
    cfg = dict(settings.FIELDSEAL)
    cfg["KEY_PROVIDER"] = lambda: provider
    with override_settings(FIELDSEAL=cfg):
        reset_client()
        yield provider
    reset_client()


# -- helpers ------------------------------------------------------------------

def begin(model=LegacyInPlace, columns=None, tenant=None):
    """Plan and insert a run, as `fieldseal_backfill rotate` does."""
    p = encrypt.rotate_plan(model, columns, tenant)
    return p, encrypt.new_run(p)


def go(model=LegacyInPlace, columns=None, tenant=None, **kwargs):
    p, run = begin(model, columns, tenant)
    return drive(p, run, **kwargs)


def seed(keys, values, *, under=OLD, model=LegacyInPlace):
    keys.active = under
    return [model.objects.create(secret=v).pk for v in values]


def key_id_of(stored):
    header = read_header(stored)
    assert header is not None
    return header.key_id


def rotate_command(*args, model="tests.LegacyInPlace"):
    return command("rotate", model, "--rows-per-second", "100000", *args)


def final_first(out):
    """The first line of §9 item 4's report: the line after the start's."""
    lines = out.splitlines()
    start = lines.index(next(
        line for line in lines if line.startswith("replication-lag")))
    return lines[start + 1]


def _procedure_text_2():
    text = PROCEDURE.read_text(encoding="utf-8")
    after = text.split("**2. At the end of every `rotate` run**", 1)[1]
    return after.split("```", 2)[1].strip("\n")


def test_the_end_text_is_the_procedures_verbatim():
    assert ROTATE_END == _procedure_text_2()


# -- BF-11: every kind of value ----------------------------------------------

def test_bf11_rotate_over_every_kind_of_value(keys):
    stale = emails(12, "stale")
    current = emails(3, "current")
    stale_keys = seed(keys, stale)
    current_keys = seed(keys, current, under=NEW)
    null_key = LegacyInPlace.objects.create().pk
    plain_key, reserved_key = (LegacyInPlace.objects.create().pk
                               for _ in range(2))
    plant(LegacyInPlace, plain_key, "secret", b"plaintext@legacy.example")
    plant(LegacyInPlace, reserved_key, "secret", RESERVED)
    before = all_raw(LegacyInPlace, "secret")
    index_before = all_raw(LegacyInPlace, "secret_bidx")
    keys.active = NEW

    outcome = go()

    run = outcome.run
    assert run.status == "complete"
    # `memo` is the model's second column, NULL in every row.
    assert (run.rows_scanned, run.values_written, run.values_current,
            run.values_null, run.values_anomalous,
            run.values_failed) == (18, 12, 3, 1 + 18, 2, 0)
    after = all_raw(LegacyInPlace, "secret")
    for pk, value in zip(stale_keys, stale, strict=True):
        # Stale values are current now and read back as the same value.
        assert after[pk] != before[pk]
        assert key_id_of(after[pk]) == NEW
        assert read_header(after[pk]).suite_id == 0xFF01
        assert LegacyInPlace.objects.get(pk=pk).secret == value
    for pk in current_keys + [null_key, plain_key, reserved_key]:
        assert after[pk] == before[pk]
    assert all_raw(LegacyInPlace, "secret_bidx") == index_before
    # The index still finds every rotated row.
    for pk, value in zip(stale_keys, stale, strict=True):
        assert [o.pk for o in LegacyInPlace.objects.filter(
            secret=value)] == [pk]


def test_bf11_the_rotated_bytes_are_the_cores_rotate_of_the_same_plaintext(
        keys):
    """Plaintext bytes, not a value through a codec: the decrypt of the new
    envelope is byte for byte the decrypt of the old (PROCEDURE §7.3)."""
    keys_ = seed(keys, emails(4))
    p = encrypt.rotate_plan(LegacyInPlace, None)
    ctx = p.targets[0][0].fieldseal_context()
    client = get_client()
    before = {pk: client.decrypt(raw(LegacyInPlace, pk, "secret"), ctx)
              for pk in keys_}
    keys.active = NEW

    go()

    for pk in keys_:
        assert client.decrypt(raw(LegacyInPlace, pk, "secret"),
                              ctx) == before[pk]


def test_bf11_an_envelope_not_under_the_write_suite_is_rotated(
        keys, monkeypatch):
    """The stale-suite value (see the module docstring): under the write key
    id, and not under the write suite, so it is not `current`."""
    values = emails(5)
    pks = seed(keys, values, under=NEW)
    before = all_raw(LegacyInPlace, "secret")
    index_before = all_raw(LegacyInPlace, "secret_bidx")

    with other_write_suite(monkeypatch):
        p, run = begin()
        assert p.config["write_suite"] == 0xFF02
        outcome = drive(p, run)

    assert (outcome.run.values_written, outcome.run.values_current) == (5, 0)
    after = all_raw(LegacyInPlace, "secret")
    for pk, value in zip(pks, values, strict=True):
        assert after[pk] != before[pk]
        assert key_id_of(after[pk]) == NEW
        assert LegacyInPlace.objects.get(pk=pk).secret == value
    assert all_raw(LegacyInPlace, "secret_bidx") == index_before


def test_bf11_on_a_base64_column(base64_doc, keys):  # noqa: F811
    model = base64_doc
    keys.active = OLD
    values = emails(6)
    pks = [model.objects.create(email=v).pk for v in values]
    keys.active = NEW
    current = model.objects.create(email="current@backfill.example").pk
    before = all_raw(model, "email")
    indexes = (all_raw(model, "email_bidx"), all_raw(model, "email_next"))

    outcome = go(model)

    assert (outcome.run.values_written, outcome.run.values_current) == (6, 1)
    after = all_raw(model, "email")
    for pk, value in zip(pks, values, strict=True):
        # The column's storage form: base64 text of the core's envelope.
        assert isinstance(after[pk], str)
        assert key_id_of(base64.b64decode(after[pk])) == NEW
        assert model.objects.get(pk=pk).email == value
    assert after[current] == before[current]
    assert (all_raw(model, "email_bidx"),
            all_raw(model, "email_next")) == indexes


# -- §7.2: the write key id, by probe ------------------------------------------

@contextlib.contextmanager
def counting_probes(monkeypatch):
    """Count the encryptions of the empty plaintext: the probes (§7.2)."""
    client_type = type(get_client())
    real = client_type.encrypt
    seen: list[bytes | None] = []

    def counted(self, plaintext, ctx):
        if plaintext == b"":
            seen.append(ctx.tenant_id)
        return real(self, plaintext, ctx)

    with monkeypatch.context() as m:
        m.setattr(client_type, "encrypt", counted)
        yield seen


def test_the_probe_runs_once_per_batch_and_is_not_carried_over(
        keys, monkeypatch):
    seed(keys, emails(25))
    keys.active = NEW

    with counting_probes(monkeypatch) as seen:
        outcome = go()

    # Batches of 1, 2, 4, 8 and 10 rows, then one that is empty: a probe for
    # each of the five that had a value, though 25 values rotated.
    assert outcome.run.values_written == 25
    assert len(seen) == batches_for(25) - 1 == 5


def test_a_key_activated_during_a_run_is_picked_up_at_the_next_batch(keys):
    """§7.2: the write key id is never carried from one batch to the next.
    The rows the run had already passed are stale again, which only the
    census would show (§8)."""
    pks = seed(keys, emails(25))
    keys.active = NEW

    def activate(seq):
        if seq == RAMP_KILL:
            keys.active = NEWER

    outcome = go(hooks=encrypt.Hooks(between_batches=activate))

    assert outcome.run.values_written == 25
    after = all_raw(LegacyInPlace, "secret")
    assert {key_id_of(after[pk]) for pk in pks[:RAMP_KILLED]} == {NEW}
    assert {key_id_of(after[pk]) for pk in pks[RAMP_KILLED:]} == {NEWER}

    again = go()

    assert (again.run.values_written, again.run.values_current) == (
        RAMP_KILLED, 25 - RAMP_KILLED)


def test_a_provider_whose_key_id_depends_on_the_row_stops_the_process(keys):
    """§7.3 step 2: a process stop, not a value failure. The batch is rolled
    back, nothing is recorded, and the run stays `running`."""
    seed(keys, emails(5))
    before = all_raw(LegacyInPlace, "secret")
    keys.flapping = itertools.cycle([NEW, NEWER])
    p, run = begin()

    with pytest.raises(BackfillError, match="key id") as stopped:
        drive(p, run)

    assert isinstance(stopped.value, encrypt.KeyIdMismatch)
    after = state.load_run(connection, run.run_id)
    assert after.status == "running" and after.batch_seq == 0
    assert after.values_failed == 0
    assert state.failures_by_code(connection, run.run_id) == {}
    assert all_raw(LegacyInPlace, "secret") == before


def test_the_key_id_stop_through_the_command(keys):
    seed(keys, emails(3))
    keys.flapping = itertools.cycle([NEW, NEWER])

    out, _, error = rotate_command()

    assert error is not None and "PROCEDURE §7.2, §7.3 step 2" in str(error)
    # Both causes are named: a version activated mid-batch, which `resume`
    # picks up, and a provider whose key id the context does not decide.
    assert "activated while this batch ran" in str(error)
    assert "`resume` reads the write key id again" in str(error)
    (run_id,) = [line.split()[1].rstrip(":") for line in out.splitlines()
                 if line.startswith("run ")]
    assert state.load_run(connection, run_id).status == "running"


# -- BF-12: killed and resumed, then a new run --------------------------------

def test_bf12_killed_and_resumed_then_a_new_run(keys):
    values = emails(25)
    pks = seed(keys, values)
    keys.active = NEW
    index_before = all_raw(LegacyInPlace, "secret_bidx")
    p, run = begin()

    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(RAMP_KILL))

    midway = state.load_run(connection, run.run_id)
    assert midway.status == "running" and midway.batch_seq == RAMP_KILL
    assert midway.cursor_value == json.dumps([str(pks[RAMP_KILLED - 1])])
    rotated = {pk: raw(LegacyInPlace, pk, "secret")
               for pk in pks[:RAMP_KILLED]}
    assert {key_id_of(b) for b in rotated.values()} == {NEW}
    assert key_id_of(raw(LegacyInPlace, pks[RAMP_KILLED], "secret")) == OLD

    outcome = resume(run.run_id)

    assert outcome.resumed and outcome.process_rows == 25 - RAMP_KILLED
    assert {pk: raw(LegacyInPlace, pk, "secret")
            for pk in pks[:RAMP_KILLED]} == rotated
    final = outcome.run
    assert final.status == "complete"
    assert (final.rows_scanned, final.values_written,
            final.batch_seq) == (25, 25, RAMP_KILL + batches_for(18))
    for pk, value in zip(pks, values, strict=True):
        assert key_id_of(raw(LegacyInPlace, pk, "secret")) == NEW
        assert LegacyInPlace.objects.get(pk=pk).secret == value

    before = all_raw(LegacyInPlace, "secret")
    again = go()

    assert again.run.status == "complete"
    assert (again.run.values_written, again.run.values_current) == (0, 25)
    assert all_raw(LegacyInPlace, "secret") == before
    assert all_raw(LegacyInPlace, "secret_bidx") == index_before


def test_bf12_resume_with_a_changed_write_suite_is_refused(
        keys, monkeypatch):
    seed(keys, emails(25))
    keys.active = NEW
    p, run = begin()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(1))
    before = (all_raw(LegacyInPlace, "secret"), state_dump())

    with other_write_suite(monkeypatch), pytest.raises(
            BackfillError) as refused:
        resume(run.run_id)

    assert "Differs: write_suite." in str(refused.value)
    assert (all_raw(LegacyInPlace, "secret"), state_dump()) == before


# -- BF-13: one envelope that cannot be decrypted -----------------------------

def test_bf13_one_envelope_that_cannot_be_decrypted(keys):
    pks = seed(keys, emails(5))
    damaged = bytearray(raw(LegacyInPlace, pks[2], "secret"))
    damaged[-1] ^= 0x01
    plant(LegacyInPlace, pks[2], "secret", bytes(damaged))
    p = encrypt.rotate_plan(LegacyInPlace, None)
    with pytest.raises(FieldsealError) as raised:
        get_client().decrypt(bytes(damaged), p.targets[0][0]
                             .fieldseal_context())
    code = raised.value.code
    keys.active = NEW

    out, _, error = rotate_command()

    assert error is None
    assert final_first(out) == NOT_ROTATED
    report = json.loads(out.splitlines()[-1])
    assert report["status"] == "complete" and not report["fully_converted"]
    assert report["failures_by_code"] == {code: 1}
    assert (report["values_written"], report["values_failed"]) == (4, 1)
    assert raw(LegacyInPlace, pks[2], "secret") == bytes(damaged)
    with connection.cursor() as cur:
        cur.execute(f"SELECT row_key, error_code FROM {state.FAILURES}")
        assert cur.fetchall() == [(json.dumps([str(pks[2])]), code)]


def test_bf13_an_envelope_under_a_destroyed_key_is_key_unavailable(keys):
    pks = seed(keys, emails(3))
    keys.active = NEW
    keys.destroy(OLD)

    outcome = go()

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {KeyUnavailable.code: 3}
    assert {key_id_of(raw(LegacyInPlace, pk, "secret"))
            for pk in pks} == {OLD}


# -- §5.5: the row's tenant ----------------------------------------------------

def test_each_value_is_rotated_under_its_own_rows_tenant(keys, monkeypatch):
    keys.active = OLD
    rows = []
    for tenant in (1, 1, 2, 2, 2):
        with tenant_scope(str(tenant)):
            rows.append((TenantInPlace.objects.create(
                tenant=tenant, secret=f"t{tenant}-{len(rows)}").pk, tenant))
    with tenant_scope("3"):
        orphan = TenantInPlace.objects.create(tenant=None, secret="orphan").pk
    index_before = all_raw(TenantInPlace, "secret_bidx")
    orphan_before = raw(TenantInPlace, orphan, "secret")
    keys.active = NEW

    with counting_probes(monkeypatch) as seen:
        outcome = go(TenantInPlace, tenant="tenant")

    # One probe per distinct tenant in a batch; none for a row with none.
    # The batches are [1], [1, 2] and [2, 2, none].
    assert sorted(seen) == [b"1", b"1", b"2", b"2"]
    assert outcome.run.values_written == 5
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 1}
    for pk, tenant in rows:
        assert key_id_of(raw(TenantInPlace, pk, "secret")) == NEW
        with tenant_scope(str(tenant)):
            assert TenantInPlace.objects.get(pk=pk).secret.startswith(
                f"t{tenant}-")
    assert raw(TenantInPlace, orphan, "secret") == orphan_before
    assert all_raw(TenantInPlace, "secret_bidx") == index_before


def test_a_value_under_another_rows_tenant_fails_and_is_left(keys):
    """A wrong tenant column cannot rewrite a value: the decrypt inside the
    core's rotate fails on the context, and the value is recorded."""
    keys.active = OLD
    with tenant_scope("1"):
        pk = TenantInPlace.objects.create(tenant=1, secret="mine").pk
    TenantInPlace.objects.filter(pk=pk).update(tenant=2)
    before = raw(TenantInPlace, pk, "secret")
    keys.active = NEW

    outcome = go(TenantInPlace, tenant="tenant")

    assert outcome.run.values_failed == 1
    (code,) = outcome.failures_by_code
    assert code in {"AAD_MISMATCH", "TAG_INVALID", "COMMITMENT_INVALID"}
    assert raw(TenantInPlace, pk, "secret") == before


def test_a_tenant_bound_column_needs_a_tenant_column(keys):
    with pytest.raises(BackfillError, match="--tenant FIELD"):
        begin(TenantInPlace)


# -- refusals and config -------------------------------------------------------

def test_rotate_is_refused_in_readonly(keys):
    cfg = dict(settings.FIELDSEAL)
    cfg["KEY_PROVIDER"] = lambda: keys
    cfg["READ_MODE"] = "readonly"
    with override_settings(FIELDSEAL=cfg):
        reset_client()
        with pytest.raises(BackfillError, match="readonly"):
            begin()
    reset_client()
    assert state_dump() == ""


def test_the_config_records_the_write_suite_and_no_index(keys):
    p = encrypt.rotate_plan(LegacyInPlace, None)

    document = p.config
    assert document["job"] == "rotate"
    assert document["write_suite"] == 0xFF01
    assert document["scope"] is None
    assert len(document["columns"]) == 2
    for column in document["columns"]:
        assert column["indexes"] == [] and column["source"] is None


def test_a_new_rotate_run_is_compared_with_no_earlier_run(keys):
    """§4: the comparison with earlier runs is for a new `encrypt` or
    `reindex` run. An earlier `encrypt` run that the comparison refuses (one
    written under a procedure version it cannot compare) does not stop a
    rotate run from starting and completing."""
    seed(keys, emails(3))
    keys.active = NEW
    p = encrypt.rotate_plan(LegacyInPlace, None)
    document = json.loads(p.config_text)
    planted = plant_run(
        LegacyInPlace, document,
        {c["column_uuid"]: 3 for c in document["columns"]}, version=6)
    with pytest.raises(BackfillError, match="procedure version 6") as refused:
        encrypt.check_earlier_runs(p)
    assert planted in str(refused.value)

    outcome = go()

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 3


# -- through the command, and BF-16 --------------------------------------------

def test_bf16_the_command_prints_the_end_text_and_leaks_nothing(keys):
    values = emails(5)
    seed(keys, values)
    keys.active = NEW

    out, err, error = rotate_command()

    assert error is None and err == ""
    lines = out.splitlines()
    assert lines[0].split(":")[1].strip().startswith("job rotate, new")
    assert out.rstrip().endswith("}")
    human = out[:out.rindex("\n{")]
    assert human.rstrip().endswith(ROTATE_END)
    report = json.loads(lines[-1])
    assert report["job"] == "rotate" and report["fully_converted"]
    assert report["values_written"] == 5
    assert_no_leak(out, LegacyInPlace, values, ["secret", "secret_bidx"])


def test_the_command_resumes_a_rotate_run(keys):
    seed(keys, emails(25))
    keys.active = NEW
    p, run = begin()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after_batch(1))

    out, _, error = command("resume", run.run_id, "--rows-per-second",
                            "100000")

    assert error is None
    assert ROTATE_END in out
    report = json.loads(out.splitlines()[-1])
    assert report["status"] == "complete" and report["values_written"] == 25


def test_resume_finds_the_model_by_its_table(keys):
    """`plan_for` takes a `rotate` run (PROCEDURE §4, *On resume*)."""
    seed(keys, emails(3))
    p, run = begin()
    live = encrypt.plan_for(state.load_run(connection, run.run_id),
                            list(django_apps.get_models()))
    assert live.job == "rotate" and live.config_hash == p.config_hash


# -- BF-64: a batch cut off at `batch_seconds` ---------------------------------

def test_bf64_a_rotate_batch_cut_off_leaves_its_rest_for_the_next(
        keys, monkeypatch):
    stale = emails(40)
    pks = seed(keys, stale)
    keys.active = NEW
    p, run = begin()

    outcome, _ = drive_cut_off(monkeypatch, p, run)

    done = outcome.run
    assert done.status == "complete"
    assert done.rows_scanned == 40
    # One handling per value: `secret` of every row rotated, `memo` NULL.
    assert (done.values_written, done.values_current, done.values_null,
            done.values_anomalous, done.values_failed) == (40, 0, 40, 0, 0)
    after = all_raw(LegacyInPlace, "secret")
    for pk, value in zip(pks, stale, strict=True):
        assert key_id_of(after[pk]) == NEW
        assert LegacyInPlace.objects.get(pk=pk).secret == value
