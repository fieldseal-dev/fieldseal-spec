"""The backfill frontend's `verify` (PROCEDURE §8).

`verify` reads and never writes, under a `readonly` client (PROCEDURE §2
item 4): a census of every row from its stored bytes, and a decrypt of `N`
sampled rows, compared with the legacy column in the two-column shape. Each
test that runs a shared scenario cites its id in its name (`test_bf15_...`),
as in `test_backfill.py`, whose helpers these share.

The rows are written by the application through the ORM under a writing
client, then the test switches to a `readonly` one to verify, as a
deployment runs `verify` in a process of its own.

**Two suites.** This build performs one suite: `0xFF02` is registered and
has no backend (gap G7), so no envelope under it can be written here.
BF-15k's second-suite envelope is therefore an `0xFF01` envelope whose
header names `0xFF02`, long enough for that suite (spec §3.5). The census
reads the header only, unauthenticated (§7.1), so it counts that value under
`0xFF02` exactly as it would a real one; the sample's decrypt is what tells
the two apart, and it fails.
"""

from __future__ import annotations

import contextlib
import json
import random

import pytest
from django.conf import settings
from django.db import connection
from django.test import override_settings
from fieldseal import read_header
from fieldseal.keyprovider import StaticKeyProvider

from fieldseal_django.apps import reset_client
from fieldseal_django.backfill import BackfillError, cursor, verify
from fieldseal_django.backfill.encrypt import Limits
from fieldseal_django.backfill.report import (
    VERIFY_LIMITS,
    VERIFY_NO_STATE_TABLES,
    VERIFY_PLAINTEXT_READS,
    verify_lines,
)
from tests.models import (
    LegacyInPlace,
    LegacyTwoColumn,
    TenantInPlace,
    TenantTwoColumn,
)

from .test_backfill import (
    RESERVED,
    FakeTime,
    all_raw,
    assert_no_leak,
    command,
    emails,
    plant,
    raw,
    state_dump,
    state_tables,  # noqa: F401 - the autouse fixture
)
from .test_backfill_reindex import base64_doc  # noqa: F401 - a fixture

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

FAST = Limits(batch_size=7, rows_per_second=100_000)

OLD = settings.KEY_ID
NEW = bytes(range(16, 32))
DEKS = {OLD: settings.DEK, NEW: bytes(range(64, 96))}


class Versions:
    """A key provider with two key versions, one of them active: the old
    one is the suite's `StaticKeyProvider` key, as in
    `test_backfill_rotate.py`. `destroy` drops a version."""

    def __init__(self) -> None:
        self.deks = dict(DEKS)
        self.active = OLD
        self._static = StaticKeyProvider(
            key_id=OLD, tenant_dek=settings.DEK,
            tenant_index_key=settings.INDEX_KEY)

    def encryption_key(self, ctx):
        if ctx.purpose != "encrypt":
            return self._static.encryption_key(ctx)
        return self.deks[self.active], self.active

    def decryption_keys(self, header):
        dek = self.deks.get(bytes(header.key_id))
        return [] if dek is None else [dek]

    def index_key(self, ctx, version):
        return self._static.index_key(ctx, version)

    def destroy(self, key_id: bytes) -> None:
        del self.deks[key_id]


@contextlib.contextmanager
def client(mode="readonly", provider=None):
    """The process's client, in `mode`, over `provider` if one is given."""
    cfg = dict(settings.FIELDSEAL)
    cfg["READ_MODE"] = mode
    if provider is not None:
        cfg["KEY_PROVIDER"] = lambda: provider
    with override_settings(FIELDSEAL=cfg):
        reset_client()
        try:
            yield
        finally:
            reset_client()
    reset_client()


def check(model, *, columns=None, sources=None, tenant=None, n=1000,
          limits=FAST, rng=None, clock=None, in_place=None):
    """Plan and run `verify`, as `fieldseal_backfill verify` does."""
    p = verify.plan(model, columns, sources, tenant, in_place)
    t = clock or FakeTime()
    return verify.run(p, n, limits, rng=rng or random.Random(7),
                      clock=t.clock, sleep=t.sleep)


def column(result, name):
    return next(c for c in result.columns if c.column == name)


def verify_command(*args, model="tests.LegacyInPlace"):
    return command("verify", model, "--rows-per-second", "100000", *args)


def last_json(out):
    return json.loads(out.strip().splitlines()[-1])


# -- refusals -----------------------------------------------------------------

def test_a_client_that_can_write_is_refused():
    """§2 item 4: verify runs under `readonly`, and the frontend reads the
    mode from the client and refuses to start otherwise."""
    for mode in ("strict", "permissive"):
        with client(mode), pytest.raises(BackfillError) as e:
            verify.plan(LegacyInPlace, None)
        assert "readonly" in str(e.value)
        assert f"`{mode}`" in str(e.value)


def test_the_command_refuses_a_writing_client_and_names_the_setting():
    out, _, error = verify_command()
    assert error is not None
    assert "readonly" in str(error)
    assert "FIELDSEAL['READ_MODE']" in str(error)
    assert out == ""


def test_a_tenant_bound_column_needs_a_tenant_column():
    """§8 decrypts each sampled value under its row's tenant, taken from
    the tenant column the operator names as in §5.5, which refuses a
    tenant-bound column with none, and a tenant column with no
    tenant-bound column."""
    with client():
        with pytest.raises(BackfillError, match="--tenant FIELD"):
            verify.plan(TenantInPlace, ["secret"])
        with pytest.raises(BackfillError, match="no column this verify"):
            verify.plan(LegacyInPlace, None, tenant="id")


def test_unknown_columns_and_sources_are_refused():
    with client():
        with pytest.raises(BackfillError, match="not an Encrypted column"):
            verify.plan(LegacyInPlace, ["nope"])
        with pytest.raises(BackfillError, match="more than once"):
            verify.plan(LegacyInPlace, ["secret", "secret"])
        with pytest.raises(BackfillError, match="does not cover"):
            verify.plan(LegacyTwoColumn, ["email"], {"age": "age_legacy"})
        with pytest.raises(BackfillError, match="not a plaintext column"):
            verify.plan(LegacyTwoColumn, ["email"], {"email": "nope"})


def test_a_sample_of_zero_is_refused():
    with client():
        p = verify.plan(LegacyInPlace, None)
        with pytest.raises(BackfillError, match="at least 1"):
            verify.run(p, 0, FAST)


# -- BF-15: one planted plaintext; one planted mismatch ------------------------

def test_bf15_the_census_counts_a_planted_plaintext():
    values = emails(20)
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in values]
    plant(LegacyInPlace, pks[11], "secret", b"plain@verify.example")
    LegacyInPlace.objects.create()

    with client():
        result = check(LegacyInPlace)

    secret = column(result, "secret")
    assert result.rows_scanned == 21
    assert (secret.current, secret.null, secret.pending, secret.anomalous) == (
        19, 1, 1, 0)
    # One key and one suite, so every envelope is under one pair.
    assert secret.by_key == {("ff01", OLD.hex()): 19}
    # Every row is sampled (21 < N), and the plaintext is not decrypted:
    # the census is what counts it.
    assert (secret.sampled, secret.sampled_null,
            secret.sampled_not_current, secret.decrypted) == (21, 1, 1, 19)
    assert secret.failed == {} and secret.mismatched == 0
    assert result.sample_clean
    assert not result.strict_gate


def test_bf15_the_sample_reports_a_planted_mismatch_in_the_two_column_shape():
    values = emails(12)
    pks = [LegacyTwoColumn.objects.create(email=v, email_legacy=v).pk
           for v in values]
    # The legacy column changed under the envelope: they now disagree.
    plant(LegacyTwoColumn, pks[5], "email_legacy", "other@verify.example")

    with client():
        result = check(LegacyTwoColumn, columns=["email"],
                       sources={"email": "email_legacy"})

    email = column(result, "email")
    assert result.rows_sampled == 12
    assert (email.current, email.pending, email.anomalous) == (12, 0, 0)
    assert (email.decrypted, email.compared, email.mismatched) == (12, 12, 1)
    assert email.failed == {}
    assert not result.sample_clean
    assert not result.strict_gate


def test_bf15_through_the_command():
    """The report names the counts, the mismatch exits non-zero, and no
    value, envelope or index value is printed (BF-16)."""
    values = emails(9)
    pks = [LegacyTwoColumn.objects.create(email=v, email_legacy=v).pk
           for v in values]
    plant(LegacyTwoColumn, pks[2], "email_legacy", "other@verify.example")

    with client():
        out, _, error = verify_command(
            "--columns", "email", "--source", "email=email_legacy",
            model="tests.LegacyTwoColumn")

    assert error is not None
    assert "1 mismatch(es) and 0 failure(s)" in str(error)
    assert "column email (" in out
    assert "current 9, null 0, pending 0, anomalous 0" in out
    assert "column email: verified two columns, legacy column email_legacy" \
        in out
    assert "compared with email_legacy 9, mismatched 1" in out
    assert "NOT ready to switch to strict" in out
    assert VERIFY_LIMITS in out
    doc = last_json(out)
    assert doc["columns"][0]["sample"]["mismatched"] == 1
    assert doc["strict_gate"] is False
    assert_no_leak(out, LegacyTwoColumn, values + ["other@verify.example"],
                   ["email", "email_bidx"])


def test_without_a_source_nothing_is_compared():
    LegacyTwoColumn.objects.create(email="a@verify.example",
                                   email_legacy="b@verify.example")
    with client():
        result = check(LegacyTwoColumn, columns=["email"])
    email = column(result, "email")
    assert (email.decrypted, email.compared, email.mismatched) == (1, 0, 0)
    assert email.legacy is None


def test_bf59_a_row_not_yet_converted_is_pending_in_the_census():
    """Two columns, mid-migration: the encrypted column is NULL where no
    run has reached, which §6.2 classes `pending`, not `null`, as encrypt
    does (§8). The sample does not call it a mismatch, and the strict
    switch is not met."""
    LegacyTwoColumn.objects.create(email="a@verify.example",
                                   email_legacy="a@verify.example")
    LegacyTwoColumn.objects.create(email_legacy="b@verify.example")
    LegacyTwoColumn.objects.create()
    with client():
        result = check(LegacyTwoColumn, columns=["email"],
                       sources={"email": "email_legacy"})
    email = column(result, "email")
    assert (email.current, email.null, email.pending, email.anomalous) == (
        1, 1, 1, 0)
    assert (email.sampled_null, email.compared, email.mismatched) == (2, 1, 0)
    assert result.sample_clean
    assert not result.strict_gate


def test_bf59_no_run_has_reached_the_table():
    """Every legacy value set and every target NULL: before the census
    classified by §6.2, this table met the strict switch's census half."""
    values = emails(6)
    for v in values:
        LegacyTwoColumn.objects.create(email_legacy=v)
    with client():
        out, _, error = verify_command(
            "--columns", "email", "--source", "email=email_legacy",
            model="tests.LegacyTwoColumn")
    # The census never sets the default exit status.
    assert error is None
    assert "current 0, null 0, pending 6, anomalous 0" in out
    assert "NOT ready to switch to strict" in out
    assert "requirements verify can see hold" not in out
    doc = last_json(out)
    assert doc["strict_gate"] is False
    assert doc["columns"][0]["census"]["pending"] == 6
    assert doc["columns"][0]["sample"]["mismatched"] == 0
    with client():
        _, _, gated = verify_command(
            "--columns", "email", "--source", "email=email_legacy",
            "--gate", "strict", model="tests.LegacyTwoColumn")
    assert gated is not None


def test_bf59_after_a_run_that_leaves_one_row_unconverted():
    from .test_backfill import go

    pks = [LegacyTwoColumn.objects.create(email_legacy=v).pk
           for v in emails(9)]
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    plant(LegacyTwoColumn, pks[4], "email", None)
    with client():
        result = check(LegacyTwoColumn, columns=["email"],
                       sources={"email": "email_legacy"})
    email = column(result, "email")
    assert (email.current, email.null, email.pending) == (8, 0, 1)
    assert email.mismatched == 0
    assert not result.strict_gate


def test_a_clean_table_is_at_the_strict_gate_and_exits_zero():
    values = emails(5)
    for v in values:
        LegacyInPlace.objects.create(secret=v)
    with client():
        out, _, error = verify_command("--in-place", "secret,memo")
    assert error is None
    assert ("The strict switch's requirements verify can see hold for "
            "LegacyInPlace (secret, memo)") in out
    assert ("also needs the same result for every encrypted column the "
            "client reads, in every table, and the plaintext-read count at "
            "zero") in out
    assert VERIFY_PLAINTEXT_READS in out
    assert last_json(out)["strict_gate"] is True
    assert_no_leak(out, LegacyInPlace, values, ["secret", "secret_bidx"])


# -- BF-15k: the census by key ------------------------------------------------

def _as_suite(blob: bytes, suite_id: int) -> bytes:
    """`blob` with its header's `suite_id` replaced: a header the census
    cannot tell from a real envelope of that suite (§7.1)."""
    return blob[:1] + suite_id.to_bytes(2, "big") + blob[3:]


def test_bf15k_the_census_by_suite_and_key():
    keys = Versions()
    with client("strict", keys):
        old = [LegacyInPlace.objects.create(secret=v).pk
               for v in emails(4, "old")]
        keys.active = NEW
        new = [LegacyInPlace.objects.create(secret=v).pk
               for v in emails(3, "new")]
        other, reserved = (LegacyInPlace.objects.create(
            secret="suite@verify.example").pk for _ in range(2))
    patched = _as_suite(raw(LegacyInPlace, other, "secret"), 0xFF02)
    assert read_header(patched) is not None
    plant(LegacyInPlace, other, "secret", patched)
    plant(LegacyInPlace, reserved, "secret", RESERVED)
    before = all_raw(LegacyInPlace, "secret")
    dump = state_dump()

    with client("readonly", keys):
        result = check(LegacyInPlace, columns=["secret"])

    secret = column(result, "secret")
    assert secret.by_key == {
        ("ff01", OLD.hex()): len(old),
        ("ff01", NEW.hex()): len(new),
        ("ff02", NEW.hex()): 1,
    }
    # The reserved-version value is not an envelope to `is_ciphertext`, so
    # in place it is `pending` (§6.2), and under no key (§8).
    assert (secret.current, secret.pending, secret.anomalous) == (8, 1, 0)
    assert sum(secret.by_key.values()) == secret.current
    # The patched header is a census entry only: its decrypt fails, as the
    # decrypt of any value whose header was altered does.
    assert sum(secret.failed.values()) == 1
    assert secret.decrypted == 7
    # Read only: no byte of the table, and no state row, changed.
    assert all_raw(LegacyInPlace, "secret") == before
    assert state_dump() == dump


def test_bf15k_through_the_command():
    keys = Versions()
    with client("strict", keys):
        LegacyInPlace.objects.create(secret="a@verify.example")
        keys.active = NEW
        LegacyInPlace.objects.create(secret="b@verify.example")
        LegacyInPlace.objects.create(secret="c@verify.example")
    with client("readonly", keys):
        out, _, error = verify_command("--columns", "secret")
    assert error is None
    assert f"current under suite_id ff01 key_id {OLD.hex()}: 1" in out
    assert f"current under suite_id ff01 key_id {NEW.hex()}: 2" in out
    by_key = last_json(out)["columns"][0]["census"]["by_key"]
    assert by_key == [
        {"suite_id": "ff01", "key_id": OLD.hex(), "current": 1},
        {"suite_id": "ff01", "key_id": NEW.hex(), "current": 2},
    ]


def test_a_destroyed_key_is_a_failure_by_code_and_still_counted():
    """§8's row for retiring a key version reads the census; the sample is
    where an envelope whose key is gone shows, by its spec §9 code."""
    keys = Versions()
    with client("strict", keys):
        for v in emails(3, "old"):
            LegacyInPlace.objects.create(secret=v)
        keys.active = NEW
        for v in emails(2, "new"):
            LegacyInPlace.objects.create(secret=v)
    keys.destroy(OLD)
    with client("readonly", keys):
        result = check(LegacyInPlace, columns=["secret"])
        out, _, error = verify_command("--columns", "secret")
    secret = column(result, "secret")
    assert secret.by_key[("ff01", OLD.hex())] == 3
    assert secret.failed == {"KEY_UNAVAILABLE": 3}
    assert secret.decrypted == 2
    assert error is not None
    assert "failed with KEY_UNAVAILABLE: 3" in out


# -- tenants ------------------------------------------------------------------

def test_the_sample_decrypts_under_each_rows_own_tenant():
    from fieldseal_django import tenant_scope

    for tenant in (1, 2, 3):
        with tenant_scope(str(tenant)):
            for v in emails(3, f"t{tenant}"):
                TenantInPlace.objects.create(tenant=tenant, secret=v)
    no_tenant = TenantInPlace.objects.create(tenant=None)
    with tenant_scope("9"):
        written = TenantInPlace.objects.create(tenant=9, secret="x@v.example")
    plant(TenantInPlace, no_tenant.pk, "secret",
          raw(TenantInPlace, written.pk, "secret"))

    with client():
        result = check(TenantInPlace, columns=["secret"], tenant="tenant")
        wrong = check(TenantInPlace, columns=["secret"], tenant="region")

    secret = column(result, "secret")
    assert secret.decrypted == 10
    # A row whose tenant column is NULL has no tenant (§5.5).
    assert secret.failed == {"CONTEXT_UNAVAILABLE": 1}
    # §8: verify stores no `config`, so a wrong tenant column is not
    # compared with the runs' one; it shows as failures in the sample.
    assert column(wrong, "secret").decrypted == 0
    assert sum(column(wrong, "secret").failed.values()) == 11


def test_a_tenant_bound_two_column_table_compares_under_its_tenant():
    from fieldseal_django import tenant_scope

    for tenant in (4, 5):
        with tenant_scope(str(tenant)):
            TenantTwoColumn.objects.create(
                tenant=tenant, secret=f"s{tenant}", secret_legacy=f"s{tenant}")
    with client():
        result = check(TenantTwoColumn, sources={"secret": "secret_legacy"},
                       tenant="tenant")
    secret = column(result, "secret")
    assert (secret.decrypted, secret.compared, secret.mismatched) == (2, 2, 0)


# -- the sample, the pass and the rate ----------------------------------------

def test_the_sample_is_n_rows_when_there_are_more():
    for v in emails(30):
        LegacyInPlace.objects.create(secret=v)
    with client():
        result = check(LegacyInPlace, columns=["secret"], n=8)
    secret = column(result, "secret")
    assert result.rows_scanned == 30
    assert result.rows_sampled == secret.sampled == 8
    assert secret.current == 30


class Scripted:
    """An rng whose `randrange` answers from a script, and records what it
    was asked."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.asked = []

    def randrange(self, stop):
        self.asked.append(stop)
        return self.answers.pop(0)


def sampled_keys(p, n, rng):
    """The keys `verify.run` samples, in the order it samples them."""
    captured = []
    original = verify._sample

    def spy(p_, connection_, row, i, *args):
        if i == 0:
            captured.append(row.key)
        return original(p_, connection_, row, i, *args)

    verify._sample = spy
    try:
        t = FakeTime()
        verify.run(p, n, FAST, rng=rng, clock=t.clock, sleep=t.sleep)
    finally:
        verify._sample = original
    return captured


def test_the_sample_is_uniform_over_the_rows_scanned():
    """Algorithm R, checked rule by rule rather than by a frequency band:
    the first `n` rows fill the reservoir, and the k-th row after them
    replaces slot j, for j drawn uniformly from [0, k), exactly when
    j < n. That rule gives every row the same chance, n / rows."""
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in emails(12)]
    #        k = 4  5  6  7  8  9  10 11  12
    script = [0, 4, 2, 6, 1, 3, 0, 10, 2]
    with client():
        p = verify.plan(LegacyInPlace, ["secret"])
        rng = Scripted(script)
        keys = sampled_keys(p, 3, rng)
    # Each row after the third is drawn for with its own position as the
    # bound, once.
    assert rng.asked == list(range(4, 13))
    # Worked by hand: [1,2,3] -> 4 at slot 0 -> 6 at 2 -> 8 at 1 -> 10 at 0
    # -> 12 at 2; j = 4, 6, 3 and 10 are not below n and replace nothing.
    assert keys == [pks[9], pks[7], pks[11]]


def test_with_fewer_rows_than_n_every_row_is_sampled_and_nothing_drawn():
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in emails(5)]
    with client():
        p = verify.plan(LegacyInPlace, ["secret"])
        rng = Scripted([])
        assert sampled_keys(p, 5, rng) == pks
    assert rng.asked == []


def test_the_pass_is_rate_limited():
    """§8: the census is rate-limited as a run is (§5.3)."""
    for v in emails(40):
        LegacyInPlace.objects.create(secret=v)
    t = FakeTime()
    with client():
        check(LegacyInPlace, columns=["secret"], n=1,
              limits=Limits(batch_size=10, rows_per_second=20), clock=t)
    # Five selects of 10 rows (the last empty) and one sampled row, at 20
    # rows a second, with a bucket that starts full at one batch.
    assert sum(t.sleeps) == pytest.approx((5 * 10 + 1 - 10) / 20)


def test_verify_writes_nothing():
    values = emails(6)
    for v in values:
        LegacyInPlace.objects.create(secret=v)
    LegacyInPlace.objects.create()
    before = {c: all_raw(LegacyInPlace, c) for c in ("secret", "secret_bidx")}
    dump = state_dump()
    with client():
        out, _, error = verify_command()
    assert error is None
    assert {c: all_raw(LegacyInPlace, c)
            for c in ("secret", "secret_bidx")} == before
    # No run row, no failure row, no column row.
    assert state_dump() == dump == ""


def _drop_state_tables(*tables):
    with connection.cursor() as cur:
        for table in tables or ("fieldseal_backfill_runs",
                                "fieldseal_backfill_failures",
                                "fieldseal_backfill_columns"):
            cur.execute(f"DROP TABLE IF EXISTS {table}")


def test_bf63_verify_needs_no_state_tables_and_says_so():
    """verify stores nothing, so it runs where `init` never did. With none
    of the state tables it compares the shape with no earlier run, refuses
    nothing, creates nothing, and says so (§8, after §14.6)."""
    LegacyInPlace.objects.create(secret="a@verify.example")
    _drop_state_tables()
    with client():
        out, _, error = verify_command()
    assert error is None
    assert VERIFY_NO_STATE_TABLES in out
    assert last_json(out)["state_tables"] is False
    assert "fieldseal_backfill_runs" not in connection.introspection.table_names()


def test_some_state_tables_missing_is_refused_naming_init():
    LegacyInPlace.objects.create(secret="a@verify.example")
    _drop_state_tables("fieldseal_backfill_columns")
    with client():
        out, _, error = verify_command()
    assert error is not None
    assert "fieldseal_backfill_columns" in str(error)
    assert "fieldseal_backfill init" in str(error)


def test_bf63_a_recorded_legacy_column_the_operator_did_not_name():
    """The most recent encrypt run recorded `email_legacy` as email's
    source; verify without --source verifies in place, where the rows no
    run has reached would count `null`. The report warns, and the strict
    gate is not determinable for that column, never met."""
    from .test_backfill import go

    for v in emails(4):
        LegacyTwoColumn.objects.create(email_legacy=v)
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    # A row the application adds without dual-writing: NULL target.
    LegacyTwoColumn.objects.create(email_legacy="late@verify.example")
    with client():
        result = check(LegacyTwoColumn, columns=["email"])
        out, _, error = verify_command("--columns", "email",
                                       model="tests.LegacyTwoColumn")
        _, _, gated = verify_command("--columns", "email", "--gate", "strict",
                                     model="tests.LegacyTwoColumn")
    email = column(result, "email")
    assert email.recorded_source == "email_legacy"
    assert not email.shape_known
    # In place, the unreached row is `null`, and the census looks clean:
    # which is why the gate is not determinable.
    assert (email.current, email.null, email.pending) == (4, 1, 0)
    assert result.sample_clean and not result.strict_gate
    assert error is None
    assert ("WARNING: column email was verified in place, and the most "
            "recent encrypt run covering it on this table recorded the "
            "legacy column email_legacy") in out
    assert "NOT DETERMINABLE" in out
    assert "a shape not determinable (email)" in out
    shape = last_json(out)["columns"][0]["shape"]
    assert shape == {"verified": "in place", "legacy": None,
                     "stated": False, "recorded_source": "email_legacy",
                     "determinable": False}
    assert gated is not None


def test_bf63_no_warning_when_the_source_is_named_or_none_was_recorded():
    from .test_backfill import go

    for v in emails(3):
        LegacyTwoColumn.objects.create(email_legacy=v)
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    with client():
        named = check(LegacyTwoColumn, columns=["email"],
                      sources={"email": "email_legacy"})
        other = check(LegacyTwoColumn, columns=["age"])
    assert named.strict_gate
    assert column(named, "email").recorded_source is None
    # The run covered email only: age has no recorded source.
    assert column(other, "age").recorded_source is None


def test_bf63_the_most_recent_encrypt_run_decides():
    """An in-place run recorded after a two-column one names no source."""
    from fieldseal_django.backfill import state

    from .test_backfill import go

    for v in emails(3):
        LegacyTwoColumn.objects.create(email_legacy=v)
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    with connection.cursor() as cur:
        cur.execute(f"SELECT config FROM {state.RUNS}")
        (config,) = cur.fetchone()
        doc = json.loads(config)
        doc["columns"][0]["source"] = None
        cur.execute(
            f"INSERT INTO {state.RUNS} SELECT 'later', procedure_version, "
            "job, table_uuid, NULL, table_name, config_hash, %s, status, "
            "batch_seq, cursor_value, rows_scanned, values_written, "
            "values_current, values_null, values_anomalous, values_failed, "
            "'9999-01-01T00:00:00Z', updated_at, completed_at, frontend "
            f"FROM {state.RUNS}", [json.dumps(doc)])
    with client():
        result = check(LegacyTwoColumn, columns=["email"])
    assert column(result, "email").recorded_source is None


def _late_two_column_rows(n=5):
    """Two-column rows no run has reached: legacy set, target NULL."""
    for v in emails(n):
        LegacyTwoColumn.objects.create(email_legacy=v)


def _email_gate(*args):
    with client():
        out, _, error = verify_command("--columns", "email", "--gate",
                                       "strict", *args,
                                       model="tests.LegacyTwoColumn")
    return out, error


def test_bf63_an_unstated_shape_with_no_state_tables():
    """(a) Reviewer's S1: rows no run has reached count `null` in place, so
    without a stated shape the census looks clean. Not determinable."""
    _late_two_column_rows()
    _drop_state_tables()
    out, error = _email_gate()
    assert error is not None
    assert "null 5, pending 0" in out
    assert "verified in place, shape not stated" in out
    assert "The shape of column email was not stated" in out
    assert "requirements verify can see hold" not in out
    shape = last_json(out)["columns"][0]["shape"]
    assert (shape["stated"], shape["determinable"]) == (False, False)
    assert last_json(out)["state_tables"] is False
    assert "fieldseal_backfill_runs" not in connection.introspection.table_names()


def test_bf63_an_unstated_shape_with_state_tables_and_no_run():
    """(b) The state tables exist, and no encrypt run was ever recorded."""
    _late_two_column_rows()
    out, error = _email_gate()
    assert error is not None
    assert "null 5, pending 0" in out
    assert "requirements verify can see hold" not in out
    assert "WARNING" not in out
    assert last_json(out)["columns"][0]["shape"]["determinable"] is False


def test_bf63_a_more_recent_run_over_another_column_hides_nothing():
    """(c) The most recent encrypt run covering email recorded its legacy
    column; a later run covered only age. Per column, the runs covering it
    decide (§8), so the warning stays, stated or not."""
    from .test_backfill import go

    _late_two_column_rows(3)
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    LegacyTwoColumn.objects.create(email_legacy="late@verify.example")
    go(LegacyTwoColumn, columns=["age"], sources={"age": "age_legacy"})
    _make_latest("age_legacy")
    warning = ("most recent encrypt run covering it on this table recorded "
               "the legacy column email_legacy")
    out, error = _email_gate()
    assert error is not None and warning in out
    assert "requirements verify can see hold" not in out
    out, error = _email_gate("--in-place", "email")
    assert error is not None and warning in out
    assert "verified in place, as declared with --in-place" in out
    with client():
        declared = check(LegacyTwoColumn, columns=["email"],
                         in_place=["email"])
        named = check(LegacyTwoColumn, columns=["email"],
                      sources={"email": "email_legacy"})
    assert column(declared, "email").recorded_source == "email_legacy"
    assert not declared.strict_gate
    # With the shape stated as it is, the unreached row is `pending`.
    assert column(named, "email").pending == 1


def _make_latest(source):
    """Move the run that recorded `source` to a later `started_at`: `go`
    can start two runs within one second, and the test needs that one
    later."""
    from fieldseal_django.backfill import state

    with connection.cursor() as cur:
        cur.execute(f"SELECT run_id, config FROM {state.RUNS}")
        for run_id, config in cur.fetchall():
            names = {c["source"] for c in json.loads(config)["columns"]}
            if source in names:
                cur.execute(
                    f"UPDATE {state.RUNS} SET started_at = "
                    "'9999-01-01T00:00:00Z' WHERE run_id = %s", [run_id])


def test_bf63_runs_that_share_the_latest_started_at_are_all_read():
    """N1: three runs covering email in the same second, the one between
    the others recording a legacy column. §8 takes them all, so neither the
    run ids nor the order the database returns them decides."""
    from fieldseal_django.backfill import state

    from .test_backfill import go

    _late_two_column_rows(3)
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    with connection.cursor() as cur:
        cur.execute(f"SELECT run_id, config FROM {state.RUNS}")
        ((first, config),) = cur.fetchall()
        doc = json.loads(config)
        recorded = json.dumps(doc)
        doc["columns"][0]["source"] = None
        none = json.dumps(doc)
        for run_id, cfg in (("00000000", recorded), ("ffffffff", none)):
            cur.execute(
                f"INSERT INTO {state.RUNS} SELECT %s, procedure_version, "
                "job, table_uuid, NULL, table_name, config_hash, %s, status, "
                "batch_seq, cursor_value, rows_scanned, values_written, "
                "values_current, values_null, values_anomalous, "
                "values_failed, started_at, updated_at, completed_at, "
                f"frontend FROM {state.RUNS} WHERE run_id = %s",
                [run_id, cfg, first])
        cur.execute(f"UPDATE {state.RUNS} SET config = %s WHERE run_id = %s",
                    [none, first])
    with client():
        result = check(LegacyTwoColumn, columns=["email"], in_place=["email"])
    email = column(result, "email")
    assert email.recorded_source == "email_legacy"
    assert not email.shape_known and not result.strict_gate


def test_bf63_an_in_place_table_declared_in_place_needs_no_state_tables():
    """The case a stated shape keeps open: an in-place table whose state
    tables are gone meets the row, because the operator says so."""
    values = emails(4)
    for v in values:
        LegacyInPlace.objects.create(secret=v)
    _drop_state_tables()
    with client():
        out, _, error = verify_command("--columns", "secret", "--in-place",
                                       "secret", "--gate", "strict")
    assert error is None
    assert VERIFY_NO_STATE_TABLES in out
    assert "requirements verify can see hold for LegacyInPlace (secret)" in out
    shape = last_json(out)["columns"][0]["shape"]
    assert (shape["stated"], shape["determinable"]) == (True, True)


def test_in_place_is_refused_for_a_column_not_covered_or_also_named():
    LegacyTwoColumn.objects.create(email_legacy="a@verify.example")
    with client():
        _, _, stray = verify_command("--columns", "email", "--in-place", "age",
                                     model="tests.LegacyTwoColumn")
        _, _, both = verify_command(
            "--columns", "email", "--source", "email=email_legacy",
            "--in-place", "email", model="tests.LegacyTwoColumn")
    assert stray is not None and "--in-place names age" in str(stray)
    assert both is not None
    assert "both --source and --in-place" in str(both)


# -- BF-60: compared as the write path converts -----------------------------

def test_bf60_a_typed_legacy_column_after_a_clean_run_has_no_mismatch():
    """`age` is an encrypted IntegerField and `age_legacy` text. encrypt
    seals the legacy text as the write path converts it (`"007"` is 7), so
    verify compares with that and not with the text."""
    from .test_backfill import go

    ages = ["41", "007", "-3", "0"]
    pks = [LegacyTwoColumn.objects.create(age_legacy=a).pk for a in ages]
    run = go(LegacyTwoColumn, columns=["age"],
             sources={"age": "age_legacy"}).run
    assert run.values_written == 4
    with client():
        clean = check(LegacyTwoColumn, columns=["age"],
                      sources={"age": "age_legacy"})
    age = column(clean, "age")
    assert (age.decrypted, age.compared, age.mismatched) == (4, 4, 0)
    assert clean.strict_gate

    # The legacy value changes to one the conversion refuses: a failure
    # under its code, not a mismatch, and printed nowhere (BF-16).
    refused = "zz-refused-9"
    plant(LegacyTwoColumn, pks[1], "age_legacy", refused)
    with client():
        result = check(LegacyTwoColumn, columns=["age"],
                       sources={"age": "age_legacy"})
        out, _, error = verify_command(
            "--columns", "age", "--source", "age=age_legacy",
            model="tests.LegacyTwoColumn")
    age = column(result, "age")
    assert age.failed == {"RENDERING_REFUSED": 1}
    assert (age.decrypted, age.compared, age.mismatched) == (4, 3, 0)
    assert error is not None
    assert "0 mismatch(es) and 1 failure(s)" in str(error)
    assert "failed with RENDERING_REFUSED: 1" in out
    assert_no_leak(out + str(error), LegacyTwoColumn, [refused],
                   ["age"])


def test_bf60_a_legacy_value_that_differs_is_still_a_mismatch():
    from .test_backfill import go

    pks = [LegacyTwoColumn.objects.create(age_legacy=a).pk
           for a in ("1", "2")]
    go(LegacyTwoColumn, columns=["age"], sources={"age": "age_legacy"})
    plant(LegacyTwoColumn, pks[0], "age_legacy", "11")
    plant(LegacyTwoColumn, pks[1], "age_legacy", None)
    with client():
        result = check(LegacyTwoColumn, columns=["age"],
                       sources={"age": "age_legacy"})
    age = column(result, "age")
    assert (age.compared, age.mismatched, age.failed) == (2, 2, {})


# -- BF-61: the sample reads the target and the legacy value together ---------

def test_bf61_a_dual_write_during_the_pass_is_not_a_mismatch():
    """The application writes both columns of a row the pass has read,
    from inside the rate limiter's sleep, mid-pass. The sample reads the
    row's target again with its legacy value, so they agree."""
    from .test_backfill import go

    pks = [LegacyTwoColumn.objects.create(email_legacy=v).pk
           for v in emails(20)]
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})
    # The new envelope, written by the application under a writing client.
    scratch = LegacyTwoColumn.objects.create(email="new@verify.example")
    envelope = raw(LegacyTwoColumn, scratch.pk, "email")
    scratch.delete()

    class DualWrite(FakeTime):
        wrote = False

        def sleep(self, seconds):
            if not self.wrote:
                self.wrote = True
                plant(LegacyTwoColumn, pks[0], "email", envelope)
                plant(LegacyTwoColumn, pks[0], "email_legacy",
                      "new@verify.example")
            super().sleep(seconds)

    t = DualWrite()
    with client():
        p = verify.plan(LegacyTwoColumn, ["email"],
                        {"email": "email_legacy"})
        result = verify.run(p, 1000, Limits(batch_size=7,
                                             rows_per_second=7),
                            rng=random.Random(3), clock=t.clock,
                            sleep=t.sleep)
    assert t.wrote
    email = column(result, "email")
    assert result.rows_sampled == 20
    assert (email.decrypted, email.compared, email.mismatched) == (20, 20, 0)


def test_a_sampled_row_deleted_before_the_sample_is_gone():
    from .test_backfill import go

    pks = [LegacyTwoColumn.objects.create(email_legacy=v).pk
           for v in emails(9)]
    go(LegacyTwoColumn, columns=["email"], sources={"email": "email_legacy"})

    class Delete(FakeTime):
        done = False

        def sleep(self, seconds):
            if not self.done:
                self.done = True
                LegacyTwoColumn.objects.filter(pk=pks[0]).delete()
            super().sleep(seconds)

    t = Delete()
    with client():
        p = verify.plan(LegacyTwoColumn, ["email"])
        result = verify.run(p, 1000, Limits(batch_size=7,
                                             rows_per_second=7),
                            rng=random.Random(3), clock=t.clock,
                            sleep=t.sleep)
    assert result.rows_gone == 1
    assert column(result, "email").decrypted == 8
    assert "1 sampled row(s) were deleted" in "\n".join(verify_lines(result))


def test_the_comparison_is_of_renderings_byte_for_byte():
    """N2, §8: two values equal as values but rendered differently are a
    mismatch, so every frontend finds the same ones."""
    from django.db import models

    inner = models.FloatField()
    assert -0.0 == 0.0
    assert not verify.renders_alike(inner, -0.0, 0.0)
    assert verify.renders_alike(inner, "-0.0", -0.0)
    # The integer case BF-60 covers: text converted as the write path does.
    assert verify.renders_alike(models.IntegerField(), "007", 7)


# -- BF-62: the exit status ---------------------------------------------------

def test_bf62_the_default_exit_status():
    """Non-zero when the sample has a failure or a mismatch; the census
    never sets it."""
    values = emails(5)
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in values]
    with client():
        _, _, clean = verify_command("--columns", "secret")
    plant(LegacyInPlace, pks[2], "secret", b"plain@verify.example")
    with client():
        out, _, pending = verify_command("--columns", "secret")
    assert clean is None
    assert pending is None
    assert "pending 1" in out and "NOT ready" in out

    two = [LegacyTwoColumn.objects.create(email=v, email_legacy=v).pk
           for v in values]
    plant(LegacyTwoColumn, two[0], "email_legacy", "other@verify.example")
    with client():
        _, _, mismatch = verify_command(
            "--columns", "email", "--source", "email=email_legacy",
            model="tests.LegacyTwoColumn")
    assert mismatch is not None


def test_bf62_the_strict_gate_mode():
    """--gate strict: zero only when every requirement of the strict
    switch verify can see holds."""
    values = emails(5)
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in values]

    def gate(*args, model="tests.LegacyInPlace"):
        with client():
            out, _, error = verify_command(*args, "--gate", "strict",
                                           model=model)
        return out, error

    out, error = gate("--columns", "secret", "--in-place", "secret")
    assert error is None
    assert "requirements verify can see hold" in out
    # The same clean table, its shape not stated: not determinable (§8).
    out, error = gate("--columns", "secret")
    assert error is not None and "a shape not determinable (secret)" in out
    # A planted plaintext: `pending` in place.
    plant(LegacyInPlace, pks[1], "secret", b"plain@verify.example")
    out, error = gate("--columns", "secret", "--in-place", "secret")
    assert error is not None and "--gate strict" in str(error)
    assert_no_leak(out + str(error), LegacyInPlace,
                   values + ["plain@verify.example"], ["secret"])

    # A `pending` two-column row, and then a mismatch.
    LegacyTwoColumn.objects.create(email="a@verify.example",
                                   email_legacy="a@verify.example")
    late = LegacyTwoColumn.objects.create(email_legacy="b@verify.example")
    args = ("--columns", "email", "--source", "email=email_legacy")
    _, error = gate(*args, model="tests.LegacyTwoColumn")
    assert error is not None
    LegacyTwoColumn.objects.filter(pk=late.pk).delete()
    _, error = gate(*args, model="tests.LegacyTwoColumn")
    assert error is None
    LegacyTwoColumn.objects.create(email="c@verify.example",
                                   email_legacy="d@verify.example")
    _, error = gate(*args, model="tests.LegacyTwoColumn")
    assert error is not None


def test_a_sample_of_zero_is_refused_by_the_command():
    """`--sample 0` reaches the refusal; it is not replaced by 1000."""
    LegacyInPlace.objects.create(secret="a@verify.example")
    with client():
        out, _, error = verify_command("--sample", "0")
    assert error is not None
    assert "at least 1" in str(error)
    assert "rows scanned" not in out


def test_a_base64_column_is_read_as_the_adapter_stores_it(
        base64_doc):  # noqa: F811
    """`stored_bytes` decodes a `base64` column first, so its envelopes are
    counted as envelopes, and a legacy text that does not decode is not."""
    model = base64_doc
    model.objects.create(email="a@verify.example")
    second = model.objects.create(email="b@verify.example")
    plant(model, second.pk, "email", "legacy text, not base64")
    with client():
        result = check(model, columns=["email"])
    email = column(result, "email")
    assert (email.current, email.pending) == (1, 1)
    assert email.decrypted == 1
    assert email.failed == {}


def test_the_report_never_prints_a_value_and_ends_with_json():
    values = emails(4)
    for v in values:
        LegacyInPlace.objects.create(secret=v)
    with client():
        result = check(LegacyInPlace)
    lines = verify_lines(result)
    doc = json.loads(lines[-1])
    assert doc["rows_scanned"] == 4
    assert doc["sample"]["method"] == verify.METHOD
    assert_no_leak("\n".join(lines), LegacyInPlace, values,
                   ["secret", "secret_bidx"])


def test_census_and_verify_classify_alike():
    """In place: the in-place census the other tests use, verify's census
    and a hand count of what was planted agree."""
    from .test_backfill import non_envelopes

    for v in emails(5):
        LegacyInPlace.objects.create(secret=v)
    LegacyInPlace.objects.create()
    plant(LegacyInPlace, LegacyInPlace.objects.create().pk, "secret",
          RESERVED)
    plant(LegacyInPlace, LegacyInPlace.objects.create().pk, "secret",
          b"plain@verify.example")
    counts = non_envelopes(LegacyInPlace, "secret")
    with client():
        secret = column(check(LegacyInPlace, columns=["secret"]), "secret")
    assert (secret.current, secret.null, secret.pending,
            secret.anomalous) == (5, 1, 2, 0)
    assert counts == {"null": 1, "envelope": 5, "non_envelope": 2}
    assert cursor.stored_bytes(None, "binary") is None


def test_verify_and_encrypt_classify_a_two_column_table_alike():
    """§8: verify and encrypt MUST classify a row identically. One row of
    each §6.2 class, counted by hand, by verify's census, and by the run
    that then converts the table."""
    from .test_backfill import go

    converted = LegacyTwoColumn.objects.create(
        email_legacy="c@verify.example", email="c@verify.example")
    LegacyTwoColumn.objects.create(email_legacy="p@verify.example")
    LegacyTwoColumn.objects.create(email_legacy="q@verify.example")
    LegacyTwoColumn.objects.create()
    odd = LegacyTwoColumn.objects.create(email_legacy="a@verify.example")
    plant(LegacyTwoColumn, odd.pk, "email", b"not an envelope")
    assert converted.pk

    with client():
        email = column(check(LegacyTwoColumn, columns=["email"],
                             sources={"email": "email_legacy"}), "email")
    assert (email.current, email.null, email.pending, email.anomalous) == (
        1, 1, 2, 1)
    run = go(LegacyTwoColumn, columns=["email"],
             sources={"email": "email_legacy"}).run
    assert (run.values_current, run.values_null, run.values_written,
            run.values_anomalous) == (
        email.current, email.null, email.pending, email.anomalous)
