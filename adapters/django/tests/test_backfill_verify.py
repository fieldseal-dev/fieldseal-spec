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
from fieldseal_django.backfill.report import VERIFY_LIMITS, verify_lines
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
          limits=FAST, rng=None, clock=None):
    """Plan and run `verify`, as `fieldseal_backfill verify` does."""
    p = verify.plan(model, columns, sources, tenant)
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
    assert (secret.null, secret.envelopes, secret.not_envelopes) == (1, 19, 1)
    # One key and one suite, so every envelope is under one pair.
    assert secret.by_key == {("ff01", OLD.hex()): 19}
    # Every row is sampled (21 < N), and the plaintext is not decrypted:
    # the census is what counts it.
    assert (secret.sampled, secret.sampled_null,
            secret.sampled_not_envelopes, secret.decrypted) == (21, 1, 1, 19)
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
    assert (email.envelopes, email.not_envelopes) == (12, 0)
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
    assert "envelopes 9, not envelopes 0" in out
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


def test_a_row_not_yet_converted_is_a_null_in_the_census():
    """Two columns, mid-migration: the encrypted column is NULL where the
    run has not reached, which the census shows and the sample does not
    call a mismatch."""
    LegacyTwoColumn.objects.create(email="a@verify.example",
                                   email_legacy="a@verify.example")
    LegacyTwoColumn.objects.create(email_legacy="b@verify.example")
    with client():
        result = check(LegacyTwoColumn, columns=["email"],
                       sources={"email": "email_legacy"})
    email = column(result, "email")
    assert (email.null, email.envelopes) == (1, 1)
    assert (email.sampled_null, email.compared, email.mismatched) == (1, 1, 0)
    assert result.sample_clean


def test_a_clean_table_is_at_the_strict_gate_and_exits_zero():
    values = emails(5)
    for v in values:
        LegacyInPlace.objects.create(secret=v)
    with client():
        out, _, error = verify_command()
    assert error is None
    assert "Switch to strict" in out
    assert "plaintext-read count" in out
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
    # The reserved-version value is not an envelope, and is under no key.
    assert (secret.envelopes, secret.not_envelopes) == (8, 1)
    assert sum(secret.by_key.values()) == secret.envelopes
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
    assert f"suite_id ff01 key_id {OLD.hex()}: 1" in out
    assert f"suite_id ff01 key_id {NEW.hex()}: 2" in out
    by_key = last_json(out)["columns"][0]["census"]["by_key"]
    assert by_key == [
        {"suite_id": "ff01", "key_id": OLD.hex(), "envelopes": 1},
        {"suite_id": "ff01", "key_id": NEW.hex(), "envelopes": 2},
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
    assert secret.envelopes == 30


def test_the_sample_is_uniform_over_the_rows_scanned():
    """Algorithm R: every row is equally likely to be sampled. Over many
    seeded draws of 3 rows from 12, each row's share is near 3/12."""
    pks = [LegacyInPlace.objects.create(secret=v).pk for v in emails(12)]
    with client():
        p = verify.plan(LegacyInPlace, ["secret"])
        seen = dict.fromkeys(pks, 0)
        rng = random.Random(11)
        draws = 300
        for _ in range(draws):
            captured = []
            original = verify._sample

            def spy(p_, row, *args, _captured=captured, _original=original):
                _captured.append(row.key)
                return _original(p_, row, *args)

            verify._sample = spy
            try:
                t = FakeTime()
                verify.run(p, 3, FAST, rng=rng, clock=t.clock, sleep=t.sleep)
            finally:
                verify._sample = original
            for key in set(captured):
                seen[key] += 1
    for count in seen.values():
        # Expected 75 per row; a generous band, since this is a smoke test
        # of the method and not a statistical proof.
        assert 40 <= count <= 110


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


def test_verify_needs_no_state_tables():
    """verify stores nothing, so it runs where `init` never did."""
    LegacyInPlace.objects.create(secret="a@verify.example")
    with connection.cursor() as cur:
        for table in ("fieldseal_backfill_runs", "fieldseal_backfill_failures",
                      "fieldseal_backfill_columns"):
            cur.execute(f"DROP TABLE IF EXISTS {table}")
    with client():
        out, _, error = verify_command()
    assert error is None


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
    assert (email.envelopes, email.not_envelopes) == (1, 1)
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
    """The envelopes-only census the other tests use counts what verify's
    census counts."""
    from .test_backfill import non_envelopes

    for v in emails(5):
        LegacyInPlace.objects.create(secret=v)
    pk = LegacyInPlace.objects.create().pk
    plant(LegacyInPlace, pk, "secret", RESERVED)
    counts = non_envelopes(LegacyInPlace, "secret")
    with client():
        secret = column(check(LegacyInPlace, columns=["secret"]), "secret")
    assert counts == {"null": 0, "envelope": secret.envelopes,
                      "non_envelope": secret.not_envelopes}
    assert cursor.stored_bytes(None, "binary") is None
