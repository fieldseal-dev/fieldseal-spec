"""The two-column shape's legacy read (PROCEDURE §6.3 step 1, §5.2 step 6,
§7.4; #436): a legacy value the client cannot convert fails alone, as
`RENDERING_REFUSED`, in `encrypt` and in `verify`'s sample, and reaches
neither stdout nor stderr (BF-16).

On SQLite a column keeps whatever storage class a value was written in, so
the values below are planted with raw SQL, and those tests run on SQLite
only. Postgres enforces its column types, so it cannot hold them; it can
hold a `timestamptz` the client cannot load (`infinity`, a year past 9999),
which psycopg 3 refuses as a driver error on the client (review of #446),
tested on Postgres only. The read's fallback is also tested against a stub
that runs on both.
"""

from __future__ import annotations

import datetime
import decimal
import json
import os
import pathlib
import random
import sqlite3
import subprocess
import sys

import pytest
from django.db import OperationalError, connection

from fieldseal_django.backfill import legacy, state, verify
from fieldseal_django.backfill.legacy import Unreadable
from tests.models import LegacyTyped

from .test_backfill import (
    FakeTime,
    assert_no_leak,
    go,
    plant,
    raw,
    state_dump,
    state_tables,  # noqa: F401 - the autouse fixture
)
from .test_backfill_verify import FAST, client, column

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

sqlite_only = pytest.mark.skipif(
    os.environ.get("FIELDSEAL_TEST_DB") == "postgres",
    reason="Postgres enforces its column types: this value cannot be stored")
postgres_only = pytest.mark.skipif(
    os.environ.get("FIELDSEAL_TEST_DB") != "postgres",
    reason="a timestamptz psycopg 3 cannot load needs Postgres")

ADAPTER = pathlib.Path(__file__).resolve().parents[1]
COLUMNS = ["amount", "stamp", "note"]
SOURCES = {"amount": "amount_legacy", "stamp": "stamp_legacy",
           "note": "note_legacy"}

#: Legacy values the ORM's ordinary read raises on, on SQLite, by legacy
#: column (measured, Django 5.2.20 and 6.1.4; #436): text in a
#: `DecimalField` (`TypeError` on 5.2, `decimal.InvalidOperation` on 6.1),
#: an overflowing one (`InvalidOperation` on both), a blob (`TypeError`),
#: and text with a date's shape and invalid parts (`ValueError`).
UNREADABLE = [
    ("amount_legacy", "zebra-secret-amount"),
    ("amount_legacy", "1e999"),
    ("amount_legacy", b"zebra-secret-blob"),
    ("stamp_legacy", "2020-13-45 00:00:00"),
]
PLAINTEXTS = ["zebra-secret", "1e999", "2020-13-45"]


def good(i):
    return {"amount_legacy": decimal.Decimal(f"{i}.25"),
            "stamp_legacy": datetime.datetime(2020, 1, i + 1,
                                              tzinfo=datetime.UTC),
            "note_legacy": f"note-{i}"}


def seed(n=10, bad=(2, 5, 6, 8)):
    """`n` rows of readable legacy values, with one of `UNREADABLE` planted
    in each row of `bad`. Returns the keys and `{key: column}` of the
    planted ones."""
    pks = [LegacyTyped.objects.create(**good(i)).pk for i in range(n)]
    planted = {}
    for k, (name, value) in zip(bad, UNREADABLE[:len(bad)], strict=True):
        plant(LegacyTyped, pks[k], name, value)
        planted[pks[k]] = name
    return pks, planted


# -- the read itself, against a stub (both backends) --------------------------

class Stub:
    """A queryset whose `values_list` raises when it would return a value
    in `bad` (`{(key, name): error}`), as the client's conversion does,
    `error` for any read at all when set (a database error), and `at[level]`
    for every read of that level: `batch` (the one read, by `pk__in`), `row`
    (one row's fields) or `field` (one field, flat)."""

    def __init__(self, rows, bad=None, error=None, at=None):
        self.rows, self.bad, self.error = rows, bad or {}, error
        self.at = at or {}
        self.reads = []
        self.before = {}  # level -> a callable run before a read of it

    def filter(self, *, pk=None, pk__in=None):
        return _Rows(self, [pk] if pk__in is None else list(pk__in))


class _Rows:
    def __init__(self, stub, keys):
        self.stub, self.keys = stub, keys

    def values_list(self, *names, flat=False):
        level = "batch" if "pk" in names else "field" if flat else "row"
        self.stub.reads.append((tuple(self.keys), names))
        if level in self.stub.before:
            self.stub.before[level]()
        if self.stub.error is not None:
            raise self.stub.error
        if level in self.stub.at:
            raise self.stub.at[level]
        out = []
        for key in self.keys:
            if key not in self.stub.rows:
                continue
            for name in names:
                if name != "pk" and (key, name) in self.stub.bad:
                    raise self.stub.bad[key, name]
            values = tuple(key if n == "pk" else self.stub.rows[key][n]
                           for n in names)
            out.append(values[0] if flat else values)
        return out


def test_one_read_when_every_value_converts():
    stub = Stub({1: {"a": 1, "b": 2}, 2: {"a": 3, "b": 4}})
    assert legacy.read(stub, [1, 2], ["a", "b"]) == {1: (1, 2), 2: (3, 4)}
    assert len(stub.reads) == 1


def test_an_unconvertible_value_is_pinned_on_its_row_and_field():
    stub = Stub({1: {"a": 1, "b": 2}, 2: {"a": 3, "b": 4}, 3: {"a": 5, "b": 6}},
                bad={(2, "b"): decimal.InvalidOperation()})
    found = legacy.read(stub, [1, 2, 3], ["a", "b"])
    assert found[1] == (1, 2) and found[3] == (5, 6)
    assert found[2][0] == 3
    assert isinstance(found[2][1], Unreadable)
    assert found[2][1].code == "RENDERING_REFUSED"


@pytest.mark.parametrize("error, code", [
    (TypeError("x"), "RENDERING_REFUSED"),
    (ValueError("x"), "RENDERING_REFUSED"),
    (decimal.InvalidOperation(), "RENDERING_REFUSED"),
    (OverflowError("x"), "RENDERING_REFUSED"),
    (KeyError("x"), "INTERNAL"),
    (RuntimeError("x"), "INTERNAL"),
])
def test_the_code_is_rendering_refused_for_a_conversion_only(error, code):
    """§7.4 as #418 clarified it: an error this frontend cannot tell is a
    refusal of the value is `INTERNAL`."""
    stub = Stub({1: {"a": 1}}, bad={(1, "a"): error})
    assert legacy.read(stub, [1], ["a"])[1][0].code == code


def sqlite_error(*, client):
    """Django's error as it wraps an SQLite one: its decoding of a fetched
    text value carries no SQLite error code, the library's own errors do."""
    e, cause = OperationalError("x"), sqlite3.OperationalError("x")
    if not client:
        cause.sqlite_errorcode = 1
    e.__cause__ = cause
    return e


def test_a_database_error_is_not_caught():
    """It aborts the batch (§5.4), whichever read raises it."""
    stub = Stub({1: {"a": 1}}, error=OperationalError("x"))
    with pytest.raises(OperationalError):
        legacy.read(stub, [1], ["a"])
    stub = Stub({1: {"a": 1}}, bad={(1, "a"): sqlite_error(client=False)})
    with pytest.raises(OperationalError):
        legacy.read(stub, [1], ["a"])


@pytest.mark.parametrize("level", ["row", "field"])
def test_a_database_error_at_a_later_read_is_not_caught(level):
    """Review of #446: the per-row and per-field reads re-raise it too. On
    Postgres a caught one would leave an `Unreadable` in a transaction the
    server has already aborted."""
    bad = {(1, "b"): ValueError()} if level == "field" else {}
    at = {"batch": ValueError(), level: sqlite_error(client=False)}
    stub = Stub({1: {"a": 1, "b": 2}}, bad=bad, at=at)
    with pytest.raises(OperationalError):
        legacy.read(stub, [1], ["a", "b"])


@pytest.mark.parametrize("level", ["batch", "row", "field"])
def test_a_drivers_refusal_of_a_fetched_value_fails_alone(level):
    """Review of #446: a driver error raised on the client while it reads
    a fetched value (SQLite's UTF-8 decoding) is `RENDERING_REFUSED` in its
    own row and field, whichever read meets it first."""
    stub = Stub({1: {"a": 1, "b": 2}, 2: {"a": 3, "b": 4}},
                bad={(1, "b"): sqlite_error(client=True)})
    if level != "batch":
        stub.at["batch"] = ValueError()
    if level == "field":
        stub.at["row"] = ValueError()
    found = legacy.read(stub, [1, 2], ["a", "b"])
    assert found[2] == (3, 4)
    assert found[1][0] == 1 and found[1][1].code == "RENDERING_REFUSED"


def test_psycopgs_refusal_is_client_side_and_the_servers_is_not():
    """psycopg 3's loader refuses `infinity` in a `timestamptz` as a
    `DataError` with no SQLSTATE (measured, psycopg 3.3.10); one the server
    raises carries its SQLSTATE."""
    psycopg = pytest.importorskip("psycopg")
    from django.db import DataError

    def wrapped(cause):
        e = DataError("x")
        e.__cause__ = cause
        return e

    assert legacy.client_side(wrapped(psycopg.DataError("x")))
    assert not legacy.client_side(
        wrapped(psycopg.errors.InvalidDatetimeFormat("x")))
    assert not legacy.client_side(wrapped(psycopg.OperationalError("x")))
    assert not legacy.client_side(OperationalError("x"))


def test_a_row_gone_before_its_one_field_reads_is_absent():
    """Review of #446: the one-field reads find no row, as the one read
    would not have."""
    stub = Stub({1: {"a": 1}, 2: {"a": 2}}, at={"batch": ValueError(),
                                                 "row": ValueError()})
    stub.before["field"] = lambda: stub.rows.pop(2, None)
    found = legacy.read(stub, [1, 2], ["a"])
    assert found == {1: (1,)}


def test_a_row_gone_between_the_reads_is_absent():
    stub = Stub({1: {"a": 1}, 2: {"a": 2}}, bad={(1, "a"): ValueError()})
    real = stub.filter

    def gone_after_the_first_read(**kwargs):
        if len(stub.reads) == 1:
            stub.rows.pop(2, None)
        return real(**kwargs)

    stub.filter = gone_after_the_first_read
    found = legacy.read(stub, [1, 2], ["a"])
    assert 2 not in found and found[1][0].code == "RENDERING_REFUSED"


def test_unreadable_shows_its_code_and_nothing_else():
    assert repr(Unreadable("RENDERING_REFUSED")) == "Unreadable('RENDERING_REFUSED')"


# -- encrypt, end to end (SQLite) ---------------------------------------------

@sqlite_only
def test_encrypt_fails_each_unreadable_value_alone_and_completes():
    pks, planted = seed()

    outcome = go(LegacyTyped, columns=COLUMNS, sources=SOURCES)

    # Before #436 the run ended here with the client's error.
    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"RENDERING_REFUSED": len(planted)}
    assert outcome.run.values_failed == len(planted)
    assert outcome.run.values_written == 3 * len(pks) - len(planted)
    failed = {(int(json.loads(k)[0]), c)
              for k, c, _ in _failures(outcome.run.run_id)}
    uuids = {f.column_uuid.hex(): f.name
             for f in (LegacyTyped._meta.get_field(n) for n in COLUMNS)}
    assert {(k, uuids[c]) for k, c in failed} == {
        (pk, name.removesuffix("_legacy")) for pk, name in planted.items()}
    for pk, name in planted.items():
        # The failed value is left as it was; the row's others are written.
        assert raw(LegacyTyped, pk, name.removesuffix("_legacy")) is None
        assert raw(LegacyTyped, pk, "note") is not None
    readable = LegacyTyped.objects.get(pk=pks[0])
    assert readable.amount == decimal.Decimal("0.25")
    assert readable.note == "note-0"
    assert_no_leak(state_dump(), LegacyTyped, PLAINTEXTS, [])


def _failures(run_id):
    with connection.cursor() as cur:
        cur.execute(f"SELECT row_key, column_uuid, error_code FROM "
                    f"{state.FAILURES} WHERE run_id = %s", [run_id])
        return cur.fetchall()


# -- verify's sample (SQLite) --------------------------------------------------

@sqlite_only
def test_verify_counts_an_unreadable_legacy_value_as_a_failure_and_goes_on():
    """After a clean run, a legacy value replaced by one the client cannot
    read: a failure in that column, not the end of the sample."""
    pks = [LegacyTyped.objects.create(**good(i)).pk for i in range(9)]
    go(LegacyTyped, columns=COLUMNS, sources=SOURCES)
    plant(LegacyTyped, pks[4], "amount_legacy", "zebra-secret-amount")

    with client():
        p = verify.plan(LegacyTyped, COLUMNS, SOURCES, None, None)
        t = FakeTime()
        result = verify.run(p, 1000, FAST, rng=random.Random(7),
                            clock=t.clock, sleep=t.sleep)

    assert result.rows_sampled == 9 and result.rows_gone == 0
    amount = column(result, "amount")
    assert amount.failed == {"RENDERING_REFUSED": 1}
    assert (amount.decrypted, amount.compared, amount.mismatched) == (9, 8, 0)
    for name in ("stamp", "note"):
        c = column(result, name)
        assert c.failed == {} and (c.compared, c.mismatched) == (9, 0)
    assert not result.sample_clean


#: "zebra-secret-" then a byte that is not UTF-8: SQLite stores it as text,
#: and the driver's error on reading it quotes it (review of #446).
UNDECODABLE = "CAST(X'7a656272612d7365637265742dff' AS TEXT)"


def plant_undecodable(pk, name):
    q = connection.ops.quote_name
    with connection.cursor() as cur:
        cur.execute(
            f"UPDATE {q(LegacyTyped._meta.db_table)} SET {q(name)} = "
            f"{UNDECODABLE} WHERE {q(LegacyTyped._meta.pk.column)} = %s",
            [pk])


@sqlite_only
def test_encrypt_fails_a_value_the_driver_cannot_decode_alone():
    """Review of #446: SQLite's driver raises a database error, with no
    SQLite error code, on text that is not UTF-8. Before, it ended the run
    after eight retries of the same batch."""
    pks, _ = seed(bad=())
    plant_undecodable(pks[3], "note_legacy")

    outcome = go(LegacyTyped, columns=COLUMNS, sources=SOURCES)

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"RENDERING_REFUSED": 1}
    assert raw(LegacyTyped, pks[3], "note") is None
    assert raw(LegacyTyped, pks[3], "amount") is not None
    assert LegacyTyped.objects.get(pk=pks[4]).note == "note-4"
    assert_no_leak(state_dump(), LegacyTyped, ["zebra-secret"], [])


@postgres_only
def test_a_timestamp_psycopg_cannot_load_fails_alone_on_postgres():
    """Review of #446, measured on psycopg 3.3.10: a `timestamptz` holding
    `infinity`, or a year past 9999, is refused by the client's loader as a
    `DataError` with no SQLSTATE, in a transaction that stays usable. It
    fails alone in `encrypt`, and in `verify`'s sample."""
    pks = [LegacyTyped.objects.create(**good(i)).pk for i in range(6)]
    plant(LegacyTyped, pks[1], "stamp_legacy", "infinity")

    outcome = go(LegacyTyped, columns=COLUMNS, sources=SOURCES)

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"RENDERING_REFUSED": 1}
    assert raw(LegacyTyped, pks[1], "stamp") is None
    assert LegacyTyped.objects.get(pk=pks[2]).stamp == good(2)["stamp_legacy"]

    plant(LegacyTyped, pks[4], "stamp_legacy", "12345-06-07 08:09:10+00")
    with client():
        p = verify.plan(LegacyTyped, COLUMNS, SOURCES, None, None)
        t = FakeTime()
        result = verify.run(p, 1000, FAST, rng=random.Random(7),
                            clock=t.clock, sleep=t.sleep)
    stamp = column(result, "stamp")
    assert stamp.failed == {"RENDERING_REFUSED": 1} and stamp.mismatched == 0
    assert stamp.compared == 4


def test_the_command_prints_only_a_database_errors_type(monkeypatch):
    """Review of #446: `verify` had no handler of its own, so a driver's
    message, which can quote a stored value, reached stderr with its stack.
    Every subcommand now prints only the error's type."""
    from django.core.management import CommandError, call_command

    from fieldseal_django.management.commands import fieldseal_backfill

    def fails(self, options):
        raise OperationalError("Could not decode … with text 'zebra-secret'")

    monkeypatch.setattr(fieldseal_backfill.Command, "_verify", fails)
    with pytest.raises(CommandError) as caught:
        call_command("fieldseal_backfill", "verify", "tests.LegacyTyped")
    assert "OperationalError" in str(caught.value)
    assert "zebra" not in str(caught.value)
    assert caught.value.__suppress_context__


# -- the command, in its own process (SQLite; BF-16) ---------------------------

def _command(*args, read_mode=None):
    # The branch's own `src` first, then the adapter (for `tests`), then
    # whatever the parent had: in a worktree an installed `fieldseal_django`
    # would otherwise be imported in its place (review of #446).
    path = [str(ADAPTER / "src"), str(ADAPTER), os.environ.get("PYTHONPATH")]
    env = dict(os.environ, PYTHONIOENCODING="utf-8",
               PYTHONPATH=os.pathsep.join(p for p in path if p),
               FIELDSEAL_COMMAND_DB=connection.settings_dict["NAME"])
    if read_mode:
        env["FIELDSEAL_COMMAND_READ_MODE"] = read_mode
    r = subprocess.run(
        [sys.executable, str(ADAPTER / "tests" / "backfill_command.py"),
         *args], cwd=ADAPTER, capture_output=True, text=True, env=env,
        timeout=120)
    return r.returncode, r.stdout, r.stderr


@sqlite_only
def test_bf16_an_unreadable_legacy_value_reaches_neither_stdout_nor_stderr():
    """`encrypt` then `verify` through `manage.py`, which prints any error
    nobody anticipated with its stack. Before #436 the run ended on such a
    value, with the client's error on stderr and exit status 1."""
    pks, planted = seed()
    sources = [f"--source={k}={v}" for k, v in SOURCES.items()]

    code, out, err = _command(
        "encrypt", "tests.LegacyTyped", "--columns", ",".join(COLUMNS),
        "--rows-per-second", "100000", "--acknowledge-preexisting-backups",
        *sources)

    assert code == 0, err
    report = json.loads(out.strip().splitlines()[-1])
    assert report["status"] == "complete"
    assert report["values_failed"] == len(planted)
    assert_no_leak(out + err, LegacyTyped, PLAINTEXTS, COLUMNS)

    # A written row whose legacy value is then replaced by one the client
    # cannot read: `verify` decrypts the target and cannot read the value
    # it compares with.
    plant(LegacyTyped, pks[0], "amount_legacy", "zebra-secret-later")
    # And one the driver cannot decode, whose database error quotes it: on
    # this branch before the review of #446, `verify` exited with it on
    # stderr.
    plant_undecodable(pks[1], "note_legacy")
    code, out, err = _command(
        "verify", "tests.LegacyTyped", "--columns", ",".join(COLUMNS),
        "--rows-per-second", "100000", *sources, read_mode="readonly")

    # §8's default exit: non-zero for the sample's one failure, reported as
    # a count and a code by the command, not as the client's error.
    assert code == 1, err
    assert "0 mismatch(es) and 2 failure(s)" in err
    assert "RENDERING_REFUSED" in out
    assert "Traceback" not in err
    assert_no_leak(out + err, LegacyTyped, PLAINTEXTS, COLUMNS)
