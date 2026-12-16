"""The two-column shape's legacy read (PROCEDURE §6.3 step 1, §5.2 step 6,
§7.4; #436): a legacy value the client cannot convert fails alone, as
`RENDERING_REFUSED`, in `encrypt` and in `verify`'s sample, and reaches
neither stdout nor stderr (BF-16).

On SQLite a column keeps whatever storage class a value was written in, so
the values below are planted with raw SQL, and those tests run on SQLite
only. Postgres enforces these columns' types, each its field's own, so it
cannot hold them; it can hold a `timestamptz` the client cannot load
(`infinity`, a year past 9999), which psycopg 3 refuses as a driver error on
the client (review of #446), tested on Postgres only. The read's fallback is
also tested against a stub that runs on both.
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
from django.db import DataError, OperationalError, connection, models, transaction
from django.db.models import F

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
#: `DecimalField` (`TypeError` on 5.2, `decimal.InvalidOperation` on 6.1
#: where it is not a number; 6.1 reads numeric text and rounds it, which
#: the select refuses before the read),
#: an overflowing one (`InvalidOperation` on both), a blob (`TypeError`),
#: and text with a date's shape and invalid parts (`ValueError`).
UNREADABLE = [
    ("amount_legacy", "zebra-secret-amount"),
    ("amount_legacy", "1e999"),
    ("amount_legacy", b"zebra-secret-blob"),
    ("stamp_legacy", "2020-13-45 00:00:00"),
]
PLAINTEXTS = ["zebra-secret", "1e999", "2020-13-45", "12.345"]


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
    # And one the read would change without an error (#445, BF-68): text
    # in a `DateTimeField`, read as NULL, refused after the read.
    plant(LegacyTyped, pks[3], "stamp_legacy", "zebra-secret-misread")
    sources = [f"--source={k}={v}" for k, v in SOURCES.items()]

    code, out, err = _command(
        "encrypt", "tests.LegacyTyped", "--columns", ",".join(COLUMNS),
        "--rows-per-second", "100000", "--acknowledge-preexisting-backups",
        *sources)

    assert code == 0, err
    report = json.loads(out.strip().splitlines()[-1])
    assert report["status"] == "complete"
    assert report["values_failed"] == len(planted) + 1
    assert_no_leak(out + err, LegacyTyped, PLAINTEXTS, COLUMNS)

    # A written row whose legacy value is then replaced by one the client
    # cannot read: `verify` decrypts the target and cannot read the value
    # it compares with.
    plant(LegacyTyped, pks[0], "amount_legacy", "zebra-secret-later")
    # And one the driver cannot decode, whose database error quotes it: on
    # this branch before the review of #446, `verify` exited with it on
    # stderr.
    plant_undecodable(pks[1], "note_legacy")
    # And one the read would change: a REAL the field's places round.
    plant(LegacyTyped, pks[4], "amount_legacy", 12.345)
    code, out, err = _command(
        "verify", "tests.LegacyTyped", "--columns", ",".join(COLUMNS),
        "--rows-per-second", "100000", *sources, read_mode="readonly")

    # §8's default exit: non-zero for the sample's one failure, reported as
    # a count and a code by the command, not as the client's error.
    assert code == 1, err
    assert "0 mismatch(es) and 3 failure(s)" in err
    assert "RENDERING_REFUSED" in out
    assert "Traceback" not in err
    assert_no_leak(out + err, LegacyTyped, PLAINTEXTS, COLUMNS)


# -- #445: a value the read changes without raising -----------------------------

class _Field:
    def __init__(self, internal):
        self.internal = internal

    def get_internal_type(self):
        return self.internal


@pytest.mark.parametrize("internal, value, ok", [
    ("IntegerField", 12, True),
    ("IntegerField", 12.5, False),
    ("IntegerField", True, False),
    ("IntegerField", "sekrit", False),
    ("BigIntegerField", 2**40, True),
    ("FloatField", 1.5, True),
    ("FloatField", 2, True),
    ("FloatField", "sekrit", False),
    ("DecimalField", decimal.Decimal("1.50"), True),
    ("DecimalField", 1.5, False),
    ("BooleanField", False, True),
    ("BooleanField", "sekrit", False),
    ("BooleanField", 2, False),
    ("DateTimeField", datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC), True),
    ("DateTimeField", "sekrit", False),
    ("DateField", datetime.date(2020, 1, 1), True),
    ("DateField", datetime.datetime(2020, 1, 1), False),
    ("TimeField", datetime.time(1, 2), True),
    ("CharField", "x", True),
    ("CharField", b"x", False),
    ("TextField", "x", True),
    ("BinaryField", b"x", True),
    ("BinaryField", memoryview(b"x"), True),
    ("BinaryField", "x", False),
    ("JSONField", object(), True),
])
def test_445_a_value_not_of_the_legacy_fields_type_is_refused(
        internal, value, ok):
    got = legacy.checked(_Field(internal), value, False)
    if ok:
        assert got is value
    else:
        assert isinstance(got, Unreadable) and got.code == "RENDERING_REFUSED"


def test_445_none_is_refused_only_where_the_database_holds_a_value():
    field = _Field("DateTimeField")
    assert legacy.checked(field, None, False).code == "RENDERING_REFUSED"
    assert legacy.checked(field, None, True) is None
    assert legacy.checked(field, None, None) is None
    refused = Unreadable("INTERNAL")
    assert legacy.checked(field, refused, False) is refused


#: Legacy values the ORM's ordinary read changes without raising, on SQLite
#: (measured, Django 6.1.4; #445): text and a blob without a date's shape in
#: a `DateTimeField` read as None, a REAL in an `IntegerField` reads as a
#: float the codec truncates, and text in an `IntegerField` reads as text.
#: Not here: a `BooleanField`, whose SQLite driver converter reads anything
#: but 1 as False, a bool, which no check after the read can tell apart
#: (pinned below, as BF-68's named case).
MISREAD = [
    ("stamp_legacy", "zebra-secret-stamp"),
    ("stamp_legacy", b"zebra-secret-blob"),
    ("count_legacy", 12.5),
    ("count_legacy", "zebra-secret-count"),
]
MISREAD_COLUMNS = ["stamp", "count", "note"]
MISREAD_SOURCES = {"stamp": "stamp_legacy", "count": "count_legacy",
                   "note": "note_legacy"}


def seed_misread(n=8, bad=(1, 3, 4, 6)):
    pks = [LegacyTyped.objects.create(
        stamp_legacy=datetime.datetime(2020, 1, i + 1, tzinfo=datetime.UTC),
        count_legacy=i, note_legacy=f"note-{i}").pk
        for i in range(n)]
    planted = {}
    for k, (name, value) in zip(bad, MISREAD[:len(bad)], strict=True):
        plant(LegacyTyped, pks[k], name, value)
        planted[pks[k]] = name
    return pks, planted


@sqlite_only
def test_bf68_encrypt_refuses_a_misread_value_instead_of_writing_it():
    """BF-68's `encrypt` half (#445). Before #445 the first three were
    counted as written, the DateTimeField ones with the target left NULL
    and the REAL sealed as 12; the text was already refused, by the
    codec."""
    pks, planted = seed_misread()

    outcome = go(LegacyTyped, columns=MISREAD_COLUMNS, sources=MISREAD_SOURCES)

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"RENDERING_REFUSED": len(planted)}
    assert outcome.run.values_written == 3 * len(pks) - len(planted)
    for pk, name in planted.items():
        assert raw(LegacyTyped, pk, name.removesuffix("_legacy")) is None
        assert raw(LegacyTyped, pk, "note") is not None
    ok = LegacyTyped.objects.get(pk=pks[2])
    assert ok.count == 2
    assert ok.stamp == datetime.datetime(2020, 1, 3, tzinfo=datetime.UTC)
    assert_no_leak(state_dump(), LegacyTyped, ["zebra-secret"], [])


@sqlite_only
def test_bf68_verify_counts_a_misread_legacy_value_as_a_failure():
    """BF-68's `verify` half (#445). A legacy value replaced after a clean run by
    one the read changes silently: a failure, not a NULL legacy value's
    mismatch and not a comparison against the changed value."""
    pks, _ = seed_misread(bad=())
    go(LegacyTyped, columns=MISREAD_COLUMNS, sources=MISREAD_SOURCES)
    plant(LegacyTyped, pks[2], "stamp_legacy", "zebra-secret-stamp")
    plant(LegacyTyped, pks[5], "count_legacy", 5.5)

    with client():
        p = verify.plan(LegacyTyped, MISREAD_COLUMNS, MISREAD_SOURCES, None,
                        None)
        t = FakeTime()
        result = verify.run(p, 1000, FAST, rng=random.Random(7),
                            clock=t.clock, sleep=t.sleep)

    stamp, count = column(result, "stamp"), column(result, "count")
    assert stamp.failed == {"RENDERING_REFUSED": 1} and stamp.mismatched == 0
    assert count.failed == {"RENDERING_REFUSED": 1} and count.mismatched == 0
    assert (stamp.compared, count.compared) == (7, 7)


#: Booleans Django never writes (it writes 0 and 1), each of which its
#: SQLite converter (`b"1".__eq__`) reads as False (review of #452).
BOOL_MISREAD = [7, "true", "false", 0.5, -1, "yes"]


@sqlite_only
def test_bf68_a_boolean_django_would_read_as_false_is_refused():
    """Before the review of #452 each was sealed as False with no failure,
    and `verify` found no mismatch. Found before the read, by the batch's
    select (`legacy.misread_sql`), since the read returns a bool."""
    pks = [LegacyTyped.objects.create(flag_legacy=i % 2 == 0).pk
           for i in range(len(BOOL_MISREAD) + 3)]
    LegacyTyped.objects.filter(pk=pks[-1]).update(flag_legacy=None)
    for pk, value in zip(pks, BOOL_MISREAD, strict=False):
        plant(LegacyTyped, pk, "flag_legacy", value)

    outcome = go(LegacyTyped, columns=["flag"], sources={"flag": "flag_legacy"})

    assert outcome.run.status == "complete"
    assert outcome.failures_by_code == {"RENDERING_REFUSED": len(BOOL_MISREAD)}
    for pk in pks[:len(BOOL_MISREAD)]:
        assert raw(LegacyTyped, pk, "flag") is None
    tail = [LegacyTyped.objects.get(pk=pk) for pk in pks[len(BOOL_MISREAD):]]
    assert [r.flag for r in tail] == [r.flag_legacy for r in tail]
    assert [r.flag for r in tail] == [True, False, None]


#: Decimals as Django writes them to a `DecimalField(12, 2)`, each of which
#: SQLite keeps as a REAL or an INTEGER (numeric affinity).
DECIMALS = ["0.10", "12.34", "123.40", "-0.01", "0", "7", "9999999999.99",
            "-9999999999.99", "1234567.89"]


@sqlite_only
def test_bf68_a_decimal_its_places_would_round_is_refused():
    """A REAL with more places than the field's, which Django's read
    rounds to them (12.345 read as 12.34), is refused before the read; every
    value Django itself writes is sealed as it was."""
    pks = [LegacyTyped.objects.create(amount_legacy=decimal.Decimal(d)).pk
           for d in DECIMALS]
    rounded = [LegacyTyped.objects.create(amount_legacy=1).pk
               for _ in range(2)]
    plant(LegacyTyped, rounded[0], "amount_legacy", 12.345)
    plant(LegacyTyped, rounded[1], "amount_legacy", 12.3456)

    outcome = go(LegacyTyped, columns=["amount"],
                 sources={"amount": "amount_legacy"})

    assert outcome.failures_by_code == {"RENDERING_REFUSED": 2}
    assert [raw(LegacyTyped, pk, "amount") for pk in rounded] == [None, None]
    assert [LegacyTyped.objects.get(pk=pk).amount for pk in pks] == [
        decimal.Decimal(d) for d in DECIMALS]


#: Text that a `DecimalField` column keeps as text, which Django never
#: writes there (numeric affinity stores a numeric literal, `'12.345'`, as a
#: number). Python's `Decimal` reads each, so Django 6.1 reads them and
#: rounds them to the field's places (`'1_2.345'` as 12.34); 5.2 raises on
#: all of them (re-review of #452).
DECIMAL_TEXT = ["1_2.345", "\u0661\u0662.\u0663\u0664\u0665", "1_2.34"]


@sqlite_only
def test_bf68_a_decimal_stored_as_text_is_refused():
    """Before the re-review of #452 the check before the read looked only
    at REALs, and Django 6.1 sealed `'12.345'` as 12.34 with no failure.
    Text in a `DecimalField` column is refused on every Django version."""
    pks = [LegacyTyped.objects.create(amount_legacy=1).pk
           for _ in DECIMAL_TEXT]
    ok = LegacyTyped.objects.create(amount_legacy=decimal.Decimal("12.34")).pk
    for pk, value in zip(pks, DECIMAL_TEXT, strict=True):
        plant(LegacyTyped, pk, "amount_legacy", value)
    q = connection.ops.quote_name
    with connection.cursor() as cur:
        keys = ", ".join(str(pk) for pk in pks)
        cur.execute(f"SELECT DISTINCT typeof({q('amount_legacy')}) FROM "
                    f"{q(LegacyTyped._meta.db_table)} WHERE "
                    f"{q(LegacyTyped._meta.pk.column)} IN ({keys})")
        assert cur.fetchall() == [("text",)]

    outcome = go(LegacyTyped, columns=["amount"],
                 sources={"amount": "amount_legacy"})

    assert outcome.failures_by_code == {"RENDERING_REFUSED": len(DECIMAL_TEXT)}
    assert [raw(LegacyTyped, pk, "amount") for pk in pks] == [None] * len(pks)
    assert LegacyTyped.objects.get(pk=ok).amount == decimal.Decimal("12.34")


@sqlite_only
def test_bf68_a_decimal_django_computed_with_f_is_refused_until_rounded():
    """The maintainer's choice on the re-review of #452, option (a): a
    `DecimalField` updated with `F()` arithmetic is computed by SQLite in
    floating point (0.10 + 0.20 stored as 0.30000000000000004), so it is not
    what the field says and is refused. The remedy `docs/12` §7 names
    rounds only that drift, where the value's 15 significant digits (what
    Django reads) equal it rounded to the field's places, at any magnitude
    (9876543210.12 + 0.20 drifts by 2e-6); a later run then seals it as
    Django read it. A REAL with real extra digits is left as it is and
    stays refused (third review of #452: 12.345, which Django reads as
    12.34, would have been sealed as 12.35)."""
    drifted = {
        decimal.Decimal("0.10"): (F("amount_legacy") + decimal.Decimal("0.20"),
                                  decimal.Decimal("0.30")),
        decimal.Decimal("1.10"): (F("amount_legacy") * 3,
                                  decimal.Decimal("3.30")),
        decimal.Decimal("9876543210.12"): (
            F("amount_legacy") + decimal.Decimal("0.20"),
            decimal.Decimal("9876543210.32")),
    }
    pks = {}
    for start, (expression, _) in drifted.items():
        pk = LegacyTyped.objects.create(amount_legacy=start).pk
        LegacyTyped.objects.filter(pk=pk).update(amount_legacy=expression)
        pks[start] = pk
    genuine = LegacyTyped.objects.create(amount_legacy=1).pk
    plant(LegacyTyped, genuine, "amount_legacy", 12.345)
    sources = {"amount": "amount_legacy"}

    first = go(LegacyTyped, columns=["amount"], sources=sources)

    assert first.failures_by_code == {"RENDERING_REFUSED": len(drifted) + 1}
    round_drift("amount_legacy", 2)
    second = go(LegacyTyped, columns=["amount"], sources=sources)
    assert second.failures_by_code == {"RENDERING_REFUSED": 1}
    assert [LegacyTyped.objects.get(pk=pks[k]).amount for k in drifted] == [
        sealed for _, sealed in drifted.values()]
    assert raw(LegacyTyped, genuine, "amount") is None
    assert raw(LegacyTyped, genuine, "amount_legacy") == 12.345


def round_drift(name, places):
    """The remedy `docs/12` §7 names for `F()` drift, verbatim."""
    q = connection.ops.quote_name
    col = q(name)
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {q(LegacyTyped._meta.db_table)} "
                    f"SET {col} = round({col}, {places}) "
                    f"WHERE typeof({col}) = 'real' "
                    f"AND {col} <> round({col}, {places}) "
                    f"AND printf('%.15g', {col}) = "
                    f"printf('%.15g', round({col}, {places}))")


@sqlite_only
def test_bf68_the_decimal_remedy_leaves_whole_numbers_past_2_53_alone():
    """Fourth review of #452: SQLite's `round()` returns a REAL, so without
    `typeof(col) = 'real'` the remedy rewrote an INTEGER of 2**53 or more
    that was never refused, to the nearest REAL (9007199254740993 became
    9007199254740992), and `encrypt` then sealed that."""
    values = [9007199254740993, 123456789012345678, -987654321098765437]
    pks = [LegacyTyped.objects.create(whole_legacy=decimal.Decimal(v)).pk
           for v in values]
    field = LegacyTyped._meta.get_field("whole_legacy")
    q = connection.ops.quote_name
    table, col = q(LegacyTyped._meta.db_table), q(field.column)
    with connection.cursor() as cur:
        cur.execute(f"SELECT count(*) FROM {table} "
                    f"WHERE {legacy.misread_sql(field, col, 'sqlite')}")
        assert cur.fetchone() == (0,)

    round_drift(field.column, 0)

    assert [raw(LegacyTyped, pk, field.column) for pk in pks] == values


@sqlite_only
def test_bf68_verify_counts_a_boolean_or_decimal_misread_as_a_failure():
    """BF-68's `verify` half for the values found before the read (re-review
    of #452): a 7 in a `BooleanField` and a REAL 12.345 in a
    `DecimalField(12, 2)`, planted after a clean run, are failures, not
    comparisons of False and 12.34 against what was sealed."""
    pks = [LegacyTyped.objects.create(
        flag_legacy=i % 2 == 0, amount_legacy=decimal.Decimal(f"{i}.25")).pk
        for i in range(6)]
    columns, sources = ["flag", "amount"], {"flag": "flag_legacy",
                                            "amount": "amount_legacy"}
    go(LegacyTyped, columns=columns, sources=sources)
    plant(LegacyTyped, pks[1], "flag_legacy", 7)
    plant(LegacyTyped, pks[4], "amount_legacy", 12.345)

    with client():
        p = verify.plan(LegacyTyped, columns, sources, None, None)
        t = FakeTime()
        result = verify.run(p, 1000, FAST, rng=random.Random(7),
                            clock=t.clock, sleep=t.sleep)

    flag, amount = column(result, "flag"), column(result, "amount")
    assert flag.failed == {"RENDERING_REFUSED": 1} and flag.mismatched == 0
    assert amount.failed == {"RENDERING_REFUSED": 1} and amount.mismatched == 0
    assert (flag.compared, amount.compared) == (5, 5)


def test_bf68_the_check_before_the_read_is_sqlite_only_and_built_in_only():
    """`misread_sql` is a condition for SQLite's storage classes only, and,
    like the check after the read, leaves alone a field class that defines
    its own `from_db_value`, whose read returns what it chooses (review of
    #452)."""
    flag = LegacyTyped._meta.get_field("flag_legacy")
    amount = LegacyTyped._meta.get_field("amount_legacy")
    assert legacy.misread_sql(flag, '"f"', "postgresql") is None
    assert "typeof" in legacy.misread_sql(flag, '"f"', "sqlite")
    assert "round" in legacy.misread_sql(amount, '"a"', "sqlite")
    assert legacy.misread_sql(
        LegacyTyped._meta.get_field("note_legacy"), '"n"', "sqlite") is None

    class Phone:
        pass

    class PhoneField(models.CharField):
        def from_db_value(self, value, expression, connection):
            return Phone()

    class OwnBoolean(models.BooleanField):
        def from_db_value(self, value, expression, connection):
            return value

    phone = Phone()
    assert legacy.checked(PhoneField(max_length=20), phone, False) is phone
    assert legacy.misread_sql(OwnBoolean(), '"f"', "sqlite") is None


def test_bf68_a_field_over_a_column_of_another_type_is_refused():
    """Not about the database: an `IntegerField` mapped over a `varchar`
    reads `'21'` as text, on Postgres as on SQLite, and that is refused,
    though the codec would have sealed 21 (`docs/12` §7)."""
    count = LegacyTyped._meta.get_field("count_legacy")
    assert legacy.checked(count, "21", False).code == "RENDERING_REFUSED"
    assert legacy.checked(count, 21, False) == 21


@sqlite_only
def test_bf68_named_case_a_datetime_past_microseconds_is_still_truncated():
    """BF-68's first named case, pinned so that a Django that changes it is
    noticed (`docs/12` §7): text with digits past the microsecond in a
    `DateTimeField` reads as the same datetime truncated to microseconds,
    a datetime, which no check after the read can tell apart. It is sealed
    truncated. If this starts failing, update `docs/12`."""
    pk = LegacyTyped.objects.create(stamp_legacy=datetime.datetime(
        2020, 1, 1, tzinfo=datetime.UTC)).pk
    plant(LegacyTyped, pk, "stamp_legacy", "2020-01-02 03:04:05.123456789")

    outcome = go(LegacyTyped, columns=["stamp"],
                 sources={"stamp": "stamp_legacy"})

    assert outcome.failures_by_code == {}
    assert LegacyTyped.objects.get(pk=pk).stamp == datetime.datetime(
        2020, 1, 2, 3, 4, 5, 123456, tzinfo=datetime.UTC)


@sqlite_only
def test_bf68_named_case_a_time_with_an_offset_reads_without_it():
    """BF-68's second named case, pinned (`docs/12` §7): Django's SQLite
    converter for a `TimeField` parses with `parse_time`, which drops an
    offset, so `'12:00:00+05:00'` reads as 12:00, a time, which the check
    after the read accepts. If this starts failing, update `docs/12`."""
    field = models.TimeField()
    value = connection.ops.convert_timefield_value(
        "12:00:00+05:00", None, connection)
    assert value == datetime.time(12, 0) and value.tzinfo is None
    assert legacy.checked(field, value, False) is value
    assert legacy.misread_sql(field, '"t"', "sqlite") is None


@postgres_only
def test_bf68_is_not_applicable_on_postgres():
    """BF-68 is not applicable over this suite's Postgres tables (§10):
    each legacy column's type is its field's own and Postgres enforces it,
    so a value of another type cannot be stored and the read changes none.
    A field mapped over a column of another type is the case that remains,
    and it is refused (the test above)."""
    pk = LegacyTyped.objects.create(count_legacy=1).pk
    for name, value in [("count_legacy", "zebra-secret-count"),
                        ("stamp_legacy", "zebra-secret-stamp")]:
        with pytest.raises(DataError), transaction.atomic():
            plant(LegacyTyped, pk, name, value)
    outcome = go(LegacyTyped, columns=["count"],
                 sources={"count": "count_legacy"})
    assert outcome.failures_by_code == {}
    assert LegacyTyped.objects.get(pk=pk).count == 1


@sqlite_only
def test_bf68_verify_reads_again_a_legacy_value_set_null_during_the_sample(
        monkeypatch):
    """`verify`'s sample re-selects the row, then reads the legacy value. An
    application write that sets it NULL between the two is not a misread
    (review of #452): the row is selected again and the NULL legacy value
    compared as such, a mismatch, as it is when the write comes first."""
    pks, _ = seed_misread(bad=())
    go(LegacyTyped, columns=MISREAD_COLUMNS, sources=MISREAD_SOURCES)
    real = verify._legacy_values

    def nulled_first(p, keys, names):
        LegacyTyped.objects.filter(pk=pks[3]).update(count_legacy=None)
        return real(p, keys, names)

    monkeypatch.setattr(verify, "_legacy_values", nulled_first)
    with client():
        p = verify.plan(LegacyTyped, MISREAD_COLUMNS, MISREAD_SOURCES, None,
                        None)
        t = FakeTime()
        result = verify.run(p, 1000, FAST, rng=random.Random(7),
                            clock=t.clock, sleep=t.sleep)

    count = column(result, "count")
    assert count.failed == {} and count.mismatched == 1
