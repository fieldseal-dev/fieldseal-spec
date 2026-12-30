"""The legacy values of the two-column shape: what the frontend reads, and
what it refuses rather than seal (PROCEDURE §6.3 step 1, BF-60, BF-68;
`docs/31` §12.7)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import Encrypted, fieldseal_table
from fieldseal_sqlalchemy.backfill import rows

from .backfill_harness import T_PERSON, U_EMAIL, U_NOTE, App
from .conftest import DB

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
REFUSED = object()


class AsInt(sa.TypeDecorator[Any]):
    """An integer kept as text, as an application would declare it."""

    impl = sa.Text
    cache_ok = True

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return None if value is None else int(value)


class AsUtc(sa.TypeDecorator[Any]):
    impl = sa.DateTime
    cache_ok = True

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return None if value is None else value.replace(tzinfo=dt.UTC)


@pytest.fixture
def convert(open_app: Open) -> Any:
    """Run `encrypt` over a legacy column and give each row's outcome."""
    made: list[App] = []

    def run(ddl: str, legacy: Any, target: type[Any],
            values: list[str]) -> list[Any]:
        def table(md: sa.MetaData) -> sa.Table:
            return sa.Table(
                "bf_typed", md,
                sa.Column("id", sa.Integer, primary_key=True),
                sa.Column("v", Encrypted(target, column=U_EMAIL)),
                sa.Column("v_old", legacy),
                info=fieldseal_table(T_PERSON))

        app = open_app(table=table)
        made.append(app)
        app.sql("DROP TABLE IF EXISTS bf_typed")
        app.sql(f"CREATE TABLE bf_typed (id INTEGER PRIMARY KEY, v "
                f"{'BLOB' if SQLITE else 'BYTEA'}, v_old {ddl})")
        for i, v in enumerate(values):
            app.sql(f"INSERT INTO bf_typed (id, v_old) VALUES ({i}, {v})")
        kept = ("SELECT typeof(v_old), hex(v_old) FROM bf_typed ORDER BY id"
                if SQLITE else
                "SELECT CAST(v_old AS TEXT) FROM bf_typed ORDER BY id")
        before = app.sql(kept)
        outcome = app.go(columns=["v"], sources={"v": "v_old"})
        assert outcome.run.status == "complete"
        assert app.sql(kept) == before
        # and `verify` reads both sides alike: no value the run converted is
        # a mismatch, whatever its type
        v, = open_app(table=table, mode="readonly").verify(
            ["v"], {"v": "v_old"}).columns
        assert (v.mismatched, v.failed) == (0, {})
        assert v.compared == v.current == outcome.run.values_written
        assert v.pending == outcome.run.values_failed
        failed = {int(k): code for k, _, code in app.failures()}
        app.sql("DELETE FROM fieldseal_backfill_failures")
        app.sql("DELETE FROM fieldseal_backfill_runs")
        app.sql("DELETE FROM fieldseal_backfill_columns")
        with app.engine.connect() as c:
            got = {i: v for i, v in c.execute(
                sa.select(app.t.c.id, app.t.c.v))}
        assert set(failed.values()) <= {"RENDERING_REFUSED"}
        assert all(got[i] is None for i in failed)
        return [REFUSED if i in failed else got[i]
                for i in range(len(values))]

    yield run
    for app in made:
        app.sql("DROP TABLE IF EXISTS bf_typed")


def test_every_type_reads_as_an_applications_select_gives_it(
        convert: Any) -> None:
    ts = "DATETIME" if SQLITE else "TIMESTAMPTZ"
    assert convert("INTEGER", sa.Integer(), int, ["7", "NULL", "-1"]) == [
        7, None, -1]
    assert convert("NUMERIC(9, 2)", sa.Numeric(9, 2), Decimal,
                   ["1.5", "3"]) == [Decimal("1.50"), Decimal("3.00")]
    assert convert("FLOAT", sa.Float(), float, ["0.1", "3"]) == [0.1, 3.0]
    assert convert("BOOLEAN", sa.Boolean(), bool, ["true", "false"]) == [
        True, False]
    assert convert("DATE", sa.Date(), dt.date, ["'2024-01-05'"]) == [
        dt.date(2024, 1, 5)]
    assert convert("BLOB" if SQLITE else "BYTEA", sa.LargeBinary(), bytes,
                   ["x'00ff'" if SQLITE else "'\\x00ff'"]) == [b"\x00\xff"]
    legacy = AsUtc() if SQLITE else sa.DateTime(timezone=True)
    assert convert(ts, legacy, dt.datetime, [
        "'2024-01-05 10:00:00.000000'" if SQLITE
        else "'2024-01-05 10:00:00+00'"]) == [
            dt.datetime(2024, 1, 5, 10, tzinfo=dt.UTC)]


def test_bf60_a_type_that_converts_is_read_through(convert: Any) -> None:
    """Text that holds numbers, under the application's own type: its result
    is what is sealed, and a value it refuses fails alone."""
    assert convert("TEXT", AsInt(), int, ["'41'", "'forty'", "'42'"]) == [
        41, REFUSED, 42]
    # without one, nothing turns text into a number
    assert convert("TEXT", sa.Text(), int, ["'41'"]) == [REFUSED]


@pytest.mark.skipif(not SQLITE, reason="Postgres enforces a column's type")
def test_bf68_values_sqlite_keeps_in_another_type(convert: Any) -> None:
    assert convert("INTEGER", sa.Integer(), int,
                   ["1", "12.5", "'x'", "2"]) == [1, REFUSED, REFUSED, 2]
    assert convert("DATE", sa.Date(), dt.date, [
        "'2024-01-05'", "'nope'", "20240105", "'2024-01-06'"]) == [
            dt.date(2024, 1, 5), REFUSED, REFUSED, dt.date(2024, 1, 6)]
    # read as True, whatever they hold
    assert convert("BOOLEAN", sa.Boolean(), bool,
                   ["1", "0", "2", "-1", "0.5", "'t'"]) == [
                       True, False, REFUSED, REFUSED, REFUSED, REFUSED]
    # rounded to the scale, or to what a double holds
    assert convert("NUMERIC", sa.Numeric(20, 4), Decimal, [
        "1.5", "1.123456789", "9007199254740993", "'x'"]) == [
            Decimal("1.5000"), REFUSED, REFUSED, REFUSED]
    # not UTF-8: the driver refuses it, and the rest of the batch is read
    assert convert("TEXT", sa.Text(), str, [
        "'a'", "CAST(x'fffe' AS TEXT)", "'b'"]) == ["a", REFUSED, "b"]


@pytest.mark.skipif(SQLITE, reason="types the database enforces")
def test_bf68_a_type_mapped_over_another_columns_type(convert: Any) -> None:
    assert convert("NUMERIC", sa.Float(), float, [
        "0.1", "1.1234567890123456789"]) == [0.1, REFUSED]
    assert convert("FLOAT8", sa.Numeric(20, 4), Decimal, [
        "0.1", "1.123456789"]) == [Decimal("0.1000"), REFUSED]
    assert convert("NUMERIC", sa.Numeric(20, 4), Decimal, [
        "1.5", "1.123456789"]) == [Decimal("1.5"), Decimal("1.123456789")]
    # the driver has no date for it; the transaction stays usable
    assert convert("DATE", sa.Date(), dt.date, [
        "'2024-01-05'", "'infinity'", "'2024-01-06'"]) == [
            dt.date(2024, 1, 5), REFUSED, dt.date(2024, 1, 6)]


@pytest.mark.skipif(not SQLITE, reason="SQLite's text date-times")
def test_bf68_named_case_a_date_time_past_six_digits_is_still_cut(
        convert: Any) -> None:
    """What the check cannot find (docs/31 §12.7): not a pass."""
    assert convert("DATETIME", AsUtc(), dt.datetime, [
        "'2024-01-05 10:00:00.1234567'"]) == [
            dt.datetime(2024, 1, 5, 10, 0, 0, 123456, tzinfo=dt.UTC)]


def test_an_enum_value_that_is_not_declared_fails_alone(convert: Any) -> None:
    kind = sa.Enum("a", "b", native_enum=False)
    assert convert("TEXT", kind, str, ["'a'", "'z'", "'b'"]) == [
        "a", REFUSED, "b"]


def test_a_value_read_as_null_is_refused(convert: Any) -> None:
    class Blank(sa.TypeDecorator[Any]):
        impl = sa.Text
        cache_ok = True

        def process_result_value(self, value: Any, dialect: Any) -> Any:
            return value or None

    assert convert("TEXT", Blank(), str, ["'a'", "''", "NULL"]) == [
        "a", REFUSED, None]


def test_a_date_time_with_no_zone_is_warned_about(open_app: Open) -> None:
    def table(legacy: Any) -> Callable[..., sa.Table]:
        return lambda md: sa.Table(
            "bf_person", md, sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("email", Encrypted(dt.datetime, column=U_EMAIL)),
            sa.Column("email_old", legacy), info=fieldseal_table(T_PERSON))

    def notes(legacy: Any) -> tuple[str, ...]:
        return open_app(table=table(legacy)).plan(
            sources={"email": "email_old"}).notes

    assert "without a time zone" in notes(sa.DateTime())[0]
    assert notes(AsUtc()) == ()
    assert bool(notes(sa.DateTime(timezone=True))) == SQLITE


def test_a_fault_of_the_application_is_internal(open_app: Open) -> None:
    """PROCEDURE §7.4: what cannot be told is a refusal of the value is
    `INTERNAL`, so an operator looks at the tool and not at the data."""
    class Broken(sa.TypeDecorator[Any]):
        impl = sa.Text
        cache_ok = True

        def process_result_value(self, value: Any, dialect: Any) -> Any:
            if value == "b":
                raise KeyError("a bug in the application")
            return value

    def table(md: sa.MetaData) -> sa.Table:
        return sa.Table(
            "bf_person", md, sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("email", Encrypted(str, column=U_EMAIL)),
            sa.Column("note", Encrypted(str, column=U_NOTE)),
            sa.Column("email_old", Broken()), sa.Column("note_old", sa.Text),
            info=fieldseal_table(T_PERSON))

    app = open_app(table=table)
    app.seed("email_old", ["a", "b", "c", "d"])
    app.sql("UPDATE bf_person SET note_old = 'n'")
    outcome = app.go(columns=["email", "note"], sources={
        "email": "email_old", "note": "note_old"})
    assert outcome.failures_by_code == {"INTERNAL": 1}
    assert app.failures() == [("1", U_EMAIL, "INTERNAL")]
    assert outcome.run.values_written == 7  # the row's other column too


@pytest.mark.parametrize("attributes, ours", [
    ({}, True), ({"sqlstate": None}, True), ({"sqlite_errorcode": 5}, False),
    ({"sqlstate": "22P02"}, False)])
def test_an_error_with_a_code_is_the_databases(
        attributes: dict[str, Any], ours: bool) -> None:
    """PROCEDURE §7.4: only what the driver refused after the database gave
    it fails alone; anything the database raised aborts the batch."""
    e = ValueError("x")
    for name, value in attributes.items():
        setattr(e, name, value)
    assert rows.client_side(sa.exc.DataError("x", None, e)) is ours


def test_an_unreadable_shows_its_code_and_nothing_else() -> None:
    assert repr(rows.Unreadable("INTERNAL")) == "Unreadable('INTERNAL')"
