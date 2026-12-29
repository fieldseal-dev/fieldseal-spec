"""A stored value that is not bytes (#580, `docs/31` §2.2).

SQLite keeps each value's storage class, so a column changed from a plain type
to `Encrypted` returns the integers, floats and text it held. Each is read as
its spec §3.6 rendering or refused by name, and never passed to `bytes()`,
which makes three zero bytes of the integer 3.

The legacy rows are written through SQLAlchemy's own types, then read through
the adapter in two shapes: the column rebuilt as `BLOB` by a hand-written copy
(SQLite only), and the column left as it was, where Postgres returns the
driver's own objects."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal.errors import NotCiphertext
from sqlalchemy.engine import Engine

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    IndexColumn,
    fieldseal_table,
)

from .conftest import (
    C_EMAIL,
    DB,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
)

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SHAPES = ["left", *(["rebuilt"] if DB == "sqlite" else [])]
AWARE = dt.datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=dt.UTC)

#: (the legacy type, the value stored, the column's declared type)
READ = [
    (sa.String(50), "ann@x.com", str),
    (sa.String(50), "naïve ✓", str),
    (sa.String(50), "", str),
    (sa.Integer, 3, int),
    (sa.Integer, -3, int),
    (sa.Integer, 0, int),
    (sa.BigInteger, 2**62, int),
    (sa.Float, 1.5, float),
    (sa.Float, 3.0, float),
    (sa.Boolean, True, bool),
    (sa.Boolean, False, bool),
    (sa.Date, dt.date(2026, 1, 2), dt.date),
    # text that already is the column's §3.6 rendering
    (sa.String(50), "42", int),
    (sa.String(50), "12.5", Decimal),
    (sa.String(50), "true", bool),
    (sa.String(50), "2026-01-02T03:04:05.000006Z", dt.datetime),
]
REFUSED = [
    # numbers and text under a type that is not theirs
    (sa.Integer, 3, str),
    (sa.Integer, 3, bytes),
    (sa.Integer, 3, float),
    (sa.Integer, 3, Decimal),
    (sa.Integer, 2, bool),
    (sa.Integer, 10**6, bytes),  # a megabyte of zeros, before
    (sa.Float, 1.5, int),
    (sa.Float, 1.5, Decimal),
    (sa.Float, 1.5, str),
    (sa.Float, 1.0, bool),
    (sa.String(50), "abc", bytes),
    # text that is not the rendering
    (sa.String(50), "042", int),
    (sa.String(50), "12.50", Decimal),
    (sa.String(50), "yes", bool),
    (sa.String(50), "2026-02-30", dt.date),
    (sa.DateTime, dt.datetime(2026, 1, 2, 3, 4, 5), dt.datetime),
]


def _id(case: Any) -> str:
    legacy, value, declared = case
    name = legacy.__name__ if isinstance(legacy, type) else type(legacy).__name__
    return f"{name}-{value!r}-{declared.__name__}"


@pytest.fixture
def legacy(make_engine: Callable[..., Engine]) -> Any:
    """Store one value under a plain type, then declare its column
    `Encrypted` and install in a read mode."""
    engines: list[Engine] = []

    def make(case: Any, mode: str, shape: str) -> Any:
        kind, value, declared = case
        md = sa.MetaData()
        # Written under another name: a live installation from another test
        # would refuse a write to a second `fs_patient`.
        before = sa.Table("fs_was_plain", sa.MetaData(),
                          sa.Column("id", sa.Integer, primary_key=True),
                          sa.Column("email", kind))
        t = sa.Table("fs_patient", md,
                     sa.Column("id", sa.Integer, primary_key=True),
                     sa.Column("email", Encrypted(declared, column=C_EMAIL)),
                     info=fieldseal_table(T_PATIENT))
        engine = make_engine()
        engines.append(engine)
        with engine.begin() as c:
            _drop(c)
            before.create(c)
            c.execute(before.insert(), {"id": 1, "email": value})
            if shape == "left":
                c.exec_driver_sql("ALTER TABLE fs_was_plain RENAME TO fs_patient")
            else:
                c.exec_driver_sql("CREATE TABLE fs_patient "
                                  "(id INTEGER PRIMARY KEY, email BLOB)")
                c.exec_driver_sql(
                    "INSERT INTO fs_patient SELECT * FROM fs_was_plain")
                assert c.exec_driver_sql(
                    "SELECT typeof(email) FROM fs_patient").scalar() != "blob"
        client = install(engine, metadata=md,
                         client={**client_kwargs(), "read_mode": mode})
        return engine, t, client

    yield make
    for engine in engines:
        with engine.begin() as c:
            _drop(c)


def _drop(c: sa.Connection) -> None:
    for name in ("fs_was_plain", "fs_patient"):
        c.exec_driver_sql(f"DROP TABLE IF EXISTS {name} "
                          + ("CASCADE" if DB == "postgres" else ""))


def _read(engine: Engine, t: sa.Table) -> Any:
    with engine.connect() as c:
        return c.scalar(sa.select(t.c.email))


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("mode", ["permissive", "readonly"])
@pytest.mark.parametrize("case", READ, ids=_id)
def test_a_legacy_value_of_the_columns_type_is_read(
        legacy: Any, case: Any, mode: str, shape: str) -> None:
    engine, t, client = legacy(case, mode, shape)
    got = _read(engine, t)
    declared = case[2]
    want = case[1] if isinstance(case[1], declared) else {
        int: 42, Decimal: Decimal("12.5"), bool: True, dt.datetime: AWARE,
    }[declared]
    assert (type(got), got) == (declared, want)
    assert client.plaintext_reads == 1  # spec §10.3's count


@pytest.mark.skipif(DB != "postgres", reason="SQLite has no decimal storage; "
                                             "its numbers are refused")
@pytest.mark.parametrize("mode", ["permissive", "readonly"])
def test_a_numeric_column_left_on_postgres_is_read_by_value(
        legacy: Any, mode: str) -> None:
    """The driver hands back a `Decimal`. The value is equal and the scale is
    §3.6's, as it is after an encrypted write."""
    engine, t, client = legacy(
        (sa.Numeric(10, 2), Decimal("12.50"), Decimal), mode, "left")
    assert str(_read(engine, t)) == "12.5"
    assert client.plaintext_reads == 1


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("mode", ["permissive", "readonly"])
@pytest.mark.parametrize("case", REFUSED, ids=_id)
def test_a_legacy_value_of_another_type_is_refused_by_name(
        legacy: Any, case: Any, mode: str, shape: str) -> None:
    engine, t, client = legacy(case, mode, shape)
    with pytest.raises(FieldsealNotSupported) as e:
        _read(engine, t)
    message = str(e.value).removeprefix("[FIELDSEAL_ERROR] ")
    assert message.startswith("fs_patient.email: ")
    assert "legacy plaintext" in message
    if len(str(case[1])) > 2:  # never the value (spec §9)
        assert str(case[1]) not in message
    assert e.value.__context__ is None
    assert client.plaintext_reads == 1


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("case", [*READ, *REFUSED], ids=_id)
def test_strict_refuses_a_legacy_value_unread(
        legacy: Any, case: Any, shape: str) -> None:
    engine, t, client = legacy(case, "strict", shape)
    with pytest.raises(NotCiphertext):
        _read(engine, t)
    assert client.plaintext_reads == 0


@pytest.mark.skipif(DB != "sqlite", reason="Postgres holds an envelope only "
                                           "in a bytea column")
def test_a_legacy_text_value_is_sealed_by_writing_it_back(
        legacy: Any) -> None:
    """The migration the README's loop runs, on a value `bytes()` broke."""
    engine, t, client = legacy((sa.String(50), "ann@x.com", str),
                               "permissive", "rebuilt")
    value = _read(engine, t)
    with engine.begin() as c:
        c.execute(sa.update(t).where(t.c.id == sa.bindparam("pk")),
                  [{"pk": 1, "email": value}])
        raw = c.scalar(sa.text("SELECT email FROM fs_patient"))
    assert client.is_ciphertext(raw)
    assert _read(engine, t) == "ann@x.com"
    assert client.plaintext_reads == 1


@pytest.mark.parametrize("case", [
    (sa.Integer, 3, str), (sa.Integer, 3, int), (sa.String(50), "abc", str),
    (sa.String(50), "abc", bytes)], ids=_id)
def test_a_dialect_that_converts_to_bytes_first_changes_nothing(
        legacy: Any, make_engine: Callable[..., Engine],
        monkeypatch: pytest.MonkeyPatch, case: Any) -> None:
    """`LargeBinary` calls `bytes()` itself where a dialect says its driver
    returns none, as psycopg2's does; the adapter must see the value first."""
    dialect = type(make_engine().dialect)
    monkeypatch.setattr(dialect, "returns_native_bytes", False)
    engine, t, client = legacy(case, "permissive", "left")
    assert not engine.dialect.returns_native_bytes
    if case in READ or type(case[1]) is case[2]:
        assert _read(engine, t) == case[1]
    else:
        with pytest.raises(FieldsealNotSupported, match=r"fs_patient\.email: "):
            _read(engine, t)
    assert client.plaintext_reads == 1


@pytest.mark.parametrize("native", [True, False])
def test_an_index_column_holding_something_else_is_refused(
        make_engine: Callable[..., Engine], md: sa.MetaData,
        monkeypatch: pytest.MonkeyPatch, native: bool) -> None:
    monkeypatch.setattr(type(make_engine().dialect), "returns_native_bytes",
                        native)
    t = sa.Table("fs_patient", md,
                 sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("email", Encrypted(str, column=C_EMAIL)),
                 sa.Column("email_bidx", IndexColumn(email_index())),
                 info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    binary = "BYTEA" if DB == "postgres" else "BLOB"
    with engine.begin() as c:
        _drop(c)
        c.exec_driver_sql("CREATE TABLE fs_patient (id INTEGER PRIMARY KEY, "
                          f"email {binary}, email_bidx INTEGER)")
        c.exec_driver_sql("INSERT INTO fs_patient VALUES (1, NULL, 3)")
    install(engine, metadata=md, client=client_kwargs())
    try:
        with engine.connect() as c, pytest.raises(
                FieldsealNotSupported, match=r"fs_patient\.email_bidx.*int"):
            c.execute(sa.select(t.c.email_bidx)).all()
    finally:
        with engine.begin() as c:
            _drop(c)
