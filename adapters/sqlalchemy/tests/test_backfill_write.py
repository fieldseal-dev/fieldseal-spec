"""The backfill frontend's private write path (`docs/31` §12.4)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import StatementError

from fieldseal_sqlalchemy import FieldsealNotSupported, IndexColumn
from fieldseal_sqlalchemy.backfill.confighash import new_run_id, sha256_hex
from fieldseal_sqlalchemy.backfill.write import ColumnWrite
from fieldseal_sqlalchemy.install import _by_metadata
from fieldseal_sqlalchemy.types import IndexValue, Sealed

from .conftest import client_kwargs, email_index, install, patient_table

OLD = dt.datetime(2020, 1, 1)
NEW = dt.datetime(2026, 1, 1)
EMAIL = ("email", "email_bidx", "email_new")


class Site:
    """`fs_patient` with a second index, building, and an `onupdate`."""

    def __init__(self, engine: Engine, md: sa.MetaData) -> None:
        self.engine, self.md = engine, md
        self.t = patient_table(md, extra=(
            sa.Column("email_new", IndexColumn(
                email_index(index_id="v2", building=True))),
            sa.Column("updated_at", sa.DateTime, onupdate=lambda: NEW)))
        md.drop_all(engine)
        md.create_all(engine)
        self.client: Fieldseal = install(
            engine, metadata=md, client=client_kwargs())
        with engine.begin() as c:
            c.execute(sa.insert(self.t), [
                {"id": i, "email": f"u{i}@x.com", "plain": "p",
                 "updated_at": OLD} for i in range(4)])
        self.inst = _by_metadata[md][1]

    def sealed(self, value: str) -> dict[str, Any]:
        b = self.t.c.email.type._slot.binding
        envelope, derived = b.seal(value)
        named = {i.index_id: IndexValue(v, i) for i, v in derived.items()}
        return {"email": Sealed(envelope, b), "email_bidx": named["exact"],
                "email_new": named["v2"]}

    def write(self, columns: tuple[str, ...],
              rows: dict[int, dict[str, Any]]) -> int:
        w = ColumnWrite(self.t, ["id"], columns)
        stmt = w.statement()
        with self.engine.begin() as c, self.inst.private_write(stmt):
            return c.execute(
                stmt, [w.row([k], v) for k, v in rows.items()]).rowcount

    def raw(self) -> list[Any]:
        twin = sa.table("fs_patient", *(sa.column(n) for n in (
            "id", *EMAIL, "updated_at")))
        with self.engine.connect() as c:
            return list(c.execute(sa.select(twin).order_by(twin.c.id)))

    def emails(self) -> list[str]:
        with self.engine.connect() as c:
            return list(c.scalars(sa.select(self.t.c.email)
                                  .order_by(self.t.c.id)))

    def touched(self) -> list[int]:
        with self.engine.connect() as c:
            return [r.id for r in c.execute(
                sa.select(self.t.c.id, self.t.c.updated_at)
                .order_by(self.t.c.id)) if r.updated_at != OLD]


@pytest.fixture
def site(make_engine: Callable[..., Engine], md: sa.MetaData) -> Any:
    s = Site(make_engine(), md)
    yield s
    md.drop_all(s.engine)


def test_an_envelope_and_its_indexes_are_written_without_onupdate(
        site: Site) -> None:
    before = site.raw()
    assert site.write(EMAIL, {
        1: site.sealed("a@x.com"), 2: site.sealed("b@x.com")}) == 2
    assert site.emails() == ["u0@x.com", "a@x.com", "b@x.com", "u3@x.com"]
    assert site.touched() == []
    after = site.raw()
    assert [after[0], after[3]] == [before[0], before[3]]
    with site.engine.connect() as c:
        found = c.execute(
            sa.select(site.t.c.id).where(site.t.c.email == "a@x.com"),
            execution_options={"fieldseal_candidates": True}).scalars().all()
    assert 1 in found


def test_the_public_path_fires_onupdate(site: Site) -> None:
    with site.engine.begin() as c:
        c.execute(sa.update(site.t).where(site.t.c.id == sa.bindparam("pk")),
                  [{"pk": 1, "email": "a@x.com"}])
    assert site.touched() == [1]


def test_an_index_alone_and_a_null_alone_are_written(site: Site) -> None:
    before = site.raw()
    value = site.sealed("other@x.com")["email_new"]
    assert site.write(("email_new",), {1: {"email_new": value}}) == 1
    assert site.write(("email_bidx",), {2: {"email_bidx": None}}) == 1
    after = site.raw()
    assert bytes(after[1].email_new) == value.value
    assert after[2].email_bidx is None
    for row in (1, 2):
        assert after[row].email == before[row].email
    assert after[1].email_bidx == before[1].email_bidx
    assert after[2].email_new == before[2].email_new


def test_a_missing_row_shows_in_the_rowcount(site: Site) -> None:
    assert site.write(("email_bidx",), {
        1: {"email_bidx": None}, 99: {"email_bidx": None}}) == 1


def _wrong(site: Site) -> dict[str, tuple[tuple[str, ...], dict[str, Any]]]:
    good = site.sealed("a@x.com")
    note = site.t.c.note.type._slot.binding
    return {
        "plaintext": (("email",), {"email": "a@x.com"}),
        "bare envelope": (("email",), {"email": good["email"].envelope}),
        "envelope of another column": (
            ("email",), {"email": Sealed(good["email"].envelope, note)}),
        "bare index value": (
            ("email_bidx",), {"email_bidx": good["email_bidx"].value}),
        "another index's value": (
            ("email_bidx",), {"email_bidx": good["email_new"]}),
    }


@pytest.mark.parametrize("case", [
    "plaintext", "bare envelope", "envelope of another column",
    "bare index value", "another index's value"])
def test_the_types_guard_an_approved_statement(site: Site, case: str) -> None:
    before = site.raw()
    columns, values = _wrong(site)[case]
    with pytest.raises(StatementError) as e:
        site.write(columns, {1: values})
    assert isinstance(e.value.orig, FieldsealNotSupported)
    assert "a@x.com" not in str(e.value)
    assert site.raw() == before


@pytest.mark.parametrize("on", ["connection", "statement"])
def test_a_translated_schema_is_refused(site: Site, on: str) -> None:
    """The map moves the `Table` and not the stand-in, so the write would
    reach a table that the application does not use."""
    before = site.raw()
    option = {"schema_translate_map": {None: "elsewhere"}}
    w = ColumnWrite(site.t, ["id"], ["email_bidx"])
    stmt = w.statement()
    with site.engine.connect() as c, site.inst.private_write(stmt), \
            pytest.raises(FieldsealNotSupported, match="schema_translate_map"):
        if on == "connection":
            c = c.execution_options(**option)
            option = {}
        c.execute(stmt, [w.row([1], {"email_bidx": None})],
                  execution_options=option)
    assert site.raw() == before


def test_a_statement_that_was_not_approved_is_refused(site: Site) -> None:
    before = site.raw()
    w = ColumnWrite(site.t, ["id"], ["email_bidx"])
    row = [w.row([1], {"email_bidx": None})]
    approved, other = w.statement(), w.statement()
    with site.engine.connect() as c, site.inst.private_write(approved), \
            pytest.raises(FieldsealNotSupported, match="stand-in"):
        c.execute(other, row)
    assert site.raw() == before


def test_an_approval_covers_one_execution(site: Site) -> None:
    w = ColumnWrite(site.t, ["id"], ["email_bidx"])
    stmt = w.statement()
    with site.engine.begin() as c, site.inst.private_write(stmt):
        c.execute(stmt, [w.row([1], {"email_bidx": None})])
        with pytest.raises(FieldsealNotSupported, match="stand-in"):
            c.execute(stmt, [w.row([2], {"email_bidx": None})])
    assert [r.email_bidx is None for r in site.raw()] == [
        False, True, False, False]


def test_an_unused_approval_ends_with_its_block(site: Site) -> None:
    w = ColumnWrite(site.t, ["id"], ["email_bidx"])
    stmt = w.statement()
    with site.inst.private_write(stmt):
        pass
    with site.engine.connect() as c, \
            pytest.raises(FieldsealNotSupported, match="stand-in"):
        c.execute(stmt, [w.row([1], {"email_bidx": None})])


def test_a_statement_a_listener_replaced_is_refused(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    engine = make_engine()

    def replace(conn: Any, stmt: Any, multi: Any, params: Any,
                options: Any) -> Any:
        if isinstance(stmt, sa.sql.dml.Update):
            stmt = stmt.where(sa.true())
        return stmt, multi, params

    # before install(), so it runs ahead of the adapter's hook
    event.listen(engine, "before_execute", replace, retval=True)
    site = Site(engine, md)
    try:
        with pytest.raises(FieldsealNotSupported, match="stand-in"):
            site.write(("email_bidx",), {1: {"email_bidx": None}})
    finally:
        md.drop_all(engine)


def test_an_approved_statement_gets_no_earlier_lookup(site: Site) -> None:
    """The values derived for one statement's lookups are gone before an
    approved one binds."""
    email = site.t.c.email
    lookup = (email == "u1@x.com")
    with site.engine.connect() as c:
        c.execute(sa.select(site.t.c.id).where(lookup),
                  execution_options={"fieldseal_candidates": True}).all()
        stmt = ColumnWrite(site.t, ["id"], ["email_bidx"]).statement()
        stmt = stmt.where(lookup.right == lookup.right)
        with site.inst.private_write(stmt), pytest.raises(StatementError) as e:
            c.execute(stmt, [{"fieldseal_set_0": None, "fieldseal_key_0": 1}])
    assert "statement check" in str(e.value)


def test_only_an_update_can_be_approved(site: Site) -> None:
    for stmt in (sa.insert(site.t), sa.delete(site.t), sa.select(site.t)):
        with pytest.raises(TypeError), site.inst.private_write(
                stmt):  # type: ignore[arg-type]
            pass


def test_the_statement_and_its_row_name_the_same_columns(site: Site) -> None:
    w = ColumnWrite(site.t, ["id"], ["email_bidx"])
    for key, values in (([1], {}), ([1, 2], {"email_bidx": None}),
                        ([1], {"email_bidx": None, "email": None})):
        with pytest.raises(ValueError, match="does not match"):
            w.row(key, values)
    with pytest.raises(ValueError, match="needs a key"):
        ColumnWrite(site.t, [], ["email"])


@pytest.mark.parametrize("schema", [None, "backfill_s"])
def test_a_composite_key_and_names_that_differ_from_the_keys(
        make_engine: Callable[..., Engine], md: sa.MetaData,
        schema: str | None) -> None:
    from fieldseal_sqlalchemy import Encrypted, fieldseal_table

    from .conftest import C_EMAIL, T_PATIENT

    engine = make_engine()
    if schema and engine.dialect.name == "sqlite":
        pytest.skip("SQLite has no schemas")
    t = sa.Table(
        "Fs Visit", md,
        sa.Column("Clinic", sa.String(9), key="clinic", primary_key=True),
        sa.Column("no", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("E mail", Encrypted(str, column=C_EMAIL), key="email"),
        sa.Column("bidx", IndexColumn(email_index()), key="email_bidx"),
        info=fieldseal_table(T_PATIENT), schema=schema)
    with engine.begin() as c:
        if schema:
            c.execute(sa.text(f"CREATE SCHEMA IF NOT EXISTS {schema}"))
        md.drop_all(c)
        md.create_all(c)
    try:
        install(engine, metadata=md, client=client_kwargs())
        with engine.begin() as c:
            c.execute(sa.insert(t), [
                {"clinic": x, "no": n, "email": "a@x.com"}
                for x in "ab" for n in (1, 2)])
        w = ColumnWrite(t, ["clinic", "no"], ["email_bidx"])
        stmt = w.statement()
        with engine.begin() as c, \
                _by_metadata[md][1].private_write(stmt):
            assert c.execute(
                stmt, [w.row(["b", 1], {"email_bidx": None})]).rowcount == 1
        with engine.connect() as c:
            assert [tuple(r) for r in c.execute(
                sa.select(t.c.clinic, t.c.no)
                .where(t.c.email_bidx.is_(None)))] == [("b", 1)]
    finally:
        md.drop_all(engine)


def test_the_hash_file() -> None:
    # FIPS 180-4's one-block example
    assert sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert len(new_run_id()) == 36 and new_run_id() != new_run_id()
