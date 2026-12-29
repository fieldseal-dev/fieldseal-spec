"""Claims of REFERENCE.md's coverage matrix that no other file tested (#561).

`scripts/coverage_report.py` fails on a row that cites no test. Going through
the rows, these were the claims the suite did not prove; each is named after
the claim, and REFERENCE.md cites it on its row.
"""

from __future__ import annotations

import gc
import logging
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext, Fieldseal
from sqlalchemy import event
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    Mapped,
    Session,
    composite,
    configure_mappers,
    mapped_column,
    registry,
    relationship,
)

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealConfigurationError,
    IndexColumn,
    fieldseal_table,
    tenant_scope,
)

from .conftest import (
    C_EMAIL,
    C_NOTE,
    DB,
    T_PATIENT,
    Clinic,
    client_kwargs,
    clinic_classes,
    email_index,
    install,
    patient_table,
)
from .test_reads import refused
from .test_value_path import _expected_index, _raw

Patients = tuple[Engine, sa.Table, Fieldseal]
SECRET = "SECRET-7f3a@x.com"
BUCKET = {"fieldseal_candidates": True}


def _upsert(t: Any) -> Any:
    return (postgresql if DB == "postgres" else sqlite).insert(t)


# -- writes ------------------------------------------------------------------


def test_a_cascaded_insert_and_merge_are_sealed(clinic: Clinic) -> None:
    """The encrypted row is reached through a relationship, never added or
    merged itself."""
    P, V = clinic.Patient, clinic.Visit
    with Session(clinic.engine) as s:
        s.add(V(id=9, room="r", patient=P(id=9, email="new@x.com")))
        s.commit()
        assert _index_of(clinic, 9) == _expected_index(
            clinic.client, "new@x.com")
        s.merge(V(id=9, room="r", patient_id=9,
                  patient=P(id=9, email="merged@x.com")))
        s.commit()
    with Session(clinic.engine) as s:
        assert s.get(P, 9).email == "merged@x.com"
    assert _index_of(clinic, 9) == _expected_index(
        clinic.client, "merged@x.com")


def _index_of(clinic: Clinic, row_id: int) -> bytes:
    with clinic.engine.connect() as c:
        stored, index = c.execute(sa.text(
            "SELECT email, email_bidx FROM fs_patient WHERE id = :i"),
            {"i": row_id}).one()
    assert clinic.client.is_ciphertext(bytes(stored))
    return bytes(index)


@pytest.fixture
def two_indexes(make_engine: Callable[..., Engine], md: sa.MetaData) -> Any:
    """One source with a serving index and a building one, the building one
    under suite 0xFF02 while the client writes under 0xFF01."""
    t = sa.Table(
        "fs_two", md,
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("email", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_bidx", IndexColumn(email_index())),
        sa.Column("email_v2", IndexColumn(email_index(
            index_id="exact-v2", suite_id=0xFF02, normalize="identity",
            building=True))),
        sa.Column("plain", sa.String(50)),
        info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    yield engine, t, client
    md.drop_all(engine)


def _stored(engine: Engine, columns: str) -> Any:
    with engine.connect() as c:
        return c.execute(sa.text(f"SELECT {columns} FROM fs_two")).one()


def _index(client: Fieldseal, index_id: str, value: str) -> bytes:
    return client.blind_index(value, FieldContext(
        table_uuid=uuid.UUID(T_PATIENT).bytes,
        column_uuid=uuid.UUID(C_EMAIL).bytes, purpose="encrypt",
        tenant_id=None, row_id=None).for_index(index_id))


def test_an_index_is_derived_under_its_declared_suite(
        two_indexes: Any) -> None:
    """Spec §7.2: the index's own suite, not the client's write suite."""
    engine, t, client = two_indexes
    suites = {d.index_id: d.suite_id for d in client.indexes.values()}
    assert suites == {"exact": 0xFF01, "exact-v2": 0xFF02}
    assert client.write_suite == 0xFF01
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "Ann@x.com"})
    row = _stored(engine, "email_bidx, email_v2")
    assert bytes(row.email_bidx) == _index(client, "exact", "Ann@x.com")
    assert bytes(row.email_v2) == _index(client, "exact-v2", "Ann@x.com")


def test_the_suite_changes_the_index_bytes(
        make_engine: Callable[..., Engine]) -> None:
    """The test above compares with the core's derivation under the declared
    suite; this one shows that another suite would not have matched."""
    seen = []
    for suite in (0xFF01, 0xFF02):
        md = sa.MetaData()
        sa.Table("fs_two", md, sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("email", Encrypted(str, column=C_EMAIL)),
                 sa.Column("email_bidx", IndexColumn(
                     email_index(suite_id=suite))),
                 info=fieldseal_table(T_PATIENT))
        client = install(make_engine(), metadata=md, client=client_kwargs())
        seen.append([_index(client, "exact", f"v{n}") for n in range(8)])
    assert seen[0] != seen[1]


def test_a_building_index_is_derived_when_its_source_is_written(
        two_indexes: Any) -> None:
    """`docs/31` §2.1's consequence: a write of another column does not fill
    a building index, a write of its source does, and NULL follows NULL."""
    engine, t, client = two_indexes
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
        c.exec_driver_sql("UPDATE fs_two SET email_v2 = NULL")
        c.execute(t.update().where(t.c.id == 1), {"plain": "p"})
    assert _stored(engine, "email_v2").email_v2 is None
    with engine.begin() as c:
        c.execute(t.update().where(t.c.id == 1), {"email": "b@x.com"})
    assert bytes(_stored(engine, "email_v2").email_v2) == _index(
        client, "exact-v2", "b@x.com")
    with engine.begin() as c:
        c.execute(t.update().where(t.c.id == 1), {"email": None})
    assert tuple(_stored(engine, "email, email_bidx, email_v2")) == (
        None, None, None)


def test_an_upsert_must_copy_every_index_of_the_source(
        two_indexes: Any) -> None:
    engine, t, client = two_indexes
    stmt = _upsert(t)
    ex = stmt.excluded
    row = {"id": 1, "email": "new@x.com"}
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
    for left_out in ("email_bidx", "email_v2"):
        set_ = {k: ex[k] for k in ("email", "email_bidx", "email_v2")
                if k != left_out}
        with engine.connect() as c:
            refused(lambda c=c, set_=set_: c.execute(  # type: ignore[misc]
                stmt.on_conflict_do_update(index_elements=["id"], set_=set_),
                row), match="upsert")
    with engine.begin() as c:
        c.execute(stmt.on_conflict_do_update(
            index_elements=["id"], set_={
                k: ex[k] for k in ("email", "email_bidx", "email_v2")}), row)
    got = _stored(engine, "email_bidx, email_v2")
    assert bytes(got.email_bidx) == _index(client, "exact", "new@x.com")
    assert bytes(got.email_v2) == _index(client, "exact-v2", "new@x.com")


def test_an_inline_value_for_an_index_column_is_refused(
        patients: Patients) -> None:
    engine, t, _ = patients
    for stmt in (t.insert().values(id=1, email_bidx=b"\x00\x01"),
                 t.update().values(email_bidx=None)):
        with engine.connect() as c:
            refused(lambda c=c, stmt=stmt: c.execute(  # type: ignore[misc]
                stmt), match="inline value")


def test_insert_from_select_naming_only_an_index_column_is_refused(
        patients: Patients) -> None:
    engine, t, _ = patients
    with engine.connect() as c:
        refused(lambda: c.execute(t.insert().from_select(
            ["id", "email_bidx"], sa.select(
                sa.literal(1), sa.literal(b"\x00\x01", sa.LargeBinary)))),
            match="INSERT ... SELECT")


def test_a_nested_or_lambda_write_of_plain_columns_is_refused_too(
        patients: Patients) -> None:
    """The owner's choice for the first increment (2026-12-16): the hook does
    not look inside the nested or lambda statement to tell."""
    engine, t, _ = patients
    cte = sa.update(t).values(plain="x").returning(t.c.id).cte()
    other = sa.table("fs_other", sa.column("id"))
    for stmt, match in (
            (sa.select(cte), "inside another statement"),
            (sa.select(other).add_cte(cte), "inside another statement"),
            (sa.lambda_stmt(lambda: sa.update(t).values(plain="x")),
             "lambda_stmt")):
        with engine.connect() as c:
            refused(lambda c=c, stmt=stmt: c.execute(  # type: ignore[misc]
                stmt), match=match)


def test_a_multi_table_update_of_a_plain_column_is_refused_too(
        patients: Patients) -> None:
    engine, t, _ = patients
    o = sa.table("fs_other", sa.column("id"), sa.column("plain"))
    with engine.connect() as c:
        refused(lambda: c.execute(sa.update(o).where(
            o.c.id == t.c.id).values({t.c.plain: o.c.plain})),
            match="multi-table UPDATE")


def test_same_named_tables_in_two_installed_schemas_are_both_written(
        make_engine: Callable[..., Engine], tmp_path: Path) -> None:
    """The exception to the refusal of a same-named table: each is its own
    installation's `Table`. SQLite's schemas are attached databases."""
    engines, tables = [], []
    for schema in ("fs_a", "fs_b"):
        engine = make_engine()
        if DB == "sqlite":
            file = tmp_path / f"{schema}.sqlite"
            event.listen(engine, "connect", lambda conn, _, f=file, s=schema:
                         conn.execute(f"ATTACH DATABASE '{f}' AS {s}"))
        else:
            with engine.begin() as c:
                c.execute(sa.text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))
                c.execute(sa.text(f"CREATE SCHEMA {schema}"))
        engines.append(engine)
        tables.append(sa.Table(
            "fs_patient", sa.MetaData(),
            sa.Column("id", sa.Integer, primary_key=True,
                      autoincrement=False),
            sa.Column("email", Encrypted(str, column=C_EMAIL)),
            sa.Column("email_bidx", IndexColumn(email_index())),
            schema=schema, info=fieldseal_table(T_PATIENT)))
    try:
        clients = []
        for engine, t in zip(engines, tables, strict=True):
            t.metadata.create_all(engine)
            clients.append(install(engine, metadata=t.metadata,
                                   client=client_kwargs()))
        for engine, t, client in zip(engines, tables, clients, strict=True):
            value = f"{t.schema}@x.com"
            with engine.begin() as c:
                c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
                c.execute(t.update().where(t.c.id == 1), {"email": value})
            with engine.connect() as c:
                raw = c.execute(sa.text("SELECT email, email_bidx FROM "
                                        f"{t.schema}.fs_patient")).one()
                assert c.execute(sa.select(t.c.email)).scalar_one() == value
            assert client.is_ciphertext(bytes(raw.email))
            assert bytes(raw.email_bidx) == _expected_index(client, value)
    finally:
        for engine, t in zip(engines, tables, strict=True):
            t.metadata.drop_all(engine)
            if DB == "postgres":
                with engine.begin() as c:
                    c.execute(sa.text(f"DROP SCHEMA {t.schema} CASCADE"))


# -- the tenant --------------------------------------------------------------


def test_a_merge_under_another_tenant_is_sealed_under_that_one(
        make_engine: Callable[..., Engine]) -> None:
    """The documented exception to the refusal at flush: `merge()` assigns
    each attribute itself, under the tenant bound when it is called."""
    reg = registry()

    @reg.mapped
    class Note:
        __tablename__ = "fs_note"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        note: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_NOTE, tenant_bound=True))

    engine = make_engine()
    reg.metadata.drop_all(engine)
    reg.metadata.create_all(engine)
    try:
        install(engine, metadata=reg.metadata, client=client_kwargs())
        with tenant_scope("A"):
            built = Note(id=1, note="built under A")
        with Session(engine) as s, tenant_scope("B"):
            s.merge(built)
            s.commit()
        with Session(engine) as s, tenant_scope("B"):
            assert s.scalars(sa.select(Note.note)).one() == "built under A"
        with Session(engine) as s, tenant_scope("A"), \
                pytest.raises(Exception, match="COMMITMENT_INVALID"):
            s.scalars(sa.select(Note.note)).one()
    finally:
        reg.metadata.drop_all(engine)
        reg.dispose()


# -- reads and lookups -------------------------------------------------------


def test_a_streamed_lookup_is_served_by_request(clinic: Clinic) -> None:
    P = clinic.Patient
    q = sa.select(P).where(P.email == "ann@x.com").order_by(P.id)
    with Session(clinic.engine) as s:
        for option in ({"yield_per": 1}, {"stream_results": True}):
            got = s.scalars(q, execution_options={**BUCKET, **option})
            assert [p.id for p in got] == [2, 3]


# -- engines and mappings ----------------------------------------------------


@pytest.mark.parametrize("installed", [True, False],
                         ids=["other-metadata", "never-installed"])
def test_a_statement_that_reads_only_plain_columns_is_refused_elsewhere(
        patients: Patients, make_engine: Callable[..., Engine],
        installed: bool) -> None:
    """On an engine that was not installed for the table, naming no encrypted
    column does not help: the table has them."""
    _, t, _ = patients
    other = make_engine()
    if installed:
        md = sa.MetaData()
        sa.Table("fs_ledger", md, sa.Column("id", sa.Integer,
                                            primary_key=True),
                 sa.Column("ssn", Encrypted(str, column=C_NOTE)),
                 info=fieldseal_table("018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a60"))
        install(other, metadata=md, client=client_kwargs())
    for stmt in (sa.select(t.c.id),
                 sa.select(sa.func.count()).select_from(t)):
        with other.connect() as c:
            refused(lambda c=c, stmt=stmt: c.execute(  # type: ignore[misc]
                stmt), match="installed for another MetaData" if installed
                else "not passed to install")


class _Name:
    def __init__(self, first: Any, last: Any) -> None:
        self.first, self.last = first, last


@pytest.mark.parametrize("finding", ["FS-S007", "FS-S008"])
def test_a_class_mapped_after_install_is_checked_for(
        make_engine: Callable[..., Engine], finding: str) -> None:
    """FS-S009 is `test_a_class_mapped_after_install_is_checked`; these are
    the other two checks that need a mapping."""
    md = sa.MetaData()
    t = patient_table(md)
    child = sa.Table("fs_visit", md, sa.Column("id", sa.Integer,
                                               primary_key=True),
                     sa.Column("patient_id", sa.ForeignKey("fs_patient.id")))
    engine = make_engine()
    install(engine, metadata=md, client=client_kwargs())
    reg = registry()

    class Late:
        pass

    class Child:
        pass

    if finding == "FS-S007":
        reg.map_imperatively(Late, t)
        reg.map_imperatively(Child, child, properties={
            "patients": relationship(Late, order_by=t.c.email)})
    else:
        reg.map_imperatively(Late, t, properties={
            "name": composite(_Name, t.c.email, t.c.plain)})
    try:
        with pytest.raises(FieldsealConfigurationError, match=finding):
            configure_mappers()
        for _ in range(2):  # and it stays refused
            with pytest.raises(sa.exc.InvalidRequestError):
                configure_mappers()
    finally:
        reg.dispose()
        gc.collect()


# -- what the adapter cannot see, or does not hide ---------------------------


def test_raw_sql_is_not_intercepted(patients: Patients) -> None:
    """The documented hazard, pinned as it is: what `exec_driver_sql()`, an
    untyped `text()` and a `literal_column()` are given is stored as given,
    and what they read or order is the envelope."""
    engine, t, client = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
        c.exec_driver_sql("UPDATE fs_patient SET plain = 'p'")
        assert client.is_ciphertext(bytes(c.exec_driver_sql(
            "SELECT email FROM fs_patient").scalar_one()))
        assert client.is_ciphertext(bytes(c.execute(sa.text(
            "SELECT email FROM fs_patient")).scalar_one()))
        assert client.is_ciphertext(bytes(c.execute(sa.select(
            sa.literal_column("email")).select_from(t)).scalar_one()))
        c.execute(sa.select(t.c.id).order_by(sa.text("email"))).all()
        # a write: stored in the clear, and its index left as it was
        c.execute(sa.text("UPDATE fs_patient SET email = :e"),
                  {"e": b"PLAINTEXT"})
    raw = _raw(engine, 1)
    assert bytes(raw.email) == b"PLAINTEXT"
    assert bytes(raw.email_bidx) == _expected_index(client, "a@x.com")
    # strict mode reports it on the next read through the adapter
    with engine.connect() as c, pytest.raises(Exception) as e:  # noqa: B017
        c.execute(sa.select(t.c.email)).all()
    assert "PLAINTEXT" not in str(e.value)


def test_the_identity_map_holds_plaintext(
        make_engine: Callable[..., Engine]) -> None:
    """Spec §10.2: a loaded or flushed object keeps its decrypted value, past
    a commit too under `expire_on_commit=False`."""
    Base, P, _ = clinic_classes()
    engine = make_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        install(engine, metadata=Base.metadata, client=client_kwargs())
        with Session(engine, expire_on_commit=False) as s:
            held = P(id=1, email=SECRET)
            s.add(held)
            s.commit()
            assert held in s.identity_map.values()
            assert sa.inspect(held).dict["email"] == SECRET
    finally:
        Base.metadata.drop_all(engine)
        Base.registry.dispose()


def test_echo_shows_no_value(
        make_engine: Callable[..., Engine], md: sa.MetaData,
        caplog: pytest.LogCaptureFixture) -> None:
    """INFO logging of statements, and a database error's message: with
    `hide_parameters=True` neither shows a parameter, of any column."""
    t = patient_table(md)
    engine = make_engine(echo=True)
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md, client=client_kwargs())
    row = {"id": 1, "email": SECRET, "plain": "PLAIN-SECRET"}
    try:
        with caplog.at_level(logging.INFO, logger="sqlalchemy.engine"):
            with engine.begin() as c:
                c.execute(t.insert(), row)
                assert c.execute(sa.select(t.c.email)).scalar_one() == SECRET
            with pytest.raises(sa.exc.IntegrityError) as e, \
                    engine.begin() as c:
                c.execute(t.insert(), row)
        assert "INSERT INTO fs_patient" in caplog.text
        assert "hide_parameters=True" in caplog.text
        assert "SECRET" not in caplog.text and "SECRET" not in str(e.value)
    finally:
        md.drop_all(engine)


def test_two_mappings_of_one_table_miss_each_others_rows(
        make_engine: Callable[..., Engine]) -> None:
    """Documented, not refused (`docs/31` §2.4): two `MetaData` objects map
    one table under different declarations. Each has a lock of its own, so
    neither lock shows the difference, and a lookup through one misses the
    row the other wrote."""
    first, second = make_engine(), None
    try:
        md1, md2 = sa.MetaData(), sa.MetaData()
        t1 = patient_table(md1)
        t2 = sa.Table(
            "fs_patient", md2,
            sa.Column("id", sa.Integer, primary_key=True,
                      autoincrement=False),
            sa.Column("email", Encrypted(str, column=C_EMAIL)),
            sa.Column("email_bidx", IndexColumn(email_index(
                normalize="identity", truncate_bits=14))),
            info=fieldseal_table(T_PATIENT))
        md1.drop_all(first)
        md1.create_all(first)
        second = sa.create_engine(first.url, hide_parameters=True)
        install(first, metadata=md1, client=client_kwargs())
        install(second, metadata=md2, client=client_kwargs())
        for n, (engine, t) in enumerate(((first, t1), (second, t2)), 1):
            with engine.begin() as c:
                c.execute(t.insert(), {"id": n, "email": "Ann@x.com"})
        for n, (engine, t) in enumerate(((first, t1), (second, t2)), 1):
            with Session(engine) as s:
                assert s.scalars(sa.select(t.c.email)).all() \
                    == ["Ann@x.com"] * 2
                assert s.execute(sa.select(t.c.id, t.c.email).where(
                    t.c.email == "Ann@x.com")).all() == [(n, "Ann@x.com")]
    finally:
        md1.drop_all(first)
        if second is not None:
            second.dispose()
