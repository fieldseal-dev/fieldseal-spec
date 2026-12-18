"""The write and read paths (`docs/31` §2.1, §6's ✅ write and read rows), on
the database `FIELDSEAL_TEST_DB` names."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext, Fieldseal
from fieldseal.errors import FieldsealError
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    IndexColumn,
    fieldseal_table,
    install,
    tenant_scope,
)
from fieldseal_sqlalchemy.types import IndexValue, Sealed

from .conftest import C_EMAIL, T_PATIENT, client_kwargs, email_index

Patients = tuple[Engine, sa.Table, Fieldseal]


def _ctx(column: str) -> FieldContext:
    return FieldContext(table_uuid=uuid.UUID(T_PATIENT).bytes,
                        column_uuid=uuid.UUID(column).bytes, purpose="encrypt",
                        tenant_id=None, row_id=None)


def _expected_index(client: Fieldseal, value: str) -> bytes:
    return client.blind_index(value, _ctx(C_EMAIL).for_index("exact"))


def _raw(engine: Engine, row_id: int) -> Any:
    with engine.connect() as c:
        return c.execute(sa.text(
            "SELECT email, email_bidx, note FROM fs_patient WHERE id = :i"),
            {"i": row_id}).one()


# -- Core -----------------------------------------------------------------


def test_core_insert_one_row_seals_and_indexes(patients: Patients) -> None:
    engine, t, client = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "Ann@Example.com"})
    raw = _raw(engine, 1)
    assert client.is_ciphertext(bytes(raw.email))
    assert b"Ann" not in bytes(raw.email)
    assert bytes(raw.email_bidx) == _expected_index(client, "Ann@Example.com")
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == "Ann@Example.com"


def test_core_executemany_seals_every_row(patients: Patients) -> None:
    engine, t, client = patients
    rows = [{"id": i, "email": f"u{i}@x.com"} for i in range(1, 6)]
    with engine.begin() as c:
        c.execute(t.insert(), rows)
    with engine.connect() as c:
        got = c.execute(sa.select(t.c.id, t.c.email, t.c.email_bidx)
                        .order_by(t.c.id)).all()
    assert [r.email for r in got] == [r["email"] for r in rows]
    for r in got:
        assert r.email_bidx == _expected_index(client, r.email)


def test_index_follows_the_casefold_normalizer(patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), [{"id": 1, "email": "ANN@x.com"},
                               {"id": 2, "email": "ann@X.COM"}])
    assert _raw(engine, 1).email_bidx == _raw(engine, 2).email_bidx


def test_two_writes_of_one_value_differ_but_index_alike(
        patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), [{"id": 1, "email": "a@x.com"},
                               {"id": 2, "email": "a@x.com"}])
    a, b = _raw(engine, 1), _raw(engine, 2)
    assert bytes(a.email) != bytes(b.email)
    assert bytes(a.email_bidx) == bytes(b.email_bidx)


def test_core_update_rederives_the_index(patients: Patients) -> None:
    engine, t, client = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
        c.execute(t.update().where(t.c.id == 1), {"email": "new@x.com"})
    assert bytes(_raw(engine, 1).email_bidx) == _expected_index(
        client, "new@x.com")


def test_null_is_stored_as_null_with_its_index(patients: Patients) -> None:
    """Spec §10.2's NULL-preservation invariant: NULL source, NULL index."""
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
        c.execute(t.update().where(t.c.id == 1), {"email": None})
        c.execute(t.insert(), {"id": 2, "email": None})
    for i in (1, 2):
        raw = _raw(engine, i)
        assert raw.email is None and raw.email_bidx is None


def test_null_tests_are_served(patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), [{"id": 1, "email": "a@x.com"},
                               {"id": 2, "email": None}])
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.id).where(t.c.email.is_(None))
                         ).scalar_one() == 2
        assert c.execute(sa.select(t.c.id).where(t.c.email != None)  # noqa: E711
                         ).scalar_one() == 1
        assert c.execute(sa.select(t.c.id).where(
            t.c.email_bidx.is_not(None))).scalar_one() == 1


# -- the ORM --------------------------------------------------------------


def _orm(md_holder: list[Any]) -> tuple[type[Any], sa.MetaData]:
    class Base(DeclarativeBase):
        pass

    class Patient(Base):
        __tablename__ = "fs_patient"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        email: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_EMAIL))
        email_bidx: Mapped[bytes | None] = mapped_column(
            IndexColumn(email_index()))
        plain: Mapped[str | None] = mapped_column(sa.String(50))

    md_holder.append(Base.registry)
    return Patient, Base.metadata


@pytest.fixture
def orm(make_engine: Callable[..., Engine]) -> Any:
    regs: list[Any] = []
    Patient, md = _orm(regs)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    yield engine, Patient, client
    md.drop_all(engine)
    regs[0].dispose()


def test_orm_flush_insert_update_and_load(orm: Any) -> None:
    engine, Patient, client = orm
    with Session(engine) as s:
        s.add_all([Patient(id=1, email="a@x.com"), Patient(id=2, email=None),
                   Patient(id=3, email="c@x.com")])
        s.commit()
        p = s.get(Patient, 1)
        assert p is not None
        p.email = "b@x.com"
        s.commit()
    with Session(engine) as s:
        got = {p.id: (p.email, p.email_bidx) for p in s.scalars(
            sa.select(Patient))}
    assert got[1] == ("b@x.com", _expected_index(client, "b@x.com"))
    assert got[2] == (None, None)
    assert got[3] == ("c@x.com", _expected_index(client, "c@x.com"))


def test_orm_update_of_another_column_keeps_the_value(orm: Any) -> None:
    engine, Patient, client = orm
    with Session(engine) as s:
        s.add(Patient(id=1, email="a@x.com"))
        s.commit()
    with engine.connect() as c:
        raw1 = c.execute(sa.text("SELECT email FROM fs_patient")).scalar_one()
    with Session(engine) as s:
        p = s.get(Patient, 1)
        assert p is not None
        p.plain = "x"
        s.commit()
    with engine.connect() as c:
        raw2 = c.execute(sa.text("SELECT email FROM fs_patient")).scalar_one()
    assert bytes(raw1) == bytes(raw2)


def test_orm_merge(orm: Any) -> None:
    engine, Patient, client = orm
    with Session(engine) as s:
        s.merge(Patient(id=1, email="m@x.com"))
        s.commit()
        s.merge(Patient(id=1, email="n@x.com"))
        s.commit()
    with Session(engine) as s:
        p = s.get(Patient, 1)
        assert p is not None
        assert (p.email, p.email_bidx) == ("n@x.com",
                                           _expected_index(client, "n@x.com"))


def test_orm_bulk_insert_and_bulk_update_by_pk(orm: Any) -> None:
    engine, Patient, client = orm
    with Session(engine) as s:
        s.execute(sa.insert(Patient), [{"id": 1, "email": "a@x.com"},
                                       {"id": 2, "email": "b@x.com"}])
        s.execute(sa.update(Patient), [{"id": 1, "email": "z@x.com"},
                                       {"id": 2, "email": None}])
        s.commit()
    with Session(engine) as s:
        got = {p.id: (p.email, p.email_bidx) for p in s.scalars(
            sa.select(Patient))}
    assert got == {1: ("z@x.com", _expected_index(client, "z@x.com")),
                   2: (None, None)}


def test_projection_and_core_rows_decrypt(orm: Any) -> None:
    engine, Patient, _ = orm
    with Session(engine) as s:
        s.add(Patient(id=1, email="a@x.com"))
        s.commit()
        assert s.execute(sa.select(Patient.email)).scalar_one() == "a@x.com"
    with engine.connect() as c:
        assert c.execute(sa.select(Patient.__table__.c.email)
                         ).scalar_one() == "a@x.com"


# -- types ----------------------------------------------------------------


TYPED = [
    (str, "naïve ✓"),
    (bytes, b"\x00\xffbytes"),
    (int, -(2**70)),
    (Decimal, Decimal("-1.50")),
    (float, 0.1),
    (bool, False),
    (dt.date, dt.date(2026, 12, 12)),
    (dt.datetime, dt.datetime(2026, 12, 12, 17, 57, 9, 123456,
                              tzinfo=dt.timezone(dt.timedelta(hours=-6)))),
]


@pytest.mark.parametrize(("t", "value"), TYPED,
                         ids=[t.__name__ for t, _ in TYPED])
def test_every_logical_type_round_trips(
        t: type[Any], value: Any, md: sa.MetaData,
        make_engine: Callable[..., Engine]) -> None:
    tbl = sa.Table("fs_typed", md,
                   sa.Column("id", sa.Integer, primary_key=True,
                             autoincrement=False),
                   sa.Column("v", Encrypted(t, column=C_EMAIL)),
                   info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md, client=client_kwargs())
    try:
        with engine.begin() as c:
            c.execute(tbl.insert(), {"id": 1, "v": value})
        with engine.connect() as c:
            got = c.execute(sa.select(tbl.c.v)).scalar_one()
    finally:
        md.drop_all(engine)
    if t is Decimal:
        assert got == value and str(got) == "-1.5"
    elif t is dt.datetime:
        assert got == value and got.utcoffset() == dt.timedelta(0)
    else:
        assert type(got) is t and got == value


# -- the tenant (L3) ------------------------------------------------------


def test_tenant_bound_column_fails_closed_without_a_tenant(
        patients: Patients) -> None:
    engine, t, _ = patients
    with tenant_scope(None), pytest.raises(FieldsealNotSupported) as e:
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "note": "SECRET-note"})
    assert "SECRET" not in str(e.value)


def test_tenant_bound_column_reads_only_under_its_tenant(
        patients: Patients) -> None:
    engine, t, _ = patients
    with tenant_scope("acme"):
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "note": "hello"})
        with engine.connect() as c:
            assert c.execute(sa.select(t.c.note)).scalar_one() == "hello"
    # The same compiled statement, served from the cache, under another
    # tenant: the tenant is read at result time, never cached (§4).
    with tenant_scope("other"):
        with engine.connect() as c:
            with pytest.raises(FieldsealError) as e:
                c.execute(sa.select(t.c.note)).scalar_one()
    assert "hello" not in str(e.value)
    assert not isinstance(e.value, FieldsealNotSupported)  # the core's refusal
    with tenant_scope(None):
        with engine.connect() as c:
            with pytest.raises(FieldsealNotSupported):
                c.execute(sa.select(t.c.note)).scalar_one()


@pytest.mark.parametrize("empty", ["", b""], ids=["str", "bytes"])
def test_an_empty_tenant_is_refused_when_bound(empty: str | bytes) -> None:
    """#484: "" is what a tenant lookup returns when it falls back, so
    binding it would put every such request's rows under one shared key with
    nothing raised. The message names the core as the way to read rows an
    earlier version wrote under it."""
    from fieldseal_sqlalchemy import FieldsealConfigurationError, get_tenant, set_tenant

    with pytest.raises(FieldsealConfigurationError) as e:
        with tenant_scope(empty):
            pass
    msg = str(e.value)
    assert "empty" in msg and 'FieldContext(tenant_id=b"")' in msg
    # set_tenant is deprecated (#475): it warns, then `_set` refuses.
    with pytest.warns(DeprecationWarning), \
            pytest.raises(FieldsealConfigurationError):
        set_tenant(empty)
    assert get_tenant() is None


def test_an_empty_tenant_in_the_context_variable_is_refused(
        patients: Patients) -> None:
    """The same rule at the point of use, for a value that reached the
    context variable without going through `set_tenant`."""
    from fieldseal_sqlalchemy.context import _tenant

    engine, t, _ = patients
    token = _tenant.set(b"")
    try:
        with pytest.raises(FieldsealNotSupported) as e:
            with engine.begin() as c:
                c.execute(t.insert(), {"id": 1, "note": "SECRET-note"})
    finally:
        _tenant.reset(token)
    assert "empty" in str(e.value) and "SECRET" not in str(e.value)


def test_the_core_still_reads_a_value_under_the_empty_tenant(
        patients: Patients) -> None:
    """The way out the refusal names: spec §6.2 keeps an empty tenant apart
    from an absent one, and the core accepts it."""
    _, _, client = patients
    old = FieldContext(table_uuid=uuid.UUID(T_PATIENT).bytes,
                       column_uuid=uuid.UUID(C_EMAIL).bytes,
                       purpose="encrypt", tenant_id=b"", row_id=None)
    assert client.decrypt(client.encrypt(b"hello", old), old) == b"hello"


def test_sealed_values_never_show_their_contents(patients: Patients) -> None:
    engine, t, client = patients
    captured: list[Any] = []

    def grab(conn: Any, cur: Any, stmt: Any, params: Any, ctx: Any,
             many: Any) -> None:
        captured.append(ctx.compiled_parameters)

    sa.event.listen(engine, "before_cursor_execute", grab)
    try:
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "email": "SECRET@x.com"})
    finally:
        sa.event.remove(engine, "before_cursor_execute", grab)
    flat = [v for p in captured[0] for v in p.values()]
    sealed = [v for v in flat if isinstance(v, (Sealed, IndexValue))]
    assert sealed and all("SECRET" not in repr(v) for v in sealed)


# -- paths SQLAlchemy serves through column comparisons (review of #448) ----


def test_an_orm_projection_on_a_connection_runs_again(orm: Any) -> None:
    """The second run hits the compiled cache, whose result keymap compares
    columns with `==` (`CursorResult._adapt_to_context`)."""
    engine, Patient, _ = orm
    with Session(engine) as s:
        s.add(Patient(id=1, email="a@x.com"))
        s.commit()
    stmt = sa.select(Patient.id, Patient.email)
    with engine.connect() as c:
        for _ in range(3):
            assert c.execute(stmt).all() == [(1, "a@x.com")]
            assert c.execute(sa.select(Patient.id, Patient.email)).all() == [
                (1, "a@x.com")]


def test_orm_insert_and_upsert_returning_the_entity(orm: Any) -> None:
    """`RETURNING`'s column scan asks `c not in implicit_returning`
    (`crud._scan_cols`)."""
    from sqlalchemy.dialects import postgresql, sqlite

    from .conftest import DB

    engine, Patient, client = orm
    with Session(engine) as s:
        got = s.scalars(sa.insert(Patient).returning(Patient),
                        [{"id": 1, "email": "a@x.com"}]).all()
        assert [(p.email, p.email_bidx) for p in got] == [
            ("a@x.com", _expected_index(client, "a@x.com"))]
        ins = (postgresql.insert(Patient) if DB == "postgres"
               else sqlite.insert(Patient))
        ins = ins.on_conflict_do_update(
            index_elements=["id"],
            set_={"email": ins.excluded.email,
                  "email_bidx": ins.excluded.email_bidx}).returning(Patient)
        got = s.scalars(ins, [{"id": 1, "email": "b@x.com"}]).all()
        s.commit()
        assert [p.email for p in got] == ["b@x.com"]
    with Session(engine) as s:
        p = s.get(Patient, 1)
        assert p is not None
        assert p.email_bidx == _expected_index(client, "b@x.com")
