"""Which writes the hook treats as writes to an installed table (`docs/31`
§2.1): the installed `Table` itself, an alias of it, and its columns named by
key or by physical name. Every other spelling of a target named like an
installed table is refused, because its values would bind through columns
that are not the adapter's and be stored unsealed.

From the review of #448, where each of these stored plaintext with nothing
raised.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, aliased, mapped_column

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    IndexColumn,
    fieldseal_table,
    install,
)

from .conftest import C_EMAIL, DB, T_PATIENT, client_kwargs, email_index, patient_table
from .test_value_path import _expected_index, _raw

Patients = tuple[Engine, sa.Table, Fieldseal]
SECRET = "SECRET-7f3a@x.com"


def _refused(engine: Engine, stmt: Any, params: Any = None,
             match: str | None = None) -> None:
    with pytest.raises(FieldsealNotSupported, match=match) as e:
        with engine.begin() as c:
            c.execute(stmt) if params is None else c.execute(stmt, params)
    assert "SECRET" not in str(e.value)


def _seed(engine: Engine, t: sa.Table) -> None:
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com", "plain": SECRET})


# -- an alias of the installed table --------------------------------------


def test_inline_values_on_an_alias_are_refused(patients: Patients) -> None:
    engine, t, client = patients
    _seed(engine, t)
    a = t.alias("pp")
    _refused(engine, sa.update(a).where(a.c.id == 1)
             .values({a.c.email: a.c.plain}), match="inline value")
    _refused(engine, sa.update(a).values(
        email=sa.literal(SECRET.encode(), sa.LargeBinary)),
        match="inline value")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")


def test_parameters_on_an_alias_are_sealed_and_indexed(
        patients: Patients) -> None:
    engine, t, client = patients
    _seed(engine, t)
    a = t.alias()
    with engine.begin() as c:
        c.execute(sa.update(a).where(a.c.id == 1), {"email": "new@x.com"})
    raw = _raw(engine, 1)
    assert client.is_ciphertext(bytes(raw.email))
    assert raw.email_bidx == _expected_index(client, "new@x.com")
    with engine.begin() as c:
        c.execute(sa.update(a).where(a.c.id == 1), {"email": None})
    raw = _raw(engine, 1)
    assert (raw.email, raw.email_bidx) == (None, None)  # spec §10.2


def _renamed_model() -> type[Any]:
    class Base(DeclarativeBase):
        pass

    class Renamed(Base):
        """A guarded column whose physical name differs from its key, as
        `docs/31` §2.1 discusses."""

        __tablename__ = "fs_renamed"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        email: Mapped[str | None] = mapped_column(
            "email_enc", Encrypted(str, column=C_EMAIL), key="email")
        email_bidx: Mapped[bytes | None] = mapped_column(
            "email_bidx_col", IndexColumn(email_index()), key="email_bidx")
        plain: Mapped[str | None] = mapped_column(sa.String(50))

    return Renamed


@pytest.fixture
def renamed(make_engine: Callable[..., Engine]
            ) -> Iterator[tuple[Engine, Fieldseal, type[Any]]]:
    model = _renamed_model()
    engine = make_engine()
    md = model.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    with Session(engine) as s:
        s.add(model(id=1, email="old@x.com", plain=SECRET))
        s.commit()
    yield engine, client, model
    md.drop_all(engine)
    model.registry.dispose()


def _renamed_raw(engine: Engine) -> Any:
    with engine.connect() as c:
        return c.execute(sa.text(
            "SELECT email_enc, email_bidx_col FROM fs_renamed")).one()


def test_orm_update_of_an_aliased_entity(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, _Renamed = renamed
    pa = aliased(_Renamed)
    with Session(engine) as s:
        with pytest.raises(FieldsealNotSupported, match="inline value"):
            s.execute(sa.update(pa).where(pa.id == 1)
                      .values(email=pa.plain))
    with Session(engine) as s:
        s.execute(sa.update(pa), [{"id": 1, "email": "new@x.com"}])
        s.commit()
        assert s.scalars(sa.select(_Renamed.email)).one() == "new@x.com"
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "new@x.com")


def _upsert(table: sa.Table) -> Any:
    return (postgresql.insert(table) if DB == "postgres"
            else sqlite.insert(table))


@pytest.mark.filterwarnings("ignore:Additional column names")
def test_upsert_set_by_physical_name_is_checked(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, _Renamed = renamed
    t = _Renamed.__table__
    assert isinstance(t, sa.Table)
    stmt = _upsert(t)
    bad = stmt.on_conflict_do_update(
        index_elements=["id"], set_={"email_enc": stmt.excluded.plain})
    _refused(engine, bad, {"id": 1, "email": "z@x.com", "plain": SECRET},
             match="upsert")
    good = stmt.on_conflict_do_update(
        index_elements=["id"],
        set_={"email_enc": stmt.excluded.email,
              "email_bidx_col": stmt.excluded.email_bidx})
    with engine.begin() as c:
        c.execute(good, {"id": 1, "email": "z@x.com"})
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "z@x.com")


def test_insert_from_select_by_physical_name_is_refused(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, _, _Renamed = renamed
    t = _Renamed.__table__
    _refused(engine, sa.insert(t).from_select(
        ["id", "email_enc"], sa.select(sa.literal(2), t.c.plain)),
        match="INSERT ... SELECT")


# -- anything else named like an installed table --------------------------


@pytest.mark.parametrize("which", ["lightweight", "lightweight-plain",
                                   "other-metadata", "other-schema", "join"])
def test_other_spellings_of_an_installed_table_are_refused(
        patients: Patients, which: str) -> None:
    engine, t, _ = patients
    _seed(engine, t)
    other = sa.MetaData()
    if which == "lightweight":
        stmt = sa.update(sa.table("fs_patient", sa.column("email"))).values(
            email=SECRET)
    elif which == "lightweight-plain":
        stmt = sa.update(sa.table("fs_patient", sa.column("plain"))).values(
            plain="x")
    elif which == "other-metadata":
        stmt = sa.update(patient_table(other)).values(email=SECRET)
    elif which == "other-schema":
        stmt = sa.update(sa.Table(
            "fs_patient", other, sa.Column("id", sa.Integer),
            sa.Column("email", sa.LargeBinary), schema="public")).values(
            email=SECRET.encode())
    else:
        stmt = sa.update(sa.table("fs_patient", sa.column("email")).join(
            sa.table("y", sa.column("b")), sa.true())).values(email=SECRET)
    _refused(engine, stmt, match="installed Table")
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == "old@x.com"


def test_unrelated_tables_are_served(patients: Patients) -> None:
    engine, _, _ = patients
    other = sa.MetaData()
    u = sa.Table("fs_unrelated", other, sa.Column("id", sa.Integer,
                                                  primary_key=True),
                 sa.Column("v", sa.String(10)))
    other.create_all(engine)
    try:
        with engine.begin() as c:
            c.execute(sa.insert(u), {"id": 1, "v": "a"})
            c.execute(sa.update(sa.table("fs_unrelated", sa.column("v")))
                      .values(v="b"))
            assert c.execute(sa.select(u.c.v)).scalar_one() == "b"
    finally:
        other.drop_all(engine)
