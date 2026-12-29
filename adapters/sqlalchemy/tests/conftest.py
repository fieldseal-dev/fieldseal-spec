"""Shared fixtures. `FIELDSEAL_TEST_DB=sqlite|postgres` picks the database
(`docs/31` §8); Postgres reads the libpq `PG*` variables, as the Django
adapter's suite does."""

from __future__ import annotations

import gc
import itertools
import os
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from fieldseal.keyprovider import StaticKeyProvider
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from fieldseal_sqlalchemy import (
    BlindIndex,
    Encrypted,
    IndexColumn,
    fieldseal_table,
    lock,
)
from fieldseal_sqlalchemy import install as real_install
from fieldseal_sqlalchemy.install import _Findings, check_declarations

DB = os.environ.get("FIELDSEAL_TEST_DB", "sqlite")

DEK = bytes(range(32))
INDEX_KEY = bytes(range(32, 64))
KEY_ID = bytes(range(16))

T_PATIENT = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a50"
C_EMAIL = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a51"
C_NOTE = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a52"
C_SSN = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a53"


def client_kwargs() -> dict[str, Any]:
    return dict(
        key_provider=StaticKeyProvider(
            key_id=KEY_ID, tenant_dek=DEK, tenant_index_key=INDEX_KEY),
        allowed_suites={0xFF01},
        write_suite=0xFF01,
        read_mode="strict",
        arm_provisional_suites=True,
    )


_locks = tempfile.TemporaryDirectory(prefix="fieldseal-locks-")
_serial = itertools.count()


def lock_of(md: sa.MetaData, name: str = "app:md") -> lock.Lock:
    """The lock `md`'s declarations imply, the refused ones left out."""
    orm, plan = check_declarations(md, _Findings(), bound=True)
    return lock.Lock(name, lock.declared(md, plan, orm).tables)


def write_lock(md: sa.MetaData, path: Path | None = None) -> Path:
    path = path or Path(_locks.name) / f"{next(_serial)}.lock.json"
    path.write_text(lock.render(lock_of(md)), encoding="utf-8")
    return path


def install(engine: Any, *, metadata: Any, client: Any,
            lockfile: Any = None) -> Fieldseal:
    """`install()` against a lockfile that holds what `metadata` declares, for
    the tests that are not about the lockfile (`test_lock.py` is)."""
    if lockfile is None:
        lockfile = write_lock(metadata) if isinstance(metadata, sa.MetaData) \
            else Path(_locks.name) / "none"
    return real_install(engine, metadata=metadata, lockfile=lockfile,
                        client=client)


def email_index(**kw: Any) -> BlindIndex:
    args: dict[str, Any] = dict(
        source="email", suite_id=0xFF01, idf="hmac-sha512",
        truncate_bits=15, projected_population=100_000)
    args.update(kw)
    return BlindIndex(**args)


def patient_table(md: sa.MetaData, *, extra: tuple[Any, ...] = (),
                  **info: Any) -> sa.Table:
    """`docs/31` §2's worked example, as a Core table."""
    return sa.Table(
        "fs_patient", md,
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("email", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_bidx", IndexColumn(email_index())),
        sa.Column("note", Encrypted(str, column=C_NOTE, tenant_bound=True)),
        sa.Column("plain", sa.String(50)),
        *extra,
        info=info or fieldseal_table(T_PATIENT),
    )


def url() -> str:
    if DB == "postgres":
        user = os.environ.get("PGUSER", "postgres")
        pw = os.environ.get("PGPASSWORD", "postgres")
        host = os.environ.get("PGHOST", "localhost")
        port = os.environ.get("PGPORT", "5432")
        db = os.environ.get("PGDATABASE", "fieldseal_test")
        return f"postgresql+psycopg://{user}:{pw}@{host}:{port}/{db}"
    return "sqlite://"


@pytest.fixture
def make_engine(tmp_path: Path) -> Iterator[Callable[..., Engine]]:
    made: list[Engine] = []

    def make(**kw: Any) -> Engine:
        kw.setdefault("hide_parameters", True)
        u = url()
        if u == "sqlite://":
            u = f"sqlite:///{tmp_path / f'db{len(made)}.sqlite'}"
        e = sa.create_engine(u, **kw)
        made.append(e)
        return e

    yield make
    for e in made:
        e.dispose()


@pytest.fixture
def md() -> Iterator[sa.MetaData]:
    yield sa.MetaData()
    gc.collect()


@pytest.fixture
def patients(md: sa.MetaData, make_engine: Callable[..., Engine]
             ) -> Iterator[tuple[Engine, sa.Table, Fieldseal]]:
    """An installed engine over a fresh `fs_patient` table."""
    t = patient_table(md)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    yield engine, t, client
    md.drop_all(engine)


class Clinic(NamedTuple):
    """The mapped twin of `patient_table`, with a plain child table."""

    engine: Engine
    Patient: Any
    Visit: Any
    client: Fieldseal
    metadata: sa.MetaData


def clinic_classes(**index: Any) -> tuple[Any, Any, Any]:
    class Base(DeclarativeBase):
        pass

    class Patient(Base):
        __tablename__ = "fs_patient"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        email: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_EMAIL))
        email_bidx: Mapped[bytes | None] = mapped_column(
            IndexColumn(email_index(**index)))
        plain: Mapped[str | None] = mapped_column(sa.String(50))
        visits: Mapped[list["Visit"]] = relationship(
            back_populates="patient", order_by="Visit.id")

    class Visit(Base):
        __tablename__ = "fs_visit"
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        patient_id: Mapped[int] = mapped_column(sa.ForeignKey("fs_patient.id"))
        room: Mapped[str | None] = mapped_column(sa.String(50))
        patient: Mapped[Patient] = relationship(back_populates="visits")

    return Base, Patient, Visit


@pytest.fixture
def clinic(make_engine: Callable[..., Engine]) -> Iterator[Clinic]:
    """Three patients, two of them holding one email, and three visits."""
    Base, Patient, Visit = clinic_classes()
    engine = make_engine()
    md = Base.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    with engine.begin() as c:
        c.execute(sa.insert(Patient.__table__), [
            {"id": 1, "email": "bob@x.com", "plain": "bob@x.com"},
            {"id": 2, "email": "ann@x.com", "plain": "x"},
            {"id": 3, "email": "ann@x.com", "plain": None},
            {"id": 4, "email": None, "plain": "none"}])
        c.execute(sa.insert(Visit.__table__), [
            {"id": 1, "patient_id": 2, "room": "ann@x.com"},
            {"id": 2, "patient_id": 2, "room": "b"},
            {"id": 3, "patient_id": 1, "room": "c"}])
    yield Clinic(engine, Patient, Visit, client, md)
    md.drop_all(engine)
    Base.registry.dispose()
    gc.collect()


@pytest.fixture
def open_app(tmp_path: Path) -> Iterator[Callable[..., Any]]:
    """`open_app(**declarations)`: an application over the backfill tests' one
    database (`backfill_harness.App`)."""
    from . import backfill_harness as h
    engines: list[sa.Engine] = []

    def make(*, engine: dict[str, Any] | None = None, **kw: Any) -> Any:
        e = sa.create_engine(h.database_url(tmp_path), hide_parameters=True,
                             **(engine or {}))
        if not engines:
            h.reset(e)
        engines.append(e)
        return h.App(e, **kw)

    yield make
    if engines:
        with engines[0].begin() as c:
            c.exec_driver_sql("DROP TABLE bf_person")
        h.state.state_metadata.drop_all(engines[0])
    for e in engines:
        e.dispose()


@pytest.fixture(params=["in_place", "two_columns"])
def shape(request: Any) -> Any:
    from .backfill_harness import Shape
    return Shape(request.param)
