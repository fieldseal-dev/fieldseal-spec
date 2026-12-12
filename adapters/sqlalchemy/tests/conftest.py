"""Shared fixtures. `FIELDSEAL_TEST_DB=sqlite|postgres` picks the database
(`docs/31` §8); Postgres reads the libpq `PG*` variables, as the Django
adapter's suite does."""

from __future__ import annotations

import gc
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from fieldseal.keyprovider import StaticKeyProvider
from sqlalchemy.engine import Engine

from fieldseal_sqlalchemy import (
    BlindIndex,
    Encrypted,
    IndexColumn,
    fieldseal_table,
    install,
)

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
