"""The async leg (`docs/31` §1, §6's `AsyncSession` row): the hook goes on
the `AsyncEngine`'s `sync_engine`, and the tenant context variable crosses
SQLAlchemy's greenlet into the type processors."""

from __future__ import annotations

import asyncio
import itertools
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    IndexColumn,
    fieldseal_table,
    install,
    tenant_scope,
)

from .conftest import (
    C_NOTE,
    DB,
    T_PATIENT,
    client_kwargs,
    email_index,
    patient_table,
    url,
)

pytest.importorskip("greenlet")


def _async_url(tmp_path: Path) -> str:
    if DB == "postgres":
        pytest.importorskip("asyncpg")
        return url().replace("+psycopg", "+asyncpg")
    pytest.importorskip("aiosqlite")
    return f"sqlite+aiosqlite:///{tmp_path}/async.sqlite"


def test_async_session_round_trip(tmp_path: Path) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    md = sa.MetaData()
    t = patient_table(md)

    async def run() -> None:
        engine = create_async_engine(_async_url(tmp_path), hide_parameters=True)
        try:
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
                await c.run_sync(md.create_all)
            install(engine, metadata=md, client=client_kwargs())
            with tenant_scope("acme"):
                async with AsyncSession(engine) as s:
                    await s.execute(t.insert(), [
                        {"id": 1, "email": "a@x.com", "note": "hi"}])
                    await s.commit()
                async with engine.connect() as c:
                    row = (await c.execute(sa.select(t.c.email, t.c.note))).one()
                    assert tuple(row) == ("a@x.com", "hi")
            with tenant_scope(None):
                with pytest.raises(FieldsealNotSupported):
                    async with engine.begin() as c:
                        await c.execute(t.insert(), {"id": 2, "note": "x"})
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_async_lookups(tmp_path: Path) -> None:
    """`docs/31` §8's async leg for §3: a lookup is verified through an
    `AsyncSession`, refused on an `AsyncConnection`, and refused when the
    rows would be streamed. Two tenants share one cached statement."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    md = sa.MetaData()
    t = sa.Table(
        "fs_async", md, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("note", Encrypted(str, column=C_NOTE, tenant_bound=True)),
        sa.Column("note_bidx", IndexColumn(email_index(source="note"))),
        info=fieldseal_table(T_PATIENT))

    async def run() -> None:
        engine = create_async_engine(_async_url(tmp_path), hide_parameters=True)
        try:
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
                await c.run_sync(md.create_all)
            client = install(engine, metadata=md, client=client_kwargs())
            seen: dict[bytes, str] = {}
            for n in itertools.count():  # two values with one index value
                a = f"SECRET-{n}"
                index = client.blind_index(a, FieldContext(
                    table_uuid=uuid.UUID(T_PATIENT).bytes,
                    column_uuid=uuid.UUID(C_NOTE).bytes, purpose="encrypt",
                    tenant_id=b"acme", row_id=None).for_index("exact"))
                if index in seen:
                    break
                seen[index] = a
            b = seen[index]
            async with AsyncSession(engine) as s:
                with tenant_scope("acme"):
                    await s.execute(t.insert(), [
                        {"id": 1, "note": a}, {"id": 2, "note": b}])
                with tenant_scope("globex"):
                    await s.execute(t.insert(), [{"id": 3, "note": a}])
                await s.commit()
                q = sa.select(t.c.id, t.c.note).where(
                    t.c.note == a).order_by(t.c.id)
                bucket = {"fieldseal_candidates": True}
                with tenant_scope("acme"):
                    assert (await s.execute(q)).all() == [(1, a)]
                    assert len((await s.execute(
                        q, execution_options=bucket)).all()) == 2
                    with pytest.raises(FieldsealNotSupported, match="stream"):
                        await s.stream(q)
                    async with engine.connect() as c:
                        with pytest.raises(FieldsealNotSupported,
                                           match="Core connection"):
                            await c.execute(q)
                        assert len((await c.execute(
                            q, execution_options=bucket)).all()) == 2
                    with pytest.raises(FieldsealNotSupported,
                                       match="negation"):
                        await s.execute(sa.select(t.c.id).where(
                            ~(t.c.note == a)), execution_options=bucket)
                with tenant_scope("globex"):
                    assert (await s.execute(q)).all() == [(3, a)]
                with pytest.raises(FieldsealNotSupported, match="no tenant"):
                    await s.execute(q)
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
        finally:
            await engine.dispose()

    asyncio.run(run())
