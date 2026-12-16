"""The async leg (`docs/31` §1, §6's `AsyncSession` row): the hook goes on
the `AsyncEngine`'s `sync_engine`, and the tenant context variable crosses
SQLAlchemy's greenlet into the type processors."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import FieldsealNotSupported, install, tenant_scope

from .conftest import DB, client_kwargs, patient_table, url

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
