"""Warm-up (`docs/31` §7, #559, spec §11.2).

`contexts()` lists what the value path will ask a key provider for. The first
half checks the list; the second runs a write, a read and a lookup under a
provider that unwraps keys only in `warm()`, cold and warmed.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext
from fieldseal.cache import CachePolicy
from fieldseal.errors import KeyUnavailable
from fieldseal.keyprovider import (
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    StaticKeyProvider,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealConfigurationError,
    IndexColumn,
    contexts,
    fieldseal_table,
    tenant_scope,
)

from .conftest import (
    C_EMAIL,
    C_NOTE,
    C_SSN,
    DEK,
    INDEX_KEY,
    KEY_ID,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
)
from .test_async import _async_url

MakeEngine = Callable[..., Engine]
TABLE = uuid.UUID(T_PATIENT).bytes
EMAIL, NOTE, SSN = (uuid.UUID(c).bytes for c in (C_EMAIL, C_NOTE, C_SSN))


@pytest.fixture
def Doc() -> Iterator[Any]:
    """An unbound column with a serving and a building index, a tenant-bound
    one with an index, and a tenant-bound one without."""

    class Base(DeclarativeBase):
        pass

    class Doc(Base):
        __tablename__ = "fs_warm"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        tenant: Mapped[str | None] = mapped_column(sa.String(20))
        email: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_EMAIL))
        email_bidx: Mapped[bytes | None] = mapped_column(
            IndexColumn(email_index()))
        email_new: Mapped[bytes | None] = mapped_column(
            IndexColumn(email_index(index_id="next", building=True)))
        ssn: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_SSN, tenant_bound=True))
        ssn_bidx: Mapped[bytes | None] = mapped_column(
            IndexColumn(email_index(source="ssn")))
        note: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_NOTE, tenant_bound=True))

    yield Doc
    Base.registry.dispose()


def shape(found: list[FieldContext]) -> list[tuple[bytes, str, bytes | None]]:
    assert {c.table_uuid for c in found} <= {TABLE}
    assert all(c.row_id is None for c in found)
    return sorted(((c.column_uuid, c.purpose, c.tenant_id) for c in found),
                  key=lambda c: (c[2] or b"", c[0], c[1]))


UNBOUND = [(EMAIL, "encrypt", None), (EMAIL, "index:exact", None),
           (EMAIL, "index:next", None)]


def bound(tenant: bytes) -> list[tuple[bytes, str, bytes | None]]:
    return [(NOTE, "encrypt", tenant), (SSN, "encrypt", tenant),
            (SSN, "index:exact", tenant)]


# -- the list -------------------------------------------------------------


@pytest.fixture
def installed(Doc: Any, make_engine: MakeEngine) -> sa.MetaData:
    md: sa.MetaData = Doc.metadata
    install(make_engine(), metadata=md, client=client_kwargs())
    return md


def test_every_column_and_index_is_listed_a_building_one_included(
        installed: sa.MetaData) -> None:
    found, skipped = contexts(installed, tenants=["acme"])
    assert shape(found) == UNBOUND + bound(b"acme")
    assert skipped == []


def test_tenant_bound_columns_are_skipped_and_named(
        installed: sa.MetaData) -> None:
    for found, skipped in (contexts(installed),
                           contexts(installed, tenants=[]),
                           contexts(installed, tenants=iter(()))):
        assert shape(found) == UNBOUND
        assert skipped == ["Doc.ssn", "Doc.note"]


def test_the_tenant_in_scope_is_not_taken_for_a_named_one(
        installed: sa.MetaData) -> None:
    with tenant_scope("acme"):
        found, skipped = contexts(installed)
        assert shape(found) == UNBOUND
        assert skipped == ["Doc.ssn", "Doc.note"]
        found, _ = contexts(installed, tenants=["globex"])
        assert shape(found) == UNBOUND + bound(b"globex")


def test_each_named_tenant_gets_its_own_contexts(
        installed: sa.MetaData) -> None:
    for tenants in (["acme", b"globex"], iter(["acme", "globex"])):
        found, skipped = contexts(installed, tenants=tenants)
        assert shape(found) == UNBOUND + bound(b"acme") + bound(b"globex")
        assert skipped == []


@pytest.mark.parametrize("tenants", ["acme", b"acme", "", None, 7])
def test_tenants_that_are_not_a_list_are_refused(
        installed: sa.MetaData, tenants: Any) -> None:
    """A str is an iterable of its characters: "acme" would warm four tenants
    nobody has and report nothing skipped."""
    with pytest.raises(FieldsealConfigurationError, match=r"tenants=\[tenant"):
        contexts(installed, tenants=tenants)


REFUSED_TENANTS = [("", "empty"), (b"", "empty"), (None, "None"), (7, "int")]


@pytest.mark.parametrize("tenant, says", REFUSED_TENANTS)
def test_an_empty_tenant_is_refused(
        installed: sa.MetaData, tenant: Any, says: str) -> None:
    """#484: `"".split(",")` over an unset variable gives `[""]`."""
    with pytest.raises(FieldsealConfigurationError, match=says):
        contexts(installed, tenants=["acme", tenant])


@pytest.mark.parametrize("tenant, says", REFUSED_TENANTS)
def test_an_empty_tenant_is_refused_with_no_tenant_bound_column(
        md: sa.MetaData, make_engine: MakeEngine, tenant: Any,
        says: str) -> None:
    sa.Table("fs_warm", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", Encrypted(str, column=C_EMAIL)),
             info=fieldseal_table(T_PATIENT))
    install(make_engine(), metadata=md, client=client_kwargs())
    with pytest.raises(FieldsealConfigurationError, match=says):
        contexts(md, tenants=[tenant])
    found, skipped = contexts(md)
    assert (shape(found), skipped) == ([(EMAIL, "encrypt", None)], [])


def test_a_metadata_never_installed_is_refused(Doc: Any) -> None:
    """An empty list would warm nothing and raise nothing."""
    with pytest.raises(FieldsealConfigurationError, match="has not bound"):
        contexts(Doc.metadata)
    with pytest.raises(FieldsealConfigurationError, match="has not bound"):
        contexts(sa.MetaData())
    with pytest.raises(FieldsealConfigurationError,
                       match="takes the MetaData given to install"):
        contexts(Doc)


# -- the list against what the value path asks for ------------------------


class ExactProvider(StaticKeyProvider):
    """Serves a key only for a context it was warmed with. The core's
    `EnvelopeKeyProvider` loads a whole tenant for any one context, so it
    cannot show a context missing from the list; this can."""

    def __init__(self) -> None:
        super().__init__(key_id=KEY_ID, tenant_dek=DEK,
                         tenant_index_key=INDEX_KEY)
        self.warmed: set[FieldContext] = set()
        self.asked: set[FieldContext] = set()

    async def warm(self, contexts: Any) -> None:
        self.warmed.update(contexts)

    def _check(self, ctx: FieldContext) -> None:
        # the core fills in the suite before it asks; no caller sets it
        ctx = replace(ctx, suite_id=None)
        self.asked.add(ctx)
        if ctx not in self.warmed:
            raise KeyUnavailable(f"not warmed: {ctx.purpose}")

    def encryption_key(self, ctx: FieldContext) -> tuple[bytes, bytes]:
        self._check(ctx)
        return super().encryption_key(ctx)

    def index_key(self, ctx: FieldContext, version: int) -> bytes:
        self._check(ctx)
        return super().index_key(ctx, version)


def test_the_list_is_exactly_what_a_write_asks_for(
        Doc: Any, make_engine: MakeEngine) -> None:
    provider = ExactProvider()
    engine = make_engine()
    Doc.metadata.drop_all(engine)
    Doc.metadata.create_all(engine)
    client = install(engine, metadata=Doc.metadata,
                     client={**client_kwargs(), "key_provider": provider})
    try:
        found, _ = contexts(Doc.metadata, tenants=["acme"])
        client.warm_blocking(found)
        with tenant_scope("acme"), Session(engine) as s:
            s.add(Doc(id=1, email="a@x.com", ssn="123", note="n"))
            s.commit()
        assert provider.asked == set(found)
    finally:
        Doc.metadata.drop_all(engine)


# -- cold and warmed, under a provider that unwraps only in warm() ---------


class Wrapper:
    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        return bytes(b ^ 0x55 for b in wrapped)


def keys(scope: bytes, n: int) -> WrappedKeySet:
    return WrappedKeySet(
        scope=scope,
        versions=(WrappedKeyVersion(1, bytes([n]) * 16, bytes([n + 1]) * 32),),
        active_version=1,
        index_keys=(WrappedIndexKey(1, bytes([n + 2]) * 32),))


@pytest.fixture
def envelope() -> EnvelopeKeyProvider:
    return EnvelopeKeyProvider(
        wrapper=Wrapper(),
        directory=InMemoryKeyDirectory(
            [keys(b"", 1), keys(b"acme", 11), keys(b"globex", 21)]),
        cache=CachePolicy(max_age=timedelta(minutes=5), max_uses=1_000_000,
                          capacity=16))


def queries(Doc: Any) -> Sequence[Any]:
    """A read and a lookup, on the unbound column and on the bound one."""
    return (sa.select(Doc.email).where(Doc.id == 1),
            sa.select(Doc.email).where(Doc.email == "a@x.com"),
            sa.select(Doc.ssn).where(Doc.id == 1),
            sa.select(Doc.ssn).where(Doc.ssn == "123", Doc.tenant == "acme"))


VALUES = ["a@x.com", "a@x.com", "123", "123"]


def cold() -> Any:
    return pytest.raises(KeyUnavailable, check=lambda e: (
        e.code == "KEY_UNAVAILABLE"))


def test_a_session_works_once_warmed_and_not_before(
        Doc: Any, make_engine: MakeEngine,
        envelope: EnvelopeKeyProvider) -> None:
    engine = make_engine()
    md = Doc.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client={
        **client_kwargs(), "key_provider": envelope})
    try:
        with tenant_scope("acme"):
            for values in ({"email": "a@x.com"}, {"ssn": "123"}):
                with Session(engine) as s, cold():
                    s.add(Doc(id=1, tenant="acme", **values))
                    s.commit()

            found, skipped = contexts(md, tenants=["acme"])
            assert skipped == []
            client.warm_blocking(found)
            with Session(engine) as s:
                s.add(Doc(id=1, tenant="acme", email="a@x.com", ssn="123"))
                s.commit()
                assert [s.scalars(q).one() for q in queries(Doc)] == VALUES

            envelope.cache.clear()  # what a new process starts with
            for q in queries(Doc):
                with Session(engine) as s, cold():
                    s.scalars(q).all()
            client.warm_blocking(found)
            with Session(engine) as s:
                assert [s.scalars(q).one() for q in queries(Doc)] == VALUES

        # the other tenant was not named, so it is still cold
        with tenant_scope("globex"):
            with Session(engine) as s, cold():
                s.add(Doc(id=2, tenant="globex", ssn="456"))
                s.commit()
            client.warm_blocking(contexts(md, tenants=["acme", "globex"])[0])
            other = Doc(id=2, tenant="globex", ssn="456")
            with Session(engine) as s:
                s.add(other)
                s.commit()
                assert s.scalars(sa.select(Doc.ssn).where(
                    Doc.ssn == "456", Doc.tenant == "globex")).one() == "456"
        with tenant_scope("acme"), Session(engine) as s:
            assert [s.scalars(q).one() for q in queries(Doc)] == VALUES
    finally:
        md.drop_all(engine)


def test_skipped_columns_stay_cold_and_the_others_work(
        Doc: Any, make_engine: MakeEngine,
        envelope: EnvelopeKeyProvider) -> None:
    engine = make_engine()
    md = Doc.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client={
        **client_kwargs(), "key_provider": envelope})
    try:
        found, skipped = contexts(md)
        assert skipped == ["Doc.ssn", "Doc.note"]
        client.warm_blocking(found)
        with Session(engine) as s:
            s.add(Doc(id=1, email="a@x.com"))
            s.commit()
            assert s.scalars(queries(Doc)[1]).one() == "a@x.com"
        with tenant_scope("acme"), Session(engine) as s, cold():
            s.add(Doc(id=2, ssn="123"))
            s.commit()
    finally:
        md.drop_all(engine)


def test_an_async_session_works_once_warmed_and_not_before(
        Doc: Any, tmp_path: Path, envelope: EnvelopeKeyProvider) -> None:
    pytest.importorskip("greenlet")
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    md = Doc.metadata

    async def run() -> None:
        engine = create_async_engine(_async_url(tmp_path),
                                     hide_parameters=True)
        try:
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
                await c.run_sync(md.create_all)
            client = install(engine, metadata=md, client={
                **client_kwargs(), "key_provider": envelope})
            with tenant_scope("acme"):
                for values in ({"email": "a@x.com"}, {"ssn": "123"}):
                    async with AsyncSession(engine) as s:
                        with cold():
                            s.add(Doc(id=1, tenant="acme", **values))
                            await s.commit()

                found, _ = contexts(md, tenants=["acme"])
                await client.warm(found)
                async with AsyncSession(engine) as s:
                    s.add(Doc(id=1, tenant="acme", email="a@x.com",
                              ssn="123"))
                    await s.commit()
                    assert [(await s.scalars(q)).one()
                            for q in queries(Doc)] == VALUES

                envelope.cache.clear()
                for q in queries(Doc):
                    async with AsyncSession(engine) as s:
                        with cold():
                            (await s.scalars(q)).all()
                await client.warm(found)
                async with AsyncSession(engine) as s:
                    assert [(await s.scalars(q)).one()
                            for q in queries(Doc)] == VALUES
        finally:
            async with engine.begin() as c:
                await c.run_sync(md.drop_all)
            await engine.dispose()

    asyncio.run(run())
