"""The tenant across a `Session`'s unit of work (`docs/31` §4,
`unitofwork.py`): a value assigned under one tenant and flushed under another
is refused, not sealed under the flush's tenant. From the review of #448."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    column_property,
    configure_mappers,
    mapped_column,
    registry,
)

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealConfigurationError,
    FieldsealNotSupported,
    fieldseal_table,
    install,
    tenant_scope,
)

from .conftest import C_NOTE, T_PATIENT, client_kwargs


@pytest.fixture
def notes(make_engine: Callable[..., Engine]) -> Iterator[tuple[Engine, Any]]:
    class Base(DeclarativeBase):
        pass

    class Note(Base):
        __tablename__ = "fs_note"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        note: Mapped[str | None] = mapped_column(
            Encrypted(str, column=C_NOTE, tenant_bound=True))
        plain: Mapped[str | None] = mapped_column(sa.String(20))

    engine = make_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    install(engine, metadata=Base.metadata, client=client_kwargs())
    yield engine, Note
    Base.metadata.drop_all(engine)
    Base.registry.dispose()


def _count(engine: Engine) -> int:
    with engine.connect() as c:
        return int(c.execute(sa.text("SELECT count(*) FROM fs_note"))
                   .scalar_one())


def test_an_autoflush_under_another_tenant_is_refused(
        notes: tuple[Engine, Any]) -> None:
    engine, Note = notes
    with Session(engine) as s:
        with tenant_scope("A"):
            s.add(Note(id=1, note="tenant A secret"))
        with tenant_scope("B"), pytest.raises(
                FieldsealNotSupported, match="assigned under one tenant") as e:
            s.scalars(sa.select(Note.id)).all()
        assert "secret" not in str(e.value)
    assert _count(engine) == 0


def test_a_change_flushed_under_another_tenant_is_refused(
        notes: tuple[Engine, Any]) -> None:
    engine, Note = notes
    with Session(engine) as s:
        with tenant_scope("A"):
            s.add(Note(id=1, note="a"))
            s.commit()
            n = s.get(Note, 1)
            assert n is not None
            n.note = "a2"
        with tenant_scope("B"), pytest.raises(FieldsealNotSupported):
            s.commit()
        s.rollback()
        with tenant_scope("A"):
            assert s.get(Note, 1).note == "a"  # type: ignore[union-attr]


def test_an_unchanged_object_from_another_tenant_does_not_block(
        notes: tuple[Engine, Any]) -> None:
    engine, Note = notes
    with Session(engine) as s:
        with tenant_scope("A"):
            s.add(Note(id=1, note="a"))
            s.commit()
            n = s.get(Note, 1)
            assert n is not None
        with tenant_scope("B"):
            n.plain = "x"  # another column: the note is not re-sealed
            s.add(Note(id=2, note="b"))
            s.commit()
        with tenant_scope("A"):
            assert s.get(Note, 1).note == "a"  # type: ignore[union-attr]


def test_a_value_assigned_with_no_tenant_is_sealed_under_the_flush_tenant(
        notes: tuple[Engine, Any]) -> None:
    engine, Note = notes
    with Session(engine) as s:
        n = Note(id=1, note="c")
        with tenant_scope("C"):
            s.add(n)
            s.commit()
    with Session(engine) as s, tenant_scope("C"):
        assert s.get(Note, 1).note == "c"  # type: ignore[union-attr]


def test_one_session_per_tenant_loop_is_served(
        notes: tuple[Engine, Any]) -> None:
    engine, Note = notes
    with Session(engine) as s:
        for i, tenant in enumerate(("A", "B", "C")):
            with tenant_scope(tenant):
                s.add(Note(id=i, note=f"note {tenant}"))
                s.flush()
        s.commit()
    with Session(engine) as s:
        for i, tenant in enumerate(("A", "B", "C")):
            with tenant_scope(tenant):
                assert s.get(Note, i).note == f"note {tenant}"  # type: ignore[union-attr]


def test_a_class_mapped_after_install_is_watched(
        make_engine: Callable[..., Engine]) -> None:
    """From the re-review of #448: a class mapped to an installed table
    after `install()` ran was never watched."""
    md = sa.MetaData()
    t = sa.Table("fs_note", md,
                 sa.Column("id", sa.Integer, primary_key=True,
                           autoincrement=False),
                 sa.Column("note", Encrypted(str, column=C_NOTE,
                                             tenant_bound=True)),
                 sa.Column("plain", sa.String(20)),
                 info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md, client=client_kwargs())
    reg = registry()

    class Late:
        id: int
        note: str | None

    reg.map_imperatively(Late, t)
    try:
        with Session(engine) as s:
            with tenant_scope("A"):
                late = Late()
                late.id, late.note = 1, "tenant A secret"
                s.add(late)
            with tenant_scope("B"), pytest.raises(
                    FieldsealNotSupported, match="assigned under one tenant"):
                s.commit()
        assert _count(engine) == 0
    finally:
        reg.dispose()
        md.drop_all(engine)


def test_a_class_mapped_after_install_is_checked(
        make_engine: Callable[..., Engine]) -> None:
    """From the third review of #448: FS-S009 did not run on a class mapped
    after `install()`, so a `column_property()` over an encrypted column
    raised nothing."""
    md = sa.MetaData()
    t = sa.Table("fs_note", md,
                 sa.Column("id", sa.Integer, primary_key=True,
                           autoincrement=False),
                 sa.Column("note", Encrypted(str, column=C_NOTE)),
                 info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    install(engine, metadata=md, client=client_kwargs())
    reg = registry()

    class Late:
        pass

    reg.map_imperatively(Late, t, properties={
        "note_lower": column_property(sa.func.lower(t.c.note))})
    try:
        with pytest.raises(FieldsealConfigurationError,
                           match="FS-S009") as e:
            configure_mappers()
        assert "Late.note_lower" in str(e.value)
        # SQLAlchemy marks the mapper configured before the event fires, so
        # without the adapter unmarking it every later configure succeeded
        # (fourth review of #448)
        for _ in range(2):
            with pytest.raises(sa.exc.InvalidRequestError):
                configure_mappers()
    finally:
        reg.dispose()
