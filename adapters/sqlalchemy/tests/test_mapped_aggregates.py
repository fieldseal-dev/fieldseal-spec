"""An aggregate or a window that the ORM brings to a lookup (#613, `docs/31`
§3.2): from a `column_property()`, a `query_expression()`, an option or a
relationship, so that it stands nowhere in the statement the caller built.

`email` and `plain` hold the same values, and two of them really share an index
value. Each served statement is compared with itself on the plain column.
"""

from __future__ import annotations

import asyncio
import gc
from collections.abc import Callable, Iterator
from itertools import count
from typing import Any, NamedTuple

import pytest
import sqlalchemy as sa
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    aliased,
    column_property,
    contains_eager,
    defer,
    immediateload,
    joinedload,
    mapped_column,
    query_expression,
    relationship,
    selectinload,
    undefer,
    undefer_group,
    with_expression,
    with_loader_criteria,
)
from sqlalchemy.orm.util import LoaderCriteriaOption

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    IndexColumn,
    fieldseal_table,
)

from .conftest import (
    C_EMAIL,
    DB,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
)
from .test_reads import refused
from .test_value_path import _expected_index

ADDED = "a mapped attribute or a loader option adds"


class World(NamedTuple):
    engine: Engine
    P: Any
    V: Any
    #: two values with one index value, held by patients 1 and 2
    one: str
    two: str
    client: Any


def _models() -> tuple[Any, Any, Any]:
    class Base(DeclarativeBase):
        pass

    class P(Base):
        __tablename__ = "fs_patient"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        email: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))
        email_bidx: Mapped[bytes] = mapped_column(IndexColumn(email_index()))
        plain: Mapped[str] = mapped_column(sa.String(50))
        x: Mapped[Any] = query_expression()
        visits: Mapped[list[V]] = relationship(
            back_populates="patient", order_by="V.id")
        counted: Mapped[list[V]] = relationship(
            viewonly=True, order_by=lambda: sa.func.count(V.id).over())

    class V(Base):
        __tablename__ = "fs_visit"
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        patient_id: Mapped[int] = mapped_column(sa.ForeignKey("fs_patient.id"))
        kind: Mapped[str] = mapped_column(sa.String(5))
        x: Mapped[Any] = query_expression()
        patient: Mapped[P] = relationship(back_populates="visits")
        __mapper_args__ = {"polymorphic_on": "kind",
                           "polymorphic_identity": "v"}

    class Ward(V):
        __tablename__ = "fs_ward"
        id: Mapped[int] = mapped_column(
            sa.ForeignKey("fs_visit.id"), primary_key=True)
        beds: Mapped[Any] = column_property(
            sa.func.count().over(), deferred=True)
        __mapper_args__ = {"polymorphic_identity": "w",
                           "polymorphic_load": "selectin"}

    # deferred, so that each test says which one it loads
    P.window = column_property(
        sa.func.count().over(), deferred=True, group="counts")
    P.raw = column_property(
        sa.literal_column("count(*) over ()"), deferred=True)
    P.next_id = column_property(P.id + 1, deferred=True)
    P.visit_count = column_property(
        sa.select(sa.func.count(V.id)).where(V.patient_id == P.id)
        .correlate_except(V).scalar_subquery(), deferred=True)
    V.window = column_property(sa.func.count().over(), deferred=True)
    V.next_id = column_property(V.__table__.c.id + 1, deferred=True)
    return Base, P, V


@pytest.fixture
def world(make_engine: Callable[..., Engine]) -> Iterator[World]:
    Base, P, V = _models()
    engine = make_engine()
    md = Base.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    seen: dict[bytes, str] = {}
    for n in count():
        two = f"v{n}@x.com"
        one = seen.setdefault(_expected_index(client, two), two)
        if one != two:
            break
    with Session(engine) as s:
        s.add_all([P(id=1, email=one, plain=one), P(id=2, email=two, plain=two)])
        s.flush()
        s.add_all([V(id=1, patient_id=1), V(id=2, patient_id=1),
                   V(id=3, patient_id=2)])
        s.commit()
    yield World(engine, P, V, one, two, client)
    md.drop_all(engine)
    Base.registry.dispose()
    gc.collect()


#: What the ORM adds, by option: each counts the bucket.
ON_ENTITY: dict[str, Callable[[Any, Any], Any]] = {
    "column_property": lambda P, V: undefer(P.window),
    "column_property, by its group": lambda P, V: undefer_group("counts"),
    "column_property, all undeferred": lambda P, V: undefer("*"),
    "column_property, raw SQL": lambda P, V: undefer(P.raw),
    "with_expression, a window": lambda P, V: with_expression(
        P.x, sa.func.count().over()),
    "with_expression, an aggregate": lambda P, V: with_expression(
        P.x, sa.func.count(P.id)),
    "with_expression, an outer aggregate": lambda P, V: with_expression(
        P.x, sa.select(sa.func.count(P.id)).select_from(V).where(V.id == 1)
        .correlate(P).scalar_subquery()),
}
ON_RELATED: dict[str, Callable[[Any, Any], Any]] = {
    "joinedload, column_property": lambda P, V: joinedload(
        P.visits).undefer(V.window),
    "joinedload, with_expression": lambda P, V: joinedload(P.visits).options(
        with_expression(V.x, sa.func.count(V.id))),
    # `P` is a table of the statement, or an alias the loader has copied
    "joinedload, an outer aggregate": lambda P, V: joinedload(
        P.visits).options(with_expression(V.x, sa.select(sa.func.count(
            P.id)).select_from(aliased(V)).correlate(P).scalar_subquery())),
    "joinedload, order_by": lambda P, V: joinedload(P.counted),
}
#: Read in a statement of its own, for every row of the bucket at once.
IN_BATCHES: dict[str, Callable[[Any, Any], Any]] = {
    "selectinload, column_property": lambda P, V: selectinload(
        P.visits).undefer(V.window),
    "selectinload, with_expression": lambda P, V: selectinload(
        P.visits).options(with_expression(V.x, sa.func.count().over())),
    "selectinload, order_by": lambda P, V: selectinload(P.counted),
    "selectinload, then joinedload": lambda P, V: selectinload(
        P.visits).joinedload(V.patient).undefer(P.window),
}
ALL = {**ON_ENTITY, **ON_RELATED, **IN_BATCHES}


#: What has no aliased spelling: `V.patient` leads to the class and not to the
#: alias, and SQLAlchemy leaves a mapped `literal_column()` out of an alias.
CLASS_ONLY = ("selectinload, then joinedload", "column_property, raw SQL")


@pytest.mark.parametrize("shape, alias", [
    (shape, alias) for shape in ALL for alias in (False, True)
    if not (alias and shape in CLASS_ONLY)])
def test_what_the_orm_adds_over_the_bucket_is_refused(
        world: World, shape: str, alias: bool) -> None:
    P = aliased(world.P) if alias else world.P
    V = world.V
    stmt = sa.select(P).where(P.email == world.two).options(ALL[shape](P, V))
    with Session(world.engine) as s:
        refused(lambda: s.scalars(stmt).unique().all(), match=ADDED)
    # it cannot tell whether the bucket holds another value, so it never
    # depends on that
    nobody = sa.select(P).where(P.email == "nobody@x.com").options(
        ALL[shape](P, V))
    with Session(world.engine) as s:
        if shape in IN_BATCHES:  # no row, so no second statement
            assert s.scalars(nobody).unique().all() == []
        else:
            refused(lambda: s.scalars(nobody).unique().all(), match=ADDED)


@pytest.mark.parametrize("shape", ALL)
def test_the_bucket_is_what_they_would_have_counted(
        world: World, shape: str) -> None:
    """The same statements with the unverified bucket asked for: served, and
    the reason for the refusal, since two rows match where one was meant."""
    if DB == "postgres" and "aggregate" in shape or (
            DB == "postgres" and shape == "joinedload, with_expression"):
        pytest.skip("Postgres refuses an aggregate beside plain columns")
    P, V = world.P, world.V
    with Session(world.engine) as s:
        found = s.scalars(
            sa.select(P).where(P.email == world.two)
            .options(ALL[shape](P, V)),
            execution_options={"fieldseal_candidates": True}).unique().all()
    assert len(found) == (1 if "aggregate" in shape
                          or shape == "joinedload, with_expression" else 2)


def _shown(world: World, options: Callable[[Any, Any], Any], by: str,
           value: str, join: bool = False) -> list[Any]:
    P, V = world.P, world.V
    stmt = sa.select(P).where(getattr(P, by) == value).options(options(P, V))
    if join:
        stmt = stmt.join(P.visits)
    with Session(world.engine) as s:
        return [(p.id, p.x, p.__dict__.get("next_id"),
                 p.__dict__.get("visit_count"),
                 [(v.id, v.x, v.__dict__.get("window"),
                   v.__dict__.get("next_id")) for v in p.visits])
                for p in s.scalars(stmt).unique()]


SERVED: dict[str, Callable[[Any, Any], Any]] = {
    "nothing loaded": lambda P, V: defer(P.window),
    "a computed column": lambda P, V: undefer(P.next_id),
    "a count of its own rows": lambda P, V: undefer(P.visit_count),
    "with_expression": lambda P, V: with_expression(P.x, P.id + 1),
    "with_expression, a scalar function": lambda P, V: with_expression(
        P.x, sa.func.upper(P.plain)),
    "joinedload": lambda P, V: joinedload(P.visits).undefer(V.next_id),
    "joinedload, a count of its own rows": lambda P, V: joinedload(
        P.visits).joinedload(V.patient).undefer(P.visit_count),
    "selectinload": lambda P, V: selectinload(P.visits).undefer(V.next_id),
    # one statement for each parent, over that parent's rows alone
    "immediateload, a window": lambda P, V: immediateload(
        P.visits).undefer(V.window),
}


@pytest.mark.parametrize("shape", SERVED)
def test_an_attribute_of_one_row_is_served(world: World, shape: str) -> None:
    for value, id_ in ((world.one, 1), (world.two, 2)):
        got = _shown(world, SERVED[shape], "email", value)
        assert got == _shown(world, SERVED[shape], "plain", value)
        assert [row[0] for row in got] == [id_]


def test_contains_eager_is_read_too(world: World) -> None:

    def count_all(P: Any, V: Any) -> Any:
        return contains_eager(P.visits).undefer(V.window)

    refused(lambda: _shown(world, count_all, "email", world.two, join=True),
            match=ADDED)

    def one_row(P: Any, V: Any) -> Any:
        return contains_eager(P.visits).undefer(V.next_id)

    assert _shown(world, one_row, "email", world.two, join=True) == _shown(
        world, one_row, "plain", world.two, join=True)


def test_a_window_read_by_itself_after_the_lookup_is_served(
        world: World) -> None:
    P, V = world.P, world.V
    with Session(world.engine) as s:
        p = s.scalars(sa.select(P).where(P.email == world.one)).one()
        assert p.window == 1  # deferred: a select by its key
        assert [v.window for v in s.scalars(sa.select(V).where(
            V.patient_id == p.id).options(undefer(V.window)))] == [2, 2]
        # and a selectinload() that follows no lookup
        assert [v.window for q in s.scalars(sa.select(P).options(selectinload(
            P.visits).undefer(V.window)).order_by(P.id).execution_options(
                populate_existing=True)) for v in q.visits] == [3, 3, 3]


def test_a_subclass_loaded_in_batches_is_read_too(world: World) -> None:
    """`polymorphic_load="selectin"` reads a subclass's own columns for all
    the rows of a load at once, as `selectinload()` does."""
    P, V = world.P, world.V
    Ward = next(iter(V.__subclasses__()))
    with Session(world.engine) as s:
        s.add_all([Ward(id=4, patient_id=1), Ward(id=5, patient_id=2)])
        s.commit()
    stmt = sa.select(P).where(P.email == world.two)
    with Session(world.engine) as s:
        p = s.scalars(stmt.options(selectinload(P.visits))).one()
        assert [v.id for v in p.visits] == [3, 5]
    with Session(world.engine) as s:
        refused(lambda: s.scalars(stmt.options(selectinload(
            P.visits.of_type(Ward)).undefer(Ward.beds))).all(), match=ADDED)


def test_a_mapping_that_always_loads_one(
        make_engine: Callable[..., Engine]) -> None:
    """Neither deferred nor asked for: by the mapping alone, a default
    expression and a `lazy="joined"` relationship included."""
    class Base(DeclarativeBase):
        pass

    class Child(Base):
        __tablename__ = "fs_child"
        id: Mapped[int] = mapped_column(primary_key=True)
        parent_id: Mapped[int] = mapped_column(sa.ForeignKey("fs_patient.id"))
        total: Mapped[Any] = query_expression(sa.func.count().over())

    def mapped(name: str, **attrs: Any) -> Any:
        return type(name, (Base,), {
            "__table__": table, "__mapper_args__": {
                "exclude_properties": []}, **attrs})

    table = sa.Table(
        "fs_patient", Base.metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("email", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_bidx", IndexColumn(email_index())),
        info=fieldseal_table(T_PATIENT))
    default = mapped("Default", total=query_expression(sa.func.count().over()))
    always = mapped("Always", total=column_property(sa.func.count().over()))
    joined = mapped("Joined", children=relationship(Child, lazy="joined"))
    left_out = {"Default": defer(default.total), "Always": defer(always.total),
                "Joined": joinedload(joined.children).defer(Child.total)}
    engine = make_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    install(engine, metadata=Base.metadata, client=client_kwargs())
    try:
        with Session(engine) as s:
            s.add(always(id=1, email="ann@x.com"))
            s.commit()
            for E in (default, always, joined):
                stmt = sa.select(E).where(E.email == "ann@x.com")
                refused(lambda stmt=stmt: s.scalars(  # type: ignore[misc]
                    stmt).unique().all(), match=ADDED)
                assert [o.id for o in s.scalars(stmt.options(
                    left_out[E.__name__])).unique()] == [1]
    finally:
        Base.metadata.drop_all(engine)
        Base.registry.dispose()


def test_an_option_another_listener_adds_is_read_too(world: World) -> None:
    P = world.P

    def add(state: Any) -> None:
        if state.is_select and not state.is_relationship_load:
            state.statement = state.statement.options(
                with_expression(P.x, sa.func.count().over()))

    with Session(world.engine) as s:
        event.listen(s, "do_orm_execute", add)
        refused(lambda: s.scalars(
            sa.select(P).where(P.email == world.two)).all(), match=ADDED)


def test_no_lookup_leaves_its_criteria_for_the_next(
        world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """SQLAlchemy keeps the `with_loader_criteria()` of a compile on its
    compiler. One compiler for every check kept them all, and each lookup
    resolved every one before it (review of #628)."""
    held: list[int] = []
    given = LoaderCriteriaOption.get_global_criteria

    def note(self: Any, attributes: Any) -> None:
        given(self, attributes)
        held.append(max(len(v) for k, v in attributes.items()
                        if k[0] == "additional_entity_criteria"))

    monkeypatch.setattr(LoaderCriteriaOption, "get_global_criteria", note)
    P = world.P
    with Session(world.engine) as s:
        for n in range(3):
            assert s.scalars(sa.select(P).where(P.email == world.two).options(
                with_loader_criteria(P, P.plain != f"no{n}"))).one().id == 2
    assert set(held) == {1}


def test_the_legacy_query_and_a_projection(world: World) -> None:
    P = world.P
    with Session(world.engine) as s:
        q = s.query(P).filter(P.email == world.two)
        refused(lambda: q.options(undefer(P.window)).all(), match=ADDED)
        assert [p.next_id for p in q.options(undefer(P.next_id)).all()] == [3]
        # an entity beside other columns
        stmt = sa.select(P, P.plain).where(P.email == world.two)
        refused(lambda: s.execute(stmt.options(undefer(P.window))).all(),
                match=ADDED)
        assert s.execute(stmt.options(undefer(P.next_id))).one()[1] == world.two


def test_a_nested_entity_that_folds_the_bucket_is_never_lifted(
        world: World) -> None:
    """With the bucket asked for: a subquery of the entity comes back as one
    row, so a wider bucket hides a right row and no later check finds it."""
    P, V = world.P, world.V
    P.folded = column_property(sa.func.count(P.__table__.c.id))
    try:
        inner = sa.select(P).where(P.email == world.two).subquery()
        with Session(world.engine) as s:
            refused(lambda: s.scalars(
                sa.select(V.id).join(inner, inner.c.id == V.patient_id),
                execution_options={"fieldseal_candidates": True}).all(),
                match=r"in a subquery with count\(\)")
    finally:
        sa.inspect(P)._props.pop("folded", None)


def test_an_entity_inside_a_scalar_subquery_is_read_too(world: World) -> None:
    """The aggregate of the outer rows comes from a mapped attribute of the
    entity that the scalar subquery reads."""
    P, V = world.P, world.V
    other = V.__table__.alias()
    V.patients = column_property(
        sa.select(sa.func.count(P.id)).select_from(other)
        .where(other.c.id == 1).correlate(P).scalar_subquery())
    try:
        inner = sa.select(V).correlate(P).subquery()
        total = sa.select(sa.func.max(inner.c.patients)).correlate(
            P).scalar_subquery()
        with Session(world.engine) as s:
            refused(lambda: s.execute(sa.select(P.email, total).where(
                P.email == world.two)).all(), match="over the outer rows")
    finally:
        sa.inspect(V)._props.pop("patients", None)


@pytest.mark.skipif(DB != "sqlite", reason="one database is enough")
def test_an_async_session_is_checked_the_same(world: World,
                                              tmp_path: Any) -> None:
    P, V = world.P, world.V
    engine = create_async_engine(
        "sqlite+aiosqlite:///" + str(world.engine.url.database),
        hide_parameters=True)
    install(engine, metadata=P.metadata, client=world.client)

    async def go() -> None:
        async with AsyncSession(engine) as s:
            for shape in ("column_property", "selectinload, column_property"):
                with pytest.raises(FieldsealNotSupported, match=ADDED):
                    await s.scalars(sa.select(P).where(
                        P.email == world.two).options(ALL[shape](P, V)))
        await engine.dispose()

    asyncio.run(go())
