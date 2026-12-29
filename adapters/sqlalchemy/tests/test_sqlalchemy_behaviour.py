"""Pins on SQLAlchemy behaviour the adapter relies on and SQLAlchemy does not
document (`docs/31` §1, §2.1, §11 decision 3). Each goes red on an upgrade
that moves it, which is the point: the hook reads these to find values that
would otherwise bypass sealing."""

from __future__ import annotations

from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import mysql, postgresql, sqlite
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    aliased,
    mapped_column,
    relationship,
)
from sqlalchemy.sql.elements import BindParameter

from fieldseal_sqlalchemy import Encrypted, IndexColumn

from .conftest import C_EMAIL, email_index

md = sa.MetaData()
t = sa.Table("t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", sa.LargeBinary), sa.Column("x", sa.String))


def test_version_is_2_1() -> None:
    assert sa.__version__.startswith("2.1.")


def test_inline_values_live_in__values_keyed_by_name_or_column() -> None:
    """Keyword values are keyed by the column key, a dict by what it was
    given; `hook._keys` takes either."""
    v = t.insert().values(email=b"a")._values
    assert v is not None
    (k, val), = v.items()
    assert k == "email" and isinstance(val, BindParameter)
    u = t.update().values({t.c.email: b"a"})._values
    assert u is not None and next(iter(u)) is t.c.email
    assert t.insert()._values is None and t.update()._values is None


def test_multi_values_live_in__multi_values() -> None:
    m = t.insert().values([{"email": b"a"}, {"email": b"b"}])._multi_values
    assert len(m) == 1 and len(m[0]) == 2
    assert t.insert()._multi_values == ()


def test_insert_from_select_names_its_columns_by_key() -> None:
    s = t.insert().from_select(["id", t.c.email], sa.select(sa.literal(1),
                                                            sa.literal(b"")))
    assert s.select is not None
    assert list(s._select_names) == ["id", "email"]
    assert t.insert().select is None


def test_upsert_set_is_a_mapping_and_excluded_columns_are_stable() -> None:
    for d in (sqlite, postgresql):
        s = d.insert(t)
        s = s.on_conflict_do_update(index_elements=[t.c.id],
                                    set_={"email": s.excluded.email})
        c = s._post_values_clause
        assert dict(c.update_values_to_set) == {"email": s.excluded.email}
        assert c.update_values_to_set["email"] is s.excluded.get("email")
        assert not hasattr(d.insert(t).on_conflict_do_nothing()
                           ._post_values_clause, "update_values_to_set")
    m = mysql.insert(t)
    m = m.on_duplicate_key_update(email=m.inserted.email)
    assert dict(m._post_values_clause.update) == {"email": m.inserted.email}
    assert t.insert()._post_values_clause is None


def test_engine_reports_hide_parameters() -> None:
    assert sa.create_engine("sqlite://", hide_parameters=True).hide_parameters
    assert not sa.create_engine("sqlite://").hide_parameters


def test_mapper_registries_are_listed() -> None:
    from sqlalchemy.orm import registry
    from sqlalchemy.orm.mapper import _all_registries

    r = registry()
    assert r in set(_all_registries())
    r.dispose()


def test_type_copies_share_the_binding_slot() -> None:
    """SQLAlchemy copies a TypeDecorator for each dialect and memoizes the
    copy whose bind processor runs (types.py `_Slot`)."""
    for typ in (Encrypted(str, column=C_EMAIL), IndexColumn(email_index())):
        impl = typ.dialect_impl(sqlite.dialect())
        assert impl is not typ and impl._slot is typ._slot  # type: ignore[attr-defined]
        assert typ.copy()._slot is typ._slot


def test_cache_key_ignores_the_binding() -> None:
    """`cache_ok = True`: the key is built from `__init__`'s arguments only,
    so binding a type never splits the statement cache."""
    a = Encrypted(str, column=C_EMAIL)
    key_before = a._static_cache_key
    a._slot.binding = object()  # type: ignore[assignment]
    assert a._static_cache_key == key_before


# -- pins from the review of #448 -------------------------------------------


def test_engine_logs_rows_at_debug() -> None:
    """Row logging is on when the engine's logger is enabled for DEBUG
    (`hook.logs_rows`, FS-S011)."""
    import logging

    assert sa.create_engine("sqlite://", echo="debug").logger.isEnabledFor(
        logging.DEBUG)
    plain = sa.create_engine("sqlite://")
    assert not plain.logger.isEnabledFor(logging.DEBUG)
    logger = logging.getLogger("sqlalchemy.engine")
    level = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        assert plain.logger.isEnabledFor(logging.DEBUG)
    finally:
        logger.setLevel(level)


def test_an_alias_leads_to_its_table_and_orm_tables_deannotate() -> None:
    """`hook._target` unwraps `Alias.element` and compares the
    de-annotated table with the installed one."""
    from sqlalchemy.sql.selectable import Alias

    a = t.alias("x")
    assert isinstance(a, Alias) and a.element is t

    class Base(DeclarativeBase):
        pass

    class M(Base):
        __tablename__ = "m"
        id: Mapped[int] = mapped_column(primary_key=True)

    tbl = M.__table__
    assert sa.update(M).table._deannotate() is tbl  # type: ignore[attr-defined]
    target = sa.update(aliased(M)).table
    while isinstance(target, Alias):
        target = target.element
    assert target._deannotate() is tbl
    Base.registry.dispose()


def test_find_tables_sees_lightweight_tables_and_joins() -> None:
    from sqlalchemy.sql.util import find_tables

    light = sa.table("t", sa.column("email"))
    j = light.join(sa.table("u", sa.column("b")), sa.true())
    assert [x.name for x in find_tables(light, include_aliases=True)] == ["t"]
    assert {x.name for x in find_tables(j, include_aliases=True)} == {"t", "u"}


def test_a_bind_processor_error_is_wrapped_with_the_row() -> None:
    """Why FS-S011 exists (`docs/31` §1, §2.1): a type's exception is wrapped
    in StatementError, whose message lists the row's parameters unless the
    engine hides them; a hook's exception is not wrapped."""
    from sqlalchemy.exc import StatementError

    class Boom(sa.TypeDecorator[str]):
        impl = sa.String
        cache_ok = True

        def process_bind_param(self, value: object, dialect: object) -> str:
            raise ValueError("boom")

    m = sa.MetaData()
    b = sa.Table("b", m, sa.Column("v", Boom()), sa.Column("w", sa.String))
    for hide in (False, True):
        e = sa.create_engine("sqlite://", hide_parameters=hide)
        m.create_all(e)
        with e.connect() as c:
            try:
                c.execute(b.insert(), {"v": "x", "w": "ROWVALUE"})
            except StatementError as err:
                assert isinstance(err.orig, ValueError)
                assert ("ROWVALUE" in str(err)) is not hide
            else:
                raise AssertionError("not raised")

    def hook(*args: object, **kw: object) -> None:
        raise ValueError("from the hook")

    e = sa.create_engine("sqlite://")
    m.create_all(e)
    sa.event.listen(e, "before_execute", hook)
    with e.connect() as c:
        try:
            c.execute(b.insert(), {"v": "x", "w": "ROWVALUE"})
        except ValueError as err:
            assert "ROWVALUE" not in str(err)
        else:
            raise AssertionError("not raised")


class _Recording(sa.TypeDecorator[bytes]):
    impl = sa.LargeBinary
    cache_ok = True
    calls: list[object] = []

    def process_bind_param(self, value: object, dialect: object) -> object:
        _Recording.calls.append(value)
        return value


def test_inline_values_and_insert_select_skip_the_bind_processor() -> None:
    """Why the hook refuses them (`docs/31` §2.1): neither binds a SQL
    expression's value through the column's type."""
    m = sa.MetaData()
    r = sa.Table("r", m, sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("enc", _Recording()), sa.Column("p", sa.LargeBinary))
    e = sa.create_engine("sqlite://")
    m.create_all(e)
    with e.begin() as c:
        c.execute(r.insert(), {"id": 1, "p": b"plain"})
        _Recording.calls.clear()
        c.execute(r.update().values(enc=r.c.p))
        c.execute(r.insert().from_select(["id", "enc"],
                                         sa.select(sa.literal(2), r.c.p)))
        assert _Recording.calls == []
        assert c.execute(sa.select(r.c.enc).order_by(r.c.id)).scalars(
        ).all() == [b"plain", b"plain"]


def test_a_flush_update_carries_only_the_changed_columns() -> None:
    """Why an unchanged source is not re-sealed or re-indexed by a flush
    (`docs/31` §2.1); and a load with no change issues no UPDATE."""
    class Base(DeclarativeBase):
        pass

    class F(Base):
        __tablename__ = "f"
        id: Mapped[int] = mapped_column(primary_key=True)
        a: Mapped[str | None]
        b: Mapped[str | None]

    e = sa.create_engine("sqlite://")
    Base.metadata.create_all(e)
    seen: list[tuple[str, object]] = []

    def record(conn: object, stmt: object, multi: object, params: object,
               opts: object) -> None:
        if isinstance(stmt, sa.Update):
            seen.append(("update", multi or params))

    sa.event.listen(e, "before_execute", record)
    with Session(e) as s:
        s.add(F(id=1, a="x", b="y"))
        s.commit()
        f = s.get(F, 1)
        assert f is not None
        s.commit()
        assert seen == []
        f.b = "z"
        s.commit()
    (kind, params), = seen
    rows = params if isinstance(params, list) else [params]
    assert all(set(row) == {"b", "f_id"} for row in rows), rows
    Base.registry.dispose()


def test_upsert_set_unmatched_key_rendered_verbatim() -> None:
    """An upsert `set_` key that matches no column key is rendered as given,
    with only a warning: the hook resolves every `set_` key itself and
    refuses one it cannot match exactly (`hook._set_key`, `docs/31` §2.1)."""
    md = sa.MetaData()
    t = sa.Table("t", md, sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("e", sa.LargeBinary))
    for mod in (sqlite, postgresql):
        stmt = mod.insert(t)
        up = stmt.on_conflict_do_update(
            index_elements=["id"],
            set_={"E": stmt.excluded.e, sa.literal_column("E2"): None})
        with pytest.warns(sa.exc.SAWarning, match="Additional column names"):
            sql = str(up.compile(dialect=mod.dialect()))
        # SQLite matches "E" to e even quoted; Postgres folds unquoted E2
        assert 'SET "E" = excluded.e, E2 = ' in sql


def test_a_data_modifying_cte_is_reached_by_iterate() -> None:
    """`visitors.iterate` reaches an `INSERT`/`UPDATE` inside a CTE, also one
    added with `add_cte()`, which `hook._check_nested` relies on."""
    from sqlalchemy.sql import visitors
    from sqlalchemy.sql.dml import Update
    md = sa.MetaData()
    t = sa.Table("t", md, sa.Column("id", sa.Integer, primary_key=True))
    o = sa.table("o", sa.column("id"))
    cte = sa.update(t).values(id=1).returning(t.c.id).cte()
    for stmt in (sa.select(cte), sa.select(o).add_cte(cte),
                 sa.select(o).add_cte(cte, nest_here=True),
                 sa.insert(o).from_select(["id"], sa.select(cte.c.id))):
        assert any(isinstance(x, Update) for x in visitors.iterate(stmt))


def test_a_mapper_unmarked_in_mapper_configured_stays_unconfigurable() -> None:
    """`install._late_mapper` refuses a late class by raising in
    `mapper_configured`. SQLAlchemy has already set `mapper.configured` by
    then and skips configured mappers on the next `configure_mappers()`, so
    the adapter sets it back to False; this pins that the next configure
    then fails too."""
    from sqlalchemy import event
    from sqlalchemy.orm import Mapper, configure_mappers, registry

    reg = registry()
    t = sa.Table("pin_late", sa.MetaData(), sa.Column("id", sa.Integer,
                                                      primary_key=True))

    class Pinned:
        pass

    def refuse(mapper: Mapper[Any], class_: Any) -> None:
        if class_ is Pinned:
            assert mapper.configured
            mapper.configured = False
            raise RuntimeError("refused")

    event.listen(Mapper, "mapper_configured", refuse)
    try:
        reg.map_imperatively(Pinned, t)
        with pytest.raises(RuntimeError, match="refused"):
            configure_mappers()
        with pytest.raises(sa.exc.InvalidRequestError):
            configure_mappers()
    finally:
        event.remove(Mapper, "mapper_configured", refuse)
        reg.dispose()


# -- what `reads.py` and `lookups.py` lean on (docs/31 §3) --------------------


def test_a_select_lists_its_froms_outside_its_statement() -> None:
    """The read check lists the tables of a subquery that it takes out of its
    statement. The public `get_final_froms()` compiles it there and fails; the
    compile state behind it lists them, and compiles nothing."""
    from sqlalchemy.engine.default import StrCompileDialect
    from sqlalchemy.sql.selectable import _MemoizedSelectEntities

    o = sa.Table("o", sa.MetaData(), sa.Column("id", sa.Integer))
    inner = sa.select(sa.func.max(t.c.id)).where(t.c.id == o.c.id)
    q = sa.select(t.c.id + o.c.id).where(inner.scalar_subquery() == 1)
    blank = StrCompileDialect().statement_compiler(StrCompileDialect(), None)
    with pytest.raises(sa.exc.InvalidRequestError, match="no FROM clauses"):
        q.get_final_froms()
    assert set(q._compile_state_factory(
        q, blank)._get_display_froms()) == {t, o}
    assert blank.string == ""
    # what `.correlate()` leaves on a select, and the names it takes away
    assert (q._auto_correlate, q._correlate, q._correlate_except) == (
        True, (), None)
    assert q.correlate(t)._correlate == (t,)
    assert not q.correlate(None)._auto_correlate
    assert q.correlate_except(o)._correlate_except == (o,)
    joined = sa.select(t.c.id).join(o, o.c.id == t.c.id).with_only_columns(
        o.c.id)
    held, = joined._memoized_select_entities
    assert isinstance(held, _MemoizedSelectEntities)


def test_the_orm_writes_out_what_an_entity_loads() -> None:
    """`reads.written()` asks for the select the ORM will emit, where an
    entity's expressions and its joined relationships' are columns (#613), and
    the batch check knows a `selectinload()` by the name of its keys."""
    from sqlalchemy import event
    from sqlalchemy.engine.default import StrCompileDialect
    from sqlalchemy.orm import (
        DeclarativeBase,
        column_property,
        joinedload,
        mapped_column,
        relationship,
        selectinload,
        undefer,
    )
    from sqlalchemy.sql import visitors
    from sqlalchemy.sql.elements import Over

    class Base(DeclarativeBase):
        pass

    class B(Base):
        __tablename__ = "b"
        id = mapped_column(sa.Integer, primary_key=True)
        a_id = mapped_column(sa.ForeignKey("a.id"))
        n = column_property(sa.func.count().over(), deferred=True)

    class A(Base):
        __tablename__ = "a"
        id = mapped_column(sa.Integer, primary_key=True)
        n = column_property(sa.func.count().over(), deferred=True)
        bs = relationship(B, order_by=B.id)

    def written(q: Any) -> Any:
        assert q._propagate_attrs["compile_state_plugin"] == "orm"
        blank = StrCompileDialect().statement_compiler(
            StrCompileDialect(), None)
        return q._compile_state_factory(q, blank).statement

    def windows(q: Any) -> int:
        return sum(isinstance(el, Over) for c in written(q)._raw_columns
                   for el in visitors.iterate(c))

    q = sa.select(A)
    assert windows(q) == 0
    assert windows(q.options(undefer(A.n))) == 1
    assert windows(q.options(joinedload(A.bs).undefer(B.n))) == 1
    assert len(written(q.options(joinedload(A.bs)))._order_by_clauses) == 1
    # a select of the ORM's that has no ORM left in it is itself
    assert "compile_state_plugin" not in sa.select(
        A.__table__)._propagate_attrs

    engine = sa.create_engine("sqlite://")
    Base.metadata.create_all(engine)
    keys: list[Any] = []
    with Session(engine) as s:
        s.add_all([A(id=1), A(id=2)])
        s.commit()

        def note(state: Any) -> None:
            keys.append(dict(state.parameters or {}))

        event.listen(s, "do_orm_execute", note)
        s.scalars(q.options(selectinload(A.bs))).all()
    assert keys == [{}, {"primary_keys": [1, 2]}]
    Base.registry.dispose()


def test_a_select_holds_what_the_read_check_walks() -> None:
    from sqlalchemy.dialects.postgresql import distinct_on
    from sqlalchemy.orm import (
        aliased,
        contains_eager,
        defaultload,
        immediateload,
        joinedload,
        lazyload,
        query_expression,
        selectinload,
        subqueryload,
        with_expression,
        with_loader_criteria,
    )

    q = sa.select(t.c.id).where(t.c.x == "a").distinct()
    assert q._raw_columns == [t.c.id] and len(q._where_criteria) == 1
    assert q._distinct is True and q._distinct_on == ()
    assert (q._having_criteria, q._order_by_clauses, q._group_by_clauses,
            q._setup_joins, q._memoized_select_entities) == ((),) * 5
    assert (q._limit_clause, q._offset_clause, q._fetch_clause,
            q._pre_columns_clause) == (None,) * 4
    ext = sa.select(t.c.id).ext(distinct_on(t.c.x))
    assert ext._distinct is True and ext._pre_columns_clause is not None
    o = sa.Table("o", sa.MetaData(), sa.Column("id", sa.Integer))
    (target, on, left, flags), = sa.select(t.c.id).join(
        o, o.c.id == t.c.id, isouter=True)._setup_joins
    assert target is o and flags == {"isouter": True, "full": False}
    assert [type(e).__name__ for e in sa.select(t.c.id).order_by(
        "x")._order_by_clauses] == ["_textual_label_reference"]
    assert t.c.email._tq_label == "t_email"

    class Base(DeclarativeBase):
        pass

    class A(Base):
        __tablename__ = "a"
        id: Mapped[int] = mapped_column(primary_key=True)
        bs: Mapped[list["B"]] = relationship()
        expr: Mapped[int | None] = query_expression()

    class B(Base):
        __tablename__ = "b"
        id: Mapped[int] = mapped_column(primary_key=True)
        a_id: Mapped[int] = mapped_column(sa.ForeignKey("a.id"))

    crit = A.id == 1
    assert with_loader_criteria(A, crit).where_criteria is not None
    load, = joinedload(A.bs.and_(B.id == 1)).context
    assert len(load._extra_criteria) == 1

    # what names an alias that no element of the statement holds
    # (`reads.joined_from()`, `loaded_from()`)
    sub = sa.select(B).subquery()
    X = aliased(B, sub)
    assert sa.inspect(X).selectable is sub
    (target, *_), = sa.select(A.id).join(A.bs.of_type(X))._setup_joins
    assert target.parent is sa.inspect(A)
    assert target._of_type is sa.inspect(X)
    lazies = {joinedload: "joined", selectinload: "selectin",
              subqueryload: "subquery", lazyload: "select",
              immediateload: "immediate"}
    for option, lazy in lazies.items():
        part, = option(A.bs.of_type(X)).context
        assert dict(part.strategy)["lazy"] == lazy
        assert part._of_type is sa.inspect(X)
        assert "eager_from_alias" not in part.local_opts
    part, = defaultload(A.bs.of_type(X)).context
    assert part.strategy is None and part._of_type is sa.inspect(X)
    part, = contains_eager(A.bs, alias=sub).context
    assert dict(part.strategy)["lazy"] == "joined"
    assert part.local_opts["eager_from_alias"].compare(sub)
    part, = with_expression(A.expr, X.id).context
    assert len(part._extra_criteria) == 1
    Base.registry.dispose()


def test_a_negated_comparison_turns_its_operator() -> None:
    """`reads._term` reads a negated lookup off the operator."""
    from sqlalchemy.sql import operators

    assert (~(t.c.x == "a")).operator is operators.ne
    assert (~t.c.x.in_(["a"])).operator is operators.not_in_op
    assert (~sa.or_(t.c.x == "a", t.c.id == 1)).operator is operators.inv


def test_a_result_is_rebuilt_from_checked_rows() -> None:
    """`lookups._filtered`: a frozen result takes new rows and keeps its
    keys, and the state behind `unique()` moves to it."""
    e = sa.create_engine("sqlite://")
    md.create_all(e)
    with Session(e) as s:
        s.execute(t.insert(), [{"id": 1, "x": "a"}, {"id": 2, "x": "b"}])
        r = s.execute(sa.select(t.c.id, t.c.x, t.c.x.label("extra")))
        assert not r._unique_filter_state
        frozen = r.freeze()
        assert len(frozen.metadata._keys) == 3
        out = frozen.with_new_rows(frozen.data[1:])().columns(0, 1)
        assert list(out.keys()) == ["id", "x"]
        assert out._attributes.union({"k": 1})["k"] == 1
        assert out.all() == [(2, "b")]
