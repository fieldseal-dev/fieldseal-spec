"""The statement check for reads (`docs/31` §3.3, #553 part 1).

The rule is a list of positions that are served; everything else is refused.
Each refused shape here ran before the check existed, and all but the
functions returned a wrong answer with nothing raised.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import (
    Bundle,
    Session,
    UserDefinedOption,
    aliased,
    contains_eager,
    defaultload,
    joinedload,
    load_only,
    selectinload,
    subqueryload,
    undefer,
    with_loader_criteria,
)
from sqlalchemy.schema import CreateView

from fieldseal_sqlalchemy import FieldsealNotSupported

from .conftest import DB, Clinic

SECRET = "SECRET-7f3a@x.com"
Shape = Callable[[Any, Any], Any]

def _derived(P: Any) -> Any:
    sub = sa.select(P.id, sa.column("email")).select_from(P).subquery()
    return sa.select(sub.c.id).where(sub.c.email == SECRET)


#: name -> (P, V) -> statement. `P.email` is encrypted, `P.email_bidx` its
#: index, everything else plain.
REFUSED: dict[str, Shape] = {
    # the first rule of the issue: ordering, grouping, functions, windows
    "order_by": lambda P, V: sa.select(P.id).order_by(P.email),
    "order_by a label": lambda P, V: sa.select(
        P.email.label("e")).order_by(P.email.label("e")),
    "group_by": lambda P, V: sa.select(sa.func.count()).group_by(P.email),
    "select distinct": lambda P, V: sa.select(P.email).distinct(),
    "select distinct, key not selected": lambda P, V: sa.select(
        P.email, P.plain).distinct(),
    "select distinct, another table's key": lambda P, V: sa.select(
        P.email, V.id).join(P.visits).distinct(),
    "distinct(E)": lambda P, V: sa.select(sa.distinct(P.email)),
    # `SELECT DISTINCT x, E`, which is what these compile to (#575)
    "distinct(x) first": lambda P, V: sa.select(
        sa.distinct(P.plain), P.email),
    "distinct(x) first, labelled": lambda P, V: sa.select(
        sa.distinct(P.plain).label("p"), P.email),
    "distinct(x) first, in an expression": lambda P, V: sa.select(
        P.plain.distinct().op("||")("."), P.email),
    "distinct(x) first, in a subquery": lambda P, V: sa.select(
        sa.select(sa.distinct(P.plain), P.email).subquery()),
    "distinct on": lambda P, V: sa.select(P.id).ext(
        postgresql.distinct_on(P.email)),
    "count distinct": lambda P, V: sa.select(
        sa.func.count(sa.distinct(P.email))),
    "min": lambda P, V: sa.select(sa.func.min(P.email)),
    "lower": lambda P, V: sa.select(sa.func.lower(P.email)),
    "length in where": lambda P, V: sa.select(P.id).where(
        sa.func.length(P.email) > 3),
    "function of a cast": lambda P, V: sa.select(
        sa.func.lower(sa.cast(P.email, sa.String))),
    "window order": lambda P, V: sa.select(
        sa.func.row_number().over(order_by=P.email)),
    "window partition": lambda P, V: sa.select(
        sa.func.count().over(partition_by=P.email)),
    "a derived column": lambda P, V: (
        lambda q: sa.select(q.c.email).order_by(q.c.email))(
            sa.select(P.email).subquery()),
    "a CTE's column": lambda P, V: (
        lambda q: sa.select(q.c.email).order_by(sa.desc(q.c.email)))(
            sa.select(P.email).cte()),
    # comparisons the comparator never sees
    "literal == E": lambda P, V: sa.select(P.id).where(
        sa.literal(SECRET) == P.email),
    "plain == E": lambda P, V: sa.select(P.id).where(P.plain == P.email),
    "id == E": lambda P, V: sa.select(P.id).where(P.id == P.email),
    "join on E": lambda P, V: sa.select(P.id).join(V, V.room == P.email),
    "cast(E) == v": lambda P, V: sa.select(P.id).where(
        sa.cast(P.email, sa.String) == SECRET),
    "cast(E) like v": lambda P, V: sa.select(P.id).where(
        sa.cast(P.email, sa.String).like(SECRET)),
    "type_coerce(E) == v": lambda P, V: sa.select(P.id).where(
        sa.type_coerce(P.email, sa.String) == SECRET),
    "type_coerce(E) > v": lambda P, V: sa.select(P.id).where(
        sa.type_coerce(P.email, sa.String) > SECRET),
    "tuple": lambda P, V: sa.select(P.id).where(
        sa.tuple_(P.id, P.email) == sa.tuple_(2, SECRET)),
    "case": lambda P, V: sa.select(sa.case((P.id == 1, P.email))),
    "case, compared": lambda P, V: sa.select(P.id).where(
        sa.literal(SECRET) == sa.case((P.id == 1, P.email), else_=None)),
    "select a cast": lambda P, V: sa.select(sa.cast(P.email, sa.String)),
    "coalesce": lambda P, V: sa.select(sa.func.coalesce(P.email, None)),
    "having": lambda P, V: sa.select(P.id).group_by(P.id).having(
        sa.literal(SECRET) == P.email),
    "filter clause": lambda P, V: sa.select(sa.func.count(P.id).filter(
        sa.literal(SECRET) == P.email)),
    # what the ORM adds when it compiles the statement
    "loader criteria": lambda P, V: sa.select(P).options(
        with_loader_criteria(P, sa.literal(SECRET) == P.email)),
    "loader criteria, a lambda": lambda P, V: sa.select(P).options(
        with_loader_criteria(P, lambda c: c.plain == c.email)),
    "a joined load's condition": lambda P, V: sa.select(V).options(
        joinedload(V.patient.and_(sa.literal(SECRET) == P.email))),
    # selected inside a comparison's operand
    "in a subquery of E": lambda P, V: sa.select(V.id).where(
        V.room.in_(sa.select(P.email))),
    "not in a subquery of E": lambda P, V: sa.select(V.id).where(
        V.room.not_in(sa.select(P.email))),
    "scalar subquery of E": lambda P, V: sa.select(V.id).where(
        V.room == sa.select(P.email).where(P.id == 1).scalar_subquery()),
    "any() of E": lambda P, V: sa.select(V.id).where(
        V.room == sa.any_(sa.select(P.email).scalar_subquery())),
    "inside exists": lambda P, V: sa.select(V.id).where(
        sa.exists().where(V.room == P.email)),
    # string labels
    "order_by 'email'": lambda P, V: sa.select(P.email).order_by("email"),
    "order_by desc('email')": lambda P, V: sa.select(
        P.email).order_by(sa.desc("email")),
    "group_by 'email'": lambda P, V: sa.select(
        P.email, sa.func.count()).group_by("email"),
    "order_by 'email' on an entity": lambda P, V: sa.select(
        P).order_by("email"),
    "order_by 'email', not selected": lambda P, V: sa.select(
        P.id).order_by("email"),
    "order_by a label's string": lambda P, V: sa.select(
        P.email.label("e")).order_by("e"),
    "order_by a joined table's string": lambda P, V: sa.select(
        V.id).join(V.patient).order_by("email"),
    "order_by a union all's string": lambda P, V: sa.union_all(
        sa.select(P.email), sa.select(P.email)).order_by("email"),
    "window order 'email'": lambda P, V: sa.select(
        P.email, sa.func.row_number().over(order_by="email")),
    # a column() of no table, which the database resolves by its name
    "order_by column()": lambda P, V: sa.select(P.id).order_by(
        sa.column("email")),
    "group_by column()": lambda P, V: sa.select(
        sa.func.count()).select_from(P).group_by(sa.column("email")),
    "column() == v": lambda P, V: sa.select(P.id).where(
        sa.column("email") == SECRET),
    "column() == v, another case": lambda P, V: sa.select(P.id).where(
        sa.column("EMAIL") == SECRET),
    "a function of column()": lambda P, V: sa.select(P.id).where(
        sa.func.lower(sa.column("email")) == SECRET),
    "column() of a joined table": lambda P, V: sa.select(V.id).join(
        V.patient).where(sa.column("email") == SECRET),
    "column() of the outer select": lambda P, V: sa.select(P.id).where(
        sa.exists(sa.select(V.id).where(V.room == sa.column("email")))),
    "column() naming a label": lambda P, V: sa.select(
        P.email.label("e")).order_by(sa.column("e")),
    "column() naming the index": lambda P, V: sa.select(P.id).where(
        sa.column("email_bidx") == b"\x00\x01"),
    "update by column()": lambda P, V: sa.update(P).where(
        sa.column("email") == SECRET).values(plain="r"),
    "update a plain column from column()": lambda P, V: sa.update(P).values(
        plain=sa.column("email")),
    "delete by column()": lambda P, V: sa.delete(P).where(
        sa.column("email") == SECRET),
    "select column()": lambda P, V: sa.select(
        sa.column("email")).select_from(P),
    "union all over column()": lambda P, V: sa.union_all(
        sa.select(P.plain), sa.select(sa.column("email")).select_from(P)),
    "a subquery of column()": lambda P, V: _derived(P),
    "loader criteria, column()": lambda P, V: sa.select(P.id).options(
        with_loader_criteria(P, sa.column("email") == SECRET)),
    # a name in an inner select list does not hide the outer column
    "column() of the outer table, in IN": lambda P, V: sa.select(P.id).where(
        P.plain.in_(sa.select(sa.column("email")).select_from(V))),
    "column() of the outer table, a scalar": lambda P, V: sa.select(
        P.id, sa.select(sa.column("email")).select_from(V).limit(1)
        .scalar_subquery()),
    "column() of the outer table, labelled": lambda P, V: sa.select(
        P.id, sa.select(sa.column("email").label("email")).select_from(V)
        .limit(1).scalar_subquery()),
    "column() of the outer table, beside a label": lambda P, V: sa.select(
        P.id).where(sa.exists(sa.select(V.id.label("email")).where(
            sa.column("email") == SECRET))),
    # a window and GROUP BY mean the table's column, not a label
    "window order column(), beside a label": lambda P, V: sa.select(
        P.id.label("email"),
        sa.func.row_number().over(order_by=sa.column("email"))),
    "window order 'email', beside a label": lambda P, V: sa.select(
        P.id.label("email"), sa.func.row_number().over(order_by="email")),
    "window partition column(), beside a label": lambda P, V: sa.select(
        P.id.label("email"),
        sa.func.count().over(partition_by=sa.column("email"))),
    "group_by column(), beside a label": lambda P, V: sa.select(
        sa.literal(1).label("email"), sa.func.count()).select_from(
            P).group_by(sa.column("email")),
    "group_by 'email', beside a label": lambda P, V: sa.select(
        sa.literal(1).label("email"), sa.func.count()).select_from(
            P).group_by("email"),
    # a label in another case does not hide the column
    "order_by 'email' beside a label EMAIL": lambda P, V: sa.select(
        P.id.label("EMAIL"), P.email).order_by("email"),
    "order_by column() beside a label EMAIL": lambda P, V: sa.select(
        P.id.label("EMAIL")).order_by(sa.column("email")),
    # set operations
    "union": lambda P, V: sa.union(sa.select(P.email), sa.select(P.email)),
    "intersect": lambda P, V: sa.intersect(
        sa.select(P.email), sa.select(P.email).where(P.id > 1)),
    "except": lambda P, V: sa.except_(
        sa.select(P.email), sa.select(P.email).where(P.id == 2)),
    "union, in a subquery": lambda P, V: sa.select(sa.union(
        sa.select(P.email), sa.select(P.email)).subquery()),
    "union all inside a union": lambda P, V: sa.union(
        sa.select(P.email),
        sa.union_all(sa.select(P.email), sa.select(P.email))),
    "union all under a plain type": lambda P, V: sa.union_all(
        sa.select(P.plain), sa.select(P.email)),
    "union all over a plain column": lambda P, V: sa.union_all(
        sa.select(P.email), sa.select(P.plain)),
    # writes that read
    "delete by a reversed compare": lambda P, V: sa.delete(V).where(
        sa.literal(SECRET) == P.email, P.id == V.patient_id),
    "update by a reversed compare": lambda P, V: sa.update(V).values(
        room="r").where(V.patient_id.in_(
            sa.select(P.id).where(sa.literal(SECRET) == P.email))),
    "update a plain column from E": lambda P, V: sa.update(P).values(
        plain=sa.type_coerce(P.email, sa.String)),
    "insert a plain column from E": lambda P, V: sa.insert(V).from_select(
        ["id", "patient_id", "room"],
        sa.select(P.id + 10, P.id, P.email)),
    # a subquery or a CTE an UPDATE or a DELETE reads its rows from (#577)
    "delete by a subquery that reads E": lambda P, V: (
        lambda q: sa.delete(V).where(V.patient_id == q.c.id))(
            sa.select(P.id).where(
                sa.cast(P.email, sa.String) != SECRET).subquery()),
    "update by a subquery that reads E": lambda P, V: (
        lambda q: sa.update(V).where(V.patient_id == q.c.id).values(
            room="r"))(sa.select(P.id).where(
                sa.literal(SECRET) == P.email).subquery()),
    "update by a CTE ordered by E": lambda P, V: (
        lambda q: sa.update(V).where(V.patient_id == q.c.id).values(
            room="r"))(sa.select(P.id).order_by(P.email).limit(1).cte()),
    "update from a CTE, in its values": lambda P, V: (
        lambda q: sa.update(V).values(room=q.c.plain))(
            sa.select(P.plain).order_by(P.email).limit(1).cte()),
    "delete using a subquery that reads E": lambda P, V: sa.delete(V).using(
        sa.select(P.id).order_by(P.email).limit(1).subquery()),
    "update by a subquery inside another": lambda P, V: (
        lambda q: sa.update(V).where(V.patient_id == q.c.id).values(
            room="r"))(sa.select(sa.select(P.id).order_by(
                P.email).limit(1).subquery()).subquery()),
    "update inside a CTE, by one that reads E": lambda P, V: (
        lambda q: sa.select(sa.update(V).where(
            V.patient_id == q.c.id).values(room="r").returning(
                V.id).cte().c.id))(
                    sa.select(P.id).order_by(P.email).limit(1).cte()),
    # a table or a view made from a select
    "into(), ordered by E": lambda P, V: sa.select(P.id).order_by(
        P.email).limit(2).into("fs_into"),
    "into(), compared": lambda P, V: sa.select(P.id).where(
        sa.cast(P.email, sa.String) == SECRET).into("fs_into"),
    "a view over a comparison": lambda P, V: CreateView(
        sa.select(P.id).where(P.plain == P.email), "fs_view"),
    # a whole row as one value
    "a whole row, compared": lambda P, V: sa.select(P.id).where(
        sa.func.to_jsonb(
            sa.inspect(P).selectable.table_valued()) == SECRET),
    "a whole row, selected": lambda P, V: sa.select(
        sa.inspect(P).selectable.table_valued()),
    "a whole row, ordered by": lambda P, V: sa.select(P.id).order_by(
        sa.inspect(P).selectable.table_valued()),
    # the index sibling, read as bytes
    "literal == I": lambda P, V: sa.select(P.id).where(
        sa.literal(b"\x00\x01", sa.LargeBinary) == P.email_bidx),
    "cast(I) == v": lambda P, V: sa.select(P.id).where(
        sa.type_coerce(P.email_bidx, sa.LargeBinary) == b"\x00\x01"),
    "a function of I": lambda P, V: sa.select(sa.func.min(P.email_bidx)),
    "intersect of I": lambda P, V: sa.intersect(
        sa.select(P.email_bidx), sa.select(P.email_bidx)),
}


def refused(run: Callable[[], Any], match: str | None = None
            ) -> FieldsealNotSupported:
    """A refusal raised as itself, from the hook, holding no plaintext."""
    with pytest.raises(FieldsealNotSupported, match=match) as e:
        run()
    assert "SECRET" not in str(e.value) and "@x.com" not in str(e.value)
    assert e.value.__cause__ is None
    return e.value


@pytest.mark.parametrize("name", REFUSED)
def test_a_position_that_reads_the_bytes_is_refused(
        clinic: Clinic, name: str) -> None:
    def stmt() -> Any:  # some are refused as they are built
        return REFUSED[name](clinic.Patient, clinic.Visit)

    with Session(clinic.engine) as s:
        refused(lambda: s.execute(stmt()))
    with clinic.engine.connect() as c:
        refused(lambda: c.execute(stmt()))


@pytest.mark.parametrize("name", ["order_by", "literal == E", "tuple",
                                  "in a subquery of E", "order_by 'email'"])
def test_the_same_through_an_alias_and_a_core_table(
        clinic: Clinic, name: str) -> None:
    for P in (aliased(clinic.Patient), clinic.Patient.__table__.c,
              clinic.Patient.__table__.alias().c):
        stmt = REFUSED[name](P, clinic.Visit)
        with Session(clinic.engine) as s:
            refused(lambda stmt=stmt: s.execute(stmt))  # type: ignore[misc]


#: A join along a relationship of an alias or to one, which alone names the
#: subquery the alias stands for: (V, A) -> statement.
NAMED_BY_A_JOIN: dict[str, Shape] = {
    "target": lambda V, A: sa.select(V.id).join(A.visits),
    "onclause": lambda V, A: sa.select(V.id).join(V, A.visits),
    "of_type": lambda V, A: sa.select(V.id).join(A.visits.of_type(V)),
    "with criteria": lambda V, A: sa.select(V.id).join(
        A.visits.and_(V.id > 0)),
    "outer": lambda V, A: sa.select(V.id).outerjoin(A.visits),
    "before with_only_columns": lambda V, A: sa.select(V.room).join(
        A.visits).with_only_columns(V.id),
    "in a subquery": lambda V, A: sa.select(
        sa.select(V.id).join(A.visits).subquery().c.id),
    "to it": lambda V, A: sa.select(V.id).join(V.patient.of_type(A)),
    "to it with criteria": lambda V, A: sa.select(V.id).join(
        V.patient.of_type(A).and_(A.id > 0)),
    "to it from another alias": lambda V, A: _from_alias(aliased(V), A),
    "to it, loaded": lambda V, A: sa.select(V).join(
        V.patient.of_type(A)).options(contains_eager(V.patient.of_type(A))),
}


def _from_alias(W: Any, A: Any) -> Any:
    return sa.select(W.id).join(W.patient.of_type(A))


#: A loader option that alone names it: (V, A) -> statement.
NAMED_BY_AN_OPTION: dict[str, Shape] = {
    "joinedload": lambda V, A: sa.select(V).options(
        joinedload(V.patient.of_type(A))),
    "joinedload, inner": lambda V, A: sa.select(V).options(
        joinedload(V.patient.of_type(A), innerjoin=True)),
    "under a joinedload": lambda V, A: _two_down(
        V, A, lambda P: joinedload(V.patient).joinedload(
            P.visits).joinedload(V.patient.of_type(A))),
    "under a joinedload's options": lambda V, A: _two_down(
        V, A, lambda P: joinedload(V.patient).options(
            joinedload(P.visits).options(joinedload(V.patient.of_type(A))))),
    "under a selectinload": lambda V, A: _two_down(
        V, A, lambda P: selectinload(V.patient).joinedload(
            P.visits).joinedload(V.patient.of_type(A))),
    "under a defaultload": lambda V, A: _two_down(
        V, A, lambda P: defaultload(V.patient).joinedload(
            P.visits).joinedload(V.patient.of_type(A))),
    # joined in where the relationship is mapped lazy="joined"; refused
    # without looking at the mapping
    "defaultload": lambda V, A: sa.select(V).options(
        defaultload(V.patient.of_type(A)).load_only(A.id)),
    "a from_statement's": lambda V, A: sa.select(V).from_statement(
        sa.select(V)).options(selectinload(V.patient).joinedload(
            V.patient.property.mapper.class_.visits).joinedload(
                V.patient.of_type(A))),
    "contains_eager with no join": lambda V, A: sa.select(V).options(
        contains_eager(V.patient.of_type(A))),
    "contains_eager's alias": lambda V, A: sa.select(V).options(
        contains_eager(V.patient, alias=sa.inspect(A).selectable)),
    "a join in with_loader_criteria": lambda V, A: sa.select(V).options(
        with_loader_criteria(V, V.id.in_(
            sa.select(V.id).join(V.patient.of_type(A))))),
    # the column brings its subquery into the FROM
    "a column in with_loader_criteria": lambda V, A: sa.select(V).options(
        with_loader_criteria(V, V.patient_id == A.id)),
    "a column in with_loader_criteria's lambda": lambda V, A: sa.select(
        V).options(with_loader_criteria(V, lambda c: c.patient_id == A.id)),
    "a column in a loader's and_": lambda V, A: _two_down(
        V, A, lambda P: selectinload(V.patient).selectinload(
            P.visits.and_(V.patient_id == A.id))),
}


def _two_down(V: Any, A: Any, option: Callable[[Any], Any]) -> Any:
    return sa.select(V).options(option(V.patient.property.mapper.class_))


def _reading(P: Any) -> list[tuple[Any, str]]:
    """Selects of `P` no statement may hold, and what each is refused for."""
    return [(sa.select(P).order_by(P.email).limit(1), "ORDER BY"),
            (sa.select(P).where(sa.func.length(P.email) < 9), "length"),
            (sa.select(P).where(P.plain == P.email), "comparison")]


@pytest.mark.parametrize("name", NAMED_BY_A_JOIN)
def test_a_subquery_that_only_a_join_names_is_read(
        clinic: Clinic, name: str) -> None:
    """`Select.join(A.visits)` and `join(V.patient.of_type(A))` keep the
    attribute, and `A`'s subquery is among no element's children. Each of
    these ran, over envelope bytes."""
    P, V = clinic.Patient, clinic.Visit
    build = NAMED_BY_A_JOIN[name]
    for inner, what in _reading(P):
        stmt = build(V, aliased(P, inner.subquery()))
        with Session(clinic.engine) as s:
            refused(lambda stmt=stmt: s.execute(stmt),  # type: ignore[misc]
                    match=what)
    plain = sa.select(P).where(P.plain == "x").subquery()
    with Session(clinic.engine) as s:
        got = s.scalars(build(V, aliased(P, plain)))
        assert sorted(getattr(v, "id", v) for v in got) == [1, 2]
    lookup = sa.select(P).where(P.email == "bob@x.com").subquery()
    stmt = build(V, aliased(P, lookup))
    with Session(clinic.engine) as s:
        refused(lambda: s.execute(stmt), match="in a subquery or a CTE")
        got = s.scalars(stmt, execution_options={"fieldseal_candidates": True})
        assert [getattr(v, "id", v) for v in got] == [3]


def test_an_option_of_the_applications_own_may_hold_anything(
        clinic: Clinic) -> None:
    """Its `context` is not SQLAlchemy's (review of #644)."""
    class Odd(UserDefinedOption):
        context = ("junk", 3)

    with Session(clinic.engine) as s:
        assert len(s.scalars(sa.select(clinic.Visit).options(
            Odd())).all()) == 3


@pytest.mark.parametrize("name", NAMED_BY_AN_OPTION)
def test_a_subquery_that_only_a_loader_option_names_is_read(
        clinic: Clinic, name: str) -> None:
    """The ORM reads the option only when it compiles the statement, and
    joins `A`'s subquery in then. None of these was refused."""
    P, V = clinic.Patient, clinic.Visit
    build = NAMED_BY_AN_OPTION[name]
    for inner, what in _reading(P):
        stmt = build(V, aliased(P, inner.subquery()))
        with Session(clinic.engine) as s:
            refused(lambda stmt=stmt: s.execute(  # type: ignore[misc]
                stmt).unique().all(), match=what)
    plain = sa.select(P).where(P.plain == "x").subquery()
    with Session(clinic.engine) as s:
        assert s.execute(build(V, aliased(P, plain))).unique().all()


def test_a_subquery_a_loader_selects_from_is_read_by_its_own_statement(
        clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    for load in (selectinload, subqueryload):
        for inner, what in _reading(P):
            q = sa.select(V).options(load(V.patient.of_type(
                aliased(P, inner.subquery()))))
            with Session(clinic.engine) as s:
                refused(lambda q=q: s.execute(q).all(),  # type: ignore[misc]
                        match=what)


def test_a_lambda_statement_is_walked(clinic: Clinic) -> None:
    P = clinic.Patient
    with clinic.engine.connect() as c:
        refused(lambda: c.execute(sa.lambda_stmt(
            lambda: sa.select(P.id).order_by(P.email))))
        assert len(c.execute(sa.lambda_stmt(
            lambda: sa.select(P.id, P.email))).all()) == 4


def test_an_upsert_copying_the_envelope_to_a_plain_column_is_refused(
        clinic: Clinic) -> None:
    t = clinic.Patient.__table__
    ins = (postgresql if DB == "postgres" else sqlite).insert(t)
    bad = [ins.on_conflict_do_update(
               index_elements=["id"], set_={"plain": ins.excluded.email}),
           ins.on_conflict_do_update(
               index_elements=["id"], set_={"plain": "x"},
               where=sa.literal(SECRET) == ins.excluded.email)]
    for stmt in bad:
        with clinic.engine.connect() as c:
            refused(lambda stmt=stmt, c=c: c.execute(  # type: ignore[misc]
                stmt, {"id": 1, "email": "a@x.com"}))


def test_a_parameter_typed_as_encrypted_is_refused(clinic: Clinic) -> None:
    P = clinic.Patient
    typed = sa.bindparam("e", SECRET, type_=P.__table__.c.email.type)
    for stmt in (sa.select(P.id).where(P.plain == typed),
                 sa.text("SELECT id FROM fs_patient WHERE email = :e"
                         ).bindparams(typed)):
        with clinic.engine.connect() as c:
            refused(lambda stmt=stmt, c=c: c.execute(stmt),  # type: ignore[misc]
                    match="outside the values")


@pytest.mark.parametrize("candidates", [False, True])
def test_a_lookup_that_picks_the_rows_of_a_write_is_refused(
        clinic: Clinic, candidates: bool) -> None:
    """In a subquery or a CTE the write reads from, and in a new table: its
    collisions would be written, and nothing could drop them. No option lifts
    it, and the message names none."""
    P, V = clinic.Patient, clinic.Visit
    found = sa.select(P.id).where(P.email == SECRET)
    for q in (found.subquery(), found.cte()):
        for stmt in (sa.update(V).where(V.patient_id == q.c.id).values(
                         room="r"),
                     sa.delete(V).where(V.patient_id == q.c.id),
                     found.into("fs_into")):
            with clinic.engine.connect() as c:
                e = refused(lambda stmt=stmt, c=c: c.execute(  # type: ignore[misc]
                    stmt, execution_options={
                        "fieldseal_candidates": candidates}))
            assert "fieldseal_candidates" not in str(e)


def test_a_write_hidden_in_another_writes_from_is_refused(
        clinic: Clinic) -> None:
    """An INSERT in a CTE that an UPDATE or DELETE reads from stored its
    values as given, and an UPDATE there left the index as it was."""
    t, V = clinic.Patient.__table__, clinic.Visit
    stored = sa.insert(t).values(id=50, email=sa.literal(
        b"PLAINTEXT", sa.LargeBinary)).returning(t.c.id).cte()
    cleared = sa.update(t).where(t.c.id == 1).values(
        email=None).returning(t.c.id).cte()
    for q in (stored, cleared):
        for stmt in (sa.update(V).where(V.patient_id == q.c.id).values(
                         room="r"),
                     sa.delete(V).where(V.patient_id == q.c.id)):
            with clinic.engine.connect() as c:
                refused(lambda stmt=stmt, c=c: c.execute(stmt),  # type: ignore[misc]
                        match="inside another statement")


# -- what stays served ------------------------------------------------------


def test_a_write_by_a_subquery_that_reads_no_bytes_is_served(
        clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    q = sa.select(P.id, P.email).where(P.email.is_not(None),
                                       P.plain == "bob@x.com").cte()
    with clinic.engine.begin() as c:
        c.execute(sa.update(V).where(V.patient_id == q.c.id).values(room="r"))
        assert c.execute(sa.select(V.id).where(V.room == "r")).all() == [(3,)]
        if DB == "postgres":  # SQLite has no DELETE ... USING
            c.execute(sa.delete(V).where(V.patient_id == q.c.id))
            assert c.execute(sa.select(V.id).order_by(V.id)).all() == [
                (1,), (2,)]


def test_a_table_made_from_a_select_holds_readable_envelopes(
        clinic: Clinic) -> None:
    P = clinic.Patient
    made = sa.select(P.id, P.email).where(P.id < 3).into(
        "fs_into", temporary=True)
    view = CreateView(sa.select(P.id, P.email), "fs_view", temporary=True)
    with clinic.engine.connect() as c:
        for ddl, want in ((made, ALL[:2]), (view, ALL)):
            c.execute(ddl)
            got = c.execute(sa.select(ddl.table).order_by(
                ddl.table.c.id)).all()
            assert [r.email for r in got] == want
        c.rollback()


def test_an_outer_aggregate_in_a_scalar_subquery(clinic: Clinic) -> None:
    """SQL computes an aggregate of the outer row alone over the outer rows,
    here the whole bucket; one of the subquery's own rows is its own."""
    P, V = clinic.Patient, clinic.Visit
    outer = sa.select(sa.func.count(P.id)).select_from(V).where(
        V.id == 1).correlate(P).scalar_subquery()
    also = sa.select(sa.func.max(P.id) + V.id).where(
        V.id == 1).scalar_subquery()
    own = sa.select(sa.func.count(V.id)).where(
        V.patient_id == P.id).scalar_subquery()
    with Session(clinic.engine) as s:
        for q in (outer, also):
            refused(lambda q=q: s.execute(  # type: ignore[misc]
                sa.select(P.email, q).where(P.email == "ann@x.com")),
                match="over the outer rows")
        assert s.execute(sa.select(P.id, P.email, own).where(
            P.email == "ann@x.com").order_by(P.id)).all() == [
                (2, "ann@x.com", 2), (3, "ann@x.com", 0)]


@pytest.mark.parametrize("shape", [
    "correlate_except", "correlate_except(None)", "wrapped",
    "wrapped correlate_except", "in the WHERE"])
def test_an_outer_aggregate_however_the_subquery_is_spelled(
        clinic: Clinic, shape: str) -> None:
    """Review of #611: the same count over the bucket, correlated another way
    or one select deeper, was served, with two matching rows returned as one."""
    P, V = clinic.Patient, clinic.Visit
    count = sa.select(sa.func.count(P.id)).select_from(V).where(V.id == 1)
    q = {
        "correlate_except": lambda: count.correlate_except(V),
        "correlate_except(None)": lambda: count.correlate_except(None),
        "wrapped": lambda: sa.select(count.correlate(P).scalar_subquery()),
        "wrapped correlate_except": lambda: sa.select(
            count.correlate_except(V).scalar_subquery()),
        "in the WHERE": lambda: sa.select(V.id).where(
            V.id == sa.func.count(P.id)).correlate(P),
    }[shape]().scalar_subquery()
    with Session(clinic.engine) as s:
        refused(lambda: s.execute(
            sa.select(P.email, q).where(P.email == "ann@x.com")),
            match="over the outer rows")


def test_an_aggregate_of_a_subquery_s_own_rows_is_served(
        clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    own = sa.select(sa.func.count(V.id)).where(V.patient_id == P.id)
    outer_count = sa.select(sa.func.count(P.id)).select_from(V).where(
        V.id == 1).correlate(P).scalar_subquery()
    shapes = {
        "correlate_except": (own.correlate_except(V), [2, 0]),
        # one select deeper nothing correlates by itself: every visit
        "wrapped": (sa.select(own.scalar_subquery()), [3, 3]),
        "every patient": (sa.select(sa.func.count(P.id)), [4, 4]),
        # the select between reads fs_patient for itself: its one row
        "a nearer fs_patient": (sa.select(outer_count).select_from(P).where(
            P.id == 1).correlate(None), [1, 1]),
    }
    with Session(clinic.engine) as s:
        for name, (q, want) in shapes.items():
            got = s.execute(sa.select(P.email, q.scalar_subquery()).where(
                P.email == "ann@x.com").order_by(P.id)).all()
            assert got == [("ann@x.com", n) for n in want], name


def _none() -> Any:
    return sa.select(sa.literal(0)).where(sa.false())


def _count_of_the_outer(P: Any, V: Any) -> dict[str, Any]:
    """A count of the outer select's `P` for one visit, in every place that a
    subquery can hold another select."""
    count = sa.select(sa.func.count(P.id).label("n")).select_from(V).where(
        V.id == 1)
    c, z = count.correlate(P), _none()
    sub, cte = c.subquery(), c.cte("counted")
    return {
        "union_all": sa.union_all(c, z),
        "union_all, second branch": sa.union_all(z, c),
        "union": sa.union(c, z),
        "except": sa.except_(c, z),
        "intersect": sa.intersect(c, c),
        "union, correlated by itself": sa.union_all(count, z),
        "union, correlate_except": sa.union_all(count.correlate_except(V), z),
        "union in a union": sa.union_all(
            sa.union_all(c, z).subquery().select(), z),
        "union with LIMIT": sa.union_all(c, z).limit(1),
        "wrapped union": sa.select(sa.union_all(c, z).scalar_subquery()),
        "FROM": sa.select(sub.c.n),
        "FROM, correlate_except": sa.select(
            count.correlate_except(V).subquery().c.n),
        "FROM, two deep": sa.select(sa.select(sub.c.n).subquery().c.n),
        "FROM, a union": sa.select(sa.union_all(c, z).subquery().c.n),
        "FROM, in a join": sa.select(sub.c.n).select_from(
            V.__table__.join(sub, sa.true())).where(V.id == 1),
        "FROM, in a join, not selected": sa.select(V.id).select_from(
            V.__table__.join(sub, sa.true())).where(V.id == 1),
        "FROM, beside its own fs_patient": sa.select(
            sa.select(sa.select(sa.func.count(P.id)).correlate(P)
                      .scalar_subquery().label("n")).select_from(V).where(
                          V.id == 1).subquery().c.n).select_from(P).where(
                              P.id == 1).correlate(None),
        "CTE": sa.select(cte.c.n),
        "CTE, nesting": sa.select(c.cte("counted", nesting=True).c.n),
        "CTE, a union": sa.select(sa.union_all(c, z).cte("counted").c.n),
        "in a function's subquery": sa.select(sa.func.coalesce(
            sa.union_all(c, z).scalar_subquery(), 0)),
    }


def test_an_outer_aggregate_wherever_the_subquery_holds_it(
        clinic: Clinic) -> None:
    """The same count in a branch of a compound select, or in a FROM subquery
    or CTE of the scalar subquery, was served: two matching rows came back as
    one on SQLite, with the count of the bucket. Postgres refuses these
    statements itself, so there only who refuses is different."""
    P = clinic.Patient
    served = {}
    with Session(clinic.engine) as s:
        for name, q in _count_of_the_outer(P, clinic.Visit).items():
            stmt = sa.select(P.email, q.scalar_subquery()).where(
                P.email == "ann@x.com")
            try:
                served[name] = s.execute(stmt).all()
            except sa.exc.DBAPIError as e:
                served[name] = [type(e.orig).__name__]
                s.rollback()
            except FieldsealNotSupported as e:
                assert "over the outer rows" in str(e), name
    assert served == {}


@pytest.mark.parametrize("shape", ["EXISTS", "IN", "comparison", "LATERAL"])
def test_an_outer_aggregate_in_a_nested_select_of_another_kind(
        clinic: Clinic, shape: str) -> None:
    P, V = clinic.Patient, clinic.Visit
    c = sa.select(sa.func.count(P.id).label("n")).select_from(V).where(
        V.id == 1).correlate(P)
    union = sa.union_all(c, _none())
    stmt = {
        "EXISTS": lambda: sa.select(P.email, sa.exists(
            sa.select(union.subquery().c.n))),
        "IN": lambda: sa.select(P.email, sa.literal(2).in_(union)),
        "comparison": lambda: sa.select(
            P.email, sa.literal(2) == union.scalar_subquery()),
        "LATERAL": lambda: sa.select(P.email, sa.select(
            c.lateral().c.n).scalar_subquery()),
    }[shape]().where(P.email == "ann@x.com")
    with Session(clinic.engine) as s:
        refused(lambda: s.execute(stmt), match="over the outer rows")


def test_an_aggregate_of_own_rows_in_a_union_a_from_or_a_cte_is_served(
        clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    own = sa.select(sa.func.count(V.id).label("n")).where(
        V.patient_id == P.id).correlate(P)
    patients = sa.select(sa.func.count(P.id).label("n")).correlate(None)
    one = sa.select(P.id).where(P.id == 1).correlate(None)
    mine = one.subquery()
    correlated = sa.select(sa.func.count(P.id).label("n")).select_from(
        V).where(V.id == 1).correlate(P).subquery()
    both = sa.select(sa.func.count(V.id + P.id - P.id)).where(
        V.patient_id == P.id).correlate(P)
    shapes = {
        "union_all": (sa.union_all(own, _none()), [2, 0]),
        "union_all, second branch": (sa.union_all(_none(), own), [2, 0]),
        "except": (sa.except_(own, _none()), [2, 0]),
        "of both": (sa.union_all(both, _none()), [2, 0]),
        "FROM": (sa.select(patients.subquery().c.n), [4, 4]),
        "FROM, a union": (sa.select(
            sa.union_all(patients, _none()).subquery().c.n), [4, 4]),
        # SQLAlchemy lets the one in FROM take nothing from beside it
        "FROM, beside fs_patient": (sa.select(correlated.c.n).select_from(
            P, correlated).where(P.id == 1).correlate(None), [4, 4]),
        "CTE": (sa.select(patients.cte("counted").c.n), [4, 4]),
        "over a FROM subquery": (
            sa.select(sa.func.count(mine.c.id)), [1, 1]),
        "beside an outer column": (sa.union_all(
            sa.select(P.id).select_from(V).where(V.id == 1).correlate(P),
            _none()), [2, 3]),
    }
    if DB == "sqlite":  # Postgres's FROM subquery cannot see the outer row
        shapes["FROM, correlated"] = (sa.select(own.subquery().c.n), [2, 0])
    with Session(clinic.engine) as s:
        for name, (q, want) in shapes.items():
            got = s.execute(sa.select(P.email, q.scalar_subquery()).where(
                P.email == "ann@x.com").order_by(P.id)).all()
            assert got == [("ann@x.com", n) for n in want], name


def test_a_subquery_that_reads_the_outer_table_anew_is_served(
        clinic: Clinic) -> None:
    """Listing the tables of `q` compiled it outside its statement, where its
    own subquery has nothing left to read, and SQLAlchemy raised that it
    "returned no FROM clauses due to auto-correlation"."""
    P, V = clinic.Patient, clinic.Visit
    whose = sa.select(sa.func.max(P.id)).where(P.id == V.patient_id)
    q = sa.select(P.id + V.id).where(
        V.id == 3, whose.scalar_subquery() == 1).scalar_subquery()
    with Session(clinic.engine) as s:
        assert s.execute(sa.select(P.email, q).where(
            P.email == "ann@x.com").order_by(P.id)).all() == [
                ("ann@x.com", 5), ("ann@x.com", 6)]


def test_a_column_of_no_table_that_reads_nothing_encrypted_is_served(
        clinic: Clinic) -> None:
    P = clinic.Patient
    for stmt, want in (
            (sa.select(P.id).where(sa.column("plain") == "x"), [2]),
            (sa.select(P.id).where(sa.column("email").is_(None)), [4]),
            (sa.select(P.id.label("email")).order_by(sa.column("email")),
             [1, 2, 3, 4]),
            (sa.select(sa.func.count(sa.column("email"))).select_from(P),
             [3]),
            (sa.select(P.id).where(P.plain.in_(sa.select(
                sa.column("plain")).select_from(clinic.Visit))).order_by(P.id),
             [1, 2, 4]),
            # a text() statement's columns are its own, not the table's
            (sa.select(P.id).where(P.plain.in_(sa.text(
                "SELECT 'x'").columns(sa.column("email", sa.String)))), [2])):
        assert _rows(clinic, stmt) == [(n,) for n in want]
    _rows(clinic, sa.select(P.id).order_by(sa.column("email_bidx")))


def _rows(clinic: Clinic, stmt: Any) -> list[Any]:
    with clinic.engine.connect() as c:
        return [tuple(r) for r in c.execute(stmt).all()]


ALL = ["bob@x.com", "ann@x.com", "ann@x.com", None]


def test_a_column_that_reaches_the_result_is_served(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    sub = sa.select(P.id, P.email).subquery()
    cte = sa.select(P.id, P.email).cte()
    shapes: dict[str, tuple[Any, list[Any]]] = {
        "column": (sa.select(P.email).order_by(P.id), ALL),
        "label": (sa.select(P.email.label("e")).order_by(P.id), ALL),
        "a subquery's": (sa.select(sub.c.email).order_by(sub.c.id), ALL),
        "a CTE's": (sa.select(cte.c.email).order_by(cte.c.id), ALL),
        "a scalar subquery": (
            sa.select(sa.select(P.email).where(
                P.id == V.patient_id).correlate(V).scalar_subquery()
                      ).select_from(V).order_by(V.id),
            ["ann@x.com", "ann@x.com", "bob@x.com"]),
        "union all": (
            sa.union_all(sa.select(P.email).where(P.id == 1),
                         sa.select(P.email).where(P.id == 2),
                         sa.select(sa.null())),
            ["bob@x.com", "ann@x.com", None]),
        "beside a plain label of its name": (
            sa.select(P.id.label("email")).order_by("email"), [1, 2, 3, 4]),
        "string order on a plain column": (
            sa.select(P.email).order_by("id"), ALL),
        "grouped by the key": (
            sa.select(P.email).where(P.id == 1).group_by(P.id),
            ["bob@x.com"]),
    }
    for name, (stmt, want) in shapes.items():
        assert [r[0] for r in _rows(clinic, stmt)] == want, name


def test_a_recursive_cte_is_served(clinic: Clinic) -> None:
    P = clinic.Patient
    base = sa.select(P.id, P.email).where(P.id == 1).cte(recursive=True)
    step = base.union_all(sa.select(P.id, P.email).where(
        P.id == base.c.id + 1))
    assert _rows(clinic, sa.select(step.c.email).order_by(step.c.id)) == [
        (e,) for e in ALL]


def test_null_tests_and_plain_counts_are_served(clinic: Clinic) -> None:
    P = clinic.Patient
    for cond, want in ((P.email == None, [4]),  # noqa: E711
                       (P.email.is_(None), [4]),
                       (P.email.is_not(None), [1, 2, 3]),
                       (sa.not_(P.email.is_(None)), [1, 2, 3]),
                       (sa.or_(P.email.is_(None), P.id == 1), [1, 4]),
                       (P.email_bidx.is_(None), [4])):
        assert [r[0] for r in _rows(clinic, sa.select(P.id).where(
            cond).order_by(P.id))] == want
    assert _rows(clinic, sa.select(
        sa.func.count(P.email), sa.func.count(P.email_bidx),
        sa.func.count(P.email).filter(P.id > 1),
        sa.func.count())) == [(3, 3, 2, 4)]
    assert _rows(clinic, sa.select(sa.case((P.email.is_(None), 0), else_=1)
                                   ).order_by(P.id)) == [(1,), (1,), (1,), (0,)]


def test_distinct_beside_the_primary_key_is_served(clinic: Clinic) -> None:
    """Rows equal on the key are one stored row, so its envelopes are equal
    too: the ORM's `select(Entity).join(...).distinct()` is exact."""
    P = clinic.Patient
    with Session(clinic.engine) as s:
        got = s.scalars(sa.select(P).join(P.visits).distinct()).all()
        assert sorted(p.id for p in got) == [1, 2]
        A = aliased(P)
        got = s.scalars(sa.select(A).join(A.visits).distinct()).all()
        assert sorted(p.id for p in got) == [1, 2]
    if DB == "postgres":
        assert len(_rows(clinic, sa.select(P.email).ext(
            postgresql.distinct_on(P.plain)))) == 4


@pytest.mark.filterwarnings("ignore:Column-expression-level unary distinct")
def test_distinct_of_the_primary_key_itself_is_served(clinic: Clinic) -> None:
    """`distinct(x)` first is a SELECT DISTINCT, so it is exact beside the
    key, the `x` in it included; in a function or a subquery it is theirs,
    and the select has no DISTINCT of its own (#575)."""
    P, V = clinic.Patient, clinic.Visit
    for key in (sa.distinct(P.id), sa.distinct(P.id).label("k")):
        assert sorted(_rows(clinic, sa.select(key, P.email).join(
            P.visits))) == [(1, "bob@x.com"), (2, "ann@x.com")]
    assert sorted(_rows(clinic, sa.select(
        sa.func.count(sa.distinct(V.room)), P.email).join(
            P.visits).group_by(P.id))) == [(1, "bob@x.com"),
                                           (2, "ann@x.com")]
    room = sa.select(sa.distinct(V.room)).where(V.id == 2).scalar_subquery()
    assert _rows(clinic, sa.select(room, P.email).where(
        P.id.in_([2, 3]))) == [("b", "ann@x.com")] * 2


def test_the_index_column_orders_groups_and_deduplicates(
        clinic: Clinic) -> None:
    """Spec §7.10's row for the sibling: it groups by index value."""
    P = clinic.Patient
    n = sa.select(sa.func.count(P.id)).group_by(P.email_bidx).order_by(
        P.email_bidx)
    assert sorted(r[0] for r in _rows(clinic, n)) == [1, 1, 2]
    assert len(_rows(clinic, sa.select(P.email_bidx).distinct())) == 3


def test_an_exists_select_list_is_never_read(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    inner = sa.select(P.email).where(P.id == V.patient_id, P.id == 1)
    assert _rows(clinic, sa.select(V.id).where(inner.exists())) == [(3,)]
    assert _rows(clinic, sa.select(P.id).where(P.visits.any(
        V.room == "b"))) == [(2,)]


def test_the_orms_own_statements_are_served(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    for option in (joinedload(P.visits), selectinload(P.visits),
                   subqueryload(P.visits)):
        with Session(clinic.engine) as s:
            got = s.scalars(sa.select(P).options(option).order_by(
                P.id)).unique().all()
            assert [p.email for p in got] == ALL
            assert [len(p.visits) for p in got] == [1, 2, 0, 0]
    with Session(clinic.engine) as s:
        v = s.scalars(sa.select(V).join(V.patient).options(
            contains_eager(V.patient)).order_by(V.id)).first()
        assert v is not None and v.patient.email == "ann@x.com"
        assert s.get(P, 1).email == "bob@x.com"
        assert s.execute(sa.select(Bundle("b", P.id, P.email)).order_by(
            P.id)).first()[0].email == "bob@x.com"  # type: ignore[index]
        assert s.query(P).filter(P.id == 1).first().email == "bob@x.com"
        assert s.query(P.email).order_by(P.id).limit(2).all() == [
            ("bob@x.com",), ("ann@x.com",)]
        assert s.query(P).count() == 4
        joined = sa.select(P.id, P.email).join(P.visits)
        assert len(s.execute(joined.with_only_columns(P.id)).all()) == 3
        lazy = s.scalars(sa.select(P).options(load_only(P.id)).where(
            P.id == 1)).one()
        assert lazy.email == "bob@x.com"
        s.expire_all()
        assert s.scalars(sa.select(P).options(undefer(P.email)).where(
            P.id == 2)).one().email == "ann@x.com"
        assert s.scalars(sa.select(P).from_statement(
            sa.select(P).where(P.id == 1))).one().email == "bob@x.com"
        assert s.scalars(sa.select(P).from_statement(sa.text(
            "SELECT * FROM fs_patient WHERE id = 1"))).one().id == 1


def test_returning_and_writes_that_do_not_read_are_served(
        clinic: Clinic) -> None:
    P = clinic.Patient
    with Session(clinic.engine) as s:
        got = s.scalars(sa.insert(P).returning(P), [
            {"id": 8, "email": "new@x.com"}]).one()
        assert got.email == "new@x.com"
        assert s.execute(sa.update(P).where(P.id == 8).values(plain="q")
                         .returning(P.email)).all() == [("new@x.com",)]
        assert s.execute(sa.delete(P).where(P.email.is_(None))
                         .returning(P.id, P.email)).all() == [(4, None)]


def test_statements_over_plain_columns_are_untouched(clinic: Clinic) -> None:
    V = clinic.Visit
    q = sa.select(V.room, sa.func.count()).group_by("room").having(
        sa.func.count() > 0).order_by(sa.desc("room")).limit(5)
    assert len(_rows(clinic, q)) == 3
    assert len(_rows(clinic, sa.union(sa.select(V.room), sa.select(
        V.room)))) == 3


# -- what connection.scalar() takes that is no SQL element (#575) ------------


@pytest.mark.skipif(DB != "postgres", reason="SQLite has no sequences")
def test_a_sequence_is_served(
        clinic: Clinic, make_engine: Callable[..., Any]) -> None:
    """Each raised AttributeError, the first on any engine of the process."""
    V = clinic.Visit
    seq = sa.Sequence("fs_reads_seq", start=100)
    with clinic.engine.begin() as c:
        seq.drop(c, checkfirst=True)
        seq.create(c)
        try:
            assert c.scalar(seq) == 100
            assert c.scalar(seq.next_value()) == 101
            assert c.scalar(sa.select(seq.next_value())) == 102
            c.execute(sa.insert(V).values(id=seq.next_value(), patient_id=1))
            assert c.scalar(sa.select(sa.func.max(V.id))) == 103
            with Session(c) as s:
                assert s.scalar(seq) == 104
        finally:
            seq.drop(c)
    with make_engine().begin() as c:  # one install() never saw
        seq.create(c)
        assert c.scalar(seq) == 100
        seq.drop(c)


def test_a_column_default_is_served_unless_it_reads_the_bytes(
        clinic: Clinic, make_engine: Callable[..., Any]) -> None:
    P = clinic.Patient
    reads = sa.ColumnDefault(sa.select(sa.func.max(P.email)).scalar_subquery())
    shows = sa.ColumnDefault(
        sa.select(P.email).where(P.id == 1).scalar_subquery())
    lookup = sa.ColumnDefault(
        sa.select(P.id).where(P.email == SECRET).scalar_subquery())
    with clinic.engine.connect() as c, Session(c) as s, \
            make_engine().connect() as other:
        for conn in (c, s, other):
            assert conn.scalar(sa.ColumnDefault(5)) == 5
            assert conn.scalar(sa.ColumnDefault(sa.literal(6) + 1)) == 7
        for default in (reads, shows, lookup):
            for conn in (c, s, other):
                refused(lambda conn=conn, default=default:  # type: ignore[misc]
                        conn.scalar(default))
