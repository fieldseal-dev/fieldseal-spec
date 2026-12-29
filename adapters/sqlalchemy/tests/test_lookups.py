"""Equality lookups and their re-verification (`docs/31` §3.1, §3.2, #553).

`clinic` holds three patients with a value, two of them the same. A pair of
values that really collide at the declared truncation is found by search, so
the re-verification is tested on a bucket and not on a stand-in.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import subprocess
import sys
from collections.abc import Callable, Iterator
from itertools import count
from typing import Any
from uuid import UUID

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext, Fieldseal, IndexDeclaration
from fieldseal.cache import CachePolicy
from fieldseal.errors import CommitmentInvalid, KeyUnavailable
from fieldseal.keyprovider import (
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    StaticKeyProvider,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import InvalidRequestError, StatementError
from sqlalchemy.orm import (
    Session,
    aliased,
    contains_eager,
    joinedload,
    load_only,
    selectinload,
    subqueryload,
    with_loader_criteria,
)

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    FieldsealUnindexable,
    IndexColumn,
    Override,
    fieldseal_table,
    tenant_scope,
)
from fieldseal_sqlalchemy.lookups import verify

from .conftest import (
    C_EMAIL,
    C_NOTE,
    C_SSN,
    DEK,
    INDEX_KEY,
    KEY_ID,
    T_PATIENT,
    Clinic,
    client_kwargs,
    clinic_classes,
    email_index,
    install,
)
from .test_reads import refused
from .test_value_path import _expected_index

SECRET = "SECRET-7f3a@x.com"
BUCKET = {"fieldseal_candidates": True}


def ids(clinic: Clinic, stmt: Any, **options: Any) -> list[int]:
    with Session(clinic.engine) as s:
        return sorted(p.id for p in s.scalars(
            stmt, execution_options=options).all())


@pytest.fixture
def pair(clinic: Clinic) -> tuple[str, str]:
    """Two values with one index value, stored as patients 11 and 12."""
    seen: dict[bytes, str] = {}
    for n in count():
        value = f"SECRET-{n}@x.com"
        index = _expected_index(clinic.client, value)
        if index in seen:
            break
        seen[index] = value
    with clinic.engine.begin() as c:
        c.execute(sa.insert(clinic.Patient.__table__), [
            {"id": 11, "email": seen[index], "plain": "p"},
            {"id": 12, "email": value, "plain": "p"}])
    return seen[index], value


# -- the rewrite -------------------------------------------------------------


def test_equality_in_every_spelling(clinic: Clinic) -> None:
    P = clinic.Patient
    A = aliased(P)
    for stmt in (sa.select(P).where(P.email == "ann@x.com"),
                 sa.select(P).where("ann@x.com" == P.email),
                 sa.select(P).filter_by(email="ann@x.com"),
                 sa.select(P).where(P.email_bidx == "ann@x.com"),
                 sa.select(A).where(A.email == "ann@x.com"),
                 sa.select(A).where(A.email_bidx == "ann@x.com"),
                 sa.select(P).where(P.email.in_(["ann@x.com", "zoe@x.com"])),
                 sa.select(P).where(P.email_bidx.in_(("ann@x.com",))),
                 sa.select(P).where(P.email.in_({"ann@x.com"})),
                 sa.select(P).where(P.email.in_(
                     v for v in ["ann@x.com"])),
                 sa.select(P).where(P.email == "ann@x.com", P.id > 0),
                 sa.select(P).where(sa.and_(P.email == "ann@x.com",
                                            P.email == "ann@x.com")),
                 sa.select(P).where(sa.or_(P.email == "ann@x.com"))):
        assert ids(clinic, stmt) == [2, 3]
    assert ids(clinic, sa.select(P).where(
        P.email.in_(["ann@x.com", "bob@x.com"]))) == [1, 2, 3]
    assert ids(clinic, sa.select(P).where(P.email == "zoe@x.com")) == []
    assert ids(clinic, sa.select(P).where(P.email.in_([]))) == []
    assert ids(clinic, sa.select(P).where(P.email == "ann@x.com",
                                          P.email == "bob@x.com")) == []


def test_both_spellings_build_one_predicate(clinic: Clinic) -> None:
    P = clinic.Patient
    assert str(P.email == SECRET) == str(P.email_bidx == SECRET) \
        == "fs_patient.email_bidx = :param_1"
    assert SECRET not in repr((P.email == SECRET).compile().params)


def test_equality_is_the_indexs_own(clinic: Clinic) -> None:
    """Spec §7.5: on `nfc-casefold-v1` a query matches another spelling of
    one value, because the index already merged them."""
    P = clinic.Patient
    with Session(clinic.engine) as s:
        s.add(P(id=20, email="Jos\u00c9@x.com"))
        s.commit()
        got = s.scalars(sa.select(P).where(
            P.email == "jose\u0301@X.com")).one()
        assert got.id == 20 and got.email == "Jos\u00c9@x.com"


def test_core_tables_through_a_session(clinic: Clinic) -> None:
    t = clinic.Patient.__table__
    a = t.alias("pp")
    with Session(clinic.engine) as s:
        rows = s.execute(sa.select(t.c.id, t.c.email).where(
            t.c.email == "bob@x.com")).all()
        assert rows == [(1, "bob@x.com")]
        assert s.execute(sa.select(a).where(
            a.c.email == "bob@x.com")).one().plain == "bob@x.com"


def test_results_keep_their_shape(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    q = sa.select(P).where(P.email == "bob@x.com")
    with Session(clinic.engine) as s:
        assert s.scalars(q).first().id == 1
        assert s.scalars(q).one().id == 1
        assert s.execute(q).scalar_one().id == 1
        assert s.scalar(q).id == 1
        assert s.scalars(q.where(P.id == 9)).one_or_none() is None
        rows = s.execute(sa.select(P.id, P.email.label("e"), P.plain).where(
            P.email == "ann@x.com").order_by(P.id.desc()))
        assert list(rows.keys()) == ["id", "e", "plain"]
        got = rows.all()
        assert [tuple(r) for r in got] == [(3, "ann@x.com", None),
                                           (2, "ann@x.com", "x")]
        assert got[0].e == "ann@x.com" and got[0]._mapping[P.id] == 3
        assert s.execute(sa.select(P, V.room).join(P.visits).where(
            P.email == "ann@x.com").order_by(V.id)).all() == [
                (s.get(P, 2), "ann@x.com"), (s.get(P, 2), "b")]
        assert [p.id for p in s.scalars(sa.select(P).join(P.visits).where(
            P.email == "ann@x.com"))] == [2, 2]
        chunks = s.scalars(sa.select(P).where(
            P.email == "ann@x.com").order_by(P.id)).partitions(1)
        assert [[p.id for p in c] for c in chunks] == [[2], [3]]


def test_the_legacy_query(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    with Session(clinic.engine) as s:
        q = s.query(P).filter(P.email == "ann@x.com").order_by(P.id)
        assert [p.id for p in q.all()] == [2, 3]
        assert [p.id for p in q] == [2, 3]
        assert s.query(P).filter_by(email="bob@x.com").one().id == 1
        assert s.query(P.id, P.email).filter(P.email == "bob@x.com").all() \
            == [(1, "bob@x.com")]
        assert [p.id for p in s.query(P).join(V).filter(
            P.email == "ann@x.com").all()] == [2]
        refused(lambda: q.first(), match="LIMIT")
        refused(lambda: q.count())


def test_loader_options_beside_a_lookup(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    q = sa.select(P).where(P.email == "ann@x.com").order_by(P.id)
    with Session(clinic.engine) as s:
        got = s.scalars(q.options(selectinload(P.visits))).all()
        assert [[v.id for v in p.visits] for p in got] == [[1, 2], []]
    with Session(clinic.engine) as s:
        got = s.scalars(q.options(joinedload(P.visits))).unique().all()
        assert [[v.id for v in p.visits] for p in got] == [[1, 2], []]
    with Session(clinic.engine) as s:  # SQLAlchemy's own rule is kept
        with pytest.raises(InvalidRequestError, match="unique"):
            s.scalars(q.options(joinedload(P.visits))).all()
        assert [p.id for p in s.query(P).filter(
            P.email == "ann@x.com").options(joinedload(P.visits)).order_by(
                P.id)] == [2, 3]
    with Session(clinic.engine) as s:
        v = s.scalars(sa.select(V).join(V.patient).options(contains_eager(
            V.patient)).add_columns(P.email).where(
                P.email == "bob@x.com")).one()
        assert v.id == 3 and v.patient.id == 1
    with Session(clinic.engine) as s:
        # the source is fetched by the statement, so an entity that does not
        # load it is still checked
        lazy = s.scalars(sa.select(P).where(P.email == "bob@x.com").options(
            load_only(P.plain))).one()
        assert "email" not in sa.inspect(lazy).dict
        assert lazy.email == "bob@x.com"
    with Session(clinic.engine) as s:
        # subqueryload() repeats the lookup inside its own statement
        refused(lambda: s.scalars(q.options(subqueryload(P.visits))).all(),
                match="subquery")
        # and under a joinedload() only a join along a relationship names it
        below = q.options(joinedload(P.visits).subqueryload(V.patient))
        refused(lambda: s.scalars(below).unique().all(),
                match="in a subquery or a CTE")
    with Session(clinic.engine) as s:
        got = s.scalars(below, execution_options=BUCKET).unique().all()
        assert [p.id for p in got] == [2, 3]
        assert [v.patient.id for v in got[0].visits] == [2, 2]


def test_a_lookup_in_a_subquery_a_loader_option_names(clinic: Clinic) -> None:
    """`joinedload()` joins it in outer, so no option lifts it; a loader with
    a statement of its own reads it as any subquery (#643). A lookup of the
    outer select is verified beside a subquery that holds none."""
    P, V = clinic.Patient, clinic.Visit
    A = aliased(P, sa.select(P).where(P.email == "bob@x.com").subquery())
    to_it = V.patient.of_type(A)
    for q in (sa.select(V).options(joinedload(to_it)),
              sa.select(V).options(joinedload(to_it, innerjoin=True)),
              sa.select(P).options(joinedload(P.visits).joinedload(to_it))):
        for options in ({}, BUCKET):
            with Session(clinic.engine) as s:
                e = refused(lambda q=q, o=options: s.scalars(  # type: ignore[misc]
                    q, execution_options=o).unique().all(),
                    match="joinedload")
                assert "fieldseal_candidates" not in str(e)
    outer = sa.select(V).outerjoin(to_it).options(contains_eager(to_it))
    with Session(clinic.engine) as s:
        refused(lambda: s.scalars(outer, execution_options=BUCKET).all(),
                match="outer join")
    q = sa.select(V).options(selectinload(to_it)).order_by(V.id)
    with Session(clinic.engine) as s:
        refused(lambda: s.scalars(q).all(), match="in a subquery or a CTE")
    with Session(clinic.engine) as s:
        got = s.scalars(q, execution_options=BUCKET).all()
        assert [v.patient and v.patient.id for v in got] == [None, None, 1]
    B = aliased(P, sa.select(P).where(P.plain == "x").subquery())
    q = sa.select(P).where(P.email == "ann@x.com").order_by(P.id).options(
        joinedload(P.visits).joinedload(V.patient.of_type(B)))
    with Session(clinic.engine) as s:
        got = s.scalars(q).unique().all()
        assert [[v.patient.id for v in p.visits] for p in got] == [[2, 2], []]


def test_a_lookup_in_a_join_condition(clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    with Session(clinic.engine) as s:
        got = s.execute(sa.select(V.id, P.email).join(P, sa.and_(
            P.id == V.patient_id, P.email == "ann@x.com")).order_by(V.id))
        assert got.all() == [(1, "ann@x.com"), (2, "ann@x.com")]
        got = s.execute(sa.select(V.id, P.email).join(V.patient.and_(
            P.email == "bob@x.com")))
        assert got.all() == [(3, "bob@x.com")]


# -- re-verification ---------------------------------------------------------


def test_a_collision_is_dropped(clinic: Clinic, pair: tuple[str, str]) -> None:
    P = clinic.Patient
    a, b = pair
    for value, want in ((a, [11]), (b, [12])):
        for q in (sa.select(P).where(P.email == value),
                  sa.select(P).where(P.email_bidx == value),
                  sa.select(P).where(P.email.in_([value, "zoe@x.com"]))):
            assert ids(clinic, q) == want
            assert ids(clinic, q, **BUCKET) == [11, 12]
            assert ids(clinic, q.execution_options(**BUCKET)) == [11, 12]
    assert ids(clinic, sa.select(P).where(P.email.in_(pair))) == [11, 12]
    # each term is checked on its own
    assert ids(clinic, sa.select(P).where(P.email == a, P.email == b)) == []


def test_a_core_connection_never_returns_the_bucket(
        clinic: Clinic, pair: tuple[str, str]) -> None:
    P = clinic.Patient
    q = sa.select(P.id, P.email).where(P.email == pair[0]).order_by(P.id)
    with clinic.engine.connect() as c:
        refused(lambda: c.execute(q), match="Core connection")
        got = c.execute(q, execution_options=BUCKET).all()
        assert [r.id for r in got] == [11, 12]
        c2 = c.execution_options(**BUCKET)
        assert len(c2.execute(q).all()) == 2


def test_only_true_asks_for_the_bucket(clinic: Clinic) -> None:
    P = clinic.Patient
    q = sa.select(P.id).where(P.email == "bob@x.com")
    with clinic.engine.connect() as c:
        for value in (False, None, 1, "yes"):
            refused(lambda value=value: c.execute(  # type: ignore[misc]
                q, execution_options={"fieldseal_candidates": value}))


def test_the_row_is_checked_not_the_object(clinic: Clinic) -> None:
    """Second review of #553: an object already in the session keeps the
    value it was loaded with, so checking it would drop a true match, or
    keep a false one."""
    P = clinic.Patient
    with Session(clinic.engine, expire_on_commit=False) as s:
        old = s.get(P, 1)
        s.commit()
        with Session(clinic.engine) as other:
            other.get(P, 1).email = "new@x.com"
            other.commit()
        assert old.email == "bob@x.com"  # not refreshed
        assert s.scalars(sa.select(P).where(
            P.email == "new@x.com")).all() == [old]
        assert s.scalars(sa.select(P).where(
            P.email == "bob@x.com")).all() == []


def test_values_the_normalizer_refuses_are_told_apart(
        make_engine: Callable[..., Engine]) -> None:
    """Spec §7.5's second half: under `on_unindexable="bucket"` every refused
    value shares one marker, and only their raw bytes tell them apart. The
    core's `normalize` raises on each of them."""
    Base, P, _ = clinic_classes(
        on_unindexable="bucket", unindexable_override=Override(
            reason="test", approved_by="test", date="2026-12-28"))
    engine = make_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        install(engine, metadata=Base.metadata, client=client_kwargs())
        one, two = "SECRET\u0378a", "SECRET\u0378A"  # U+0378 is unassigned
        with Session(engine) as s:
            s.add_all([P(id=1, email=one), P(id=2, email=two),
                       P(id=3, email="secreta")])
            s.commit()
            for value, want in ((one, [1]), (two, [2]), ("secretA", [3]),
                                ("other\u0378", [])):
                q = sa.select(P.id, P.email).where(P.email == value)
                assert [r.id for r in s.execute(q)] == want
            q = sa.select(P.id).where(P.email == one).order_by(P.id)
            assert s.scalars(q, execution_options=BUCKET).all() == [1, 2]
            assert [r.id for r in s.execute(sa.select(P.id, P.email).where(
                P.email.in_([one, "secreta"])).order_by(P.id))] == [1, 3]
    finally:
        Base.metadata.drop_all(engine)
        Base.registry.dispose()


# -- shapes the rows of which cannot be checked ------------------------------

Shape = Callable[[Any, Any], Any]
V1 = "SECRET-7f3a@x.com"

#: Refused by default; `fieldseal_candidates` lifts it.
BY_REQUEST: dict[str, Shape] = {
    "or": lambda P, V: sa.select(P).where(
        sa.or_(P.email == V1, P.id == 1)),
    "or, inside and": lambda P, V: sa.select(P).where(
        P.id > 0, (P.email == V1) | (P.id == 1)),
    "exists": lambda P, V: sa.select(V).where(
        sa.exists().where(P.id == V.patient_id, P.email == V1)),
    "has()": lambda P, V: sa.select(V).where(V.patient.has(P.email == V1)),
    "in subquery": lambda P, V: sa.select(V).where(
        V.patient_id.in_(sa.select(P.id).where(P.email == V1))),
    "in a distinct subquery": lambda P, V: sa.select(V).where(
        V.patient_id.in_(sa.select(P.id).where(P.email == V1).distinct())),
    "from subquery": lambda P, V: sa.select(
        sa.select(P.id).where(P.email == V1).subquery()),
    "cte": lambda P, V: sa.select(
        sa.select(P.id).where(P.email == V1).cte()),
    "union": lambda P, V: sa.union(
        sa.select(P.id).where(P.email == V1), sa.select(V.id)),
    "union all": lambda P, V: sa.union_all(
        sa.select(P.id).where(P.email == V1), sa.select(V.id)),
    "intersect": lambda P, V: sa.intersect(
        sa.select(P.id).where(P.email == V1), sa.select(P.id)),
    "limit": lambda P, V: sa.select(P).where(P.email == V1).limit(1),
    "offset": lambda P, V: sa.select(P).where(
        P.email == V1).limit(5).offset(1),
    "slice": lambda P, V: sa.select(P).where(P.email == V1).slice(0, 2),
    "fetch": lambda P, V: sa.select(P).where(
        P.email == V1).order_by(P.id).limit(3),
    "distinct": lambda P, V: sa.select(P).where(P.email == V1).distinct(),
    "distinct(x)": lambda P, V: sa.select(
        sa.distinct(P.id), P.email).where(P.email == V1),
    "count(*)": lambda P, V: sa.select(sa.func.count()).select_from(
        P).where(P.email == V1),
    "count(E)": lambda P, V: sa.select(sa.func.count(P.email)).where(
        P.email == V1),
    "max beside the source": lambda P, V: sa.select(
        P.email, sa.func.max(P.id)).where(P.email == V1).group_by(P.id),
    "group by": lambda P, V: sa.select(P.id, P.email).where(
        P.email == V1).group_by(P.id),
    "a raw SQL count": lambda P, V: sa.select(P.email, sa.literal_column(
        "count(*) OVER ()")).where(P.email == V1),
    "a text() count": lambda P, V: sa.select(P.email, sa.text(
        "count(*) OVER ()")).where(P.email == V1),
    "window": lambda P, V: sa.select(P.email, sa.func.row_number().over(
        order_by=P.id)).where(P.email == V1),
    "the source not selected": lambda P, V: sa.select(P.id).where(
        P.email == V1),
    "a joined entity not selected": lambda P, V: sa.select(V).join(
        V.patient).where(P.email == V1),
    "another alias selected": lambda P, V: (lambda A: sa.select(A).join(
        P, P.id == A.id).where(P.email == V1))(aliased(P)),
    "from_statement": lambda P, V: sa.select(P).from_statement(
        sa.select(P).where(P.email == V1)),
}

#: Refused whatever the options say: spec §10.2 (G24), and writes.
NEVER: dict[str, Shape] = {
    "not": lambda P, V: sa.select(P.id).where(~(P.email == V1)),
    "not in": lambda P, V: sa.select(P.id).where(
        sa.not_(P.email.in_([V1]))),
    "not and": lambda P, V: sa.select(P.id).where(
        sa.not_(sa.and_(P.email == V1, P.id == 1))),
    "not or": lambda P, V: sa.select(P.id).where(
        ~sa.or_(P.email == V1, P.id == 1)),
    "== false": lambda P, V: sa.select(P.id).where(
        (P.email == V1) == sa.false()),
    "is not true": lambda P, V: sa.select(P.id).where(
        (P.email == V1).is_not(sa.true())),
    "!=": lambda P, V: sa.select(P.id).where(P.email != V1),
    "not_in": lambda P, V: sa.select(P.id).where(P.email.not_in([V1])),
    "not exists": lambda P, V: sa.select(V.id).where(
        ~sa.exists().where(P.id == V.patient_id, P.email == V1)),
    "not any": lambda P, V: sa.select(V.id).where(
        ~V.patient.has(P.email == V1)),
    "not in a subquery": lambda P, V: sa.select(V.id).where(
        V.patient_id.not_in(sa.select(P.id).where(P.email == V1))),
    "except": lambda P, V: sa.except_(
        sa.select(P.id), sa.select(P.id).where(P.email == V1)),
    "outer join": lambda P, V: sa.select(V.id).outerjoin(P, sa.and_(
        P.id == V.patient_id, P.email == V1)).where(P.id.is_(None)),
    "a full join after it": lambda P, V: sa.select(V.id, P.email).join(
        P, sa.and_(P.id == V.patient_id, P.email == V1)).join(
            aliased(V), sa.true(), full=True),
    "a full join after select_from(join)": lambda P, V: sa.select(
        V.id, P.email).select_from(sa.join(V, P, sa.and_(
            P.id == V.patient_id, P.email == V1))).join(
                aliased(V), sa.true(), full=True),
    "a full join after a subquery": lambda P, V: (lambda q: sa.select(
        q.c.id, V.id).select_from(q).join(
            V, V.patient_id == q.c.id, full=True))(
                sa.select(P.id).where(P.email == V1).subquery()),
    "a full join after a selected subquery": lambda P, V: (
        lambda A: sa.select(A).join(V, V.patient_id == A.id, full=True))(
            aliased(P, sa.select(P).where(P.email == V1).subquery())),
    "a full join after with_only_columns": lambda P, V: sa.select(V).join(
        P, sa.and_(P.id == V.patient_id, P.email == V1)).with_only_columns(
            V.id, P.email).join(aliased(V), sa.true(), full=True),
    "outer join, from_": lambda P, V: sa.select(V.id).select_from(
        sa.outerjoin(V, P, sa.and_(P.id == V.patient_id, P.email == V1))),
    "outer join of a subquery": lambda P, V: (lambda q: sa.select(
        V.id).outerjoin(q, q.c.id == V.patient_id).where(q.c.id.is_(None)))(
            sa.select(P.id).where(P.email == V1).subquery()),
    "having": lambda P, V: sa.select(P.plain).where(P.email == V1).group_by(
        P.plain).having(sa.func.count() < 2),
    "a limited subquery": lambda P, V: sa.select(V.id).where(
        V.patient_id.in_(sa.select(P.id).where(P.email == V1).limit(1))),
    "a counted subquery": lambda P, V: (lambda q: sa.select(q.c.n).where(
        q.c.n < 2))(sa.select(sa.func.count().label("n")).select_from(
            P).where(P.email == V1).subquery()),
    "a scalar subquery": lambda P, V: sa.select(V.id).where(
        sa.select(sa.func.count()).select_from(P).where(
            P.email == V1).scalar_subquery() < 2),
    "case": lambda P, V: sa.select(P.id).where(
        sa.case((P.email == V1, 0), else_=1) == 1),
    "the select list": lambda P, V: sa.select(P.id, P.email == V1),
    "order by": lambda P, V: sa.select(P.id).order_by(P.email == V1),
    "update": lambda P, V: sa.update(P).where(P.email == V1).values(
        plain="gone"),
    "update from": lambda P, V: sa.update(V).where(
        V.patient_id == P.id, P.email == V1).values(room="gone"),
    "delete": lambda P, V: sa.delete(P).where(P.email == V1),
    "delete by a subquery": lambda P, V: sa.delete(V).where(
        V.patient_id.in_(sa.select(P.id).where(P.email == V1))),
    "insert from select": lambda P, V: sa.insert(V).from_select(
        ["id", "patient_id"], sa.select(P.id + 50, P.id).where(
            P.email == V1)),
}


@pytest.mark.filterwarnings("ignore:Column-expression-level unary distinct")
@pytest.mark.parametrize("name", BY_REQUEST)
def test_a_shape_whose_rows_cannot_be_checked(
        clinic: Clinic, name: str) -> None:
    P, V = clinic.Patient, clinic.Visit
    with Session(clinic.engine) as s, clinic.engine.connect() as c:
        for run in (s.execute, c.execute):
            e = refused(lambda run=run: run(  # type: ignore[misc]
                BY_REQUEST[name](P, V)))
            assert "Patient.email" in str(e)
        s.execute(BY_REQUEST[name](P, V), execution_options=BUCKET).all()
        c.execute(BY_REQUEST[name](P, V), execution_options=BUCKET).all()


@pytest.mark.parametrize("name", NEVER)
def test_a_shape_no_option_lifts(clinic: Clinic, name: str) -> None:
    """On a Core connection with `fieldseal_candidates=True` no listener runs
    and no token is asked for, so the hook alone must refuse these (second
    review of #553). The message must not name the option (spec §10.2)."""
    P, V = clinic.Patient, clinic.Visit
    for options in ({}, BUCKET):
        with Session(clinic.engine) as s, clinic.engine.connect() as c:
            for run in (s.execute, c.execute):
                e = refused(lambda run=run, options=options:  # type: ignore[misc]
                            run(NEVER[name](P, V), execution_options=options))
                assert "candidates" not in str(e)
                assert "bucket" in str(e)
    assert ids(clinic, sa.select(P)) == [1, 2, 3, 4]


def test_streaming_is_refused(clinic: Clinic) -> None:
    P = clinic.Patient
    q = sa.select(P).where(P.email == V1)
    with Session(clinic.engine) as s:
        for options in ({"yield_per": 2}, {"stream_results": True}):
            refused(lambda options=options: s.execute(  # type: ignore[misc]
                q, execution_options=options), match="streamed")
        refused(lambda: s.query(P).filter(P.email == V1).yield_per(2).all(),
                match="streamed")


def test_a_scalar_function_is_not_an_aggregate(clinic: Clinic) -> None:
    P = clinic.Patient
    with Session(clinic.engine) as s:
        got = s.execute(sa.select(P.email, sa.func.upper(P.plain)).where(
            P.email == "ann@x.com").order_by(sa.func.lower(P.plain))).all()
        assert sorted(got, key=str) == [("ann@x.com", "X"),
                                        ("ann@x.com", None)]


def test_raw_sql_that_calls_nothing_is_not_an_aggregate(
        clinic: Clinic) -> None:
    P = clinic.Patient
    with Session(clinic.engine) as s:
        assert s.execute(sa.select(P.email, sa.literal_column("1")).where(
            P.email == "ann@x.com").order_by(sa.text("fs_patient.id"))
            ).all() == [("ann@x.com", 1)] * 2


# -- operands and declarations ------------------------------------------------


def test_an_operand_that_is_not_a_plain_value_is_refused(
        clinic: Clinic) -> None:
    P, V = clinic.Patient, clinic.Visit
    for build in (lambda: P.email == sa.bindparam("x", SECRET),
                  lambda: P.email == sa.literal(SECRET),
                  lambda: P.email == sa.func.lower(SECRET),
                  lambda: P.email == sa.select(V.room).scalar_subquery(),
                  lambda: P.email.in_(sa.select(V.room)),
                  lambda: P.email.in_([sa.literal(SECRET)]),
                  lambda: P.email.in_(sa.bindparam("x", expanding=True)),
                  lambda: P.email.in_(SECRET),
                  lambda: P.email.in_([SECRET, None]),
                  lambda: P.email_bidx.in_(sa.select(P.email_bidx))):
        refused(build)
    refused(lambda: P.email == V.room, match="plain Python value")
    refused(lambda: ids(clinic, sa.select(P).join(
        V, P.email == V.__table__.c.room)), match="another column")
    sub = sa.select(P.id, P.email, P.email_bidx).subquery()
    refused(lambda: sub.c.email == SECRET, match="subquery")
    refused(lambda: P.email.label("e") == SECRET, match="label")


def test_a_value_of_the_wrong_type_is_refused_as_itself(
        clinic: Clinic) -> None:
    P = clinic.Patient
    for value in (5, b"SECRET", True):
        refused(lambda value=value: ids(  # type: ignore[misc]
            clinic, sa.select(P).where(P.email == value)), match="takes str")


def test_an_unindexable_value_is_refused_in_its_own_words(
        clinic: Clinic) -> None:
    P = clinic.Patient
    q = sa.select(P).where(P.email == "SECRET\u0378@x.com")
    for options in ({}, BUCKET):
        with pytest.raises(FieldsealUnindexable) as e:
            ids(clinic, q, **options)
        assert "U+0378" in str(e.value) and "SECRET" not in str(e.value)
        assert "looked up" in str(e.value) and "written" not in str(e.value)
        assert "search for" in e.value.user_message
        assert "save" not in e.value.user_message


def test_every_logical_type_can_be_looked_up(
        make_engine: Callable[..., Engine]) -> None:
    """The operand is the rendering that was encrypted (spec §3.6), so
    `Decimal("1.50")` finds `Decimal("1.5")`."""
    from decimal import Decimal

    values: list[tuple[type[Any], Any, Any]] = [
        (int, 7, 7), (bytes, b"\xff\x00", b"\xff\x00"),
        (Decimal, Decimal("1.5"), Decimal("1.50")),
        (dt.date, dt.date(2026, 12, 28), dt.date(2026, 12, 28)),
        (dt.datetime,
         dt.datetime(2026, 12, 28, 6, tzinfo=dt.UTC),
         dt.datetime(2026, 12, 28, 0, tzinfo=dt.timezone(
             dt.timedelta(hours=-6))))]
    for kind, stored, asked in values:
        md = sa.MetaData()
        t = sa.Table(
            "fs_typed", md, sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("v", Encrypted(kind, column=C_SSN)),
            sa.Column("v_bidx", IndexColumn(email_index(
                source="v", normalize="identity"))),
            info=fieldseal_table(T_PATIENT))
        engine = make_engine()
        md.drop_all(engine)
        md.create_all(engine)
        install(engine, metadata=md, client=client_kwargs())
        with Session(engine) as s:
            s.execute(t.insert(), [{"id": 1, "v": stored}])
            assert s.execute(sa.select(t).where(t.c.v == asked)).one().id == 1
            s.rollback()
        md.drop_all(engine)


def test_a_column_with_no_serving_index(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    t = sa.Table(
        "fs_built", md, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("email", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_new", IndexColumn(email_index(building=True))),
        sa.Column("note", Encrypted(str, column=C_NOTE)),
        info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    install(engine, metadata=md, client=client_kwargs())
    refused(lambda: t.c.email == SECRET, match="13.4")
    refused(lambda: t.c.email_new == SECRET, match="13.4")
    refused(lambda: t.c.email_new.in_([SECRET]), match="building")
    refused(lambda: t.c.note == SECRET, match="declares no blind index")


def test_the_hook_refuses_a_building_index_too(
        clinic: Clinic) -> None:
    """The comparator refuses it first; the hook's check is below it, and no
    option lifts it."""
    P = clinic.Patient
    q = sa.select(P.id).where(P.email == SECRET)
    binding = P.__table__.c.email_bidx.type._slot.binding
    binding.building = True
    with clinic.engine.connect() as c:
        e = refused(lambda: c.execute(q, execution_options=BUCKET),
                    match="building=True")
    assert "candidates" not in str(e)


def test_the_serving_index_is_the_one_used(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    t = sa.Table(
        "fs_two", md, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("email", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_v2", IndexColumn(email_index(
            index_id="exact-v2", normalize="identity", building=True))),
        sa.Column("email_bidx", IndexColumn(email_index())),
        info=fieldseal_table(T_PATIENT))
    assert "email_bidx" in str(t.c.email == SECRET)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md, client=client_kwargs())
    with Session(engine) as s:
        s.execute(t.insert(), [{"id": 1, "email": "Ann"}])
        assert s.execute(sa.select(t).where(t.c.email == "ann")).one().id == 1
    md.drop_all(engine)


def test_an_expression_built_before_install(
        make_engine: Callable[..., Engine]) -> None:
    """Second review of #553: the index is found from the declarations, so a
    query at module level is built; run without `install()`, it is refused."""
    Base, P, _ = clinic_classes()
    q = sa.select(P).where(P.email == "SECRET-1")
    engine = make_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as s:
            with pytest.raises((FieldsealNotSupported, StatementError)) as e:
                s.scalars(q).all()
            assert "SECRET" not in str(e.value)
        install(engine, metadata=Base.metadata, client=client_kwargs())
        with Session(engine) as s:
            s.add(P(id=1, email="SECRET-1"))
            s.commit()
            assert s.scalars(q).one().id == 1
    finally:
        Base.metadata.drop_all(engine)
        Base.registry.dispose()


# -- one execution, one tenant, one derivation --------------------------------


@pytest.fixture
def notes(make_engine: Callable[..., Engine], md: sa.MetaData
          ) -> Iterator[tuple[Engine, sa.Table, Fieldseal]]:
    t = sa.Table(
        "fs_note", md, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("tenant", sa.String(50)),
        sa.Column("note", Encrypted(str, column=C_NOTE, tenant_bound=True)),
        sa.Column("note_bidx", IndexColumn(email_index(source="note"))),
        info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    with engine.begin() as c:
        for n, tenant in enumerate(("acme", "globex"), 1):
            with tenant_scope(tenant):
                c.execute(t.insert(), [
                    {"id": n, "tenant": tenant, "note": "SECRET"}])
    yield engine, t, client
    md.drop_all(engine)


def test_one_cached_statement_serves_two_tenants(
        notes: tuple[Engine, sa.Table, Fieldseal]) -> None:
    engine, t, _ = notes

    def q(tenant: str) -> Any:
        return sa.select(t.c.id, t.c.note).where(
            t.c.note == "SECRET", t.c.tenant == tenant)

    with Session(engine) as s:
        hits = []
        event.listen(engine, "before_cursor_execute", lambda c, cu, st, pa,
                     context, m: hits.append(context.cache_hit.name))
        for tenant, want in (("acme", 1), ("globex", 2), ("acme", 1)):
            with tenant_scope(tenant):
                assert s.execute(q(tenant)).all() == [(want, "SECRET")]
        assert hits[1:] == ["CACHE_HIT", "CACHE_HIT"]
        refused(lambda: s.execute(q("acme")), match="no tenant is set")
        refused(lambda: s.execute(q("acme"), execution_options=BUCKET),
                match="no tenant is set")


def test_a_tenant_bound_lookup_needs_the_tenant_filter(
        notes: tuple[Engine, sa.Table, Fieldseal]) -> None:
    """An index value is short, so another tenant's row can share the bucket.
    It cannot be decrypted under this tenant, and is not dropped in silence,
    which would hide a damaged row too: the statement has to leave it out."""
    engine, t, client = notes

    def index(tenant: str, value: str) -> bytes:
        return client.blind_index(value, FieldContext(
            table_uuid=UUID(T_PATIENT).bytes, column_uuid=UUID(C_NOTE).bytes,
            purpose="encrypt", tenant_id=tenant.encode(),
            row_id=None).for_index("exact"))

    wanted = index("acme", "SECRET")
    other = next(v for v in (f"SECRET-{n}" for n in count())
                 if index("globex", v) == wanted)
    with engine.begin() as c, tenant_scope("globex"):
        c.execute(t.insert(), [{"id": 3, "tenant": "globex", "note": other}])
    q = sa.select(t.c.id, t.c.note).where(t.c.note == "SECRET")
    with Session(engine) as s, tenant_scope("acme"):
        with pytest.raises(CommitmentInvalid) as e:
            s.execute(q).all()
        assert e.value.code == "COMMITMENT_INVALID"
        names_the_filter(e)
        assert s.execute(q.where(t.c.tenant == "acme")).all() \
            == [(1, "SECRET")]
        # Only the lookup's error says so: a plain read across tenants fails
        # for a reason the hint would not describe.
        with pytest.raises(CommitmentInvalid) as e:
            s.execute(sa.select(t.c.note)).all()
        assert FILTER not in str(e.value)


FILTER = "filter on your own plaintext tenant column"


def names_the_filter(e: pytest.ExceptionInfo[Any]) -> None:
    message = str(e.value)
    assert message.count(FILTER) == 1
    assert "SECRET" not in message
    # Another tenant's row is blamed on a condition the reader can check, since
    # the query may already have the filter; a missing key of the tenant's own
    # comes before it.
    assert message.index(FILTER) < message.index("another tenant's row")
    own_key = message.find("a key of the tenant in scope is not available")
    if isinstance(e.value, KeyUnavailable):
        assert 0 < own_key < message.index(FILTER)
    else:
        assert own_key == -1


class _Down(StaticKeyProvider):
    """Raises one stored error each time, as a circuit breaker can."""

    error: KeyUnavailable | None = None
    index_error: KeyUnavailable | None = None

    def decryption_keys(self, *args: Any, **kwargs: Any) -> Any:
        if self.error is not None:
            raise self.error
        return super().decryption_keys(*args, **kwargs)

    def index_key(self, *args: Any, **kwargs: Any) -> Any:
        if self.index_error is not None:
            raise self.index_error
        return super().index_key(*args, **kwargs)


def test_what_the_tenant_hint_is_not_about(
        md: sa.MetaData, make_engine: Callable[..., Engine]) -> None:
    """A lookup on a column that is not tenant-bound, a damaged column that is
    not, and a provider's stored error on a later read keep the core's message.
    A related row, loaded with a row that is the tenant's own, does not."""
    registry = sa.orm.registry(metadata=md)

    @registry.mapped
    class Owner:
        __tablename__ = "fs_owner"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id = sa.Column(sa.Integer, primary_key=True)
        tenant = sa.Column(sa.String(50))
        note = sa.Column(Encrypted(str, column=C_NOTE, tenant_bound=True))
        note_bidx = sa.Column(IndexColumn(email_index(source="note")))
        email = sa.Column(Encrypted(str, column=C_EMAIL))
        email_bidx = sa.Column(IndexColumn(email_index()))
        kids = sa.orm.relationship("Kid")

    @registry.mapped
    class Kid:
        __tablename__ = "fs_kid"
        __table_args__ = {"info": fieldseal_table(C_SSN)}
        id = sa.Column(sa.Integer, primary_key=True)
        owner_id = sa.Column(sa.ForeignKey("fs_owner.id"))
        note = sa.Column(Encrypted(str, column=C_NOTE, tenant_bound=True))

    provider = _Down(key_id=KEY_ID, tenant_dek=DEK, tenant_index_key=INDEX_KEY)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md,
            client={**client_kwargs(), "key_provider": provider})
    for n, tenant in enumerate(("acme", "globex"), 1):
        with tenant_scope(tenant), Session(engine) as s:
            s.add(Owner(id=n, tenant=tenant, note="SECRET",
                        email=f"SECRET-{tenant}@x.com"))
            s.commit()
    with tenant_scope("globex"), Session(engine) as s:
        s.add(Kid(id=1, owner_id=1, note="SECRET"))
        s.commit()

    own = sa.select(Owner).where(Owner.note == "SECRET", Owner.tenant == "acme")

    def fails(q: Any, error: type[Exception] = CommitmentInvalid
              ) -> pytest.ExceptionInfo[Any]:
        with tenant_scope("acme"), Session(engine) as s:
            with pytest.raises(error) as e:
                s.scalars(q).unique().all()
        return e

    assert FILTER not in str(fails(sa.select(Owner).where(
        Owner.email == "SECRET-globex@x.com")).value)
    for loader in (selectinload, joinedload):
        names_the_filter(fails(own.options(loader(Owner.kids))))

    provider.error = stored = KeyUnavailable("the key service is down")
    stored.__cause__ = cause = TimeoutError()
    e = fails(own, KeyUnavailable)
    names_the_filter(e)
    assert e.value.__cause__ is cause
    assert e.traceback[-1].name == "decryption_keys"
    assert fails(sa.select(Owner), KeyUnavailable).value is stored
    assert FILTER not in str(stored)
    # A plain read has just failed on a tenant-bound column with it. A lookup
    # whose own index key is missing raises it again, and read no row.
    provider.index_error = stored
    assert fails(own, KeyUnavailable).value is stored
    assert FILTER not in str(stored)
    provider.error = provider.index_error = None

    raw = Owner.__tablename__
    with engine.begin() as c:
        sealed = bytearray(bytes(c.execute(sa.text(
            f"select email from {raw} where id = 1")).scalar_one()))
        sealed[-1] ^= 1
        c.execute(sa.text(f"update {raw} set email = :v where id = 1"),
                  {"v": bytes(sealed)})
    assert FILTER not in str(fails(own).value)
    md.drop_all(engine)


class _Wrapper:
    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        return bytes(b ^ 0x55 for b in wrapped)


def test_an_unloaded_tenants_key_names_the_filter_too(
        md: sa.MetaData, make_engine: Callable[..., Engine]) -> None:
    """With an envelope provider that has loaded only this tenant's keys, the
    other tenant's row is `KEY_UNAVAILABLE`, which reads like a key-service
    problem (#556)."""

    def keys(scope: bytes, n: int) -> WrappedKeySet:
        return WrappedKeySet(
            scope=scope,
            versions=(WrappedKeyVersion(
                1, bytes([n]) * 16, bytes([n + 1]) * 32),),
            active_version=1,
            index_keys=(WrappedIndexKey(1, bytes([n + 2]) * 32),))

    def context(tenant: str) -> FieldContext:
        return FieldContext(
            table_uuid=UUID(T_PATIENT).bytes, column_uuid=UUID(C_NOTE).bytes,
            purpose="encrypt", tenant_id=tenant.encode(), row_id=None)

    def client(*loaded: str) -> dict[str, Any]:
        provider = EnvelopeKeyProvider(
            wrapper=_Wrapper(),
            directory=InMemoryKeyDirectory(
                [keys(b"acme", 1), keys(b"globex", 11)]),
            cache=CachePolicy(max_age=dt.timedelta(minutes=5),
                              max_uses=1_000_000, capacity=16))
        asyncio.run(provider.warm([
            c for tenant in loaded for c in (
                context(tenant), context(tenant).for_index("exact"))]))
        return {**client_kwargs(), "key_provider": provider}

    t = sa.Table(
        "fs_note", md, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("tenant", sa.String(50)),
        sa.Column("note", Encrypted(str, column=C_NOTE, tenant_bound=True)),
        sa.Column("note_bidx", IndexColumn(email_index(source="note"))),
        info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    # The other tenant's row is another process's: a client with both
    # tenants' keys seals it, and it is stored as bytes.
    both = Fieldseal(**client("acme", "globex"), indexes=[
        IndexDeclaration(
            table_uuid=UUID(T_PATIENT).bytes, column_uuid=UUID(C_NOTE).bytes,
            index_id="exact", suite_id=0xFF01, idf="hmac-sha512",
            normalize="nfc-casefold-v1", truncate_bits=15,
            projected_population=100_000)])

    def index(tenant: str, value: str) -> bytes:
        return both.blind_index(value, context(tenant).for_index("exact"))

    wanted = index("acme", "SECRET")
    other = next(v for v in (f"SECRET-{n}" for n in count())
                 if index("globex", v) == wanted)
    with engine.begin() as c:
        c.execute(sa.text(
            "insert into fs_note (id, tenant, note, note_bidx) "
            "values (2, 'globex', :note, :bidx)"),
            {"note": both.encrypt(other.encode(), context("globex")),
             "bidx": wanted})
    install(engine, metadata=md, client=client("acme"))
    q = sa.select(t.c.id, t.c.note).where(t.c.note == "SECRET")
    with Session(engine) as s:
        with tenant_scope("acme"):
            s.execute(t.insert(), [
                {"id": 1, "tenant": "acme", "note": "SECRET"}])
            s.commit()
            with pytest.raises(KeyUnavailable) as e:
                s.execute(q).all()
            assert e.value.code == "KEY_UNAVAILABLE"
            names_the_filter(e)
            assert s.execute(q.where(t.c.tenant == "acme")).all() \
                == [(1, "SECRET")]
        # Here the lookup itself has no key: no row was read.
        with tenant_scope("globex"), pytest.raises(KeyUnavailable) as e:
            s.execute(q).all()
        assert FILTER not in str(e.value)
    md.drop_all(engine)


def test_each_value_is_derived_once_per_execution(
        clinic: Clinic, monkeypatch: pytest.MonkeyPatch) -> None:
    """An Argon2id index costs 10-100 ms a term (spec §7.3), so the check in
    the hook and the bind must not each derive it."""
    P = clinic.Patient
    calls = []
    real = type(clinic.client).blind_index

    def counting(self: Any, *a: Any, **kw: Any) -> bytes:
        calls.append(1)
        return real(self, *a, **kw)

    monkeypatch.setattr(type(clinic.client), "blind_index", counting)
    q = sa.select(P).where(P.email.in_(["ann@x.com", "bob@x.com"]))
    assert ids(clinic, q) == [1, 2, 3] and len(calls) == 2
    assert ids(clinic, q) == [1, 2, 3] and len(calls) == 4


# -- a lookup the check did not see --------------------------------------------


def test_a_lookup_in_a_loader_option_is_refused(clinic: Clinic) -> None:
    """`with_loader_criteria()` and a loader's `rel.and_(...)` add their
    condition while the statement compiles, after the check, so the check
    reads it from the option."""
    P, V = clinic.Patient, clinic.Visit
    for q in (sa.select(P).options(with_loader_criteria(P, P.email == V1)),
              sa.select(P).options(with_loader_criteria(
                  P, lambda cls: cls.id > 0)).options(with_loader_criteria(
                      V, V.patient.has(P.email == V1))),
              sa.select(V).options(joinedload(V.patient.and_(
                  P.email == V1))),
              sa.select(V).options(selectinload(V.patient.and_(
                  P.email == V1)))):
        for options in ({}, BUCKET):
            with Session(clinic.engine) as s:
                refused(lambda s=s, q=q, options=options:  # type: ignore[misc]
                        s.scalars(q, execution_options=options).all(),
                        match="loader option")


def test_a_lookup_the_hook_never_saw_does_not_bind(clinic: Clinic) -> None:
    """The guard under the check: the type binds only what the hook derived
    for this execution."""
    P = clinic.Patient
    bind = (P.email == SECRET).right
    mine = sa.select(P).where(P.email == "bob@x.com")
    assert ids(clinic, mine) == [1]
    # nor one it derived for an earlier statement
    assert ids(clinic, sa.select(P).where(P.id == 1)) == [1]
    spent = mine._where_criteria[0].right.value
    for value in (spent, bind.value, SECRET, b"\x00\x01", None):
        with pytest.raises(FieldsealNotSupported, match="without passing") \
                as e:
            bind.type.process_bind_param(value, clinic.engine.dialect)
        assert "SECRET" not in str(e.value)


def test_an_engine_that_was_not_installed(
        clinic: Clinic, make_engine: Callable[..., Engine]) -> None:
    P = clinic.Patient
    q = sa.select(P).where(P.email == SECRET)
    with Session(make_engine()) as s:
        for options in ({}, BUCKET):
            refused(lambda options=options: s.scalars(  # type: ignore[misc]
                q, execution_options=options), match="not passed to install")


def test_a_lookup_another_listener_adds_is_not_vouched_for(
        clinic: Clinic) -> None:
    P = clinic.Patient

    def add(state: Any) -> None:
        if state.is_select:
            state.statement = state.statement.where(P.email == V1)

    with Session(clinic.engine) as s:
        event.listen(s, "do_orm_execute", add)
        refused(lambda: s.scalars(sa.select(P).where(
            P.email == "ann@x.com")).all(), match="Session's select")


def test_a_statement_reused_during_the_load_is_not_vouched_for(
        clinic: Clinic) -> None:
    """The listener vouches for a lookup in its own execution only."""
    P = clinic.Patient
    q = sa.select(P).where(P.email == "ann@x.com")
    seen = []

    def on_load(target: Any, context: Any) -> None:
        with clinic.engine.connect() as c:
            seen.append(refused(lambda: c.execute(q)))

    event.listen(P, "load", on_load)
    try:
        assert ids(clinic, q) == [2, 3] and len(seen) == 2
    finally:
        event.remove(P, "load", on_load)


def test_literal_binds_never_render_a_lookup(clinic: Clinic) -> None:
    P = clinic.Patient
    q = sa.select(P.id).where(P.email == SECRET)
    with pytest.raises(Exception) as e:  # noqa: B017 - CompileError wraps it
        q.compile(clinic.engine, compile_kwargs={"literal_binds": True})
    assert "SECRET" not in str(e.value)
    assert "SECRET" not in str(q)


# -- a result cache the application adds -------------------------------------


@pytest.fixture
def result_cache() -> Iterator[list[str]]:
    """SQLAlchemy's dogpile example (`examples/dogpile_caching`), with a dict:
    results kept under `to_offline_string()`, which is built from the `repr`
    of each value. Yields the keys that were hit."""
    kept: dict[str, Any] = {}
    names: dict[str, str] = {}
    hits: list[str] = []

    def listener(state: Any) -> Any:
        key = state.statement._generate_cache_key().to_offline_string(
            names, state.statement, state.parameters or {})
        if key in kept:
            hits.append(key)
        else:
            kept[key] = state.invoke_statement().freeze()
        return kept[key]()

    event.listen(Session, "do_orm_execute", listener)
    yield hits
    event.remove(Session, "do_orm_execute", listener)


@pytest.mark.parametrize("registered", ["before install()", "after it"])
def test_a_result_cache_tells_lookups_apart(
        request: pytest.FixtureRequest, registered: str) -> None:
    """Every lookup had one `repr`, so the second lookup on a column returned
    the first one's rows, or none where the cache ran below the
    re-verification (#575)."""
    # install() registers its listener once in a process, so the order is
    # set by taking it out and putting it back
    clinic: Clinic = request.getfixturevalue("clinic")
    if registered == "before install()":
        event.remove(Session, "do_orm_execute", verify)
    hits = request.getfixturevalue("result_cache")
    if registered == "before install()":
        event.listen(Session, "do_orm_execute", verify)
    P = clinic.Patient
    assert ids(clinic, sa.select(P).where(P.email == "bob@x.com")) == [1]
    assert ids(clinic, sa.select(P).where(P.email == "ann@x.com")) == [2, 3]
    assert ids(clinic, sa.select(P).where(P.email == "zoe@x.com")) == []
    assert ids(clinic, sa.select(P).where(P.email.in_(["bob@x.com"]))) == [1]
    assert ids(clinic, sa.select(P).where(P.email.in_(["ann@x.com"]))) \
        == [2, 3]
    assert hits == []
    again = sa.select(P).where(P.email == "ann@x.com")
    assert ids(clinic, again) == ids(clinic, again) == [2, 3]
    assert len(hits) == 1


def test_a_lookups_repr_is_never_reused() -> None:
    """Nor by another process, which may share the cache: a counter would
    start again there."""
    code = ("from fieldseal_sqlalchemy.types import LookupValue; "
            f"print(repr(LookupValue({SECRET!r}, None)))")
    procs = [subprocess.Popen([sys.executable, "-c", code], text=True,
                              stdout=subprocess.PIPE) for _ in range(2)]
    seen = [p.communicate()[0].strip() for p in procs]
    assert all(s.startswith("<fieldseal lookup value ") for s in seen)
    assert seen[0] != seen[1] and SECRET not in "".join(seen)
