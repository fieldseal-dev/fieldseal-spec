"""Every 🛑 write row of `docs/31` §6 in this version, and the guards.

A hook refusal is asserted as `FieldsealNotSupported` itself (not wrapped),
with no plaintext in its message (§2.1, §8). A guard refusal is a
`StatementError` whose `.orig` is `FieldsealNotSupported`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Engine
from sqlalchemy.exc import CompileError, InvalidRequestError

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealNotSupported,
    FieldsealUnindexable,
    fieldseal_table,
    install,
)

from .conftest import C_SSN, DB, client_kwargs

Patients = tuple[Engine, sa.Table, Fieldseal]
SECRET = "SECRET-7f3a@x.com"


def _refused(engine: Engine, stmt: Any, params: Any = None,
             match: str | None = None) -> FieldsealNotSupported:
    with pytest.raises(FieldsealNotSupported, match=match) as e:
        with engine.begin() as c:
            if params is None:
                c.execute(stmt)
            else:
                c.execute(stmt, params)
    assert "SECRET" not in str(e.value)
    assert e.value.__cause__ is None
    return e.value


def _count(engine: Engine) -> int:
    with engine.connect() as c:
        return int(c.execute(sa.text("SELECT count(*) FROM fs_patient")
                             ).scalar_one())


# -- inline values --------------------------------------------------------


def test_inline_insert_values_are_refused(patients: Patients) -> None:
    engine, t, _ = patients
    _refused(engine, t.insert().values(id=1, email=SECRET), match="inline")
    _refused(engine, t.insert().values([{"id": 1, "email": SECRET}]),
             match="inline")
    _refused(engine, t.insert().values([(1, SECRET, None, None, "p")]),
             match="inline")
    assert _count(engine) == 0


def test_inline_update_values_are_refused(patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
    _refused(engine, t.update().values(email=SECRET), match="inline")
    # None too: it would leave the old index in place.
    _refused(engine, t.update().values(email=None), match="inline")
    _refused(engine, t.update().values({t.c.email: sa.func.lower(t.c.plain)}),
             match="inline")
    _refused(engine, t.update().ordered_values((t.c.email, SECRET)),
             match="inline")
    # The classic executemany spelling: still inline, a bind of another name.
    _refused(engine, t.update().values(email=sa.bindparam("new")),
             [{"new": SECRET}], match="inline")


def test_inline_values_of_other_columns_are_served(patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert().values(id=1, plain="p"))
        c.execute(t.update().values(plain="q"))
        assert c.execute(sa.select(t.c.plain)).scalar_one() == "q"


def test_index_column_given_a_value_is_refused(patients: Patients) -> None:
    engine, t, _ = patients
    _refused(engine, t.insert(), {"id": 1, "email": "a@x.com",
                                  "email_bidx": b"\x00\x01"},
             match="given a value")
    _refused(engine, t.insert(), {"id": 1, "email_bidx": b"\x00\x01"},
             match="given a value")


def test_index_set_without_its_source_on_update_is_refused(
        patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
    _refused(engine, t.update().where(t.c.id == 1), {"email_bidx": None},
             match="without its source")


# -- INSERT ... SELECT ----------------------------------------------------


def test_insert_from_select_naming_an_encrypted_column_is_refused(
        patients: Patients) -> None:
    engine, t, _ = patients
    src = sa.select(sa.literal(1), sa.literal(SECRET))
    _refused(engine, t.insert().from_select(["id", "email"], src),
             match="INSERT ... SELECT")
    _refused(engine, t.insert().from_select([t.c.id, t.c.email], src),
             match="INSERT ... SELECT")
    assert _count(engine) == 0


def test_insert_from_select_of_other_columns_is_served(
        patients: Patients) -> None:
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert().from_select(
            ["id", "plain"], sa.select(sa.literal(1), sa.literal("p"))))
    assert _count(engine) == 1


# -- upserts --------------------------------------------------------------


def _dialect_insert(t: sa.Table) -> Any:
    return (postgresql.insert(t) if DB == "postgres" else sqlite.insert(t))


def test_upsert_copying_source_and_index_from_excluded_is_served(
        patients: Patients) -> None:
    engine, t, client = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
        stmt = _dialect_insert(t)
        stmt = stmt.on_conflict_do_update(
            index_elements=[t.c.id],
            set_={"email": stmt.excluded.email,
                  "email_bidx": stmt.excluded.email_bidx})
        c.execute(stmt, {"id": 1, "email": "new@x.com"})
    with engine.connect() as c:
        row = c.execute(sa.select(t.c.email, t.c.email_bidx)).one()
    from .test_value_path import _expected_index
    assert row.email == "new@x.com"
    assert row.email_bidx == _expected_index(client, "new@x.com")


@pytest.mark.parametrize("which", ["source-only", "index-only", "literal",
                                   "swapped", "column-keys-literal"])
def test_other_upsert_set_is_refused(patients: Patients, which: str) -> None:
    engine, t, _ = patients
    stmt = _dialect_insert(t)
    ex = stmt.excluded
    set_: dict[Any, Any] = {
        "source-only": {"email": ex.email},
        "index-only": {"email_bidx": ex.email_bidx},
        "literal": {"email": SECRET, "email_bidx": ex.email_bidx},
        "swapped": {"email": ex.note, "email_bidx": ex.email_bidx},
        "column-keys-literal": {t.c.email: sa.literal(SECRET),
                                t.c.email_bidx: ex.email_bidx},
    }[which]
    stmt = stmt.on_conflict_do_update(index_elements=[t.c.id], set_=set_)
    _refused(engine, stmt, {"id": 1, "email": "a@x.com"}, match="upsert")


def test_upsert_do_nothing_is_served(patients: Patients) -> None:
    engine, t, _ = patients
    stmt = _dialect_insert(t).on_conflict_do_nothing(index_elements=[t.c.id])
    with engine.begin() as c:
        c.execute(stmt, {"id": 1, "email": "a@x.com"})
        c.execute(stmt, {"id": 1, "email": "b@x.com"})
        assert c.execute(sa.select(t.c.email)).scalar_one() == "a@x.com"


# -- refusals of the seal itself ------------------------------------------


def test_wrong_python_type_is_refused_in_the_hook(patients: Patients) -> None:
    engine, t, _ = patients
    _refused(engine, t.insert(), {"id": 1, "email": b"SECRET"})


def test_unindexable_value_is_refused_in_the_hook(patients: Patients) -> None:
    """`docs/31` §10: U+0378 is unassigned in the core's pinned Unicode."""
    engine, t, _ = patients
    with pytest.raises(FieldsealUnindexable) as e:
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "email": "SECRET͸@x.com"})
    assert "U+0378" in str(e.value) and "SECRET" not in str(e.value)
    assert "7th character" in e.value.user_message
    assert e.value.__cause__ is None and e.value.__context__ is None
    assert _count(engine) == 0


# -- the guards (defence in depth) ----------------------------------------


def test_a_plain_value_on_an_uninstalled_engine_is_refused(
        patients: Patients, make_engine: Callable[..., Engine]) -> None:
    """A statement on an engine `install()` never touched: the `Engine`-class
    listener refuses it before the guard would (the guard itself is pinned by
    `test_a_typed_text_bind_is_refused`)."""
    _, t, _ = patients
    other = make_engine()
    with pytest.raises(FieldsealNotSupported, match="not passed to install") \
            as e:
        with other.begin() as c:
            c.execute(t.insert(), {"id": 1, "email": SECRET})
    assert "SECRET" not in str(e.value)


def test_a_typed_text_bind_is_refused(patients: Patients) -> None:
    """The statement check names it first (`docs/31` §3.3), and the guard
    under it still refuses the value."""
    engine, t, _ = patients
    stmt = sa.text("INSERT INTO fs_patient (id, email) VALUES (1, :e)"
                   ).bindparams(sa.bindparam("e", type_=t.c.email.type))
    _refused(engine, stmt, {"e": SECRET}, match="outside the values")
    for col in (t.c.email, t.c.email_bidx):
        with pytest.raises(FieldsealNotSupported) as e:
            col.type.process_bind_param(SECRET, engine.dialect)
        assert "SECRET" not in str(e.value)


@pytest.mark.parametrize("col", ["email", "email_bidx"])
def test_literal_binds_are_refused(patients: Patients, col: str) -> None:
    """Necessary, not cosmetic: `LargeBinary` renders valid UTF-8 bytes
    inline (§1). SQLAlchemy wraps the refusal in `CompileError`, whose own
    message quotes the value it was given; that is SQLAlchemy's text."""
    _, t, _ = patients
    stmt = sa.select(t.c.id).add_columns(
        sa.bindparam("x", b"abc", type_=t.c[col].type))
    with pytest.raises(CompileError) as e:
        stmt.compile(compile_kwargs={"literal_binds": True})
    assert isinstance(e.value.__cause__, FieldsealNotSupported)


OPERATORS: dict[str, Callable[[Any], Any]] = {
    "!=": lambda c: c != SECRET,
    "not_in": lambda c: c.not_in([SECRET]),
    "is_distinct_from": lambda c: c.is_distinct_from(SECRET),
    "is_not_distinct_from": lambda c: c.is_not_distinct_from(SECRET),
    "is_": lambda c: c.is_(sa.true()),
    "<": lambda c: c < SECRET, "<=": lambda c: c <= SECRET,
    ">": lambda c: c > SECRET, ">=": lambda c: c >= SECRET,
    "reversed <": lambda c: SECRET < c,
    "between": lambda c: c.between(SECRET, SECRET),
    "like": lambda c: c.like(SECRET), "ilike": lambda c: c.ilike(SECRET),
    "not_like": lambda c: c.not_like(SECRET),
    "startswith": lambda c: c.startswith(SECRET),
    "endswith": lambda c: c.endswith(SECRET),
    "contains": lambda c: c.contains(SECRET),
    "icontains": lambda c: c.icontains(SECRET),
    "regexp_match": lambda c: c.regexp_match(SECRET),
    "regexp_replace": lambda c: c.regexp_replace(SECRET, SECRET),
    "match": lambda c: c.match(SECRET),
    "+": lambda c: c + SECRET, "reversed +": lambda c: SECRET + c,
    "concat": lambda c: c.concat(SECRET),
    "op()": lambda c: c.op("~")(SECRET),
    "bool_op()": lambda c: c.bool_op("~")(SECRET),
    "desc": lambda c: c.desc(), "asc": lambda c: c.asc(),
    "nulls_first": lambda c: c.nulls_first(),
    "distinct": lambda c: c.distinct(),
    "collate": lambda c: c.collate("C"),
    "any_": lambda c: c.any_(), "all_": lambda c: c.all_(),
}


@pytest.mark.filterwarnings("ignore:.*OperatorClass:DeprecationWarning")
@pytest.mark.parametrize("name", OPERATORS)
@pytest.mark.parametrize("col", ["email", "email_bidx"])
def test_every_operator_but_equality_is_refused_when_built(
        patients: Patients, col: str, name: str) -> None:
    """`docs/31` §3.1: `==`, `in_` and the NULL tests are the whole surface.
    2.1's own operator classes stop some first on a binary column; either
    way nothing is built."""
    _, t, _ = patients
    with pytest.raises((FieldsealNotSupported, InvalidRequestError)) as e:
        OPERATORS[name](t.c[col])
    assert "SECRET" not in str(e.value)
    assert "fieldseal_candidates" not in str(e.value)


@pytest.mark.parametrize("expr", [
    lambda t: t.c.email == t.c.email,
    lambda t: t.c.email != t.c.note,
    lambda t: t.c.email_bidx == t.alias().c.email_bidx,
], ids=["same", "ne-other", "alias"])
def test_a_column_comparison_is_refused_when_compiled(
        patients: Patients, expr: Callable[[Any], Any]) -> None:
    """SQLAlchemy compares columns with `==` internally and reads the
    result's truth value (result keymaps, `RETURNING`'s column scan), so the
    comparator builds the expression and refuses it only if it reaches SQL
    (`types._ColumnComparison`). From the review of #448."""
    engine, t, _ = patients
    built = expr(t)
    with pytest.raises(FieldsealNotSupported, match="another column"):
        with engine.connect() as c:
            c.execute(sa.select(t.c.id).where(built))


def test_a_column_comparison_keeps_its_truth_value(patients: Patients) -> None:
    _, t, _ = patients
    assert bool(t.c.email == t.c.email)
    assert not bool(t.c.email == t.c.note)
    assert t.c.email in [t.c.id, t.c.email]
    assert t.c.email not in [t.c.id, t.c.note]


def test_row_logging_turned_on_after_install_is_refused(
        patients: Patients) -> None:
    """`install()` refuses an engine that logs rows (FS-S011), but a logger's
    level can change later, so the hook checks it at every statement."""
    import logging

    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": SECRET})
    logger = logging.getLogger("sqlalchemy.engine")
    level = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        with pytest.raises(FieldsealNotSupported, match="DEBUG"):
            with engine.connect() as c:
                c.execute(sa.select(t.c.email)).all()
    finally:
        logger.setLevel(level)
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == SECRET


@pytest.mark.parametrize("good", [True, False], ids=["copies", "literal"])
def test_mysql_on_duplicate_key_update_is_checked(
        patients: Patients, good: bool) -> None:
    """The MySQL branch of the upsert check, at the statement: no MySQL in CI
    (`docs/31` §8), so this pins only that the hook reads `inserted` and
    `.update` as it does `excluded` and `update_values_to_set`."""
    from sqlalchemy.dialects import mysql

    from fieldseal_sqlalchemy.install import _by_metadata

    _, t, _ = patients
    inst = _by_metadata[t.metadata][1]
    state = inst.tables["fs_patient"]
    stmt = mysql.insert(t)
    ins = stmt.inserted
    stmt = stmt.on_duplicate_key_update(
        email=ins.email if good else sa.literal(SECRET),
        email_bidx=ins.email_bidx)
    if good:
        inst._check_statement(stmt, state, True)
    else:
        with pytest.raises(FieldsealNotSupported, match="upsert"):
            inst._check_statement(stmt, state, True)


# -- an engine install() never saw (re-review of #448) ---------------------


@pytest.mark.parametrize("echo", [False, "debug"])
def test_an_engine_that_was_not_installed_is_refused(
        patients: Any, echo: Any) -> None:
    """The binding lives on the type, so a second engine decrypts too, but
    with no hook and no startup checks: at DEBUG it logged decrypted rows."""
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "SECRET-second@x.com"})
    second = sa.create_engine(engine.url, echo=echo, hide_parameters=True)
    with second.connect() as c:
        with pytest.raises(FieldsealNotSupported, match="not passed to install"):
            c.execute(sa.select(t.c.email))
        with pytest.raises(FieldsealNotSupported, match="not passed to install"):
            c.execute(sa.select(t))
        # what touches no bound column is served
        assert c.execute(sa.text("SELECT count(*) FROM fs_patient")
                         ).scalar_one() == 1
        assert c.execute(sa.select(sa.func.count()).select_from(
            sa.table("fs_patient"))).scalar_one() == 1
    second.dispose()


def test_an_engine_installed_for_another_metadata_is_refused(
        patients: Any) -> None:
    """From the third review of #448: an engine installed for one MetaData
    served a table bound by another, whose writes its hook could not see, so
    they were stored unsealed."""
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "SECRET-other@x.com"})
    md2 = sa.MetaData()
    t2 = sa.Table("fs_ledger", md2,
                  sa.Column("id", sa.Integer, primary_key=True,
                            autoincrement=False),
                  sa.Column("ssn", Encrypted(str, column=C_SSN)),
                  info=fieldseal_table("018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a60"))
    second = sa.create_engine(engine.url, hide_parameters=True)
    md2.drop_all(second)
    md2.create_all(second)
    install(second, metadata=md2, client=client_kwargs())
    try:
        with second.connect() as c:
            for stmt, params in [
                    (t.insert(), {"id": 2, "email": SECRET}),
                    (t.update().where(t.c.id == 1), {"email": SECRET}),
                    (sa.select(t.c.email), None),
                    (sa.select(t), None)]:
                with pytest.raises(FieldsealNotSupported,
                                   match="installed for another MetaData"):
                    c.execute(stmt, params)
            # its own table is served as usual
            c.execute(t2.insert(), {"id": 1, "ssn": "123"})
            assert c.execute(sa.select(t2.c.ssn)).scalar_one() == "123"
            c.rollback()
        with engine.connect() as c:
            assert c.execute(sa.select(sa.func.count()).select_from(t)
                             ).scalar_one() == 1
    finally:
        md2.drop_all(second)
        second.dispose()


@pytest.mark.parametrize("installed", [True, False],
                         ids=["other-metadata", "never-installed"])
def test_an_untyped_stand_in_for_another_installations_table_is_refused(
        patients: Any, installed: bool) -> None:
    """From the fourth review of #448: each hook compared write targets with
    its own tables only, and the engine guard saw only typed columns, so a
    `sa.table()` stand-in for a table installed elsewhere was served, and
    stored plaintext or left a stale index."""
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
    md2 = sa.MetaData()
    sa.Table("fs_ledger", md2,
             sa.Column("id", sa.Integer, primary_key=True,
                       autoincrement=False),
             sa.Column("ssn", Encrypted(str, column=C_SSN)),
             info=fieldseal_table("018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a60"))
    second = sa.create_engine(engine.url, hide_parameters=True)
    if installed:
        md2.drop_all(second)
        md2.create_all(second)
        install(second, metadata=md2, client=client_kwargs())
    stand_in = sa.table("fs_patient", sa.column("id"), sa.column("email"),
                        sa.column("email_bidx"))
    other = sa.Table("fs_patient", sa.MetaData(),
                     sa.Column("id", sa.Integer),
                     sa.Column("email", sa.LargeBinary))
    try:
        for stmt, params in [
                (sa.update(stand_in).values(email=None), None),
                (sa.update(stand_in).values(
                    email=sa.literal(SECRET.encode(), sa.LargeBinary)), None),
                (sa.insert(other), {"id": 2, "email": SECRET.encode()})]:
            with second.begin() as c, pytest.raises(FieldsealNotSupported):
                c.execute(stmt, params)
    finally:
        if installed:
            md2.drop_all(second)
        second.dispose()
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == "old@x.com"


@pytest.mark.parametrize("name", [" fs_patient", "fs_patient/**/",
                                  "schema . fs_patient"])
def test_a_quote_false_stand_in_on_a_never_installed_engine_is_refused(
        patients: Any, name: str) -> None:
    """From the fifth review of #448: the engine guard folded stand-in names
    but did not refuse raw ones as the hook does, so these stored plaintext
    on an engine `install()` never saw."""
    engine, t, _ = patients
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
    schema = "public" if DB == "postgres" else "main"
    raw = sa.sql.quoted_name(name.replace("schema", schema), False)
    stand_in = sa.table(raw, sa.column("id"), sa.column("email"),
                        sa.column("email_bidx"))
    second = sa.create_engine(engine.url, hide_parameters=True)
    try:
        for stmt in [sa.update(stand_in).values(email=None),
                     sa.update(stand_in).values(
                         email=sa.literal(SECRET.encode(), sa.LargeBinary))]:
            with second.begin() as c, pytest.raises(
                    FieldsealNotSupported, match="not passed to install"):
                c.execute(stmt)
    finally:
        second.dispose()
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == "old@x.com"


def test_a_same_named_table_on_another_engine_cannot_be_written(
        patients: Any, make_engine: Callable[..., sa.engine.Engine]) -> None:
    """The owner's decision of 2026-12-16 (#448): once an engine installs a
    table, a write to an unrelated table of the same name is refused on
    every other engine, one pointed at another database included, since the
    adapter cannot tell it from the installed table. Reads are served."""
    engine, t, _ = patients
    elsewhere = make_engine()
    plain = sa.Table("fs_patient", sa.MetaData(),
                     sa.Column("id", sa.Integer, primary_key=True,
                               autoincrement=False),
                     sa.Column("email", sa.String(50)))
    other_db = DB != "postgres"  # SQLite: make_engine() is a new database
    if other_db:
        plain.create(elsewhere)
    try:
        for stmt, params in [(plain.insert(), {"id": 1, "email": "x"}),
                             (plain.update(), {"email": "y"})]:
            with elsewhere.begin() as c, pytest.raises(
                    FieldsealNotSupported, match="not passed to install"):
                c.execute(stmt, params)
        if other_db:
            with elsewhere.connect() as c:
                assert c.execute(sa.select(sa.func.count()).select_from(
                    plain)).scalar_one() == 0
    finally:
        if other_db:
            plain.drop(elsewhere)
        elsewhere.dispose()


def test_a_lambda_statement_writing_an_installed_table_is_refused(
        patients: Any) -> None:
    """The hook does not read a lambda_stmt()'s values; the refusal said
    "data-modifying CTE" until the third review of #448."""
    engine, t, _ = patients
    stmt = sa.lambda_stmt(lambda: sa.insert(t).values(id=1, email=SECRET))
    with engine.begin() as c, pytest.raises(
            FieldsealNotSupported, match="lambda_stmt") as e:
        c.execute(stmt)
    assert "CTE" not in str(e.value)


def test_an_execution_options_copy_of_an_installed_engine_is_served(
        patients: Any) -> None:
    engine, t, _ = patients
    copy = engine.execution_options(isolation_level="AUTOCOMMIT")
    with copy.connect() as c:
        c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
        assert c.execute(sa.select(t.c.email)).scalar_one() == "a@x.com"


# -- tables and columns added after install() (#457) ----------------------

T_LATE = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a70"
C_LATE = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a71"
C_NICK = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a72"


def _late_table(md: sa.MetaData) -> sa.Table:
    return sa.Table("fs_late", md,
                    sa.Column("id", sa.Integer, primary_key=True,
                              autoincrement=False),
                    sa.Column("ssn", Encrypted(str, column=C_LATE)),
                    info=fieldseal_table(T_LATE))


@pytest.mark.parametrize("where", ["installed-metadata", "never-installed"])
def test_a_table_no_install_bound_is_refused(
        patients: Patients, where: str) -> None:
    """From the fourth review of #448 (#457): a Table added to the installed
    MetaData after install() was never bound, and an inline value of another
    type, which binds through no guard of the adapter's, was stored as
    written, on SQLite and Postgres. A Table of a MetaData never installed
    stored it the same way once anything else was installed."""
    engine, t, _ = patients
    late = _late_table(t.metadata if where == "installed-metadata"
                       else sa.MetaData())
    late.create(engine)  # DDL writes no value and is served
    try:
        for stmt, params in [
                (late.insert().values(
                    id=1, ssn=sa.literal(SECRET.encode(), sa.LargeBinary)),
                 None),
                (late.insert(), {"id": 1, "ssn": SECRET}),
                (late.update().values(
                    ssn=sa.literal(SECRET.encode(), sa.LargeBinary)), None),
                (sa.select(late.c.ssn), None),
                (sa.select(late.c.id), None),
                (sa.select(sa.func.count()).select_from(late), None)]:
            _refused(engine, stmt, params, match="never bound")
        with engine.connect() as c:
            assert c.execute(sa.text("SELECT count(*) FROM fs_late")
                             ).scalar_one() == 0
        # the installed table is still served
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "email": "a@x.com"})
            assert c.execute(sa.select(t.c.email)).scalar_one() == "a@x.com"
    finally:
        late.drop(engine)


def test_a_column_added_to_an_installed_table_is_refused(
        patients: Patients) -> None:
    """The other half of #457: a column added with extend_existing=True to an
    installed table is never bound, so `.values(nick=literal(..))` was
    stored as plaintext. Every statement reaching the table is refused, since
    the walk checks each of its columns, until the column is declared
    before install()."""
    engine, t, _ = patients
    blob = "BYTEA" if DB == "postgres" else "BLOB"
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com"})
        c.exec_driver_sql(f"ALTER TABLE fs_patient ADD COLUMN nick {blob}")
    sa.Table("fs_patient", t.metadata,
             sa.Column("nick", Encrypted(str, column=C_NICK)),
             extend_existing=True)
    assert "nick" in t.c
    for stmt, params in [
            (t.insert().values(
                id=2, nick=sa.literal(SECRET.encode(), sa.LargeBinary)),
             None),
            (t.update().where(t.c.id == 1).values(
                nick=sa.literal(SECRET.encode(), sa.LargeBinary)), None),
            (t.insert(), {"id": 2, "email": "b@x.com"}),
            (sa.select(t), None)]:
        e = _refused(engine, stmt, params, match="never bound")
        assert "fs_patient.nick" in str(e)
    with engine.connect() as c:
        assert c.execute(sa.text("SELECT count(*) FROM fs_patient "
                                 "WHERE nick IS NOT NULL")).scalar_one() == 0
        assert c.execute(sa.text("SELECT count(*) FROM fs_patient")
                         ).scalar_one() == 1


def test_install_binds_every_slot_it_plans(patients: Patients) -> None:
    """The guard walks no statement while every slot is bound, so a process
    that declares everything before install() pays nothing for #457's check:
    install() takes each column it binds off the unbound set, and a slot set
    back to None goes on it again."""
    from fieldseal_sqlalchemy.types import UNBOUND

    _, t, _ = patients
    slots = [t.c[k].type._slot for k in ("email", "email_bidx", "note")]
    assert not any(s in UNBOUND for s in slots)
    late = _late_table(sa.MetaData())
    assert late.c.ssn.type._slot in UNBOUND
    binding = slots[0].binding
    slots[0].binding = None
    assert slots[0] in UNBOUND
    slots[0].binding = binding
    assert slots[0] not in UNBOUND
