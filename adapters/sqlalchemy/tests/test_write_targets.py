"""Which writes the hook treats as writes to an installed table (`docs/31`
§2.1): the installed `Table` itself, an alias of it, and its columns named by
key or by physical name. Every other spelling of a target named like an
installed table is refused, because its values would bind through columns
that are not the adapter's and be stored unsealed.

From the review of #448, where each of these stored plaintext with nothing
raised.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    aliased,
    contains_eager,
    joinedload,
    mapped_column,
    with_loader_criteria,
)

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
    Clinic,
    client_kwargs,
    email_index,
    install,
    patient_table,
)
from .test_value_path import _expected_index, _raw

Patients = tuple[Engine, sa.Table, Fieldseal]
SECRET = "SECRET-7f3a@x.com"


def _refused(engine: Engine, stmt: Any, params: Any = None,
             match: str | None = None) -> None:
    with pytest.raises(FieldsealNotSupported, match=match) as e:
        with engine.begin() as c:
            c.execute(stmt) if params is None else c.execute(stmt, params)
    assert "SECRET" not in str(e.value)


def _seed(engine: Engine, t: sa.Table) -> None:
    with engine.begin() as c:
        c.execute(t.insert(), {"id": 1, "email": "old@x.com", "plain": SECRET})


# -- an alias of the installed table --------------------------------------


def test_inline_values_on_an_alias_are_refused(patients: Patients) -> None:
    engine, t, client = patients
    _seed(engine, t)
    a = t.alias("pp")
    _refused(engine, sa.update(a).where(a.c.id == 1)
             .values({a.c.email: a.c.plain}), match="inline value")
    _refused(engine, sa.update(a).values(
        email=sa.literal(SECRET.encode(), sa.LargeBinary)),
        match="inline value")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")


def test_parameters_on_an_alias_are_sealed_and_indexed(
        patients: Patients) -> None:
    engine, t, client = patients
    _seed(engine, t)
    a = t.alias()
    with engine.begin() as c:
        c.execute(sa.update(a).where(a.c.id == 1), {"email": "new@x.com"})
    raw = _raw(engine, 1)
    assert client.is_ciphertext(bytes(raw.email))
    assert raw.email_bidx == _expected_index(client, "new@x.com")
    with engine.begin() as c:
        c.execute(sa.update(a).where(a.c.id == 1), {"email": None})
    raw = _raw(engine, 1)
    assert (raw.email, raw.email_bidx) == (None, None)  # spec §10.2


def _renamed_model() -> type[Any]:
    class Base(DeclarativeBase):
        pass

    class Renamed(Base):
        """A guarded column whose physical name differs from its key, as
        `docs/31` §2.1 discusses."""

        __tablename__ = "fs_renamed"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
        email: Mapped[str | None] = mapped_column(
            "email_enc", Encrypted(str, column=C_EMAIL), key="email")
        email_bidx: Mapped[bytes | None] = mapped_column(
            "email_bidx_col", IndexColumn(email_index()), key="email_bidx")
        plain: Mapped[str | None] = mapped_column(sa.String(50))

    return Renamed


@pytest.fixture
def renamed(make_engine: Callable[..., Engine]
            ) -> Iterator[tuple[Engine, Fieldseal, type[Any]]]:
    model = _renamed_model()
    engine = make_engine()
    md = model.metadata
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    with Session(engine) as s:
        s.add(model(id=1, email="old@x.com", plain=SECRET))
        s.commit()
    yield engine, client, model
    md.drop_all(engine)
    model.registry.dispose()


def _renamed_raw(engine: Engine) -> Any:
    with engine.connect() as c:
        return c.execute(sa.text(
            "SELECT email_enc, email_bidx_col FROM fs_renamed")).one()


def test_orm_update_of_an_aliased_entity(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, _Renamed = renamed
    pa = aliased(_Renamed)
    with Session(engine) as s:
        with pytest.raises(FieldsealNotSupported, match="inline value"):
            s.execute(sa.update(pa).where(pa.id == 1)
                      .values(email=pa.plain))
    with Session(engine) as s:
        s.execute(sa.update(pa), [{"id": 1, "email": "new@x.com"}])
        s.commit()
        assert s.scalars(sa.select(_Renamed.email)).one() == "new@x.com"
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "new@x.com")


def _upsert(table: sa.Table) -> Any:
    return (postgresql.insert(table) if DB == "postgres"
            else sqlite.insert(table))


@pytest.mark.filterwarnings("ignore:Additional column names")
def test_upsert_set_by_physical_name_is_checked(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, _Renamed = renamed
    t = _Renamed.__table__
    assert isinstance(t, sa.Table)
    stmt = _upsert(t)
    bad = stmt.on_conflict_do_update(
        index_elements=["id"], set_={"email_enc": stmt.excluded.plain})
    _refused(engine, bad, {"id": 1, "email": "z@x.com", "plain": SECRET},
             match="upsert")
    good = stmt.on_conflict_do_update(
        index_elements=["id"],
        set_={"email_enc": stmt.excluded.email,
              "email_bidx_col": stmt.excluded.email_bidx})
    with engine.begin() as c:
        c.execute(good, {"id": 1, "email": "z@x.com"})
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "z@x.com")


def test_insert_from_select_by_physical_name_is_refused(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, _, _Renamed = renamed
    t = _Renamed.__table__
    _refused(engine, sa.insert(t).from_select(
        ["id", "email_enc"], sa.select(sa.literal(2), t.c.plain)),
        match="INSERT ... SELECT")


# -- anything else named like an installed table --------------------------


@pytest.mark.parametrize("which", ["lightweight", "lightweight-plain",
                                   "other-metadata", "other-schema", "join"])
def test_other_spellings_of_an_installed_table_are_refused(
        patients: Patients, which: str) -> None:
    engine, t, _ = patients
    _seed(engine, t)
    other = sa.MetaData()
    if which == "lightweight":
        stmt = sa.update(sa.table("fs_patient", sa.column("email"))).values(
            email=SECRET)
    elif which == "lightweight-plain":
        stmt = sa.update(sa.table("fs_patient", sa.column("plain"))).values(
            plain="x")
    elif which == "other-metadata":
        stmt = sa.update(patient_table(other)).values(email=SECRET)
    elif which == "other-schema":
        stmt = sa.update(sa.Table(
            "fs_patient", other, sa.Column("id", sa.Integer),
            sa.Column("email", sa.LargeBinary), schema="public")).values(
            email=SECRET.encode())
    else:
        stmt = sa.update(sa.table("fs_patient", sa.column("email")).join(
            sa.table("y", sa.column("b")), sa.true())).values(email=SECRET)
    # a Table of another MetaData with the adapter's types carries columns
    # no install() bound, which the engine guard refuses first (#457)
    _refused(engine, stmt, match="never bound" if which == "other-metadata"
             else "installed Table")
    with engine.connect() as c:
        assert c.execute(sa.select(t.c.email)).scalar_one() == "old@x.com"


def test_unrelated_tables_are_served(patients: Patients) -> None:
    engine, _, _ = patients
    other = sa.MetaData()
    u = sa.Table("fs_unrelated", other, sa.Column("id", sa.Integer,
                                                  primary_key=True),
                 sa.Column("v", sa.String(10)))
    other.create_all(engine)
    try:
        with engine.begin() as c:
            c.execute(sa.insert(u), {"id": 1, "v": "a"})
            c.execute(sa.update(sa.table("fs_unrelated", sa.column("v")))
                      .values(v="b"))
            assert c.execute(sa.select(u.c.v)).scalar_one() == "b"
    finally:
        other.drop_all(engine)


# -- from the re-review of #448 -------------------------------------------


@pytest.mark.parametrize("key", [
    "EMAIL", '"email"', "email ",
    sa.column("EMAIL"), sa.literal_column("EMAIL"),
    sa.literal_column('"email"'), sa.literal_column("email"),
    sa.column("email", is_literal=True)])
def test_upsert_set_keys_that_name_no_column_exactly_are_refused(
        patients: Patients, key: Any) -> None:
    """SQLAlchemy renders a `set_` key it cannot match as given, so a case
    or quoting variant would write the column unchecked (SQLite matches
    identifiers case-insensitively, even quoted)."""
    engine, t, client = patients
    _seed(engine, t)
    stmt = _upsert(t)
    bad = stmt.on_conflict_do_update(index_elements=["id"],
                                     set_={key: stmt.excluded.plain})
    _refused(engine, bad, {"id": 1, "email": "z@x.com", "plain": SECRET},
             match="names no column of it exactly")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")


@pytest.mark.filterwarnings("ignore:Additional column names")
def test_upsert_set_keyed_by_a_bare_column_is_checked(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, _Renamed = renamed
    t = _Renamed.__table__
    assert isinstance(t, sa.Table)
    stmt = _upsert(t)
    for key in (sa.column("email_enc"), sa.column("email")):
        _refused(engine, stmt.on_conflict_do_update(
            index_elements=["id"], set_={key: stmt.excluded.plain}),
            {"id": 1, "email": "z@x.com", "plain": SECRET}, match="upsert")
    with engine.begin() as c:
        c.execute(stmt.on_conflict_do_update(
            index_elements=["id"],
            set_={sa.column("email_enc"): stmt.excluded.email,
                  t.c.email_bidx: stmt.excluded.email_bidx}),
            {"id": 1, "email": "z@x.com"})
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "z@x.com")


def test_upsert_set_keyed_by_a_column_of_another_table_is_refused(
        patients: Patients) -> None:
    engine, t, _ = patients
    other = sa.table("y", sa.column("email"))
    stmt = _upsert(t)
    _refused(engine, stmt.on_conflict_do_update(
        index_elements=["id"], set_={other.c.email: stmt.excluded.plain}),
        {"id": 1, "email": "z@x.com", "plain": SECRET},
        match="names no column of it exactly")


def _write_cte(t: sa.Table, which: str) -> Any:
    if which == "insert":
        return sa.insert(t).values(
            id=2, email=sa.literal(SECRET.encode(), sa.LargeBinary)
        ).returning(t.c.id).cte()
    if which == "plaintext":
        return sa.update(t).values(
            email=sa.literal(SECRET.encode(), sa.LargeBinary)
        ).returning(t.c.id).cte()
    return sa.update(t).values(email=None).returning(t.c.id).cte()


@pytest.mark.parametrize("which", ["null", "plaintext", "insert"])
@pytest.mark.parametrize("shape", ["select", "insert-from-select",
                                   "add_cte", "add_cte-nest-here", "exists"])
def test_a_data_modifying_cte_on_an_installed_table_is_refused(
        patients: Patients, which: str, shape: str) -> None:
    engine, t, client = patients
    _seed(engine, t)
    cte = _write_cte(t, which)
    o = sa.table("fs_other", sa.column("id"))
    if shape == "select":
        stmt: Any = sa.select(cte)
    elif shape == "insert-from-select":
        stmt = sa.insert(o).from_select(["id"], sa.select(cte.c.id))
    elif shape == "add_cte":
        stmt = sa.select(o).add_cte(cte)
    elif shape == "add_cte-nest-here":
        stmt = sa.select(o).add_cte(cte, nest_here=True)
    else:
        stmt = sa.select(sa.exists(sa.select(cte.c.id)))
    _refused(engine, stmt, match="inside another statement")
    raw = _raw(engine, 1)
    assert raw.email_bidx == _expected_index(client, "old@x.com")


#: What names the CTE an alias stands for, and no element of the statement
#: holds: (P, V, A) -> statement.
NAMES_A_CTE: dict[str, Callable[[Any, Any, Any], Any]] = {
    "join(A.visits)": lambda P, V, A: sa.select(V.id).join(A.visits),
    "join(of_type(A))": lambda P, V, A: sa.select(V.id).join(
        V.patient.of_type(A)),
    "contains_eager": lambda P, V, A: sa.select(V).join(
        V.patient.of_type(A)).options(contains_eager(V.patient.of_type(A))),
    "contains_eager, alone": lambda P, V, A: sa.select(V).options(
        contains_eager(V.patient.of_type(A))),
    "joinedload": lambda P, V, A: sa.select(V).options(
        joinedload(V.patient.of_type(A))),
    "joinedload, nested": lambda P, V, A: sa.select(P).options(
        joinedload(P.visits).joinedload(V.patient.of_type(A))),
    "with_loader_criteria": lambda P, V, A: sa.select(V).options(
        with_loader_criteria(V, V.patient_id.in_(sa.select(A.id)))),
    "with_loader_criteria, a column": lambda P, V, A: sa.select(V).options(
        with_loader_criteria(V, V.patient_id == A.id)),
    "a loader's and_": lambda P, V, A: sa.select(P).options(joinedload(
        P.visits.and_(V.patient_id.in_(sa.select(A.id))))),
}


@pytest.mark.parametrize("name", NAMES_A_CTE)
def test_a_data_modifying_cte_that_no_element_holds_is_refused(
        clinic: Clinic, name: str) -> None:
    """A join along a relationship keeps the attribute, and a loader option
    is read when the ORM compiles the statement (#643). On Postgres each of
    these set the row's email to NULL."""
    P, V = clinic.Patient, clinic.Visit
    t = P.__table__
    cte = sa.update(t).where(t.c.id == 1).values(email=None).returning(t).cte()
    stmt = NAMES_A_CTE[name](P, V, aliased(P, cte))
    with Session(clinic.engine) as s, pytest.raises(
            FieldsealNotSupported, match="inside another statement"):
        s.execute(stmt)
    with clinic.engine.connect() as c:
        assert c.execute(sa.select(t.c.email).where(
            t.c.id == 1)).scalar_one() == "bob@x.com"


def test_a_read_only_cte_over_an_installed_table_is_served(
        patients: Patients) -> None:
    engine, t, _ = patients
    _seed(engine, t)
    cte = sa.select(t.c.id, t.c.email).cte()
    with engine.connect() as c:
        assert c.execute(sa.select(cte.c.email)).scalar_one() == "old@x.com"


@pytest.mark.parametrize("which", ["upper", "mixed-table", "unquoted",
                                   "dotted", "unquoted-null"])
def test_case_and_quoting_variants_of_an_installed_name_are_refused(
        patients: Patients, which: str) -> None:
    engine, t, client = patients
    _seed(engine, t)
    qn = sa.sql.quoted_name
    if which == "upper":
        stmt = sa.update(sa.table("FS_PATIENT", sa.column("email"))).values(
            email=SECRET)
    elif which == "mixed-table":
        stmt = sa.update(sa.Table(
            "Fs_Patient", sa.MetaData(), sa.Column("id", sa.Integer),
            sa.Column("email", sa.String(50)))).values(email=SECRET)
    elif which == "unquoted":
        stmt = sa.update(sa.table(qn("FS_PATIENT", False),
                                  sa.column("email"))).values(email=SECRET)
    elif which == "dotted":
        stmt = sa.update(sa.table(qn("public.fs_patient", False),
                                  sa.column("email"))).values(email=SECRET)
    else:
        stmt = sa.update(sa.table(qn("FS_PATIENT", False),
                                  sa.column("email"))).values(email=None)
    _refused(engine, stmt, match="installed Table")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")


@pytest.mark.parametrize("name", [
    " fs_patient", "fs_patient ", "fs_patient\n", "fs_patient/**/",
    "public . fs_patient", "fs_other"], ids=[
    "leading-space", "trailing-space", "newline", "comment",
    "spaced-schema", "another-table"])
def test_a_quote_false_write_target_is_refused(
        patients: Patients, name: str) -> None:
    """From the third review of #448: a `quote=False` name reaches the SQL
    raw, so whitespace or a comment made it the installed table while no
    name check matched it, and the values were stored unsealed. Any write
    to such a name is refused, the installed table or not."""
    engine, t, client = patients
    _seed(engine, t)
    target = sa.table(sa.sql.quoted_name(name, False), sa.column("email"))
    _refused(engine, sa.update(target).values(email=SECRET),
             match="quote=False")
    _refused(engine, sa.insert(target).values(email=SECRET),
             match="quote=False")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")


def test_an_installed_table_named_with_quote_false_is_served(
        make_engine: Callable[..., Engine]) -> None:
    md = sa.MetaData()
    t = sa.Table(sa.sql.quoted_name("fs_patient", False), md,
                 sa.Column("id", sa.Integer, primary_key=True,
                           autoincrement=False),
                 sa.Column("email", Encrypted(str, column=C_EMAIL)),
                 sa.Column("email_bidx", IndexColumn(email_index())),
                 sa.Column("plain", sa.String(50)),
                 info=fieldseal_table(T_PATIENT))
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    try:
        with engine.begin() as c:
            c.execute(t.insert(), {"id": 1, "email": "new@x.com"})
        with engine.connect() as c:
            raw = c.execute(sa.text(
                "SELECT email, email_bidx FROM fs_patient")).one()
            assert c.execute(sa.select(t.c.email)).scalar_one() == "new@x.com"
        assert client.is_ciphertext(bytes(raw.email))
        assert raw.email_bidx == _expected_index(client, "new@x.com")
    finally:
        md.drop_all(engine)


_TC_KEYS: dict[str, Callable[[sa.Table], tuple[Any, Any]]] = {
    "bytes": lambda t: (sa.type_coerce(t.c.email, sa.LargeBinary),
                        sa.literal(SECRET.encode(), sa.LargeBinary)),
    "null": lambda t: (sa.type_coerce(t.c.email, sa.LargeBinary), None),
    "index": lambda t: (sa.type_coerce(t.c.email_bidx, sa.LargeBinary),
                        sa.literal(b"forged", sa.LargeBinary)),
    "string": lambda t: (sa.type_coerce(t.c.email, sa.String), SECRET),
    "self-group": lambda t: (sa.type_coerce(t.c.email, sa.LargeBinary)
                             .self_group(), None),
    "bare-column": lambda t: (sa.type_coerce(sa.column("email"),
                                             sa.LargeBinary), None),
    "label": lambda t: (t.c.email.label("x"), None),
}


@pytest.mark.parametrize("key", list(_TC_KEYS))
@pytest.mark.parametrize("via", ["table", "alias", "insert"])
def test_a_values_key_wrapping_a_guarded_column_is_refused(
        patients: Patients, key: str, via: str) -> None:
    """From the fourth review of #448: a `.values()` key that is an
    expression over a column, not the column, has no `.key`, so the hook
    skipped it, while SQLAlchemy rendered the wrapped column as the target:
    plaintext stored, `None` with a stale index, or a forged index."""
    engine, t, client = patients
    _seed(engine, t)
    target = t.alias() if via == "alias" else t
    k, v = _TC_KEYS[key](target)
    if via == "insert":
        stmt: Any = sa.insert(t).values({t.c.id: 2, k: v})
    else:
        stmt = sa.update(target).where(target.c.id == 1).values({k: v})
    _refused(engine, stmt, match="inline value")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")
    with engine.connect() as c:
        assert c.execute(sa.select(sa.func.count()).select_from(t)
                         ).scalar_one() == 1


_INEXACT_KEYS: dict[str, Callable[[], tuple[Any, Any]]] = {
    "bindparam": lambda: (sa.bindparam("email"), None),
    "bindparam-index": lambda: (sa.bindparam("email_bidx"),
                                sa.literal(b"\x00\x01", sa.LargeBinary)),
    "quoted-literal": lambda: (sa.type_coerce(
        sa.literal_column('"email"'), sa.LargeBinary),
        sa.literal(SECRET.encode(), sa.LargeBinary)),
    "upper-literal": lambda: (sa.type_coerce(
        sa.literal_column("EMAIL"), sa.LargeBinary), None),
    "raw-name": lambda: (sa.type_coerce(
        sa.column(sa.sql.quoted_name("email ", False)), sa.LargeBinary), None),
    "comment-literal": lambda: (sa.type_coerce(
        sa.literal_column("email /**/"), sa.LargeBinary), None),
    "upper-column": lambda: (sa.type_coerce(
        sa.column("EMAIL"), sa.LargeBinary), None),
}


@pytest.mark.parametrize("key", list(_INEXACT_KEYS))
@pytest.mark.parametrize("via", ["update", "insert"])
def test_a_values_key_naming_no_column_exactly_is_refused(
        patients: Patients, key: str, via: str) -> None:
    """From the fifth review of #448: a bare `bindparam()` key has no column
    inside it, and a `type_coerce()` over a quoted, case-variant or raw
    column name resolved to nothing, so both were skipped while SQLAlchemy
    rendered `SET email=...`. Non-string keys now follow upsert `set_`'s
    exact-name rule."""
    engine, t, client = patients
    _seed(engine, t)
    k, v = _INEXACT_KEYS[key]()
    if via == "insert":
        stmt: Any = sa.insert(t).values({t.c.id: 2, k: v})
    else:
        stmt = sa.update(t).where(t.c.id == 1).values({k: v})
    _refused(engine, stmt, match="names no column of it exactly")
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")
    with engine.connect() as c:
        assert c.execute(sa.select(sa.func.count()).select_from(t)
                         ).scalar_one() == 1


def test_orm_bindparam_values_key_is_refused(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, model = renamed
    with Session(engine) as s:
        with pytest.raises(FieldsealNotSupported,
                           match="names no column of it exactly"):
            s.execute(sa.update(model).where(model.id == 1).values(
                {sa.bindparam("email_enc"):
                 sa.literal(SECRET.encode(), sa.LargeBinary)}))
        with pytest.raises(FieldsealNotSupported,
                           match="names no column of it exactly"):
            s.execute(sa.update(model).where(model.id == 1).values(
                {sa.type_coerce(sa.column("EMAIL_ENC"), sa.LargeBinary):
                 None}))
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "old@x.com")


def test_orm_values_key_wrapping_a_guarded_attribute_is_refused(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    engine, client, model = renamed
    with Session(engine) as s:
        with pytest.raises(FieldsealNotSupported, match="inline value"):
            s.execute(sa.update(model).where(model.id == 1).values(
                {sa.type_coerce(model.email, sa.LargeBinary):
                 sa.literal(SECRET.encode(), sa.LargeBinary)}))
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "old@x.com")


@pytest.mark.parametrize("dialect", ["mysql", "default"])
def test_a_multi_table_update_setting_an_installed_column_is_refused(
        patients: Patients, dialect: str) -> None:
    """`UPDATE o, t SET t.email = o.plain` (MySQL). Refused at the hook,
    whichever table the statement targets."""
    engine, t, _ = patients
    o = sa.table("fs_other", sa.column("id"), sa.column("plain"))
    stmt = sa.update(o).where(o.c.id == t.c.id).values({t.c.email: o.c.plain})
    if dialect == "mysql":
        from sqlalchemy.dialects import mysql
        assert "SET fs_patient.email=fs_other.plain" in str(
            stmt.compile(dialect=mysql.dialect()))
    _refused(engine, stmt, match="multi-table UPDATE")
    # an expression key over the other table's column (fifth review of #448)
    coerced = sa.update(o).where(o.c.id == t.c.id).values(
        {sa.type_coerce(t.c.email, sa.LargeBinary):
         sa.literal(SECRET.encode(), sa.LargeBinary)})
    if dialect == "mysql":
        from sqlalchemy.dialects import mysql
        assert "SET fs_patient.email=" in str(
            coerced.compile(dialect=mysql.dialect()))
    _refused(engine, coerced, match="multi-table UPDATE")
    a = t.alias("pp")
    _refused(engine, sa.update(o).where(o.c.id == a.c.id).values(
        {a.c.email_bidx: None}), match="multi-table UPDATE")


# -- a column of another table as a `.values()` key -----------------------

_OTHER = sa.table("fs_unrelated", sa.column("id"), sa.column("email"),
                  sa.column("email_bidx"), sa.column("plain"))

_FOREIGN_KEYS: dict[str, Callable[[], tuple[Any, Any]]] = {
    "null": lambda: (_OTHER.c.email, None),
    "plaintext": lambda: (_OTHER.c.email,
                          sa.literal(SECRET.encode(), sa.LargeBinary)),
    "forged-index": lambda: (_OTHER.c.email_bidx,
                             sa.literal(b"\x00\x01", sa.LargeBinary)),
    "wrapped": lambda: (sa.type_coerce(_OTHER.c.email, sa.LargeBinary),
                        sa.literal(SECRET.encode(), sa.LargeBinary)),
    "wrapped-plain": lambda: (sa.type_coerce(
        sa.table("zzz", sa.column("plain")).c.plain, sa.String), "x"),
}


@pytest.mark.parametrize("key", list(_FOREIGN_KEYS))
@pytest.mark.parametrize("via", ["update", "insert", "multi-insert",
                                 "ordered"])
def test_a_values_key_from_another_table_is_refused(
        patients: Patients, key: str, via: str) -> None:
    """From the sixth review of #448: on a single-table dialect SQLAlchemy
    matches a bare column of another table to the target by its `.key`, and
    renders a wrapped one by its bare name, so `{other.c.email: ...}` wrote
    the installed table's guarded column unchecked. A bare one now counts as
    that column; a wrapped one is refused, as it names no column of the
    target exactly."""
    engine, t, client = patients
    _seed(engine, t)
    k, v = _FOREIGN_KEYS[key]()
    stmt: Any
    if via == "insert":
        stmt = sa.insert(t).values({t.c.id: 2, k: v})
    elif via == "multi-insert":
        stmt = sa.insert(t).values([{t.c.id: 2, k: v}])
    elif via == "ordered":
        stmt = sa.update(t).where(t.c.id == 1).ordered_values((k, v))
    else:
        stmt = sa.update(t).where(t.c.id == 1).values({k: v})
    match = ("names no column of it exactly" if key.startswith("wrapped")
             else "inline value")
    _refused(engine, stmt, match=match)
    assert _raw(engine, 1).email_bidx == _expected_index(client, "old@x.com")
    with engine.connect() as c:
        assert c.execute(sa.select(sa.func.count()).select_from(t)
                         ).scalar_one() == 1


def test_a_plain_column_keyed_from_another_table_is_served(
        patients: Patients) -> None:
    """The bare foreign key of a plain column still writes, as SQLAlchemy
    matches it to the target's column of that key."""
    engine, t, client = patients
    _seed(engine, t)
    with engine.begin() as c:
        c.execute(sa.update(t).where(t.c.id == 1).values(
            {_OTHER.c.plain: "kept"}))
        assert c.execute(sa.select(t.c.plain, t.c.email)).one() == (
            "kept", "old@x.com")


def test_orm_values_key_from_another_table_is_refused(
        renamed: tuple[Engine, Fieldseal, Any]) -> None:
    """The guarded column named through another table, by key or by its
    physical name."""
    engine, client, model = renamed
    other = sa.table("zzz", sa.column("email"), sa.column("email_enc"))
    with Session(engine) as s:
        for col in (other.c.email, other.c.email_enc):
            with pytest.raises(FieldsealNotSupported, match="inline value"):
                s.execute(sa.update(model).where(model.id == 1).values(
                    {col: sa.literal(SECRET.encode(), sa.LargeBinary)}))
    assert _renamed_raw(engine).email_bidx_col == _expected_index(
        client, "old@x.com")
