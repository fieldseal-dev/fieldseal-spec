"""`install()`'s startup checks (`docs/31` §5), one or more tests per id."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal, IndexDeclaration
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    aliased,
    column_property,
    composite,
    foreign,
    mapped_column,
    relationship,
)

from fieldseal_sqlalchemy import (
    BlindIndex,
    Encrypted,
    FieldsealConfigurationError,
    IndexColumn,
    fieldseal_table,
)

from .conftest import (
    C_EMAIL,
    C_NOTE,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
    patient_table,
)


@dataclasses.dataclass
class Name:
    first: str
    last: str


def _findings(engine: Engine, md: sa.MetaData,
              client: Any = None) -> list[tuple[str, str]]:
    with pytest.raises(FieldsealConfigurationError) as e:
        install(engine, metadata=md,
                client=client if client is not None else client_kwargs())
    return list(e.value.findings)


def _ids(findings: list[tuple[str, str]]) -> list[str]:
    return [code for code, _ in findings]


@pytest.fixture
def engine(make_engine: Callable[..., Engine]) -> Engine:
    return make_engine()


@pytest.fixture
def registries() -> Iterator[list[Any]]:
    regs: list[Any] = []
    yield regs
    for r in regs:
        r.dispose()


def _base(regs: list[Any]) -> type[DeclarativeBase]:
    class Base(DeclarativeBase):
        pass

    regs.append(Base.registry)
    return Base


# -- passing ---------------------------------------------------------------


def test_the_worked_example_installs(engine: Engine, md: sa.MetaData) -> None:
    patient_table(md)
    client = install(engine, metadata=md, client=client_kwargs())
    assert len(client.indexes) == 1


def test_a_metadata_without_encrypted_columns_installs(
        engine: Engine, md: sa.MetaData) -> None:
    sa.Table("plain", md, sa.Column("id", sa.Integer, primary_key=True))
    assert len(install(engine, metadata=md, client=client_kwargs()).indexes) == 0


def test_every_finding_is_reported_at_once(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    sa.Table("fs_bad", md,
             sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("a", Encrypted(str, column="not-a-uuid")),
             sa.Column("b", Encrypted(str, column=C_EMAIL), unique=True),
             sa.Column("c", Encrypted(str, column=C_NOTE), default="x"))
    findings = _findings(make_engine(hide_parameters=False), md)
    assert sorted(set(_ids(findings))) == [
        "FS-S001", "FS-S002", "FS-S006", "FS-S011"]


# -- FS-S001 -----------------------------------------------------------------


def test_s001_table_without_fieldseal_table(engine: Engine,
                                            md: sa.MetaData) -> None:
    sa.Table("fs_t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", Encrypted(str, column=C_EMAIL)))
    findings = _findings(engine, md)
    assert _ids(findings) == ["FS-S001"] and "fs_t" in findings[0][1]


@pytest.mark.parametrize("info", [{"fieldseal_table": "nope"},
                                  {"fieldseal_table": None}])
def test_s001_table_uuid_not_a_uuid(engine: Engine, md: sa.MetaData,
                                    info: dict[str, Any]) -> None:
    sa.Table("fs_t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", Encrypted(str, column=C_EMAIL)), info=info)
    assert _ids(_findings(engine, md)) == ["FS-S001"]


def test_s001_column_uuid_not_a_uuid_or_twice(engine: Engine,
                                              md: sa.MetaData) -> None:
    sa.Table("fs_t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("a", Encrypted(str, column="x")),
             sa.Column("b", Encrypted(str, column=C_EMAIL)),
             sa.Column("c", Encrypted(int, column=C_EMAIL)),
             info=fieldseal_table(T_PATIENT))
    findings = _findings(engine, md)
    assert _ids(findings) == ["FS-S001", "FS-S001"]
    assert "fs_t.a" in findings[0][1] and "fs_t.c" in findings[1][1]


def test_s001_one_type_instance_on_two_columns(engine: Engine,
                                               md: sa.MetaData) -> None:
    shared = Encrypted(str, column=C_EMAIL)
    sa.Table("fs_t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("a", shared), sa.Column("b", shared),
             info=fieldseal_table(T_PATIENT))
    assert "share one Encrypted" in " ".join(
        m for _, m in _findings(engine, md))


# -- FS-S002 -----------------------------------------------------------------


@pytest.mark.parametrize("case", ["pk", "unique", "uniqueconstraint",
                                  "unique-index", "fk", "fk-target",
                                  "index-unique"])
def test_s002_identity_and_uniqueness(engine: Engine, md: sa.MetaData,
                                      case: str) -> None:
    other = sa.Table("other", md, sa.Column("id", sa.Integer, primary_key=True),
                     sa.Column("ref", sa.LargeBinary))
    extra: list[Any] = []
    kw: dict[str, Any] = {}
    target = "email"
    if case == "pk":
        kw["primary_key"] = True
    elif case == "unique":
        kw["unique"] = True
    elif case == "uniqueconstraint":
        extra.append(sa.UniqueConstraint("email", name="uq_email"))
    elif case == "unique-index":
        extra.append(sa.Index("ix_email", "email", unique=True))
    elif case == "fk":
        extra.append(sa.ForeignKeyConstraint(["email"], [other.c.ref]))
    elif case == "fk-target":
        sa.Table("child", md, sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("p", sa.LargeBinary,
                           sa.ForeignKey("fs_patient.email")))
    elif case == "index-unique":
        extra.append(sa.Index("ix_bidx", "email_bidx", unique=True))
        target = "email_bidx"
    cols = [sa.Column("id", sa.Integer, primary_key=not kw.get("primary_key")),
            sa.Column("email", Encrypted(str, column=C_EMAIL), **kw),
            sa.Column("email_bidx", IndexColumn(email_index())), *extra]
    sa.Table("fs_patient", md, *cols, info=fieldseal_table(T_PATIENT))
    findings = _findings(engine, md)
    assert _ids(findings) == ["FS-S002"]
    assert f"fs_patient.{target}" in findings[0][1]


def test_s002_version_id_col(engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class P(Base):
        __tablename__ = "fs_patient"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        v: Mapped[bytes] = mapped_column(Encrypted(bytes, column=C_EMAIL))
        __mapper_args__ = {"version_id_col": v,
                           "version_id_generator": False}

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S002"]
    assert "P.v" in findings[0][1] and "version_id_col" in findings[0][1]


# -- FS-S003 -----------------------------------------------------------------


def _with_indexes(md: sa.MetaData, *indexes: tuple[str, BlindIndex]) -> None:
    sa.Table("fs_patient", md,
             sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", Encrypted(str, column=C_EMAIL)),
             sa.Column("plain", sa.String(10)),
             *[sa.Column(name, IndexColumn(b)) for name, b in indexes],
             info=fieldseal_table(T_PATIENT))


@pytest.mark.parametrize("source", ["plain", "nope"])
def test_s003_source_not_an_encrypted_column(engine: Engine, md: sa.MetaData,
                                             source: str) -> None:
    _with_indexes(md, ("i", email_index(source=source)))
    assert _ids(_findings(engine, md)) == ["FS-S003"]


def test_s003_two_serving_indexes(engine: Engine, md: sa.MetaData) -> None:
    _with_indexes(md, ("a", email_index()),
                  ("b", email_index(index_id="other")))
    assert "both serving" in _findings(engine, md)[0][1]


def test_s003_a_building_index_beside_a_serving_one_installs(
        engine: Engine, md: sa.MetaData) -> None:
    _with_indexes(md, ("a", email_index()),
                  ("b", email_index(index_id="v2", truncate_bits=14,
                                    building=True)))
    assert len(install(engine, metadata=md, client=client_kwargs()).indexes) == 2


def test_s003_one_index_id_twice(engine: Engine, md: sa.MetaData) -> None:
    _with_indexes(md, ("a", email_index()),
                  ("b", email_index(building=True)))
    assert any("index_id 'exact'" in m for _, m in _findings(engine, md))


@pytest.mark.parametrize(("kw", "reason"), [
    ({"projected_population": None}, "projected_population"),
    ({"suite_id": 0x1234}, ""),
    ({"truncate_bits": 64}, ""),
    ({"time_cost": 3}, "together"),
    ({"normalize": "nope"}, ""),
], ids=["no-population", "unregistered-suite", "band", "half-argon",
        "normalizer"])
def test_s003_the_core_refuses_the_declaration(
        engine: Engine, md: sa.MetaData, kw: dict[str, Any],
        reason: str) -> None:
    _with_indexes(md, ("i", email_index(**kw)))
    findings = _findings(engine, md)
    assert _ids(findings) == ["FS-S003"]
    assert reason in findings[0][1]
    assert "fs_patient.i" in findings[0][1]


def test_blind_index_requires_source_and_suite() -> None:
    with pytest.raises(TypeError):
        BlindIndex(source="email")  # type: ignore[call-arg]
    with pytest.raises(FieldsealConfigurationError):
        BlindIndex(source="email", suite_id=0xFF01, on_unindexable="drop")


# -- FS-S004 -----------------------------------------------------------------


def _declaration(md: sa.MetaData, engine: Engine) -> list[IndexDeclaration]:
    import uuid

    return [IndexDeclaration(
        table_uuid=uuid.UUID(T_PATIENT).bytes,
        column_uuid=uuid.UUID(C_EMAIL).bytes, suite_id=0xFF01,
        index_id="exact", idf="hmac-sha512", normalize="nfc-casefold-v1",
        truncate_bits=15, projected_population=100_000)]


def test_s004_a_matching_prebuilt_client_installs(engine: Engine,
                                                  md: sa.MetaData) -> None:
    patient_table(md)
    client = Fieldseal(**client_kwargs(), indexes=_declaration(md, engine))
    assert install(engine, metadata=md, client=client) is client


@pytest.mark.parametrize("case", ["missing", "extra", "differing",
                                  "another suite"])
def test_s004_a_prebuilt_client_must_match_exactly(
        engine: Engine, md: sa.MetaData, case: str) -> None:
    patient_table(md)
    decl = _declaration(md, engine)
    if case == "missing":
        decl = []
    elif case == "extra":
        decl.append(dataclasses.replace(decl[0], index_id="extra"))
    elif case == "another suite":
        decl = [dataclasses.replace(decl[0], suite_id=0xFF02)]
    else:
        decl = [dataclasses.replace(decl[0], truncate_bits=14)]
    client = Fieldseal(**client_kwargs(), indexes=decl)
    findings = _findings(engine, md, client)
    assert _ids(findings) == ["FS-S004"]


def test_client_mapping_must_not_carry_indexes(engine: Engine,
                                               md: sa.MetaData) -> None:
    patient_table(md)
    with pytest.raises(FieldsealConfigurationError, match="indexes"):
        install(engine, metadata=md, client={**client_kwargs(), "indexes": []})


# -- FS-S005 -----------------------------------------------------------------


def test_s005_a_type_built_some_other_way(engine: Engine,
                                          md: sa.MetaData) -> None:
    t = Encrypted(str, column=C_EMAIL)
    t.value_type = complex
    sa.Table("fs_t", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", t), info=fieldseal_table(T_PATIENT))
    assert _ids(_findings(engine, md)) == ["FS-S005"]


# -- FS-S006 -----------------------------------------------------------------


@pytest.mark.parametrize("kw", [
    {"default": "x"}, {"onupdate": "x"}, {"server_default": "x"},
    {"server_onupdate": sa.FetchedValue()},
], ids=lambda k: next(iter(k)))
@pytest.mark.parametrize("col", ["email", "email_bidx"])
def test_s006_generated_values(engine: Engine, md: sa.MetaData,
                               kw: dict[str, Any], col: str) -> None:
    cols = {"email": Encrypted(str, column=C_EMAIL),
            "email_bidx": IndexColumn(email_index())}
    sa.Table("fs_patient", md, sa.Column("id", sa.Integer, primary_key=True),
             *[sa.Column(n, t, **(kw if n == col else {}))
               for n, t in cols.items()],
             info=fieldseal_table(T_PATIENT))
    findings = _findings(engine, md)
    assert _ids(findings) == ["FS-S006"] and col in findings[0][1]


def test_s006_computed(engine: Engine, md: sa.MetaData) -> None:
    sa.Table("fs_patient", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", Encrypted(str, column=C_EMAIL),
                       sa.Computed("id")),
             info=fieldseal_table(T_PATIENT))
    assert _ids(_findings(engine, md)) == ["FS-S006"]


# -- FS-S007, FS-S008, FS-S009: the ORM --------------------------------------


def test_s007_relationship_ordered_by_an_encrypted_column(
        engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class Owner(Base):
        __tablename__ = "owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        pets: Mapped[list["Pet"]] = relationship(order_by="Pet.name")

    class Pet(Base):
        __tablename__ = "pet"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int] = mapped_column(sa.ForeignKey("owner.id"))
        name: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S007"]
    assert "Owner.pets" in findings[0][1] and "Pet.name" in findings[0][1]


def test_s012_relationship_joining_on_an_encrypted_column(
        engine: Engine, registries: list[Any]) -> None:
    """The ORM adds the join when it compiles the statement, after the
    statement check has run, so it is refused where it is declared."""
    Base = _base(registries)

    class Owner(Base):
        __tablename__ = "owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        nick: Mapped[str] = mapped_column(sa.String(10))
        pets: Mapped[list["Pet"]] = relationship(
            primaryjoin="foreign(Owner.nick) == Pet.name", viewonly=True)
        named: Mapped[list["Pet"]] = relationship(
            primaryjoin="and_(Owner.id == foreign(Pet.owner_id), "
                        "Pet.name.is_not(None))", viewonly=True)

    class Pet(Base):
        __tablename__ = "pet"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int] = mapped_column()
        name: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S012"]
    assert "Owner.pets" in findings[0][1] and "Pet.name" in findings[0][1]


def test_s012_relationship_to_a_subquery_that_reads_the_bytes(
        engine: Engine, registries: list[Any]) -> None:
    """`joinedload()` adds the subquery when the ORM compiles the statement,
    as it does a join (#577)."""
    Base = _base(registries)

    class Owner(Base):
        __tablename__ = "owner"
        id: Mapped[int] = mapped_column(primary_key=True)

    class Pet(Base):
        __tablename__ = "pet"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int] = mapped_column()
        name: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    for key, by in (("first", Pet.name), ("newest", Pet.id)):
        ranked = sa.select(Pet, sa.func.row_number().over(
            partition_by=Pet.owner_id, order_by=by).label("rn")).subquery()
        one = aliased(Pet, ranked)
        setattr(Owner, key, relationship(
            one, primaryjoin=sa.and_(
                Owner.id == foreign(one.owner_id), ranked.c.rn == 1),
            viewonly=True, uselist=False))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S012"]
    assert "Owner.first loads its rows from a subquery" in findings[0][1]
    assert "'name', an Encrypted column is read in a window's ORDER BY." \
        in findings[0][1]


def test_s012_a_write_a_relationship_brings_in(
        engine: Engine, registries: list[Any]) -> None:
    """`joinedload()` of a relationship to a data-modifying CTE added the
    write after the hook had looked for one (#643)."""
    Base = _base(registries)

    class Owner(Base):
        __tablename__ = "owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        seen: Mapped[int | None] = mapped_column()

    class Pet(Base):
        __tablename__ = "pet"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int] = mapped_column()
        name: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    p, o = Pet.__table__, Owner.__table__
    wrote = aliased(Pet, sa.update(p).values(name="x").returning(p).cte())
    ids = sa.update(p.alias()).values(owner_id=1).returning(p.c.id).cte()
    plain = aliased(Owner, sa.update(o).values(seen=1).returning(o).cte())
    for key, target, on in (
            ("target", wrote, Owner.id == foreign(wrote.owner_id)),
            ("join", Pet, sa.and_(Owner.id == foreign(Pet.owner_id),
                                  Pet.id.in_(sa.select(ids.c.id)))),
            ("other", plain, Owner.id == foreign(plain.id))):
        setattr(Owner, key, relationship(
            target, primaryjoin=on, viewonly=True, uselist=False))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S012", "FS-S012"]
    assert all("holds an INSERT or UPDATE" in text for _, text in findings)
    assert not any("Owner.other" in text for _, text in findings)


def test_s012_a_secondary_is_joined_in_too(
        engine: Engine, registries: list[Any]) -> None:
    """A `secondary` can be a subquery or a CTE, and the ORM joins it as it
    joins what the relationship is mapped to (review of #644)."""
    Base = _base(registries)

    class Owner(Base):
        __tablename__ = "owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        pet_id: Mapped[int] = mapped_column()

    class Pet(Base):
        __tablename__ = "pet"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    p = Pet.__table__
    between = sa.Table("between", Base.metadata,
                       sa.Column("id", sa.Integer, primary_key=True))
    for key, by in (
            ("reads", sa.select(p.c.id).where(
                sa.func.length(p.c.name) < 10).subquery()),
            ("writes", sa.update(p).values(name="x").returning(p.c.id).cte()),
            ("benign", sa.select(p.c.id).where(p.c.id > 0).subquery()),
            ("table", between)):
        setattr(Owner, key, relationship(
            Pet, secondary=by, viewonly=True,
            primaryjoin=Owner.pet_id == foreign(by.c.id),
            secondaryjoin=foreign(by.c.id) == Pet.id))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S012", "FS-S012"]
    assert "Owner.reads loads its rows from a subquery" in findings[0][1]
    assert "Owner.writes holds an INSERT or UPDATE" in findings[1][1]


def test_s008_inheritance(engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class Person(Base):
        __tablename__ = "person"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str] = mapped_column(sa.String(10))
        email: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))
        __mapper_args__ = {"polymorphic_on": "kind",
                           "polymorphic_identity": "p"}

    class Staff(Person):
        __mapper_args__ = {"polymorphic_identity": "s"}

    assert "FS-S008" in _ids(_findings(engine, Base.metadata))


def test_s008_composite(engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class P(Base):
        __tablename__ = "p"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        first: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))
        last: Mapped[str] = mapped_column(sa.String(10))
        name: Mapped[Name] = composite("first", "last")

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S008"] and "P.name" in findings[0][1]


def test_s009_column_property_over_an_encrypted_column(
        engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class P(Base):
        __tablename__ = "p"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        email: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))

    P.email_len = column_property(sa.func.length(P.__table__.c.email))
    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S009"] and "P.email_len" in findings[0][1]


def test_s009_a_subquery_only_a_relationship_names(
        engine: Engine, registries: list[Any]) -> None:
    """`join(A.visits)` in a column_property reads the subquery that `A` is an
    alias of, and nothing else in the expression names it (review of #644)."""
    Base = _base(registries)

    class P(Base):
        __tablename__ = "p"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        email: Mapped[str] = mapped_column(Encrypted(str, column=C_EMAIL))
        visits: Mapped[list["V"]] = relationship()

    class V(Base):
        __tablename__ = "v"
        id: Mapped[int] = mapped_column(primary_key=True)
        p_id: Mapped[int] = mapped_column(sa.ForeignKey("p.id"))

    for key, where in (("short", sa.func.length(P.email) < 10),
                       ("early", P.id < 10)):
        A = aliased(P, sa.select(P).where(where).subquery())
        setattr(V, key, column_property(
            sa.select(sa.func.count(V.id)).join(A.visits).scalar_subquery()))

    findings = _findings(engine, Base.metadata)
    assert _ids(findings) == ["FS-S009"] and "V.short" in findings[0][1]


def test_orm_labels_name_the_class_and_attribute(
        engine: Engine, registries: list[Any]) -> None:
    Base = _base(registries)

    class P(Base):
        __tablename__ = "p"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id: Mapped[int] = mapped_column(primary_key=True)
        mail: Mapped[str] = mapped_column(
            "email_col", Encrypted(str, column=C_EMAIL), unique=True)

    assert "P.mail" in _findings(engine, Base.metadata)[0][1]


# -- FS-S011 and installing twice --------------------------------------------


def test_s011_engine_without_hide_parameters(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    patient_table(md)
    assert _ids(_findings(make_engine(hide_parameters=False), md)) == [
        "FS-S011"]


def test_s011_engine_that_logs_result_rows(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    """At DEBUG, SQLAlchemy logs every result row, decrypted values
    included, whatever hide_parameters says (review of #448)."""
    patient_table(md)
    assert _ids(_findings(make_engine(echo="debug"), md)) == ["FS-S011"]


def test_one_metadata_on_two_engines_takes_the_one_client(
        make_engine: Callable[..., Engine], md: sa.MetaData) -> None:
    patient_table(md)
    a, b = make_engine(), make_engine()
    client = install(a, metadata=md, client=client_kwargs())
    with pytest.raises(FieldsealConfigurationError, match="another client"):
        install(b, metadata=md, client=client_kwargs())
    assert install(b, metadata=md, client=client) is client


def test_an_engine_is_installed_once(engine: Engine, md: sa.MetaData) -> None:
    patient_table(md)
    install(engine, metadata=md, client=client_kwargs())
    with pytest.raises(FieldsealConfigurationError, match="already"):
        install(engine, metadata=sa.MetaData(), client=client_kwargs())


def test_install_takes_an_async_engine(md: sa.MetaData, tmp_path: Any) -> None:
    pytest.importorskip("aiosqlite")
    from sqlalchemy.ext.asyncio import create_async_engine

    patient_table(md)
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/a.sqlite",
                                 hide_parameters=True)
    install(engine, metadata=md, client=client_kwargs())
    with pytest.raises(FieldsealConfigurationError, match="already"):
        install(engine.sync_engine, metadata=md, client=client_kwargs())


@pytest.mark.parametrize("root_installed", [True, False])
def test_install_refuses_an_execution_options_copy(
        make_engine: Callable[..., Engine], md: sa.MetaData,
        root_installed: bool) -> None:
    """#457: a copy shares its engine's installation, and the guard reads the
    engine it was made from, so a copy installed for a MetaData of its own
    could never serve it. install() now says so instead of accepting it."""
    patient_table(md)
    engine = make_engine()
    if root_installed:
        install(engine, metadata=md, client=client_kwargs())
    copy = engine.execution_options(isolation_level="AUTOCOMMIT")
    other = sa.MetaData()
    sa.Table("fs_ledger", other,
             sa.Column("id", sa.Integer, primary_key=True,
                       autoincrement=False),
             sa.Column("ssn", Encrypted(str, column=C_NOTE)),
             info=fieldseal_table("018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a60"))
    for target in (md, other):
        with pytest.raises(FieldsealConfigurationError,
                           match="execution_options"):
            install(copy, metadata=target, client=client_kwargs())


def test_install_refuses_an_execution_options_copy_of_an_async_engine(
        md: sa.MetaData, tmp_path: Any) -> None:
    pytest.importorskip("aiosqlite")
    from sqlalchemy.ext.asyncio import create_async_engine

    patient_table(md)
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/a.sqlite",
                                 hide_parameters=True)
    with pytest.raises(FieldsealConfigurationError, match="execution_options"):
        install(engine.execution_options(isolation_level="AUTOCOMMIT"),
                metadata=md, client=client_kwargs())


def test_install_refuses_other_objects(md: sa.MetaData) -> None:
    with pytest.raises(FieldsealConfigurationError):
        install(object(), metadata=md, client=client_kwargs())
