"""Pins on SQLAlchemy behaviour the adapter relies on and SQLAlchemy does not
document (`docs/31` §1, §2.1, §11 decision 3). Each goes red on an upgrade
that moves it, which is the point: the hook reads these to find values that
would otherwise bypass sealing."""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import mysql, postgresql, sqlite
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
