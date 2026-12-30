"""The committed lockfile (`docs/31` §2.4, FS-S010): the `lock` command and
`install()`'s comparison. The cases are the Prisma adapter's
(`adapters/prisma/tests/lock.test.ts`, #317, #342), ported, with this
adapter's own: the startup half, `index_key_version` and the import."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
import sysconfig
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal.keyprovider import StaticKeyProvider
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, relationship

from fieldseal_sqlalchemy import (
    Encrypted,
    FieldsealConfigurationError,
    IndexColumn,
    Override,
    cli,
    fieldseal_table,
    lock,
    tenant_scope,
)
from fieldseal_sqlalchemy import install as real_install

from .conftest import (
    C_EMAIL,
    C_NOTE,
    C_SSN,
    DB,
    DEK,
    INDEX_KEY,
    KEY_ID,
    T_PATIENT,
    client_kwargs,
    email_index,
    lock_of,
    write_lock,
)

OTHER = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4aff"
OVERRIDE = Override(reason="r", approved_by="a", date="2026-12-28")

Tables = Callable[..., sa.MetaData]


def patients(*, name: str = "patient", schema: str | None = None,
             table_uuid: str = T_PATIENT, email: str = "email",
             email_key: str | None = None, bidx: str = "email_bidx",
             column: str = C_EMAIL, value_type: Any = str,
             tenant_bound: bool = False, indexed: bool = True,
             extra: tuple[Any, ...] = (), **index: Any) -> sa.MetaData:
    """One table, one encrypted column, one index over it."""
    md = sa.MetaData()
    key = email_key or email
    cols: list[Any] = [
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column(email, Encrypted(value_type, column=column,
                                   tenant_bound=tenant_bound), key=key)]
    if indexed:
        cols.append(sa.Column(bidx, IndexColumn(
            email_index(**{"source": key, **index}))))
    sa.Table(name, md, *cols, *extra, schema=schema,
             info=fieldseal_table(table_uuid))
    return md


def phone(uuid: str = C_SSN, name: str = "phone",
          tenant_bound: bool = False) -> sa.Column[Any]:
    return sa.Column(name, Encrypted(str, column=uuid,
                                     tenant_bound=tenant_bound))


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "fieldseal.lock.json"


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, path: Path,
        capsys: pytest.CaptureFixture[str]
        ) -> Callable[..., tuple[int, str]]:
    """Run the command over `md`, held by a module named `fs_app`."""
    def go(md: Any, *args: str, module: str = "fs_app",
           target: str | None = None, to: Path = path) -> tuple[int, str]:
        app = types.ModuleType(module)
        app.md = md  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, module, app)
        capsys.readouterr()
        code = cli.main(["lock", target or f"{module}:md", "--lockfile",
                         str(to), *args])
        out, err = capsys.readouterr()
        assert out == "" and "[FIELDSEAL_ERROR]" not in err
        return code, err
    return go


@pytest.fixture
def engine(make_engine: Callable[..., Engine]) -> Engine:
    return make_engine()


def _install(engine: Engine, md: sa.MetaData, lockfile: Any,
             **client: Any) -> Any:
    return real_install(engine, metadata=md, lockfile=lockfile,
                        client={**client_kwargs(), **client})


def _refused(engine: Engine, md: sa.MetaData, lockfile: Any) -> list[str]:
    """The FS-S010 findings, and nothing but them."""
    with pytest.raises(FieldsealConfigurationError) as e:
        _install(engine, md, lockfile)
    assert {code for code, _ in e.value.findings} == {"FS-S010"}
    findings = [msg for _, msg in e.value.findings]
    assert not any("[FIELDSEAL_ERROR]" in f for f in findings)
    return findings + [str(e.value)]


# -- the file ----------------------------------------------------------------


def test_the_file_as_written(run: Any, path: Path) -> None:
    md = patients(email="email_enc", email_key="email", schema="auth",
                  idf="argon2id", extra=(sa.Column("plain", sa.String(9)),))
    code, err = run(md)
    assert code == 0 and "created" in err and "2 columns in 1 table" in err
    assert path.read_bytes().decode() == """{
  "version": 1,
  "metadata": "fs_app:md",
  "tables": {
    "auth.patient": {
      "tableUuid": "%s",
      "columns": {
        "email_bidx": {
          "kind": "index",
          "source": "email_enc",
          "sourceColumnUuid": "%s",
          "sourceTenantBound": false,
          "indexId": "exact",
          "suiteId": 65281,
          "idf": "argon2id",
          "normalize": "nfc-casefold-v1",
          "truncateBits": 15,
          "indexKeyVersion": 1,
          "argon2": {
            "timeCost": 3,
            "memoryKib": 32768
          }
        },
        "email_enc": {
          "kind": "encrypted",
          "columnUuid": "%s",
          "valueType": "string",
          "storage": "binary",
          "tenantBound": false
        }
      }
    }
  }
}
""" % (T_PATIENT, C_EMAIL, C_EMAIL)


def test_no_cost_is_recorded_under_hmac() -> None:
    entry = lock_of(patients()).tables["patient"].columns["email_bidx"]
    assert "argon2" not in entry.json()


def test_it_round_trips_and_sorts() -> None:
    md = patients(name="zed", idf="argon2id", time_cost=3, memory_kib=65536)
    sa.Table("alpha", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("z", Encrypted(int, column=C_NOTE)),
             sa.Column("a", Encrypted(bytes, column=C_SSN, tenant_bound=True)),
             info=fieldseal_table(OTHER))
    held = lock_of(md)
    text = lock.render(held)
    assert lock.parse(text, "x") == held
    assert lock.render(lock.parse(text, "x")) == text
    raw = json.loads(text)
    assert list(raw["tables"]) == ["alpha", "zed"]
    assert list(raw["tables"]["alpha"]["columns"]) == ["a", "z"]


@pytest.mark.parametrize("written", [
    lambda t: t.replace("\n", "\r\n"),
    lambda t: json.dumps(json.loads(t)),
    lambda t: t.replace(C_EMAIL, C_EMAIL.upper()),
], ids=["crlf", "reformatted", "uuid in upper case"])
def test_a_lock_that_differs_only_in_form_is_unchanged(
        run: Any, path: Path, engine: Engine,
        written: Callable[[str], str]) -> None:
    assert run(patients())[0] == 0
    before = written(path.read_text()).encode()
    path.write_bytes(before)
    for args in ((), ("--check",)):
        code, err = run(patients(), *args)
        assert code == 0 and "up to date" in err
    assert path.read_bytes() == before
    _install(engine, patients(), path)
    assert path.read_bytes() == before


# -- refused, by install() and by the command alike ---------------------------

ARGON = {"idf": "argon2id", "time_cost": 3, "memory_kib": 65536}

#: (before, after, the column refused, what the message says changed)
REFUSED: dict[str, tuple[dict[str, Any], dict[str, Any], str, str]] = {
    "column uuid": ({}, {"column": OTHER}, "email",
                    f"the column UUID changed from {C_EMAIL} to {OTHER}"),
    "value type": ({"indexed": False}, {"indexed": False, "value_type": int},
                   "email", "the value type changed from string to int"),
    "tenant_bound": ({}, {"tenant_bound": True}, "email",
                     "tenant_bound changed from False to True"),
    "table uuid": ({}, {"table_uuid": OTHER}, "",
                   f"the table UUID changed from {T_PATIENT} to {OTHER}"),
    "source uuid": ({}, {"column": OTHER}, "email_bidx",
                    "its source's column UUID changed from "
                    f"{C_EMAIL} (email) to {OTHER} (email)"),
    "source tenant_bound": ({}, {"tenant_bound": True}, "email_bidx",
                            "its source's tenant_bound changed from False "
                            "to True"),
    "index_id": ({}, {"index_id": "other"}, "email_bidx",
                 "index_id changed from exact to other"),
    "suite_id": ({}, {"suite_id": 0xFF02}, "email_bidx",
                 "suite_id changed from 0xff01 to 0xff02"),
    "idf": ({}, ARGON, "email_bidx",
            "idf changed from hmac-sha512 to argon2id"),
    "normalize": ({}, {"normalize": "identity"}, "email_bidx",
                  "normalize changed from nfc-casefold-v1 to identity"),
    "truncate_bits": ({}, {"truncate_bits": 14}, "email_bidx",
                      "truncate_bits changed from 15 to 14"),
    "index_key_version": ({}, {"index_key_version": 2}, "email_bidx",
                          "index_key_version changed from 1 to 2"),
    "time_cost": (ARGON, {**ARGON, "time_cost": 4}, "email_bidx",
                  "time_cost changed from 3 to 4"),
    "memory_kib": (ARGON, {**ARGON, "memory_kib": 131072}, "email_bidx",
                   "memory_kib changed from 65536 to 131072"),
    "a cost raised from unstated": (
        {"idf": "argon2id"}, ARGON, "email_bidx",
        "memory_kib changed from 32768 to 65536"),
    "a building index": (
        {"building": True}, {"building": True, "normalize": "identity"},
        "email_bidx", "normalize changed from nfc-casefold-v1 to identity"),
}


@pytest.mark.parametrize("case", REFUSED)
def test_a_changed_attribute_is_refused(case: str, run: Any, path: Path,
                                        engine: Engine) -> None:
    before, after, column, says = REFUSED[case]
    assert run(patients(**before))[0] == 0
    recorded = path.read_bytes()
    entry = 'tables["patient"]' + (f'.columns["{column}"]' if column else "")
    accept = f"To accept it, delete {entry} from {path}."

    *findings, message = _refused(engine, patients(**after), path)
    assert [f for f in findings if says in f and accept in f], findings
    assert "is your reviewable statement" in message

    for args in ((), ("--check",)):
        code, err = run(patients(**after), *args)
        assert code == 1 and says in err and accept in err
        # one comparison: the command says what install() found
        assert all(f in err for f in findings)
    assert path.read_bytes() == recorded


def test_only_the_changed_attribute_is_reported(engine: Engine) -> None:
    alone = {k: v for k, v in REFUSED.items()
             if k not in ("column uuid", "tenant_bound", "source uuid",
                          "source tenant_bound")}
    for case, (before, after, _, _) in alone.items():
        found = lock.compare(lock_of(patients(**before)),
                             _declared(patients(**after)))
        assert len(found.changes) == 1, case
    # a source's identity is refused on the column and on its index
    for after in ({"column": OTHER}, {"tenant_bound": True}):
        found = lock.compare(lock_of(patients()), _declared(patients(**after)))
        assert [c.column for c in found.changes] == ["email", "email_bidx"]


def _declared(md: sa.MetaData) -> lock.Declared:
    from fieldseal_sqlalchemy.install import _Findings, check_declarations
    orm, plan = check_declarations(md, _Findings(), bound=True)
    return lock.declared(md, plan, orm)


def test_a_lock_of_another_storage_is_refused(run: Any, path: Path,
                                              engine: Engine) -> None:
    """v0 has one storage, so the change can only be planted."""
    run(patients())
    path.write_text(path.read_text().replace('"binary"', '"base64"'))
    assert "the storage changed from base64 to binary" in _refused(
        engine, patients(), path)[0]


@pytest.mark.parametrize("indexed", [True, False])
def test_a_declaration_removed_from_a_column_still_there(
        run: Any, path: Path, engine: Engine, indexed: bool) -> None:
    run(patients(indexed=indexed))
    md = sa.MetaData()
    sa.Table("patient", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", sa.LargeBinary),
             sa.Column("email_bidx", sa.LargeBinary))
    findings = _refused(engine, md, path)
    assert "its declaration changed from Encrypted to a column without one" \
        in findings[0]
    assert len(findings) == 2  # the index's removal passes
    assert run(md)[0] == 1


def test_a_column_that_changes_kind(run: Any, path: Path,
                                    engine: Engine) -> None:
    run(patients())
    md = patients(email="mail", bidx="email", column=C_NOTE)
    findings = _refused(engine, md, path)
    assert "its kind changed from an Encrypted column to an IndexColumn" \
        in findings[0]
    assert run(md)[0] == 1


def test_every_change_is_reported_with_the_class_and_the_other_findings(
        engine: Engine, registries: list[Any], tmp_path: Path) -> None:
    def declare(column: str, unique: bool, **index: Any) -> sa.MetaData:
        class Base(DeclarativeBase):
            pass

        registries.append(Base.registry)

        class Patient(Base):
            __tablename__ = "patient"
            __table_args__ = {"info": fieldseal_table(T_PATIENT)}
            id = mapped_column(sa.Integer, primary_key=True)
            mail = mapped_column("email", Encrypted(str, column=column))
            bidx = mapped_column("email_bidx", IndexColumn(
                email_index(source="email", **index)))
            note = mapped_column(Encrypted(str, column=C_NOTE),
                                      unique=unique)

        return Base.metadata

    path = write_lock(declare(C_EMAIL, False), tmp_path / "l.json")
    with pytest.raises(FieldsealConfigurationError) as e:
        _install(engine, declare(OTHER, True, index_id="other"), path)
    assert [c for c, _ in e.value.findings] == [
        "FS-S002", "FS-S010", "FS-S010", "FS-S010"]
    text = str(e.value)
    assert "Patient.mail (patient.email): the column UUID changed" in text
    assert "Patient.bidx (patient.email_bidx): index_id changed" in text
    assert "4 findings" in text


@pytest.fixture
def registries() -> Iterator[list[Any]]:
    regs: list[Any] = []
    yield regs
    for r in regs:
        r.dispose()


# -- a rename in the same edit (#578) ---------------------------------------------

#: What a rename changes, and where `patient.email_bidx` is declared after it.
RENAMES: dict[str, tuple[dict[str, Any], str]] = {
    "the table": ({"name": "client"}, "client.email_bidx"),
    "the schema": ({"schema": "app"}, "app.patient.email_bidx"),
    "the table and its columns": (
        {"name": "client", "email": "mail", "bidx": "mail_bidx"},
        "client.mail_bidx"),
    "the index column": ({"bidx": "mail_bidx"}, "patient.mail_bidx"),
}
#: Index options an edit can change without a rename being told apart by them.
OPTIONS: dict[str, dict[str, Any]] = {
    "suite_id": {"suite_id": 0xFF02}, "idf": {"idf": "argon2id"},
    "normalize": {"normalize": "identity"},
    "truncate_bits": {"truncate_bits": 14},
    "index_key_version": {"index_key_version": 2},
}


@pytest.mark.parametrize("what", RENAMES)
def test_a_rename_does_not_hide_a_changed_index(
        what: str, run: Any, path: Path, engine: Engine) -> None:
    rename, now = RENAMES[what]
    run(patients())
    recorded = path.read_bytes()
    for attribute, change in OPTIONS.items():
        md = patients(**rename, **change)
        found = lock.compare(lock_of(patients()), _declared(md)).changes
        assert [c.attribute for c in found] == [attribute]
        code, err = run(md)
        assert code == 1
        assert f"patient.email_bidx, now {now}: {attribute} changed" in err
        assert 'delete tables["patient"].columns["email_bidx"] from' in err
    assert path.read_bytes() == recorded
    findings = _refused(engine, patients(**rename, truncate_bits=14), path)
    assert f"patient.email_bidx, now {now}: truncate_bits" in findings[0]


@pytest.mark.parametrize("what", RENAMES)
def test_a_rename_alone_is_recorded(what: str, run: Any, path: Path,
                                    engine: Engine) -> None:
    rename, _ = RENAMES[what]
    run(patients())
    assert run(patients(**rename))[0] == 0
    held = lock.read(path)
    assert held is not None
    assert held.tables == lock_of(patients(**rename)).tables
    _install(engine, patients(**rename), path)


def test_a_rename_does_not_hide_a_changed_identity() -> None:
    def changes(before: sa.MetaData, after: sa.MetaData) -> list[Any]:
        return [(c.column, c.attribute) for c in
                lock.compare(lock_of(before), _declared(after)).changes]

    client: dict[str, Any] = {"name": "client"}
    assert changes(patients(), patients(**client, table_uuid=OTHER)) == [
        (None, "the table UUID")]
    assert changes(patients(), patients(**client, column=OTHER)) == [
        ("email", "the column UUID"),
        ("email_bidx", "its source's column UUID")]
    assert changes(patients(), patients(**client, index_id="other")) == [
        ("email_bidx", "index_id")]
    mail: dict[str, Any] = {"email": "mail"}
    for before in (client, mail, {**client, **mail}):
        assert changes(patients(), patients(**before, tenant_bound=True)) == [
            ("email", "tenant_bound"),
            ("email_bidx", "its source's tenant_bound")]
    assert changes(patients(indexed=False),
                   patients(indexed=False, email="mail", value_type=int)) == [
        ("email", "the value type")]


def test_a_new_table_beside_the_old_one_is_not_a_rename() -> None:
    """The recorded table is still there, so the other is another table."""
    md = patients()
    sa.Table("client", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", Encrypted(str, column=C_EMAIL)),
             sa.Column("email_bidx", IndexColumn(
                 email_index(truncate_bits=14))),
             info=fieldseal_table(OTHER))
    assert lock.compare(lock_of(patients()), _declared(md)).changes == []


def test_a_table_renamed_and_left_undeclared(run: Any, path: Path) -> None:
    """The table's UUID follows it, and the column lost its declaration."""
    run(patients(extra=(phone(),)))
    md = sa.MetaData()
    sa.Table("client", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("email", sa.LargeBinary),
             sa.Column("phone", Encrypted(str, column=C_SSN)),
             info=fieldseal_table(T_PATIENT))
    code, err = run(md)
    assert code == 1
    assert "patient.email, now client.email: its declaration changed" in err


# -- an index removed and declared again (#579) ------------------------------------


def _retired(path: Path) -> dict[str, list[str]]:
    held = lock.read(path)
    assert held is not None
    return {t: list(tv.retired) for t, tv in held.tables.items()}


@pytest.mark.parametrize("change", [
    {}, {"index_id": "other"}, {"truncate_bits": 14}, {"building": True},
    {"bidx": "email_bidx_2"}, {"name": "client"}, {"email": "mail"},
], ids=["as it was", "another index_id", "another option", "building",
        "another column", "table renamed", "source renamed"])
def test_a_removed_index_declared_again_is_refused(
        change: dict[str, Any], run: Any, path: Path, engine: Engine) -> None:
    run(patients())
    code, err = run(patients(indexed=False))
    assert code == 0
    assert 'added: tables["patient"].retired["email_bidx"]' in err
    recorded = path.read_bytes()

    md = patients(**change)
    code, err = run(md)
    assert code == 1
    assert "the index changed from exact, removed earlier, to declared " \
        "again" in err
    assert 'delete tables["patient"].retired["email_bidx"] from' in err
    assert "set it to NULL in every row" in err
    assert "never the route" not in err  # there is no old index to sit beside
    assert path.read_bytes() == recorded
    assert any("no write derived the index while it was gone".capitalize()
               in f for f in _refused(engine, md, path))


def test_it_is_accepted_once_its_record_is_deleted(run: Any, path: Path,
                                                   engine: Engine) -> None:
    run(patients())
    run(patients(indexed=False))
    held = json.loads(path.read_text())
    del held["tables"]["patient"]["retired"]
    path.write_text(json.dumps(held))
    assert run(patients(building=True))[0] == 0
    assert "retired" not in path.read_text()
    _install(engine, patients(building=True), path)


def test_a_new_index_in_a_new_column_leaves_the_record(
        run: Any, path: Path, engine: Engine) -> None:
    run(patients())
    run(patients(indexed=False))
    fresh: dict[str, Any] = {"index_id": "v2", "bidx": "email_v2"}
    assert run(patients(**fresh))[0] == 0
    assert _retired(path) == {"patient": ["email_bidx"]}
    _install(engine, patients(**fresh), path)
    assert run(patients(**fresh), "--check")[0] == 0


def test_the_record_follows_a_renamed_table(run: Any, path: Path) -> None:
    run(patients())
    run(patients(indexed=False, name="client"))  # both in one edit
    assert _retired(path) == {"client": ["email_bidx"]}
    run(patients(indexed=False, name="person"))
    assert _retired(path) == {"person": ["email_bidx"]}
    assert run(patients(name="person"))[0] == 1


def test_the_record_goes_with_its_source(run: Any, path: Path) -> None:
    run(patients(extra=(phone(),)))
    run(patients(indexed=False, extra=(phone(),)))
    md = sa.MetaData()
    sa.Table("patient", md, sa.Column("id", sa.Integer, primary_key=True),
             phone(), info=fieldseal_table(T_PATIENT))
    assert run(md)[0] == 0
    assert _retired(path) == {"patient": []}


def test_a_renamed_index_column_is_not_a_removed_one(run: Any,
                                                     path: Path) -> None:
    run(patients())
    run(patients(bidx="mail_bidx"))
    assert _retired(path) == {"patient": []}


def test_install_refuses_a_removal_the_lock_does_not_record(
        run: Any, path: Path, engine: Engine) -> None:
    """Otherwise the removal could ship, and the same index come back, with a
    lock that never changed."""
    run(patients())
    findings = _refused(engine, patients(indexed=False), path)
    assert "still holds the index patient.email_bidx" in findings[0]
    assert "commit the result" in findings[0]
    assert run(patients(indexed=False), "--check")[0] == 1
    run(patients(indexed=False))
    _install(engine, patients(indexed=False), path)


def test_what_a_restored_index_would_have_missed(make_engine: Any) -> None:
    """A row written while the index is gone, and one it had before: the
    value reads, and the lookup returns nothing."""
    assert _read_back(
        make_engine, patients(indexed=False), patients(),
        "ALTER TABLE patient ADD COLUMN email_bidx "
        + ("BYTEA" if DB == "postgres" else "BLOB")) == ("Ann@x.com", [])


# -- let through ---------------------------------------------------------------

NAMED: dict[str, Any] = {"email": "email_enc", "email_key": "email"}

LET_THROUGH: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "projected_population": ({}, {"projected_population": 200_000}),
    "on_unindexable": ({}, {"on_unindexable": "bucket",
                            "unindexable_override": OVERRIDE}),
    "skewed": ({}, {"skewed": True, "cardinality_override": OVERRIDE}),
    "the switch to building": ({}, {"building": True}),
    "the switch to serving": ({"building": True}, {}),
    "a renamed key": (NAMED, {**NAMED, "email_key": "mail"}),
    "the minimum cost stated": (
        {"idf": "argon2id"},
        {"idf": "argon2id", "time_cost": 3, "memory_kib": 32768}),
    "a uuid spelled otherwise": ({}, {"column": C_EMAIL.upper()}),
}


@pytest.mark.parametrize("case", LET_THROUGH)
def test_an_attribute_the_stored_bytes_do_not_depend_on(
        case: str, run: Any, path: Path, engine: Engine) -> None:
    before, after = LET_THROUGH[case]
    assert run(patients(**before))[0] == 0
    recorded = path.read_bytes()
    _install(engine, patients(**after), path)
    assert run(patients(**after), "--check")[0] == 0
    assert run(patients(**after))[0] == 0
    assert path.read_bytes() == recorded


def test_a_removed_index_column_or_table(run: Any, path: Path,
                                         engine: Engine,
                                         make_engine: Any) -> None:
    md = patients(extra=(phone(),))
    sa.Table("gone", md, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", Encrypted(str, column=C_NOTE)),
             info=fieldseal_table(OTHER))
    run(md)
    left = patients(indexed=False,
                    extra=(sa.Column("email_bidx", sa.LargeBinary),))
    # a stale entry is no reason to refuse, except an index's over a source
    # that is still there (#579)
    *findings, _ = _refused(engine, left, path)
    assert len(findings) == 1
    assert "still holds the index patient.email_bidx" in findings[0]
    code, err = run(left, "--check")
    assert code == 1 and "out of date" in err
    code, err = run(left)
    assert code == 0
    for gone in ('tables["gone"]', 'tables["gone"].columns["e"]',
                 'tables["patient"].columns["email_bidx"]',
                 'tables["patient"].columns["phone"]'):
        assert f"  dropped: {gone}\n" in err + "\n"
    assert list(json.loads(path.read_text())["tables"]) == ["patient"]
    _install(engine, left, path)


def test_a_renamed_source_is_no_change_to_its_index(
        run: Any, path: Path, engine: Engine) -> None:
    """Its entry is new to the lock, so install() waits for the command."""
    run(patients())
    md = patients(email="email_address")
    findings = _refused(engine, md, path)
    assert "does not hold patient.email_address." in findings[0]
    assert len(findings) == 2
    code, err = run(md)
    assert code == 0
    assert '  added: tables["patient"].columns["email_address"]' in err
    assert '  dropped: tables["patient"].columns["email"]' in err
    assert '  rewritten: tables["patient"].columns["email_bidx"]' in err
    _install(engine, patients(email="email_address"), path)


# -- what the lock does not hold ------------------------------------------------


def test_an_unrecorded_column_is_refused_at_startup_and_added_by_the_command(
        run: Any, path: Path, engine: Engine) -> None:
    run(patients(indexed=False))
    recorded = path.read_bytes()
    findings = _refused(engine, patients(extra=(phone(),)), path)
    assert len(findings) == 2
    assert "does not hold patient.email_bidx, patient.phone." in findings[0]
    # the lock says which MetaData it is for, so the command is whole
    assert f"`fieldseal-sqlalchemy lock fs_app:md --lockfile {path}`" \
        in findings[0]
    code, err = run(patients(extra=(phone(),)), "--check")
    assert code == 1 and "out of date" in err
    assert path.read_bytes() == recorded
    assert run(patients(extra=(phone(),)))[0] == 0
    _install(engine, patients(extra=(phone(),)), path)


def test_the_escape_hatch(run: Any, path: Path, engine: Engine) -> None:
    """Delete the entry, run the command: a statement in a diff. Deleting it
    alone is not enough to start."""
    run(patients())
    md = {"normalize": "identity"}
    raw = json.loads(path.read_text())
    del raw["tables"]["patient"]["columns"]["email_bidx"]
    path.write_text(json.dumps(raw))
    assert "does not hold patient.email_bidx" in _refused(
        engine, patients(**md), path)[0]
    assert run(patients(**md))[0] == 0
    _install(engine, patients(**md), path)


def test_the_escape_hatch_for_a_table(run: Any, path: Path,
                                      engine: Engine) -> None:
    run(patients())
    raw = json.loads(path.read_text())
    del raw["tables"]["patient"]
    path.write_text(json.dumps(raw))
    assert run(patients(table_uuid=OTHER))[0] == 0
    _install(engine, patients(table_uuid=OTHER), path)


def test_a_source_accepted_alone_leaves_its_index_refused(
        run: Any, path: Path) -> None:
    run(patients())
    raw = json.loads(path.read_text())
    del raw["tables"]["patient"]["columns"]["email"]
    path.write_text(json.dumps(raw))
    code, err = run(patients(column=OTHER))
    assert code == 1 and "its source's column UUID changed" in err


def test_a_null_table_uuid_is_not_held(run: Any, path: Path,
                                       engine: Engine) -> None:
    """The format allows null; nothing here writes it."""
    run(patients())
    path.write_text(path.read_text().replace(f'"{T_PATIENT}"', "null"))
    assert "does not hold patient (its table UUID)" in _refused(
        engine, patients(), path)[0]
    code, err = run(patients())
    assert code == 0 and 'rewritten: tables["patient"]' in err
    _install(engine, patients(), path)


def test_a_lock_for_another_metadata(run: Any, path: Path,
                                     engine: Engine) -> None:
    """Refused by the command, which knows the name. install() has no name to
    compare, and refuses the columns the lock does not hold."""
    run(patients())
    recorded = path.read_bytes()
    other = sa.MetaData()
    sa.Table("visit", other, sa.Column("id", sa.Integer, primary_key=True),
             sa.Column("e", Encrypted(str, column=C_NOTE)),
             info=fieldseal_table(OTHER))
    for args in ((), ("--check",)):
        code, err = run(other, *args, module="fs_other")
        assert code == 1
        assert "belongs to fs_app:md, and this command is for fs_other:md" \
            in err
        assert 'change "metadata" in the lockfile to "fs_other:md"' in err
    assert path.read_bytes() == recorded
    finding = _refused(engine, other, path)[0]
    assert "does not hold visit.e." in finding
    assert "it was written for fs_app:md" in finding


# -- the routes (#329, #340, #342) ------------------------------------------------

ROUTE = "A declaration changed under the same index_id is never the route"
STALE = "the reindex route does not repair them"
IDENTITY = "the stored values must be re-encrypted by other means"
SWITCH = "§13.4 hold, switch: remove building=True from the new index"


def _routes(before: sa.MetaData, after: sa.MetaData) -> str:
    changes = lock.compare(lock_of(before), _declared(after)).changes
    assert changes
    return lock.routes(changes, "fieldseal.lock.json")


def test_the_route_for_a_changed_index() -> None:
    text = _routes(patients(), patients(normalize="identity"))
    assert ROUTE in text and SWITCH in text
    assert "beside the old one, under a new index_id and declared " \
        "building=True" in text
    assert "with `fieldseal-sqlalchemy backfill reindex`. Only once" in text
    assert "and delete the old one or mark it building=True." in text
    assert STALE not in text and IDENTITY not in text


@pytest.mark.parametrize("after", [
    {"column": OTHER}, {"tenant_bound": True},
    {"column": OTHER, "index_id": "other"}])
def test_no_route_for_an_index_stale_with_its_source(
        after: dict[str, Any]) -> None:
    text = _routes(patients(), patients(**after))
    assert ROUTE not in text and "§13.4" not in text
    assert text.index(IDENTITY) < text.index(STALE)


def test_both_notes_where_both_apply() -> None:
    def two(column: str, normalize: str) -> sa.MetaData:
        md = patients(column=column)
        sa.Table("doctor", md, sa.Column("id", sa.Integer, primary_key=True),
                 sa.Column("email", Encrypted(str, column=C_NOTE)),
                 sa.Column("email_bidx", IndexColumn(
                     email_index(normalize=normalize))),
                 info=fieldseal_table(OTHER))
        return md

    text = _routes(two(C_EMAIL, "nfc-casefold-v1"), two(C_SSN, "identity"))
    assert ROUTE in text and SWITCH in text and STALE in text


def test_a_repoint_keeps_the_old_index_on_its_old_source() -> None:
    text = _routes(patients(extra=(phone(),)),
                   patients(extra=(phone(),), source="phone"))
    assert ROUTE in text and SWITCH + "." in text
    assert "it belongs to the old source" in text
    assert "beside the old one" not in text and STALE not in text


@pytest.mark.parametrize("before,after", [
    # renamed in the same edit as its identity
    (patients, lambda: patients(email="mail", column=OTHER)),
    # the new source's own identity changed, or it was renamed
    (lambda: patients(extra=(phone(C_NOTE),)),
     lambda: patients(extra=(phone(),), source="phone")),
    (lambda: patients(extra=(phone(tenant_bound=True),)),
     lambda: patients(extra=(phone(),), source="phone")),
    (lambda: patients(extra=(phone(name="phone_old"),)),
     lambda: patients(extra=(phone(),), source="phone")),
], ids=["uuid", "new source changed",
        "new source's tenant_bound changed", "new source renamed"])
def test_an_index_moved_to_a_source_the_lock_did_not_hold_so(
        before: Any, after: Any) -> None:
    text = _routes(before(), after())
    assert ROUTE not in text and STALE in text
    assert "An index moved to a source the lock did not record" in text
    assert "so there is no entry to delete" in text


def test_a_source_renamed_with_another_tenant_binding_is_the_same_source(
        ) -> None:
    """Its UUID says so since #578, so its own change is reported too."""
    text = _routes(patients(), patients(email="mail", tenant_bound=True))
    assert IDENTITY in text and STALE in text and ROUTE not in text
    assert "An index moved to a source" not in text


# -- a lock that cannot be read is never missing --------------------------------


def _edit(*at: str, to: Any) -> Callable[[str], str]:
    def edit(text: str) -> str:
        raw = v = json.loads(text)
        for k in at[:-1]:
            v = v[k]
        v[at[-1]] = to
        return json.dumps(raw)
    return edit


E = ("tables", "patient", "columns", "email")
I = ("tables", "patient", "columns", "email_bidx")  # noqa: E741

MALFORMED: dict[str, tuple[Callable[[str], str | bytes], str]] = {
    "empty": (lambda t: "", "not valid JSON"),
    "cut short": (lambda t: t[:200], "not valid JSON"),
    "a merge conflict": (lambda t: "<<<<<<< ours\n" + t, "not valid JSON"),
    "not UTF-8": (lambda t: b"\xff\xfe{}", "not UTF-8"),
    "a list": (lambda t: "[]", "the top level is not an object"),
    "nested past the parser": (lambda t: "[" * 200_000, "not valid JSON"),
    "version": (_edit("version", to=2), "version is 2"),
    "version true": (_edit("version", to=True), "version is true"),
    "version 1.0": (_edit("version", to=1.0), "version is 1.0"),
    "a Prisma lock": (lambda t: t.replace('"metadata"', '"schema"'),
                      'unknown key "schema"'),
    "metadata": (_edit("metadata", to=None), "metadata is not a string"),
    "tables": (_edit("tables", to=[]), '"tables" is not an object'),
    "a table": (_edit("tables", "patient", to=1),
                'tables["patient"] is not an object'),
    "a table's key": (_edit("tables", "patient", "x", to=1),
                      'unknown key "x"'),
    "a table's columns": (_edit("tables", "patient", "columns", to=None),
                          "columns is not an object"),
    "no table uuid": (lambda t: t.replace('"tableUuid": ', '"tableUuid ": '),
                      "unknown key"),
    "table uuid": (_edit("tables", "patient", "tableUuid", to="x"),
                   "tableUuid is not a UUID"),
    "an entry": (_edit(*E, to=None), "is not an object"),
    "kind": (_edit(*E, "kind", to="plain"), "kind is not"),
    "column uuid": (_edit(*E, "columnUuid", to="x"),
                    "columnUuid is not a UUID"),
    "tenant bound 0": (_edit(*E, "tenantBound", to=0),
                       "tenantBound is not true or false"),
    "an index's key on a column": (_edit(*E, "indexId", to="x"),
                                   'unknown key "indexId"'),
    "suite": (_edit(*I, "suiteId", to="0xFF01"), "suiteId is not an integer"),
    "bits true": (_edit(*I, "truncateBits", to=True),
                  "truncateBits is not an integer"),
    "no key version": (lambda t: t.replace(
        '"truncateBits": 15,\n          "indexKeyVersion": 1',
        '"truncateBits": 15'), "indexKeyVersion is not an integer"),
    "a cost under hmac": (_edit(*I, "argon2", to={"timeCost": 3}),
                          "idf is not argon2id"),
    "no cost under argon2id": (_edit(*I, "idf", to="argon2id"),
                               "argon2 is not an object"),
    "retired": (_edit("tables", "patient", "retired", to=[]),
                "retired is not an object"),
    "a retired column": (
        _edit("tables", "patient", "retired", to={"email": {
            "kind": "encrypted", "columnUuid": C_EMAIL, "valueType": "string",
            "storage": "binary", "tenantBound": False}}),
        '.retired["email"].kind is not "index"'),
    # json keeps the last of two: a merge that left both would drop one
    "a column twice": (lambda t: t.replace(
        '"columns": {', '"columns": {"email": {"kind": "encrypted"},'),
        'the key "email" appears twice'),
}


@pytest.mark.parametrize("case", MALFORMED)
def test_a_malformed_lock_is_refused(case: str, run: Any, path: Path,
                                     engine: Engine) -> None:
    broken, says = MALFORMED[case]
    run(patients())
    text = broken(path.read_text())
    raw = text if isinstance(text, bytes) else text.encode()
    path.write_bytes(raw)
    finding = _refused(engine, patients(), path)[0]
    assert "malformed" in finding and says in finding
    code, err = run(patients())
    assert code == 1 and says in err
    assert path.read_bytes() == raw


def test_a_lock_that_cannot_be_opened(run: Any, path: Path,
                                      engine: Engine) -> None:
    path.mkdir()
    assert "cannot be read" in _refused(engine, patients(), path)[0]
    code, err = run(patients())
    assert code == 1 and "cannot be read" in err


# -- install() --------------------------------------------------------------------


def test_install_requires_a_lockfile(engine: Engine) -> None:
    with pytest.raises(TypeError, match="lockfile"):
        real_install(engine, metadata=patients(),  # type: ignore[call-arg]
                     client=client_kwargs())


def test_the_refusal_that_names_the_call_names_every_argument() -> None:
    """An engine nobody installed is refused with the call to make, which has
    to be one that works."""
    from fieldseal_sqlalchemy.install import NOT_INSTALLED
    for name, p in inspect.signature(real_install).parameters.items():
        assert p.default is p.empty
        assert (name if name == "engine" else f"{name}=") in NOT_INSTALLED


def test_install_refuses_a_relative_path(
        engine: Engine, run: Any, path: Path,
        monkeypatch: pytest.MonkeyPatch) -> None:
    run(patients())
    monkeypatch.chdir(path.parent)
    for relative in (path.name, Path(path.name), "~/" + path.name):
        assert "is not an absolute path" in _refused(
            engine, patients(), relative)[0]
    assert "got NoneType" in _refused(engine, patients(), None)[0]


def test_install_refuses_a_missing_lock_and_writes_none(
        engine: Engine, path: Path) -> None:
    finding = _refused(engine, patients(), path)[0]
    assert "does not exist" in finding
    assert "`fieldseal-sqlalchemy lock <module>:<attribute> --lockfile " \
        f"{path}`" in finding
    assert not path.exists()


def test_a_refused_install_can_be_repeated_once_the_lock_is_written(
        engine: Engine, run: Any, path: Path) -> None:
    md = patients()
    _refused(engine, md, path)
    assert run(md)[0] == 0
    _install(engine, md, path)


def test_a_second_engine_is_checked_too(make_engine: Any, run: Any,
                                        path: Path) -> None:
    md = patients()
    run(md)
    client = _install(make_engine(), md, path)
    second = make_engine()
    path.rename(path.with_suffix(".moved"))
    with pytest.raises(FieldsealConfigurationError, match="does not exist"):
        real_install(second, metadata=md, lockfile=path, client=client)
    path.with_suffix(".moved").rename(path)
    assert real_install(second, metadata=md, lockfile=path,
                        client=client) is client


def test_a_declaration_refused_elsewhere_is_not_reported_as_removed(
        run: Any, path: Path, engine: Engine) -> None:
    run(patients())
    with pytest.raises(FieldsealConfigurationError) as e:
        _install(engine, patients(column="x"), path)
    assert {c for c, _ in e.value.findings} == {"FS-S001"}


# -- the command --------------------------------------------------------------------


def test_check_without_a_lock(run: Any, path: Path) -> None:
    code, err = run(patients(), "--check")
    assert code == 1 and "does not exist" in err and not path.exists()


def test_the_command_refuses_what_install_would(run: Any, path: Path) -> None:
    code, err = run(patients(truncate_bits=2))
    assert code == 1 and "FS-S003" in err and not path.exists()
    code, err = run(patients(extra=(sa.Column(
        "n", Encrypted(str, column=C_NOTE), unique=True),)))
    assert code == 1 and "FS-S002" in err and not path.exists()


def test_the_command_over_an_installed_metadata(
        run: Any, path: Path, engine: Engine) -> None:
    """An application module that installs on import, its lock up to date."""
    md = patients()
    run(md)
    _install(engine, md, path)
    code, err = run(md, "--check")
    assert code == 0, err


def test_a_metadata_nothing_was_imported_into_does_not_erase_the_lock(
        run: Any, path: Path) -> None:
    code, err = run(sa.MetaData())  # a first lock may be empty
    assert code == 0 and "0 columns" in err
    path.unlink()
    run(patients())
    recorded = path.read_bytes()
    code, err = run(sa.MetaData())
    assert code == 1 and "was not imported" in err
    assert path.read_bytes() == recorded


def test_a_failed_write_leaves_the_lock_as_it_was(run: Any,
                                                  path: Path) -> None:
    """It was cut short, and the next run refused it as malformed (#575)."""
    resource = pytest.importorskip("resource")
    run(patients())
    before = path.read_bytes()
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (100, hard))  # a full disk
    try:
        code, err = run(patients(extra=(phone(),)))
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
    assert code == 1 and "cannot be written: File too large" in err
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]
    assert run(patients(extra=(phone(),)))[0] == 0


def test_a_rewritten_lock_keeps_its_link_and_mode(run: Any,
                                                  path: Path) -> None:
    held = path.with_name("held.json")
    path.symlink_to(held)
    plain = path.with_name("plain")
    plain.touch()
    assert run(patients())[0] == 0
    assert path.is_symlink()
    assert held.stat().st_mode == plain.stat().st_mode
    held.chmod(0o640)
    assert run(patients(extra=(phone(),)))[0] == 0
    assert path.is_symlink() and held.stat().st_mode & 0o777 == 0o640
    assert run(patients(extra=(phone(),)), "--check")[0] == 0


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0,
                    reason="root writes a read-only file")
def test_a_read_only_lock_is_not_replaced(run: Any, path: Path) -> None:
    run(patients())
    before = path.read_bytes()
    path.chmod(0o444)
    code, err = run(patients(extra=(phone(),)))
    assert code == 1 and "cannot be written: Permission denied" in err
    assert path.read_bytes() == before


def test_the_command_does_not_make_a_directory(run: Any, path: Path) -> None:
    missing = path.parent / "typo" / "l.json"
    code, err = run(patients(), to=missing)
    assert code == 1 and "cannot be written" in err
    assert not missing.parent.exists()


@pytest.mark.parametrize("target,says", [
    ("fs_app", "is not <module>:<attribute>"),
    (":md", "is not <module>:<attribute>"),
    ("fs_app:", "is not <module>:<attribute>"),
    (".fs_app:md", "is not <module>:<attribute>"),
    ("fs_nowhere:md", "no module named 'fs_nowhere'"),
    ("fs_app:nope", "no attribute 'nope'"),
    ("fs_app:__name__", "is a str, not a MetaData"),
])
def test_a_target_that_is_not_a_metadata(run: Any, target: str,
                                         says: str) -> None:
    code, err = run(patients(), target=target)
    assert code == 2 and says in err


def test_a_relationship_to_a_class_nothing_imported(
        run: Any, path: Path, registries: list[Any]) -> None:
    class Base(DeclarativeBase):
        pass

    registries.append(Base.registry)

    class Patient(Base):
        __tablename__ = "patient"
        __table_args__ = {"info": fieldseal_table(T_PATIENT)}
        id = mapped_column(sa.Integer, primary_key=True)
        email = mapped_column(Encrypted(str, column=C_EMAIL))
        visits = relationship("Visit")

    code, err = run(Base)
    assert code == 2 and "cannot be configured" in err and "Visit" in err


MODELS = f'''
import sqlalchemy as sa
from sqlalchemy.orm import DeclarativeBase, mapped_column
from fieldseal_sqlalchemy import Encrypted, fieldseal_table

class Base(DeclarativeBase):
    pass

class Patient(Base):
    __tablename__ = "patient"
    __table_args__ = {{"info": fieldseal_table("{T_PATIENT}")}}
    id = mapped_column(sa.Integer, primary_key=True)
    email = mapped_column(Encrypted(str, column="{C_EMAIL}"))
'''

APP = '''
from pathlib import Path
import sqlalchemy as sa
from fieldseal.keyprovider import StaticKeyProvider
from fieldseal_sqlalchemy import install
from shop.models import Base

engine = sa.create_engine("sqlite://", hide_parameters=True)
install(engine, metadata=Base.metadata,
        lockfile=Path(__file__).with_name("fieldseal.lock.json"),
        client=dict(key_provider=StaticKeyProvider(
            key_id=bytes(16), tenant_dek=bytes(range(32)),
            tenant_index_key=bytes(range(32, 64))),
            allowed_suites={0xFF01}, write_suite=0xFF01, read_mode="strict",
            arm_provisional_suites=True))
'''


def test_the_console_script_on_a_project(tmp_path: Path) -> None:
    """The installed command, from a project's directory, as documented: the
    base and its `.metadata`, a relative --lockfile, then the application."""
    pkg = tmp_path / "shop"
    pkg.mkdir()
    (pkg / "__init__.py").touch()
    (pkg / "models.py").write_text(MODELS)
    (pkg / "app.py").write_text(APP)
    script = Path(sysconfig.get_path("scripts")) / "fieldseal-sqlalchemy"
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

    def command(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(script), "lock", *args], cwd=tmp_path,
                              env=env, capture_output=True, text=True)

    at = ("--lockfile", "shop/fieldseal.lock.json")
    r = command("shop.app:Base", *at)
    assert r.returncode == 2 and "does not call install()" in r.stderr
    r = command("shop.models:Base", *at)
    assert r.returncode == 0, r.stderr
    assert command("shop.models:Base", *at, "--check").returncode == 0
    r = command("shop.models:Base.metadata", *at)  # the same, named otherwise
    assert r.returncode == 1 and "belongs to shop.models:Base" in r.stderr
    r = subprocess.run([sys.executable, "-c", "import shop.app"],
                       cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


# -- why: what each change does to a row already stored ----------------------------


def _client() -> dict[str, Any]:
    return {**client_kwargs(),
            "key_provider": StaticKeyProvider(
                key_id=KEY_ID, tenant_dek=DEK,
                tenant_index_key={1: INDEX_KEY, 2: bytes(range(64, 96))})}


def _read_back(make_engine: Any, before: sa.MetaData, after: sa.MetaData,
               *ddl: str) -> tuple[Any, Any]:
    """Store a row under `before`, then read it and look it up under `after`,
    with a lock that accepts `after`: what the guard stands in front of."""
    a = make_engine()
    before.drop_all(a)
    before.create_all(a)
    try:
        real_install(a, metadata=before, lockfile=write_lock(before),
                     client=_client())
        b = sa.create_engine(a.url, hide_parameters=True)
        try:
            with tenant_scope("t1"):
                with a.begin() as c:
                    c.execute(sa.insert(before.tables["patient"]),
                              [{"id": 1, "email": "Ann@x.com"}])
                    for statement in ddl:
                        c.execute(sa.text(statement))
                real_install(b, metadata=after, lockfile=write_lock(after),
                             client=_client())
                t = after.tables["patient"]
                email = next(c for c in t.c if isinstance(c.type, Encrypted))
                try:
                    with b.connect() as c:
                        value = c.execute(sa.select(email)).scalar_one()
                except Exception as e:  # noqa: BLE001 - the case asserts on it
                    value = type(e).__name__
                found: Any = None
                if any(isinstance(c.type, IndexColumn) for c in t.c):
                    with Session(b) as s:
                        try:
                            found = s.execute(sa.select(t.c.id, email).where(
                                email == "Ann@x.com")).all()
                        except Exception as e:  # noqa: BLE001
                            found = type(e).__name__
                return value, found
        finally:
            b.dispose()
    finally:
        before.drop_all(a)


def test_what_the_lock_does_not_catch(make_engine: Any, run: Any,
                                      path: Path) -> None:
    """Documented, not refused (the README's list, `docs/31` §2.4): an index
    whose old rows were never derived, or were under another declaration. The
    command accepts each, the value reads, and a lookup misses the row."""
    cases: dict[str, tuple[Callable[[], sa.MetaData],
                           Callable[[], sa.MetaData], tuple[str, ...]]] = {
        "a first index, not declared building": (
            lambda: patients(indexed=False),
            patients,
            ("ALTER TABLE patient ADD COLUMN email_bidx "
             + ("BYTEA" if DB == "postgres" else "BLOB"),)),
        "an index renamed with its index_id": (
            patients,
            lambda: patients(bidx="renamed", index_id="other"),
            ("ALTER TABLE patient RENAME COLUMN email_bidx TO renamed",)),
        "a switch to an index nothing filled": (
            lambda: patients(extra=(sa.Column("v2", sa.LargeBinary),)),
            lambda: patients(building=True, extra=(sa.Column(
                "v2", IndexColumn(email_index(index_id="v2"))),)),
            ()),
    }
    for name, (before, after, ddl) in cases.items():
        path.unlink(missing_ok=True)
        assert run(before())[0] == 0, name
        assert run(after())[0] == 0, name
        assert _read_back(make_engine, before(), after(), *ddl) == (
            "Ann@x.com", []), name


UNREADABLE = ("column uuid", "tenant_bound", "table uuid", "value type")
UNFINDABLE = ("index_id", "suite_id", "idf", "normalize", "truncate_bits",
              "index_key_version", "a cost raised from unstated")


@pytest.mark.parametrize("case", UNREADABLE + UNFINDABLE)
def test_what_a_refused_change_would_have_done(case: str,
                                               make_engine: Any) -> None:
    before, after, _, _ = REFUSED[case]
    value, found = _read_back(make_engine, patients(**before),
                              patients(**after))
    if case in UNREADABLE:
        assert isinstance(value, str) and value != "Ann@x.com"
    else:
        # the value still decrypts, and the lookup returns nothing: silent
        assert value == "Ann@x.com" and found == []


@pytest.mark.parametrize("case", [c for c in LET_THROUGH
                                  if "switch" not in c])
def test_a_change_let_through_keeps_the_row(case: str,
                                            make_engine: Any) -> None:
    before, after = LET_THROUGH[case]
    value, found = _read_back(make_engine, patients(**before),
                              patients(**after))
    assert value == "Ann@x.com" and found == [(1, "Ann@x.com")]


def test_a_refused_startup_leaves_the_engine_unserved(
        make_engine: Any, run: Any, path: Path) -> None:
    """Nothing is bound or registered: a write on it is refused, not stored."""
    run(patients())
    engine = make_engine()
    md = patients(column=OTHER)
    md.drop_all(engine)
    md.create_all(engine)
    try:
        _refused(engine, md, path)
        with pytest.raises(Exception, match="install"), engine.begin() as c:
            c.execute(sa.insert(md.tables["patient"]),
                      [{"id": 1, "email": "Ann@x.com"}])
        with engine.connect() as c:
            assert c.execute(sa.text("select count(*) from patient")
                             ).scalar_one() == 0
    finally:
        md.drop_all(engine)
