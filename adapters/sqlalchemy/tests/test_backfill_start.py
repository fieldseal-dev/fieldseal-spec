"""How a run starts, resumes and is compared with the runs before it
(PROCEDURE §3, §4, §5.1; `docs/31` §12.3, §12.6), on a live database."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import (
    Encrypted,
    IndexColumn,
    fieldseal_table,
    tenant_scope,
)
from fieldseal_sqlalchemy.backfill import (
    BackfillError,
    catalog,
    config,
    earlier,
    plan,
    runner,
    state,
)

from .backfill_harness import (
    T_PERSON,
    U_EMAIL,
    U_NOTE,
    App,
    Kill,
    database_url,
    drive,
    emails,
    in_thread,
    kill_after,
)
from .conftest import DB, email_index

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
TWO: dict[str, Any] = {"sources": {"email": "email_old"}}
NOTE: dict[str, Any] = {"columns": ["note"], "sources": {"note": "note_old"},
                        "tenant": "tenant"}
BOTH: dict[str, Any] = {
    "columns": ["email", "note"], "tenant": "tenant",
    "sources": {"email": "email_old", "note": "note_old"}}


def refused(app: App, match: str, **kw: Any) -> str:
    """A new run that is refused leaves nothing behind."""
    before = app.stored(), app.runs()
    columns = app.sql("SELECT count(*) FROM fieldseal_backfill_columns")
    with pytest.raises(BackfillError, match=match) as e:
        app.begin(**kw)
    assert (app.stored(), app.runs()) == before
    assert app.sql("SELECT count(*) FROM fieldseal_backfill_columns"
                   ) == columns
    return str(e.value)


def cannot_resume(app: App, run_id: str, *members: str) -> None:
    before, run = app.stored(), app.run(run_id)
    with pytest.raises(BackfillError, match="cannot be resumed") as e:
        app.resume(run_id)
    for m in members:
        assert m in str(e.value)
    assert (app.stored(), app.run(run_id)) == (before, run)


# -- `config` and its hash (PROCEDURE §4) ----------------------------------

PROCEDURE = Path(__file__).parents[3] / "tools/backfill/PROCEDURE.md"


def test_bf17_the_worked_examples_hash() -> None:
    text = PROCEDURE.read_text(encoding="utf-8")
    found = re.findall(
        r"```json\n(\{\"columns\".*?)\n```\n\n```\n([0-9a-f]{64})\n```", text)
    assert [h[:8] for _, h in found] == ["8c4b8b1d", "0280141f", "e1db657c"]
    for document, digest in found:
        assert config.serialize(json.loads(document)) == document
        assert config.digest(document) == digest


def test_the_run_row_holds_the_configuration_it_hashes(open_app: Open) -> None:
    app = open_app(email_new={})
    _, run = app.begin(**BOTH)
    row = app.run(run.run_id)
    doc = json.loads(row.config)
    assert config.digest(row.config) == row.config_hash
    assert (row.table_name, row.job, row.procedure_version) == (
        "bf_person", "encrypt", 5)
    assert row.frontend.startswith("sqlalchemy/")
    assert doc["cursor"] == [{"name": "id", "type": "int"}]
    assert (doc["write_suite"], doc["scope"]) == (0xFF01, None)
    email, note = doc["columns"]
    assert (email["column_uuid"], note["column_uuid"]) == (U_EMAIL, U_NOTE)
    assert [i["index_id"] for i in email["indexes"]] == ["exact", "v2"]
    assert (email["source"], email["tenant"], email["storage"]) == (
        "email_old", None, "binary")
    assert note["tenant"] == {"column": "tenant", "type": "text"}


def test_a_name_that_would_need_an_escape_is_refused() -> None:
    with pytest.raises(BackfillError, match="cannot be recorded"):
        config.serialize({"name": 'a"b'})


# -- resume ----------------------------------------------------------------

def test_bf05_resume_under_another_declaration_is_refused(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    cannot_resume(open_app(index={"truncate_bits": 14}), run_id,
                  f"columns[{U_EMAIL}].indexes[exact].truncate_bits")
    cannot_resume(open_app(email_new={}), run_id,
                  "indexes[v2] (added since the recorded run)")
    # 0xFF02 has no backend in this build (G7), so no client writes under it
    monkeypatch.setattr(type(app.client), "write_suite",
                        property(lambda self: 0xFF02))
    cannot_resume(app, run_id, "Differs: write_suite.")


def test_bf21_resume_with_an_index_under_another_suite_is_refused(
        open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    cannot_resume(open_app(index={"suite_id": 0xFF02}),
                  run_id, f"columns[{U_EMAIL}].indexes[exact].suite_id")


def test_bf57_an_index_key_version_that_moved_is_refused(
        open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    moved = open_app(index={"index_key_version": 2})
    member = f"columns[{U_EMAIL}].indexes[exact].index_key_version"
    cannot_resume(moved, run_id, member)
    app.abandon(run_id)
    assert member in refused(moved, run_id, **TWO)
    # recorded by version 5 without the member: unknown, so refused
    edit(app, run_id, lambda c: c["columns"][0]["indexes"][0].pop(
        "index_key_version"))
    assert "(not recorded)" in refused(app, run_id, **TWO)
    # by version 4, which had one version to derive under: read as 1
    app.sql("UPDATE fieldseal_backfill_runs SET procedure_version = 4")
    app.go(**TWO)


@pytest.mark.parametrize("version", [4, 6])
def test_bf18_another_procedure_version_is_not_resumed(
        open_app: Open, version: int) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    app.sql("UPDATE fieldseal_backfill_runs SET procedure_version = :v",
            {"v": version})
    with pytest.raises(BackfillError, match=f"version {version}"):
        app.resume(run_id)


def test_bf24_resume_under_another_tenant_is_refused(open_app: Open) -> None:
    app = open_app()
    app.seed("note_old", emails(12), tenant="7")
    run_id = app.killed(2, **NOTE)
    member = f"columns[{U_NOTE}].tenant"
    cannot_resume(open_app(tenant_type=sa.Integer()), run_id, member)
    cannot_resume(open_app(note_bound=False), run_id, member)
    assert open_app().resume(run_id).run.values_written == 12


def test_bf24_resume_with_a_column_now_tenant_bound_is_refused(
        open_app: Open) -> None:
    app = open_app(note_bound=False)
    app.seed("note_old", emails(12), tenant="7")
    run_id = app.killed(2, columns=["note"], sources=NOTE["sources"])
    cannot_resume(open_app(), run_id, f"columns[{U_NOTE}].tenant")


def test_a_run_of_two_tenant_columns_or_another_job_is_not_resumed(
        open_app: Open) -> None:
    app = open_app()
    app.seed("note_old", emails(12), tenant="7")
    run_id = app.killed(2, **BOTH)

    def split(c: Any) -> None:
        c["columns"][0]["tenant"] = {"column": "region", "type": "text"}

    edit(app, run_id, split)
    cannot_resume(app, run_id, "more than one tenant column")
    app.sql("UPDATE fieldseal_backfill_runs SET job = 'rotate'")
    with pytest.raises(BackfillError, match="does not implement"):
        app.resume(run_id)


def edit(app: App, run_id: str, change: Callable[[Any], Any]) -> None:
    doc = json.loads(app.run(run_id).config)
    change(doc)
    text = config.serialize(doc)
    app.sql("UPDATE fieldseal_backfill_runs SET config = :c, "
            "config_hash = :h WHERE run_id = :r",
            {"c": text, "h": config.digest(text), "r": run_id})


# -- a new run after others ------------------------------------------------

def test_bf22_a_new_run_under_another_suite_is_refused(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    app.abandon(run_id)
    other = open_app(index={"suite_id": 0xFF02})
    assert f"columns[{U_EMAIL}].indexes[exact].suite_id" in refused(
        other, run_id, **TWO)


def test_bf22_a_run_that_wrote_nothing_does_not_count(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(3))
    _, run = app.begin(**TWO)
    app.abandon(run.run_id)
    other = open_app(index={"suite_id": 0xFF02})
    assert other.go(**TWO).run.values_written == 3


def test_bf25_a_new_run_under_another_tenant_column_is_refused(
        open_app: Open) -> None:
    app = open_app()
    app.seed("note_old", emails(12), tenant="7")
    app.sql("UPDATE bf_person SET region = 'eu'")
    run_id = app.killed(2, **NOTE)
    app.abandon(run_id)
    assert f"columns[{U_NOTE}].tenant" in refused(
        app, run_id, **{**NOTE, "tenant": "region"})
    assert app.go(**NOTE).run.status == "complete"


@pytest.mark.parametrize("columns", [["email", "note"], ["note"]])
def test_bf28_a_column_a_run_never_wrote_is_free(
        open_app: Open, columns: list[str]) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    app.sql("UPDATE bf_person SET note_old = 'n', region = 'eu'")
    run_id = app.killed(3, **BOTH)
    app.abandon(run_id)
    counts = app.column_counts(run_id)
    assert counts[U_EMAIL]["values_written"] > 0
    assert counts[U_NOTE]["values_written"] == 0
    run = app.go(columns=columns, tenant="region", sources={
        c: BOTH["sources"][c] for c in columns}).run
    assert run.status == "complete" and run.values_failed == 0
    with tenant_scope("eu"), app.engine.connect() as c:
        assert set(c.scalars(sa.select(app.t.c.note))) == {"n"}


@pytest.mark.parametrize("version", [3, 4])
def test_bf29_a_version_3_run_holds_the_columns_it_wrote(
        open_app: Open, version: int) -> None:
    app = open_app()
    app.seed("note_old", emails(3), tenant="7")
    app.sql("UPDATE bf_person SET region = 'eu'")
    first = app.go(**BOTH).run.run_id
    as_version(app, first, version)
    assert f"columns[{U_NOTE}].tenant" in refused(
        app, first, **{**BOTH, "tenant": "region"})
    # `email` was covered and held no value, so its index may change
    changed = open_app(index={"truncate_bits": 14})
    app.sql("UPDATE bf_person SET email_old = 'a@x.com'")
    changed.go(**TWO)


def as_version(app: App, run_id: str, version: int) -> None:
    def older(c: Any) -> None:
        c["procedure_version"] = version
        if version < 5:
            c.pop("scope")
            for column in c["columns"]:
                for i in column["indexes"]:
                    i.pop("index_key_version")
        if version == 1:
            for column in c["columns"]:
                column.pop("tenant")

    edit(app, run_id, older)
    app.sql("UPDATE fieldseal_backfill_runs SET procedure_version = :v "
            "WHERE run_id = :r", {"v": version, "r": run_id})
    if version < 3:
        app.sql("DELETE FROM fieldseal_backfill_columns WHERE run_id = :r",
                {"r": run_id})


def test_bf31_a_version_2_run_is_compared_whichever_column_it_wrote(
        open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(3), tenant="7")  # `note` holds nothing
    app.sql("UPDATE bf_person SET region = 'eu'")
    first = app.go(**BOTH).run.run_id
    as_version(app, first, 2)
    assert f"columns[{U_NOTE}].tenant" in refused(
        app, first, **{**NOTE, "tenant": "region"})
    app.go(**BOTH)


def test_a_version_1_run_is_warned_about_and_another_version_refused(
        open_app: Open) -> None:
    app = open_app()
    app.seed("note_old", emails(3), tenant="7")
    first = app.go(**NOTE).run.run_id
    as_version(app, first, 1)
    app.go(**NOTE)
    assert any("version 1 run" in s and first in s for s in app.said)
    app.sql("UPDATE fieldseal_backfill_runs SET procedure_version = 6 "
            "WHERE run_id = :r", {"r": first})
    refused(app, "compares earlier runs of versions 1, 2, 3, 4, 5", **NOTE)


def test_column_counts_that_do_not_add_up_are_compared_per_run(
        open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(3), tenant="7")
    app.sql("UPDATE bf_person SET region = 'eu'")
    first = app.go(**BOTH).run.run_id
    app.sql("UPDATE fieldseal_backfill_columns SET values_written = 1 "
            "WHERE column_uuid = :u", {"u": U_EMAIL})
    refused(app, first, **{**NOTE, "tenant": "region"})
    app.go(**BOTH)
    assert any("add up to 1" in s for s in app.said)


def test_bf40_an_index_added_since_an_earlier_run(open_app: Open) -> None:
    app = open_app(has_index=False)
    app.seed("email_old", emails(3))
    first = app.go(**TWO).run.run_id
    # serving: every row that run converted would be missed
    text = refused(open_app(), first, **TWO)
    assert "indexes[exact] (added since the recorded run, and it serves" in text
    assert "building=True" in text
    # building: a note, and both indexes for what the new run converts
    app.seed("email_old", ["new@x.com"], start=3)
    building = open_app(index={"building": True})
    building.go(**TWO)
    assert any("'exact'" in s and first in s and "reindex" in s
               for s in building.said)
    assert app.raw("email_bidx")[0] is None
    assert app.raw("email_bidx")[3] is not None


def test_bf40_a_completed_reindex_run_lifts_the_refusal(
        open_app: Open) -> None:
    app = open_app(has_index=False)
    app.seed("email_old", emails(3))
    first = app.go(**TWO).run
    serving = open_app()
    refused(serving, first.run_id, **TWO)
    # a reindex run of it, as another frontend over this table records one
    doc = json.loads(serving.plan(**TWO).config_text)
    doc |= {"job": "reindex", "write_suite": None}
    doc["columns"][0]["source"] = None
    text = config.serialize(doc)
    run = state.Run(**{
        **first.__dict__, "run_id": str(uuid.uuid4()), "job": "reindex",
        "config": text, "config_hash": config.digest(text),
        "started_at": state.ended_at(first)})
    with app.engine.begin() as c:
        state.insert_run(c, run, [U_EMAIL])
    app.sql("UPDATE fieldseal_backfill_columns SET values_written = 3 "
            "WHERE run_id = :r", {"r": run.run_id})
    serving.go(**TWO)
    # one that failed a value of the column lifts nothing
    app.sql("DELETE FROM fieldseal_backfill_runs WHERE frontend <> :f "
            "OR run_id NOT IN (:a, :b)",
            {"f": first.frontend, "a": first.run_id, "b": run.run_id})
    app.sql("UPDATE fieldseal_backfill_columns SET values_failed = 1 "
            "WHERE run_id = :r", {"r": run.run_id})
    refused(serving, first.run_id, **TWO)


def test_bf40_an_index_declared_again_is_warned_about(open_app: Open) -> None:
    app, without = open_app(email_new={}), open_app()
    app.seed("email_old", ["a@x.com"])
    first = app.go(**TWO).run.run_id
    app.sql("UPDATE fieldseal_backfill_runs SET started_at = "
            "'2020-01-01T00:00:00Z'")
    app.seed("email_old", ["b@x.com"], start=1)
    second = without.go(**TWO).run.run_id
    app.go(**TWO)
    assert any("declared again" in s and first in s and second in s
               for s in app.said)


def test_bf19_two_starts_at_once_leave_one_run(open_app: Open) -> None:
    app, other = open_app(), open_app()
    app.seed("email_old", emails(3))
    results = [in_thread(lambda a=a: a.begin(**TWO)) for a in (app, other)]
    for thread, _ in results:
        thread.join(30)
    errors = [b["error"] for _, b in results if "error" in b]
    (run_id, status), = app.runs()
    assert status == "running"
    assert len(errors) == 1 and isinstance(errors[0], state.RunHeld)
    assert errors[0].holder == run_id and run_id in str(errors[0])


@pytest.mark.parametrize("level", [None] if SQLITE else [
    None, "REPEATABLE READ", "AUTOCOMMIT"])
def test_bf32_no_run_starts_during_the_comparison(
        open_app: Open, monkeypatch: Any, level: str | None) -> None:
    options = {} if level is None else {"isolation_level": level}
    app, other = open_app(engine=options), open_app()
    app.seed("note_old", emails(3), tenant="7")
    app.sql("UPDATE bf_person SET region = 'eu'")
    real = earlier.check_earlier_runs
    held: list[Any] = []

    def compare(conn: Any, p: Any) -> list[str]:
        if not held:
            held.append(in_thread(lambda: other.go(**NOTE)))
            held[0][0].join(0.5)
            if not SQLITE:
                assert conn.exec_driver_sql(
                    "SHOW transaction_isolation").scalar() == "read committed"
        return real(conn, p)

    monkeypatch.setattr(earlier, "check_earlier_runs", compare)
    _, run = app.begin(**{**NOTE, "tenant": "region"})
    thread, box = held[0]
    thread.join(30)
    assert isinstance(box.get("error"), state.RunHeld)
    assert box["error"].holder == run.run_id
    assert app.runs() == [(run.run_id, "running")]
    assert set(app.raw("note").values()) == {None}


def test_abandon_frees_the_table(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(12))
    run_id = app.killed(2, **TWO)
    with pytest.raises(state.RunHeld, match=run_id):
        app.begin(**TWO)
    app.abandon(run_id)
    row = app.run(run_id)
    assert (row.status, row.running_table_uuid) == ("abandoned", None)
    assert app.go(**TWO).run.values_written == 9


# -- what a start refuses --------------------------------------------------

def test_bf26_a_tenant_column_missing_unused_or_unusable(
        open_app: Open) -> None:
    app = open_app()
    without = {k: v for k, v in NOTE.items() if k != "tenant"}
    refused(app, "names no tenant column", **without)
    refused(app, "no column of this run is tenant-bound",
            **TWO, tenant="tenant")
    refused(app, "an envelope or an index value", **{**NOTE,
                                                     "tenant": "email"})
    refused(app, "no column with that key", **{**NOTE, "tenant": "nope"})

    class Tenant(sa.TypeDecorator[Any]):
        impl = sa.String
        cache_ok = True

    refused(open_app(tenant_type=Tenant()), "not an Enum or a TypeDecorator",
            **NOTE)
    refused(open_app(tenant_type=sa.DateTime()), "is a DateTime", **NOTE)


def test_columns_and_sources_are_checked(open_app: Open) -> None:
    app = open_app()
    refused(app, "not an encrypted column", columns=["region"])
    refused(app, "not an encrypted column", columns=[])
    refused(app, "more than once", columns=["email", "email"])
    refused(app, "does not cover", sources={"note": "note_old"})
    refused(app, "not a plaintext column", sources={"email": "note"})
    refused(app, "not a plaintext column", sources={"email": "nope"})
    with pytest.raises(BackfillError, match="Table.fullname") as e:
        app.site.table("public.nope")
    assert "bf_person" in str(e.value)


def test_a_read_mode_that_does_not_fit_is_refused(open_app: Open) -> None:
    refused(open_app(mode="readonly"), "`readonly`", **TWO)
    strict = open_app(mode="strict")
    refused(strict, "NOT_CIPHERTEXT")
    strict.seed("email_old", emails(2))
    assert strict.go(**TWO).run.values_written == 2


def test_only_text_and_bytes_are_encrypted_in_place(open_app: Open) -> None:
    def ages(md: sa.MetaData) -> sa.Table:
        return sa.Table("bf_person", md, sa.Column(
            "id", sa.Integer, primary_key=True, autoincrement=False),
            sa.Column("email", Encrypted(int, column=U_EMAIL)),
            info=fieldseal_table(T_PERSON))

    with pytest.raises(BackfillError, match=r"email \(int\).*--source"):
        open_app(table=ages).plan()


def test_a_table_or_column_the_database_lacks_is_named(
        open_app: Open) -> None:
    app = open_app(extra=[sa.Column("later", sa.Text)])
    refused(app, "no column later", sources={"email": "later"})
    app.plan()  # a column the run does not touch may be missing
    app.sql("ALTER TABLE bf_person DROP COLUMN email_bidx")
    with pytest.raises(BackfillError, match="no column email_bidx"):
        app.plan()
    app.plan(columns=["note"], tenant="tenant")
    app.sql("ALTER TABLE bf_person RENAME TO bf_moved")
    try:
        with pytest.raises(BackfillError, match="does not exist"):
            app.plan()
    finally:
        app.sql("ALTER TABLE bf_moved RENAME TO bf_person")


# -- the state tables (PROCEDURE §3) ---------------------------------------

def test_init_creates_what_is_missing_and_alters_nothing(
        open_app: Open) -> None:
    app = open_app()
    with app.engine.begin() as c:
        assert state.init(c) == []
    app.sql("DROP TABLE fieldseal_backfill_columns")
    app.sql("DROP TABLE fieldseal_backfill_failures")
    app.sql("CREATE TABLE fieldseal_backfill_failures (run_id TEXT)")
    with app.engine.connect() as c:
        with pytest.raises(BackfillError, match="fieldseal_backfill_columns "
                                                "does not exist.*init"):
            state.require_tables(c)
    with app.engine.begin() as c:
        assert state.init(c) == ["fieldseal_backfill_columns"]
    with app.engine.connect() as c:
        with pytest.raises(BackfillError, match="lacks batch_seq, column_uuid"):
            state.require_tables(c)


def test_the_state_tables_are_the_procedures(open_app: Open) -> None:
    """Names and nullability as PROCEDURE §3 writes them."""
    app = open_app()
    text = PROCEDURE.read_text(encoding="utf-8")
    inspector = sa.inspect(app.engine)
    for t in state._TABLES:
        ddl = re.search(rf"CREATE TABLE {t.name} \((.*?)\n\);", text, re.S)
        assert ddl is not None
        wanted = {m[1]: "NOT NULL" in m[0] for m in re.finditer(
            r"^    ([a-z_]+)\s+(?:VARCHAR|CHAR|INTEGER|TEXT|BIGINT).*$",
            ddl[1], re.M)}
        assert {c["name"]: not c["nullable"]
                for c in inspector.get_columns(t.name)} == wanted


# -- the primary key (PROCEDURE §5.1, docs/31 §12.6) -----------------------

def keyed(columns: Callable[[], list[Any]]) -> Callable[..., sa.Table]:
    def make(md: sa.MetaData) -> sa.Table:
        return sa.Table(
            "bf_keyed", md, *columns(),
            sa.Column("email", Encrypted(str, column=U_EMAIL)),
            sa.Column("email_bidx", IndexColumn(email_index())),
            sa.Column("email_old", sa.Text), info=fieldseal_table(T_PERSON))
    return make


@pytest.fixture
def open_keyed(open_app: Open) -> Any:
    """An application over `bf_keyed`, created by the given DDL."""
    made: list[App] = []

    def make(ddl: str, columns: Callable[[], list[Any]]) -> App:
        app = open_app(table=keyed(columns))
        blob = "BLOB" if SQLITE else "BYTEA"
        app.sql("DROP TABLE IF EXISTS bf_keyed")
        app.sql(f"CREATE TABLE bf_keyed (email {blob}, email_bidx {blob}, "
                f"email_old TEXT, {ddl})")
        made.append(app)
        return app

    yield make
    for app in made:
        app.sql("DROP TABLE IF EXISTS bf_keyed")


def test_bf67_a_composite_key_is_walked_in_the_catalogs_order(
        open_keyed: Any) -> None:
    app = open_keyed(
        "region VARCHAR(9), number INTEGER, tag TEXT, "
        "PRIMARY KEY (number, region)",
        lambda: [sa.Column("region", sa.String(9), primary_key=True),
                 sa.Column("number", sa.Integer, primary_key=True,
                           autoincrement=False), sa.Column("tag", sa.Text)])
    keys = [(r, n) for n in range(5) for r in ("ap", "eu", "us")]
    app.sql("INSERT INTO bf_keyed (region, number, email_old) "
            "VALUES (:r, :n, :v)",
            *({"r": r, "n": n, "v": f"{r}{n}@x.com"} for r, n in keys))
    p, run = app.begin(**TWO)
    assert json.loads(run.config)["cursor"] == [
        {"name": "number", "type": "int"}, {"name": "region", "type": "text"}]
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(3))
    assert app.run(run.run_id).cursor_value == '["2", "ap"]'
    done = app.resume(run.run_id).run
    assert (done.values_written, done.rows_scanned) == (15, 15)
    with app.engine.connect() as c:
        t = app.t
        assert {(r, n, e) for r, n, e in c.execute(
            sa.select(t.c.region, t.c.number, t.c.email))} == {
                (r, n, f"{r}{n}@x.com") for r, n in keys}


def test_bf67_names_are_the_catalogs(open_keyed: Any) -> None:
    """A name the `Table` spells one way and the catalog another: a name
    Postgres folds, and one SQLite matches without regard to case."""
    name = ("Id", "emailLegacy") if SQLITE else (
        sa.sql.quoted_name("Id", quote=False),
        sa.sql.quoted_name("emailLegacy", quote=False))
    app = open_keyed(
        "id INTEGER PRIMARY KEY, emaillegacy TEXT",
        lambda: [sa.Column(name[0], sa.Integer, primary_key=True, key="pk"),
                 sa.Column(name[1], sa.Text, key="old")])
    app.sql("INSERT INTO bf_keyed (id, emaillegacy) VALUES (:i, :v)",
            *({"i": i, "v": v} for i, v in enumerate(emails(12))))
    kw: dict[str, Any] = {"sources": {"email": "old"}}
    run_id = app.killed(2, **kw)
    doc = json.loads(app.run(run_id).config)
    assert doc["cursor"][0]["name"] == "id"
    assert doc["columns"][0]["source"] == "emaillegacy"
    assert app.resume(run_id).run.values_written == 12


@pytest.mark.parametrize("as_uuid", [True, False])
def test_a_uuid_key_is_walked_in_the_databases_order(
        open_keyed: Any, as_uuid: bool) -> None:
    app = open_keyed(
        f"id {'CHAR(32)' if SQLITE else 'UUID'} PRIMARY KEY",
        lambda: [sa.Column("id", sa.Uuid(as_uuid=as_uuid),
                           primary_key=True)])
    ids = [uuid.uuid5(uuid.NAMESPACE_URL, str(i)) for i in range(12)]
    app.sql("INSERT INTO bf_keyed (id, email_old) VALUES ("
            + (":i" if SQLITE else "CAST(:i AS uuid)") + ", :v)",
            *({"i": i.hex, "v": f"{i}@x.com"} for i in ids))
    run_id = app.killed(2, **TWO)
    last, = json.loads(app.run(run_id).cursor_value or "")
    assert last == str(sorted(ids)[2])
    assert app.resume(run_id).run.values_written == 12


def test_a_text_key_and_a_variant_are_taken(open_keyed: Any) -> None:
    app = open_keyed(
        "id VARCHAR(36) PRIMARY KEY",
        lambda: [sa.Column("id", sa.Uuid().with_variant(
            sa.String(36), "sqlite").with_variant(
                sa.String(36), "postgresql"), primary_key=True)])
    app.sql("INSERT INTO bf_keyed (id, email_old) VALUES (:i, :v)",
            *({"i": f"k\u00e9{i}", "v": v} for i, v in enumerate(emails(4))))
    run = app.go(**TWO).run
    assert run.values_written == 4
    assert json.loads(run.cursor_value or "") == ["k\u00e93"]


def test_a_key_that_cannot_be_walked_is_refused(open_keyed: Any) -> None:
    class Guid(sa.TypeDecorator[Any]):
        impl = sa.String
        cache_ok = True

    def key(typ: Any) -> Callable[[], list[Any]]:
        return lambda: [sa.Column("id", typ, primary_key=True)]

    for typ in (Guid(), sa.Enum("a", "b", native_enum=False), sa.Date()):
        app = open_keyed("id VARCHAR(9) PRIMARY KEY", key(typ))
        with pytest.raises(BackfillError, match="a primary key column, is a"):
            app.plan(**TWO)
    app = open_keyed("id INTEGER", key(sa.Integer()))
    with pytest.raises(BackfillError, match="no primary key in the database"):
        app.plan(**TWO)
    app = open_keyed("id INTEGER, part INTEGER, PRIMARY KEY (id, part)",
                     lambda: [*key(sa.Integer())(),
                              sa.Column("part", sa.Integer)])
    with pytest.raises(BackfillError, match=r"\(id, part\) in the database"):
        app.plan(**TWO)


@pytest.mark.skipif(not SQLITE, reason="Postgres enforces a column's type")
@pytest.mark.parametrize("typ, ddl, value", [
    (sa.Uuid(), "CHAR(32)", "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4b99"),
    (sa.String(9), "BLOB", b"k"), (sa.String(9), "TEXT", None),
    (sa.String(9), "TEXT", b"\xff")])
def test_a_key_stored_as_its_type_does_not_write_it_stops_the_run(
        open_keyed: Any, typ: Any, ddl: str, value: Any) -> None:
    app = open_keyed(f"id {ddl} PRIMARY KEY",
                     lambda: [sa.Column("id", typ, primary_key=True)])
    app.sql("INSERT INTO bf_keyed (id, email_old) VALUES ("
            + ("CAST(:i AS TEXT)" if value == b"\xff" else ":i") + ", 'a')",
            {"i": value})
    with pytest.raises(BackfillError, match="cannot walk past"):
        app.go(**TWO)
    assert app.sql("SELECT email FROM bf_keyed") == [(None,)]


def test_key_encodings() -> None:
    column: Any = sa.Column("id", sa.Integer)
    u = uuid.UUID("018F6C2E-6A40-7A1E-9A3B-6C1D2E3F4B99")
    key = [catalog.KeyColumn(column, "a", "int"),
           catalog.KeyColumn(column, "b", "uuid", as_uuid=True),
           catalog.KeyColumn(column, "c", "text")]
    text = catalog.encode_key(key, (-7, u, 'q"\u00e9'))
    assert json.loads(text) == ["-7", str(u), 'q"\u00e9']
    assert catalog.decode_key(key, text) == (-7, u, 'q"\u00e9')


# -- the engine (docs/31 §12.3, §12.5) -------------------------------------

CONFIGS: dict[str, dict[str, Any]] = {
    "default": {}, "autocommit": {"isolation_level": "AUTOCOMMIT"},
    **({"immediate": {"connect_args": {"isolation_level": "IMMEDIATE"}},
        "manual": {"connect_args": {"autocommit": False}}} if SQLITE else
       {"serializable": {"isolation_level": "SERIALIZABLE"}})}


@pytest.mark.parametrize("name", CONFIGS)
@pytest.mark.parametrize("begin", [None, "BEGIN", "BEGIN IMMEDIATE"])
def test_a_batch_holds_its_lock_whatever_the_engines_settings(
        open_app: Open, name: str, begin: str | None) -> None:
    """PROCEDURE §5.2 step 2: another write waits from the batch's start, a
    batch that dies is rolled back, and the connection goes back as it was."""
    if begin is not None and (not SQLITE or name in ("manual", "autocommit")):
        pytest.skip("a begin event is the default configuration's on SQLite")
    app = open_app(engine=CONFIGS[name])
    if begin is not None:
        @sa.event.listens_for(app.engine, "begin")
        def on_begin(conn: Any) -> None:
            conn.exec_driver_sql(begin)
    app.seed("email_old", emails(12))
    other = open_app(engine={"connect_args": {"timeout": 0.05}} if SQLITE
                     else {"connect_args": {
                         "options": "-c lock_timeout=50"}})
    blocked: list[bool] = []

    def after_select(rows: Any) -> None:
        try:
            other.sql("UPDATE bf_person SET region = 'x' WHERE id = :i",
                      {"i": rows[0].key[0]} if rows else {"i": 0})
        except sa.exc.OperationalError:
            blocked.append(True)
        else:
            blocked.append(not rows)

    def settings() -> Any:
        with app.engine.connect() as c:
            d: Any = c.connection.dbapi_connection
            return (d.isolation_level, d.autocommit) if SQLITE \
                else c.get_isolation_level()

    before = settings()
    run_id = app.killed(2, **TWO)

    def die(conn: Any, seq: int) -> None:
        raise Kill

    with pytest.raises(Kill):
        app.resume(run_id, hooks=runner.Hooks(before_commit=die))
    assert app.run(run_id).batch_seq == 2
    out = app.resume(run_id, hooks=runner.Hooks(after_select=after_select))
    assert out.run.values_written == 12
    assert blocked and all(blocked)
    assert settings() == before
    other.sql("UPDATE bf_person SET region = 'x'")  # and it lets go


@pytest.mark.skipif(not SQLITE, reason="SQLite's one write lock")
def test_a_transaction_holds_the_write_lock_before_its_first_statement(
        open_app: Open) -> None:
    app = open_app()
    other = open_app(engine={"connect_args": {"timeout": 0.05}})
    with app.site.db.transaction():
        with pytest.raises(sa.exc.OperationalError, match="locked"):
            other.sql("UPDATE bf_person SET region = 'x'")


def test_an_engine_no_job_can_run_on_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BackfillError, match="never called on"):
        plan.site(sa.create_engine(database_url(tmp_path)))
    if SQLITE:
        with pytest.raises(BackfillError, match="asynchronous"):
            plan.site(sa.create_engine("sqlite+aiosqlite://"))
    for name, driver in (("mysql", "pymysql"), ("sqlite", "pysqlcipher")):
        other: Any = type("E", (), {"dialect": type("D", (), {
            "name": name, "driver": driver, "is_async": False})})
        with pytest.raises(BackfillError, match=f"is {name}|{driver}, is not"):
            plan.site(other)


def test_a_missing_database_lock_is_a_database_error(
        open_app: Open, tmp_path: Path) -> None:
    if not SQLITE:
        pytest.skip("SQLite's BEGIN IMMEDIATE only")
    app = open_app(engine={"connect_args": {"timeout": 0.01}})
    app.seed("email_old", emails(1))
    holder = open_app()
    with holder.engine.connect() as c:
        c.exec_driver_sql("BEGIN IMMEDIATE")
        with pytest.raises(sa.exc.OperationalError, match="locked"):
            app.begin(**TWO)
        c.exec_driver_sql("ROLLBACK")
    assert app.go(**TWO).run.values_written == 1
