"""The `clear` job and its check over a live database: PROCEDURE §14's
scenarios (`docs/31` §12.9), each test citing the ids it covers.

`note` is tenant-bound, with the serving index `exact` in `note_bidx` and, in
these tests, a building one, `v2`, in `note_v2`. `email` is not tenant-bound.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from typing import Any

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import IndexColumn
from fieldseal_sqlalchemy.backfill import BackfillError, plan, rows, state

from .backfill_harness import (
    U_NOTE,
    App,
    Kill,
    drive,
    emails,
    in_thread,
    kill_after,
    leaks,
)
from .backfill_harness import runner as run_module
from .conftest import DB, email_index

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
TENANTS = ["acme", "globex", None, ""]


def with_v2(open_app: Open, **kw: Any) -> App:
    """The application with a second, building index over `note`."""
    v2 = sa.Column("note_v2", IndexColumn(email_index(
        source="note", index_id="v2", building=True)))
    return open_app(extra=[v2], **kw)


@pytest.fixture
def app(open_app: Open) -> App:
    """Twelve rows, three of each of `TENANTS`, every one an envelope with
    both index values, and one more of `acme` that is NULL."""
    app = with_v2(open_app)
    app.sql("ALTER TABLE bf_person ADD COLUMN note_v2 "
            + ("BLOB" if SQLITE else "BYTEA"))
    app.seed("note_old", ["same"] * 12, tenant="acme")
    for i in range(12):
        app.sql("UPDATE bf_person SET tenant = :t WHERE id = :i",
                {"t": TENANTS[i % 4] or "other", "i": i})
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    app.sql("UPDATE bf_person SET tenant = NULL WHERE id % 4 = 2")
    app.sql("UPDATE bf_person SET tenant = '' WHERE id % 4 = 3")
    app.seed("note_old", [None], tenant="acme", start=12)
    app.sql("DELETE FROM fieldseal_backfill_runs")
    return app


def indexed(app: App) -> list[list[int]]:
    """The ids with a value in each of `note`'s two index columns."""
    return [[i for i, v in app.raw(c).items() if v is not None]
            for c in ("note_bidx", "note_v2")]


def refused(app: App, match: str, *args: Any, **kw: Any) -> str:
    before = app.stored(), app.runs()
    with pytest.raises(BackfillError, match=match) as e:
        app.clear(*args, **kw)
    assert (app.stored(), app.runs()) == before
    return str(e.value)


# -- a run -----------------------------------------------------------------

def test_bf46_one_tenants_index_values_and_nothing_else(app: App) -> None:
    app.sql("UPDATE bf_person SET touched = 1")
    before = app.stored()
    run = app.clear(scope="acme").run
    assert (run.status, run.values_written, run.values_null,
            run.values_current, run.values_failed) == ("complete", 3, 1, 0, 0)
    kept = [i for i in range(12) if i % 4]
    assert indexed(app) == [kept, kept]
    after = app.stored()
    for column in set(before) - {"note_bidx"}:
        assert after[column] == before[column], column
    assert {i: after["note_bidx"][i] for i in kept} == {
        i: before["note_bidx"][i] for i in kept}
    # that is what it costs, and what the other tenant keeps
    assert app.find("note", "same", "acme") == []
    assert app.find("note", "same", "globex") == [1, 5, 9]
    assert app.values("note", "acme")[0] == "same"
    again = app.clear(scope="acme").run
    assert (again.values_written, again.values_current, again.values_null
            ) == (0, 3, 1)


def test_bf46_an_index_that_is_left_alone_is_still_cleared(app: App) -> None:
    """One of the two is NULL already."""
    app.sql("UPDATE bf_person SET note_bidx = NULL WHERE id = 4")
    assert app.clear(scope="acme").run.values_written == 3
    assert not {0, 4, 8} & set(indexed(app)[1])


def test_bf47_every_row_of_a_column_that_is_not_tenant_bound(
        open_app: Open) -> None:
    app = open_app(email_new={})
    app.seed("email_old", emails(5))
    app.go(sources={"email": "email_old"})
    before = app.raw("email")
    run = app.clear(["email"], None, all_rows=True).run
    assert run.values_written == 5
    assert set(app.raw("email_bidx").values()) == {None}
    assert set(app.raw("email_new").values()) == {None}
    assert app.raw("email") == before
    assert json.loads(run.config)["scope"] is None


def test_clear_uses_no_key(app: App, monkeypatch: Any) -> None:
    """So it can run after the scope's keys are destroyed (§14.4)."""
    def gone(self: Any, *args: Any, **kw: Any) -> Any:
        raise AssertionError("a key was used")

    for name in ("encrypt", "decrypt", "blind_index", "rotate"):
        monkeypatch.setattr(type(app.client), name, gone)
    assert app.clear(scope="acme").run.values_written == 3
    assert app.clear_check(scope="acme").at_gate


def test_an_application_write_to_a_selected_row_waits(app: App, open_app: Open
                                                      ) -> None:
    other = with_v2(open_app)
    writes: list[Any] = []

    def after_select(found: Any) -> None:
        if not writes:
            writes.append(in_thread(lambda: other.sql(
                "UPDATE bf_person SET region = 'eu' WHERE id = 0")))
            writes[0][0].join(0.3)
            assert writes[0][0].is_alive()

    app.clear(scope="acme", hooks=run_module.Hooks(after_select=after_select))
    writes[0][0].join(30)
    assert app.raw("region")[0] == "eu" and app.raw("note_bidx")[0] is None


# -- stopping and resuming -------------------------------------------------

def test_bf48_killed_and_resumed_by_its_own_tenant(app: App) -> None:
    app.seed("note_old", ["n"] * 12, tenant="acme", start=13)
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    p = app.clear_plan(scope="acme")
    from fieldseal_sqlalchemy.backfill import earlier
    run = earlier.new_run(p)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(2))
    before = app.stored(), app.run(run.run_id)
    # the run records a digest, and the tenant is named again
    digest = hashlib.sha256(b"acme").hexdigest()
    assert json.loads(before[1].config)["scope"] == digest
    assert "acme" not in before[1].config
    for scope, match in (("globex", "Differs: scope"),
                         (None, "names? the tenant again|Name the tenant")):
        with pytest.raises(BackfillError, match=match):
            app.resume(run.run_id, scope=scope)
    assert (app.stored(), app.run(run.run_id)) == before
    outcome = app.resume(run.run_id, scope="acme")
    assert (outcome.run.status, outcome.run.values_written,
            outcome.run.values_null) == ("complete", 15, 1)
    assert app.clear_check(scope="acme").at_gate
    assert app.find("note", "same", "globex") == [1, 5, 9]


def test_bf48_a_run_over_every_row_takes_no_tenant(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    app.go(sources={"email": "email_old"})
    from fieldseal_sqlalchemy.backfill import earlier
    p = app.clear_plan(["email"], None, all_rows=True)
    run = earlier.new_run(p)
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(2))
    with pytest.raises(BackfillError, match="names nothing"):
        app.resume(run.run_id, scope="acme")
    assert app.resume(run.run_id).run.values_written == 20


def test_another_jobs_resume_takes_no_scope(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    run_id = app.killed(2, sources={"email": "email_old"})
    with pytest.raises(BackfillError, match="has no scope"):
        app.resume(run_id, scope="acme")


# -- refused starts --------------------------------------------------------

@pytest.mark.parametrize("columns, tenant, kw, match", [
    (["email", "note"], "tenant", {"scope": "acme"},
     "note of bf_person is tenant-bound and email is not"),
    (["note"], "tenant", {"all_rows": True}, "every tenant's index values"),
    (["note"], "tenant", {}, "names no tenant to clear"),
    (["note"], None, {"scope": "acme"}, "names no tenant column"),
    (["email"], None, {"scope": "acme"}, "a tenant names nothing"),
    (["email"], None, {}, "Say so with --all-rows"),
    (["email"], "tenant", {"all_rows": True}, "no column of this run is ten"),
    (["note"], "tenant", {"scope": ""}, "the scope is empty"),
    (["note"], "tenant", {"scope_hex": "61"}, "with --scope, not"),
    (["note"], "tenant", {"scope": "\udcff"}, "not UTF-8")])
def test_bf49_a_scope_that_cannot_be_cleared(
        open_app: Open, columns: list[str], tenant: str | None,
        kw: dict[str, Any], match: str) -> None:
    refused(open_app(), match, columns, tenant, **kw)


def test_bf49_a_readonly_client(open_app: Open) -> None:
    app = open_app(mode="readonly")
    refused(app, "`clear` writes", scope="acme")
    app.clear_check(scope="acme")


@pytest.mark.parametrize("kind, kw", [
    (sa.Integer(), {"scope": "07"}), (sa.Integer(), {"scope": " 7"}),
    (sa.Integer(), {"scope": "9" * 30}), (sa.Integer(), {"scope": "x"}),
    (sa.Uuid(), {"scope": "018f"}), (sa.LargeBinary(), {"scope": "61"}),
    (sa.LargeBinary(), {"scope_hex": "6"})])
def test_a_tenant_that_is_not_as_its_column_renders_it(
        open_app: Open, kind: Any, kw: dict[str, Any]) -> None:
    refused(open_app(tenant_type=kind), "tenant|hex", **kw)


# -- how the select is narrowed (PROCEDURE §14.2) --------------------------

def test_the_select_reads_the_scopes_rows_and_the_check_every_row(
        app: App) -> None:
    outcome = app.clear(scope="acme")
    assert outcome.run.rows_scanned == 4
    result = app.clear_check(scope="acme")
    assert (result.rows_scanned, result.rows_in_scope) == (13, 4)
    p = app.clear_plan(scope="acme")
    assert "an equality on tenant" in (p.prefilter or "")
    assert "acme" not in (p.prefilter or "")


def test_bf50_another_tenants_rows_the_database_lets_through(app: App) -> None:
    """A case-insensitive tenant column."""
    before = app.stored()
    if SQLITE:
        app.sql("ALTER TABLE bf_person ADD COLUMN t2 TEXT COLLATE NOCASE")
        app.sql("UPDATE bf_person SET t2 = tenant")
        app.sql("ALTER TABLE bf_person DROP COLUMN tenant")
        app.sql("ALTER TABLE bf_person RENAME COLUMN t2 TO tenant")
    else:
        app.sql("DROP COLLATION IF EXISTS bf_nocase")
        app.sql("CREATE COLLATION bf_nocase (provider = icu, "
                "locale = 'und-u-ks-level2', deterministic = false)")
        app.sql("ALTER TABLE bf_person ALTER COLUMN tenant "
                "TYPE VARCHAR(50) COLLATE bf_nocase")
    try:
        app.sql("UPDATE bf_person SET tenant = 'ACME' WHERE id % 4 = 1")
        run = app.clear(scope="acme").run
        assert run.rows_scanned == 7  # the three of ACME among them
        assert (run.values_written, run.values_null, run.values_current,
                run.values_failed) == (3, 1, 0, 0)
        kept = [i for i in range(12) if i % 4]
        assert indexed(app) == [kept, kept]
        assert app.raw("note_bidx")[1] == before["note_bidx"][1]
    finally:
        if not SQLITE:
            app.sql("ALTER TABLE bf_person DROP COLUMN tenant")
            app.sql("ALTER TABLE bf_person ADD COLUMN tenant VARCHAR(50)")
            app.sql("DROP COLLATION bf_nocase")


def test_bf51_rows_the_select_misses_are_found_by_the_check(
        app: App, monkeypatch: Any) -> None:
    monkeypatch.setattr(rows, "_spellings",
                        lambda *args: [sa.literal("ACME", sa.Text())])
    run = app.clear(scope="acme").run
    assert (run.status, run.rows_scanned, run.values_written) == (
        "complete", 0, 0)
    result = app.clear_check(scope="acme")
    assert not result.at_gate
    assert result.columns[0].index_values == {"exact": 3, "v2": 3}


def test_a_tenant_of_every_type_is_narrowed_and_matched(open_app: Open
                                                        ) -> None:
    """Each run reads its tenant's rows alone, whatever form a UUID has."""
    one, two = uuid.uuid4(), uuid.uuid4()
    for kind, ddl, mine, theirs, kw in (
            (sa.Integer(), "INTEGER", [42], 43, {"scope": "42"}),
            (sa.LargeBinary(), "BLOB" if SQLITE else "BYTEA", [b"\x01\xff"],
             b"\x01", {"scope_hex": "01FF"}),
            (sa.Uuid(), "CHAR(36)" if SQLITE else "UUID",
             [one.hex, str(one), one.hex.upper(), str(one).upper()]
             if SQLITE else [one],
             two.hex if SQLITE else two, {"scope": str(one)})):
        app = open_app(tenant_type=kind)
        app.sql("DELETE FROM bf_person")
        app.sql("DELETE FROM fieldseal_backfill_runs")
        app.sql("ALTER TABLE bf_person DROP COLUMN tenant")
        app.sql(f"ALTER TABLE bf_person ADD COLUMN tenant {ddl}")
        app.sql("INSERT INTO bf_person (id, note_old, tenant) "
                "VALUES (:i, 'same', :t)", *(
                    {"i": i, "t": t} for i, t in enumerate([*mine, theirs])))
        app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
        run = app.clear(**kw).run
        assert (run.rows_scanned, run.values_written) == (
            len(mine), len(mine)), kind
        assert app.raw("note_bidx")[len(mine)] is not None
        assert app.clear_check(**kw).at_gate


@pytest.mark.skipif(SQLITE, reason="SQLite has no UUID type of its own")
def test_a_uuid_kept_as_text_is_cleared_in_every_form(open_app: Open) -> None:
    one = uuid.uuid4()
    app = open_app(tenant_type=sa.Uuid(native_uuid=False))
    forms = [one.hex, str(one), one.hex.upper(), str(one).upper()]
    app.sql("INSERT INTO bf_person (id, note_bidx, tenant) "
            "VALUES (:i, :v, :t)", *(
                {"i": i, "v": b"\x01\x02", "t": t} for i, t in enumerate(
                    [*forms, uuid.uuid4().hex])))
    assert app.clear(scope=str(one)).run.values_written == 4
    assert app.clear_check(scope=str(one)).at_gate
    assert app.raw("note_bidx")[4] is not None


# -- the check (PROCEDURE §14.5) -------------------------------------------

def test_the_check_counts_an_index_value_beside_a_null(app: App) -> None:
    app.clear(scope="acme")
    app.sql("UPDATE bf_person SET note_bidx = :v WHERE id = 12",
            {"v": b"\x01\x02"})
    result = app.clear_check(scope="acme")
    assert result.columns[0].index_values == {"exact": 1, "v2": 0}
    assert not result.at_gate
    assert app.clear(scope="acme").run.values_written == 1
    assert app.clear_check(scope="acme").at_gate


def test_bf52_the_check_and_its_gate(app: App) -> None:
    before = app.clear_check(scope="acme")
    c, = before.columns
    assert (c.values, c.null, c.envelopes, c.not_envelopes) == (4, 1, 3, 0)
    assert c.index_values == {"exact": 3, "v2": 3} and not before.at_gate
    app.clear(scope="acme")
    held = app.stored(), app.runs()
    assert app.clear_check(scope="acme").at_gate
    assert (app.stored(), app.runs()) == held
    # plaintext in the scope, which no destroyed key erases
    app.sql("UPDATE bf_person SET note = :v WHERE id = 0", {"v": b"plain"})
    after = app.clear_check(scope="acme")
    assert after.columns[0].not_envelopes == 1 and not after.at_gate
    # an application write derives the index values again
    from fieldseal_sqlalchemy import tenant_scope
    with tenant_scope("acme"), app.engine.begin() as conn:
        conn.execute(sa.update(app.t).where(app.t.c.id == sa.bindparam("k")),
                     [{"k": 0, "note": "again"}])
    after = app.clear_check(scope="acme")
    c, = after.columns
    assert (c.index_values, c.not_envelopes) == ({"exact": 1, "v2": 1}, 0)
    assert not after.at_gate


def test_bf56_a_scope_no_row_is_in(app: App) -> None:
    result = app.clear_check(scope="acne")
    assert (result.rows_in_scope, result.at_gate) == (0, True)
    assert result.scope == hashlib.sha256(b"acne").hexdigest()
    app.sql("UPDATE bf_person SET tenant = :t WHERE id % 4 = 0",
            {"t": "caf\u00e9"})
    # equal to a reader, and another tenant: membership is byte for byte
    assert app.clear_check(scope="cafe\u0301").rows_in_scope == 0
    assert app.clear_check(scope="caf\u00e9").rows_in_scope == 4


# -- against other runs (PROCEDURE §14.6) ----------------------------------

def test_bf53_a_clear_run_fixes_nothing_and_is_held_to_no_index(
        app: App, open_app: Open) -> None:
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    app.sql("UPDATE bf_person SET note = NULL, note_bidx = NULL, "
            "note_v2 = NULL WHERE id = 12")
    other = open_app(note_index={"truncate_bits": 14})
    # after runs that wrote the column under other index declarations
    app.sql("UPDATE bf_person SET note_old = 'late' WHERE id = 12")
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    with pytest.raises(BackfillError, match="truncate_bits"):
        other.begin(columns=["note"], sources={"note": "note_old"},
                    tenant="tenant")
    assert other.clear(scope="acme").run.values_written == 4
    # and a clear run alone holds a later one to nothing
    app.sql("DELETE FROM fieldseal_backfill_runs WHERE job <> 'clear'")
    app.sql("UPDATE bf_person SET region = 'x'")
    other.begin(columns=["note"], sources={"note": "note_old"},
                tenant="region")


def test_bf55_another_tenant_column_than_the_runs(app: App) -> None:
    app.sql("UPDATE bf_person SET region = 'acme'")
    app.sql("UPDATE bf_person SET note_old = 'late' WHERE id = 12")
    run = app.go(columns=["note"], sources={"note": "note_old"},
                 tenant="tenant").run
    assert run.values_written == 1
    text = refused(app, "bound to a tenant column other", tenant="region",
                   scope="acme")
    assert run.run_id in text and f"columns[{U_NOTE}].tenant" in text
    with pytest.raises(BackfillError, match="other than the one named here"):
        app.clear_check(tenant="region", scope="acme")
    # a column that run covered and never wrote binds nothing
    app.sql("UPDATE fieldseal_backfill_runs SET values_written = 0")
    app.clear_check(tenant="region", scope="acme")
    # version 1 recorded no tenant
    doc = json.loads(run.config)
    del doc["columns"][0]["tenant"]
    app.sql("UPDATE fieldseal_backfill_runs SET values_written = 1, "
            "procedure_version = 1, config = :c", {"c": json.dumps(doc)})
    app.clear(tenant="region", scope="acme")


def test_bf55_a_run_binds_only_the_columns_it_wrote(app: App) -> None:
    app.sql("UPDATE bf_person SET region = 'acme'")
    app.sql("UPDATE bf_person SET email_old = 'a@x.com' WHERE id = 0")
    run = app.go(columns=["email", "note"], tenant="tenant", sources={
        "email": "email_old", "note": "note_old"}).run
    assert app.column_counts(run.run_id)[U_NOTE]["values_written"] == 0
    assert run.values_written == 1
    app.clear_check(tenant="region", scope="acme")
    app.clear(tenant="region", scope="acme")


def test_bf55_the_check_and_the_state_tables(app: App) -> None:
    assert app.clear_check(scope="acme").earlier_runs_compared
    app.sql("DROP TABLE fieldseal_backfill_columns")
    with pytest.raises(BackfillError, match="backfill init"):
        app.clear_check(scope="acme")
    state.state_metadata.drop_all(app.engine)
    result = app.clear_check(scope="acme")
    assert not result.earlier_runs_compared and result.rows_in_scope == 4
    assert not sa.inspect(app.engine).has_table("fieldseal_backfill_runs")


@pytest.mark.skipif(SQLITE, reason="SQLite has no search path")
def test_bf55_state_tables_the_check_cannot_see(app: App, open_app: Open
                                                ) -> None:
    app.sql("CREATE SCHEMA bf_hidden")
    try:
        for t in state._TABLES:
            app.sql(f"ALTER TABLE {t.name} SET SCHEMA bf_hidden")
        assert not app.clear_check(scope="acme").earlier_runs_compared
    finally:
        app.sql("DROP SCHEMA bf_hidden CASCADE")


# -- the counts, and what is recorded --------------------------------------

def test_bf54_two_columns_keep_their_sums(open_app: Open) -> None:
    app = open_app(email_new={}, note_bound=False)
    app.seed("email_old", [v if i % 4 else None
                           for i, v in enumerate(emails(25))])
    app.sql("UPDATE bf_person SET note_old = 'n' WHERE id % 3 > 0")
    app.go(columns=["email", "note"],
           sources={"email": "email_old", "note": "note_old"})
    app.sql("UPDATE bf_person SET email_new = NULL, email_bidx = NULL "
            "WHERE id % 5 = 0")
    seen: list[bool] = []
    from fieldseal_sqlalchemy.backfill import earlier
    p = app.clear_plan(["email", "note"], None, all_rows=True)
    run = earlier.new_run(p)

    def agree(conn: Any, seq: int) -> None:
        now = state.load_run(conn, run.run_id)
        columns = state.load_column_counts(conn, run.run_id)
        seen.append({n: sum(c[n] for c in columns.values())
                     for n in state.VALUE_COUNTS}
                    == {n: getattr(now, n) for n in state.VALUE_COUNTS})

    hooks = kill_after(3)
    hooks.before_commit = agree
    with pytest.raises(Kill):
        drive(p, run, hooks=hooks)
    counts, before = app.column_counts(run.run_id), app.stored()

    def die(conn: Any, seq: int) -> None:
        raise Kill

    with pytest.raises(Kill):
        app.resume(run.run_id, hooks=run_module.Hooks(before_commit=die))
    assert (app.column_counts(run.run_id), app.stored()) == (counts, before)
    done = app.resume(run.run_id, hooks=run_module.Hooks(before_commit=agree)
                      ).run
    assert min(done.values_written, done.values_current,
               done.values_null) > 0
    assert (done.values_written + done.values_current + done.values_null
            ) == 2 * 25
    assert len(seen) > 4 and all(seen)


def test_the_configuration_records_every_index_and_no_suite(app: App) -> None:
    doc = app.clear_plan(scope="acme").config
    assert (doc["job"], doc["write_suite"]) == ("clear", None)
    assert [i["index_id"] for i in doc["columns"][0]["indexes"]] == [
        "exact", "v2"]


def test_bf16_no_value_or_tenant_reaches_the_state_tables(app: App) -> None:
    app.clear(scope="acme")
    dump = json.dumps([list(map(str, r)) for t in state._TABLES
                       for r in app.sql(f"SELECT * FROM {t.name}")])
    assert leaks(dump, app, ["same", "acme"]) == []


def test_the_scope_a_caller_leaves_out_is_none() -> None:
    assert not plan.Scope().tenant_given and not plan.Scope().all_rows
