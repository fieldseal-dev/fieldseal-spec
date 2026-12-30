"""The `encrypt` job over a live database: PROCEDURE §10's scenarios
(`docs/31` §12.9), each test citing the ids it covers."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.orm.exc import StaleDataError

from fieldseal_sqlalchemy import (
    Encrypted,
    IndexColumn,
    fieldseal_table,
    tenant_scope,
)
from fieldseal_sqlalchemy.backfill import BackfillError, plan, runner, state
from fieldseal_sqlalchemy.backfill.plan import Limits

from .backfill_harness import (
    T_PERSON,
    U_EMAIL,
    U_NOTE,
    App,
    Kill,
    Shape,
    database_url,
    drive,
    emails,
    in_thread,
    kill_after,
    leaks,
    plaintext,
)
from .conftest import DB, client_kwargs, email_index, install

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"

# -- a run to its end ------------------------------------------------------

def test_bf01_a_fresh_table_is_converted(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    values = emails(25)
    shape.seed(app, values)
    outcome = app.go(sources=shape.sources)
    run = outcome.run
    assert (run.status, run.rows_scanned, run.values_written,
            run.values_failed) == ("complete", 25, 25, 0)
    assert all(app.client.is_ciphertext(v) for v in app.raw("email").values())
    assert list(app.values("email").values()) == values
    for i, v in enumerate(values):
        assert app.find("email", v) == [i]


def test_bf01_the_index_is_the_one_a_write_derives(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app(email_new={})
    shape.seed(app, ["Ann@X.com"])
    app.go(sources=shape.sources)
    ours = app.raw("email_bidx")[0], app.raw("email_new")[0]
    with app.engine.begin() as c:
        c.execute(sa.update(app.t).where(app.t.c.id == sa.bindparam("k")),
                  [{"k": 0, "email": "ann@x.com"}])
    assert (app.raw("email_bidx")[0], app.raw("email_new")[0]) == ours
    assert None not in ours


def test_nothing_else_of_the_row_changes(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    shape.seed(app, emails(3), tenant="acme")
    app.sql("UPDATE bf_person SET touched = 1, note_old = 'n'")
    before = app.stored()
    app.go(sources=shape.sources)
    after = app.stored()
    for column in set(before) - {"email", "email_bidx"}:
        assert after[column] == before[column], column


def test_bf04_a_new_run_over_a_converted_table_writes_nothing(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    shape.seed(app, emails(12))
    app.go(sources=shape.sources)
    before = app.stored()
    run = app.go(sources=shape.sources).run
    assert (run.status, run.values_written, run.values_current) == (
        "complete", 0, 12)
    assert app.stored() == before


def test_bf08_null_values_are_counted_and_left(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    shape.seed(app, ["a@x.com", None, "b@x.com", None])
    run = app.go(sources=shape.sources).run
    assert (run.values_written, run.values_null) == (2, 2)
    for i in (1, 3):
        assert app.raw("email")[i] is None
        assert app.raw("email_bidx")[i] is None


def test_an_empty_table_completes(open_app: Callable[..., App]) -> None:
    run = open_app().go().run
    assert (run.status, run.rows_scanned, run.cursor_value) == (
        "complete", 0, None)


# -- values that fail alone ------------------------------------------------

def test_bf09_a_reserved_version_value_fails_and_is_left(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    reserved = b"\x02" + b"\x00" * 130  # `fmt_ver` 0x02, over 111 bytes
    app.seed("email", [b"a@x.com", reserved])
    outcome = app.go()
    assert outcome.failures_by_code == {"UNKNOWN_FORMAT_VERSION": 1}
    assert (outcome.run.status, outcome.run.values_written) == ("complete", 1)
    assert app.raw("email")[1] == reserved


def test_a_target_that_holds_something_else_is_anomalous(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("email_old", emails(2))
    app.sql("UPDATE bf_person SET email = :v WHERE id = 1", {"v": b"stray"})
    run = app.go(sources={"email": "email_old"}).run
    assert (run.values_written, run.values_anomalous) == (1, 1)
    assert app.raw("email")[1] == b"stray"
    assert app.raw("email_bidx")[1] is None


def test_values_the_adapter_refuses_fail_with_their_code(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    unassigned = "a\u0378b"  # no character in any Unicode version
    shape.seed(app, ["a@x.com", unassigned, "b@x.com"])
    if shape.in_place:
        app.seed("email", [b"\xff\xfe"], start=3)
    outcome = app.go(sources=shape.sources)
    codes = {"INVALID_ARGUMENT": 1}
    if shape.in_place:
        codes["RENDERING_REFUSED"] = 1
    assert outcome.failures_by_code == codes
    assert outcome.run.values_written == 2
    column = "email" if shape.in_place else "email_old"
    assert app.raw(column)[1] == (
        plaintext(unassigned) if shape.in_place else unassigned)


@pytest.mark.skipif(not SQLITE, reason="Postgres enforces a column's type")
def test_in_place_a_value_that_is_not_a_blob_is_refused_unread(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("email", [b"a@x.com"])
    app.sql("INSERT INTO bf_person (id, email) VALUES (1, 'text'), (2, 3), "
            "(3, 1.5), (4, CAST(x'fffe' AS TEXT))")
    outcome = app.go()
    assert outcome.run.values_written == 1
    assert outcome.failures_by_code == {"RENDERING_REFUSED": 4}
    kinds = app.sql("SELECT typeof(email) FROM bf_person ORDER BY id")
    assert [k for k, in kinds] == ["blob", "text", "integer", "real", "text"]


def test_context_length_exceeded_is_recorded_as_itself(
        open_app: Callable[..., App]) -> None:
    app = open_app(tenant_type=sa.Text)
    app.sql("ALTER TABLE bf_person ALTER COLUMN tenant TYPE text"
            if not SQLITE else "SELECT 1")
    app.seed("note_old", ["x"], tenant="t" * 5000)
    outcome = app.go(columns=["note"], sources={"note": "note_old"},
                     tenant="tenant")
    assert outcome.failures_by_code == {"CONTEXT_LENGTH_EXCEEDED": 1}


# -- stopping and starting again -------------------------------------------

def test_bf02_killed_between_batches_and_resumed(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    values = emails(25)
    shape.seed(app, values)
    run_id = app.killed(3, sources=shape.sources)  # 1 + 2 + 4 rows
    stopped = app.run(run_id)
    assert (stopped.status, stopped.batch_seq, stopped.cursor_value) == (
        "running", 3, '["6"]')
    before = app.raw("email")
    outcome = open_app().resume(run_id)
    assert outcome.resumed and outcome.run.status == "complete"
    assert outcome.run.values_written == 25
    assert outcome.process_rows == 18
    after = app.raw("email")
    assert {i: after[i] for i in range(7)} == {i: before[i] for i in range(7)}
    assert list(app.values("email").values()) == values


def test_bf03_killed_inside_a_batch_nothing_moves(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    shape.seed(app, emails(12))
    run_id = app.killed(2, sources=shape.sources)
    before, run = app.stored(), app.run(run_id)

    def die(conn: Any, seq: int) -> None:
        assert conn.execute(sa.text(
            "SELECT count(*) FROM bf_person WHERE email_bidx IS NOT NULL"
        )).scalar_one() > 3
        raise Kill

    with pytest.raises(Kill):
        app.resume(run_id, hooks=runner.Hooks(before_commit=die))
    assert app.stored() == before
    assert app.run(run_id) == run


def test_bf06_a_second_process_loses_the_claim(
        open_app: Callable[..., App], shape: Shape) -> None:
    app, other = open_app(), open_app()
    shape.seed(app, emails(20))
    run_id = app.killed(2, sources=shape.sources)
    started: list[Any] = []

    def after_select(rows: Any) -> None:
        if not started:
            # its connection waits for this batch, then finds it was taken
            started.append(in_thread(lambda: other.resume(run_id)))
            started[0][0].join(0.5)

    outcome = app.resume(run_id, hooks=runner.Hooks(after_select=after_select))
    thread, box = started[0]
    thread.join(30)
    assert isinstance(box.get("error"), runner.LostRun)
    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 20


def test_a_process_whose_run_was_abandoned_loses_its_next_claim(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    shape.seed(app, emails(20))
    p, run = app.begin(sources=shape.sources)

    def abandoned(seq: int) -> None:
        if seq == 2:
            app.abandon(run.run_id)

    with pytest.raises(runner.LostRun):
        drive(p, run, hooks=runner.Hooks(between_batches=abandoned))
    after = app.run(run.run_id)
    assert (after.status, after.batch_seq, after.values_written) == (
        "abandoned", 2, 3)
    assert sum(v is not None for v in app.raw("email_bidx").values()) == 3


@pytest.mark.skipif(SQLITE, reason="a batch locks the whole database")
def test_rows_deleted_while_a_batch_waits_do_not_end_the_run(
        open_app: Callable[..., App]) -> None:
    """A short select means the end of the table. PostgreSQL locks before it
    applies the limit, so a row gone meanwhile is made up for."""
    app, other = open_app(), open_app()
    app.seed("email_old", emails(30))
    with other.engine.connect() as c, c.begin() as deletion:
        c.execute(sa.text("DELETE FROM bf_person WHERE id IN (0, 9, 10)"))
        thread, box = in_thread(
            lambda: app.go(sources={"email": "email_old"}))
        thread.join(0.5)
        assert thread.is_alive()  # it waits for the deletion
        deletion.commit()
    thread.join(30)
    run = box["value"].run
    assert (run.status, run.rows_scanned, run.values_written) == (
        "complete", 27, 27)


@pytest.mark.skipif(SQLITE, reason="SQLite has no search_path")
def test_one_schema_at_a_time_by_search_path(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("email_old", emails(3))
    app.sql("DROP SCHEMA IF EXISTS bf_other CASCADE")
    app.sql("CREATE SCHEMA bf_other")
    engine = sa.create_engine(
        app.engine.url, hide_parameters=True,
        connect_args={"options": "-c search_path=bf_other"})
    try:
        app.sql("CREATE TABLE bf_other.bf_person "
                "(LIKE bf_person INCLUDING ALL)")
        other = App(engine)
        other.seed("email_old", emails(2, "other"))
        with engine.begin() as c:
            assert len(state.init(c)) == 3  # its own state tables
        assert other.go(sources={"email": "email_old"}
                        ).run.values_written == 2
        assert app.runs() == []
        assert set(app.raw("email").values()) == {None}
        assert app.go(sources={"email": "email_old"}).run.values_written == 3
    finally:
        engine.dispose()
        app.sql("DROP SCHEMA bf_other CASCADE")


def test_bf07_an_application_write_to_a_selected_row_is_not_lost(
        open_app: Callable[..., App], shape: Shape) -> None:
    app, other = open_app(), open_app()
    shape.seed(app, emails(3))
    writes: list[Any] = []

    def update() -> None:
        with other.engine.begin() as c:
            c.execute(sa.update(other.t).where(
                other.t.c.id == sa.bindparam("k")),
                [{"k": 0, "email": "theirs@x.com"}])

    def after_select(rows: Any) -> None:
        if not writes:
            writes.append(in_thread(update))
            writes[0][0].join(0.3)
            assert writes[0][0].is_alive()  # it waits for the batch

    app.go(sources=shape.sources,
           hooks=runner.Hooks(after_select=after_select))
    thread, box = writes[0]
    thread.join(30)
    assert "error" not in box
    assert app.values("email")[0] == "theirs@x.com"
    assert app.find("email", "theirs@x.com") == [0]
    assert app.find("email", emails(1)[0]) == []


def test_bf20_max_failures_stops_after_the_batch_and_a_resume_moves_on(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("note_old", emails(20),
             tenant=lambda i: None if i < 7 else "acme")
    kw: dict[str, Any] = dict(columns=["note"],
                              sources={"note": "note_old"}, tenant="tenant")
    limits = Limits(batch_size=10, rows_per_second=1e6, max_failures=5)
    first = app.go(limits=limits, **kw)
    assert first.stopped_by_max_failures
    assert first.run.status == "running"
    assert (first.run.values_failed, first.run.cursor_value) == (7, '["6"]')
    assert len(app.failures()) == 7
    second = app.resume(first.run.run_id, limits=limits)
    assert not second.stopped_by_max_failures
    assert (second.run.status, second.run.values_written,
            second.run.values_failed) == ("complete", 13, 7)


def test_a_database_error_is_retried_and_eight_in_a_row_stop(
        open_app: Callable[..., App], monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    real = state.record
    failing = {"left": 1}

    def record(*args: Any, **kw: Any) -> None:
        if failing["left"] and kw["batch_seq"] == 3:
            failing["left"] -= 1
            raise OperationalError("x", None, Exception("secret"))
        real(*args, **kw)

    monkeypatch.setattr(state, "record", record)
    p, run = app.begin(sources={"email": "email_old"})
    waits: list[float] = []
    out = drive(p, run, sleep=waits.append)
    assert out.run.values_written == 20
    assert 1.0 in waits
    failing["left"] = 100
    app.seed("email_old", emails(20), start=20)
    p, run = app.begin(sources={"email": "email_old"})
    waits.clear()
    with pytest.raises(BackfillError, match="8 consecutive") as e:
        drive(p, run, sleep=waits.append)
    assert "secret" not in str(e.value)
    assert [w for w in waits if w >= 1] == [1, 2, 4, 8, 16, 32, 60]
    assert app.run(run.run_id).status == "running"


# -- the per-column counts -------------------------------------------------

def _sums(columns: dict[str, dict[str, int]]) -> dict[str, int]:
    return {n: sum(c[n] for c in columns.values())
            for n in state.VALUE_COUNTS}


def test_bf30_the_column_counts_add_up_to_the_runs_at_every_commit(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("email", [plaintext(v) if i % 4 else None
                       for i, v in enumerate(emails(25))],
             tenant=lambda i: None if i % 5 == 0 else "acme")
    app.sql("UPDATE bf_person SET note = :n WHERE id % 3 > 0", {"n": b"note"})
    seen: list[bool] = []

    def agree(conn: Any, seq: int) -> None:
        run = state.load_run(conn, run_id)
        assert run is not None
        seen.append(_sums(state.load_column_counts(conn, run_id))
                    == {n: getattr(run, n) for n in state.VALUE_COUNTS})

    p, run = app.begin(columns=["email", "note"], tenant="tenant")
    run_id = run.run_id
    assert app.column_counts(run_id) == {
        u: dict.fromkeys(state.VALUE_COUNTS, 0) for u in (U_EMAIL, U_NOTE)}
    hooks = kill_after(3)
    hooks.before_commit = agree
    with pytest.raises(Kill):
        drive(p, run, hooks=hooks)
    counts = app.column_counts(run_id)

    def die(conn: Any, seq: int) -> None:
        raise Kill

    with pytest.raises(Kill):
        app.resume(run_id, hooks=runner.Hooks(before_commit=die))
    assert app.column_counts(run_id) == counts
    app.resume(run_id, hooks=runner.Hooks(before_commit=agree))
    done = app.run(run_id)
    assert min(done.values_written, done.values_null, done.values_failed) > 0
    p, run = app.begin(columns=["email", "note"], tenant="tenant")
    run_id = run.run_id
    second = drive(p, run, hooks=runner.Hooks(before_commit=agree))
    assert second.run.values_written == 0 < second.run.values_current
    assert seen and all(seen)


def test_a_batch_whose_column_row_is_gone_is_rolled_back(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("email_old", emails(2))
    p, run = app.begin(sources={"email": "email_old"})
    app.sql("DELETE FROM fieldseal_backfill_columns")
    with pytest.raises(BackfillError, match="has no fieldseal_backfill_col"):
        drive(p, run)
    assert set(app.raw("email").values()) == {None}
    assert app.run(run.run_id).batch_seq == 0


# -- tenants (PROCEDURE §5.5) ----------------------------------------------

def test_bf23_each_value_is_written_under_its_own_rows_tenant(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    tenants = ["acme", "globex", None, ""]
    app.seed("note_old", ["same"] * 8, tenant=lambda i: tenants[i % 4])
    with tenant_scope("someone-else"):  # never used by the run
        outcome = app.go(columns=["note"], sources={"note": "note_old"},
                         tenant="tenant")
    assert outcome.run.values_written == 4
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 4}
    assert app.values("note", "acme") == {0: "same", 4: "same"}
    assert app.values("note", "globex") == {1: "same", 5: "same"}
    assert app.find("note", "same", "acme") == [0, 4]
    assert app.raw("note_bidx")[0] != app.raw("note_bidx")[1]
    for i in (2, 3, 6, 7):
        assert app.raw("note")[i] is None and app.raw("note_bidx")[i] is None
    b = app.t.c.note.type._slot.binding
    with tenant_scope("globex"), pytest.raises(Exception) as e:
        b.decrypt(app.raw("note")[0])
    assert getattr(e.value, "code", None) in ("COMMITMENT_INVALID",
                                              "TAG_INVALID")


@pytest.mark.parametrize("kind, ddl, value, tenant", [
    (sa.Integer(), "INTEGER", 42, b"42"),
    (sa.LargeBinary(), "BLOB" if SQLITE else "BYTEA", b"\x01\xff",
     b"\x01\xff"),
    (sa.Uuid(), "CHAR(32)" if SQLITE else "UUID",
     "018f6c2e6a407a1e9a3b6c1d2e3f4b99",
     b"018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4b99")])
def test_bf23_a_tenant_of_each_type_is_rendered_as_section_5_5_says(
        open_app: Callable[..., App], kind: Any, ddl: str, value: Any,
        tenant: bytes) -> None:
    app = open_app(tenant_type=kind)
    app.sql("ALTER TABLE bf_person DROP COLUMN tenant")
    app.sql(f"ALTER TABLE bf_person ADD COLUMN tenant {ddl}")
    app.seed("note_old", ["x"])
    app.sql("UPDATE bf_person SET tenant = :v" if SQLITE or ddl != "UUID"
            else "UPDATE bf_person SET tenant = CAST(:v AS uuid)",
            {"v": value})
    outcome = app.go(columns=["note"], sources={"note": "note_old"},
                     tenant="tenant")
    assert outcome.failures_by_code == {}
    b = app.t.c.note.type._slot.binding
    with tenant_scope(tenant):
        assert b.decrypt(app.raw("note")[0]) == "x"


@pytest.mark.skipif(not SQLITE, reason="Postgres enforces a column's type")
def test_bf23_a_tenant_of_another_storage_class_is_no_tenant(
        open_app: Callable[..., App]) -> None:
    app = open_app()
    app.seed("note_old", ["x"] * 3, tenant="acme")
    app.sql("UPDATE bf_person SET tenant = x'61' WHERE id = 1")
    app.sql("UPDATE bf_person SET tenant = CAST(x'fffe' AS TEXT) "
            "WHERE id = 2")
    outcome = app.go(columns=["note"], sources={"note": "note_old"},
                     tenant="tenant")
    assert outcome.run.values_written == 1
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 2}


# -- what a pending value leaves alone (BF-65) -----------------------------

def test_bf65_an_envelope_in_another_column_keeps_its_bytes(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    with tenant_scope("acme"), app.engine.begin() as c:
        c.execute(sa.insert(app.t), [
            {"id": i, "tenant": "acme", "note": f"n{i}"} for i in range(2)])
    app.sql(f"UPDATE bf_person SET {shape.column} = :v",
            {"v": plaintext("a@x.com") if shape.in_place else "a@x.com"})
    before = app.raw("note"), app.raw("note_bidx")
    app.go(sources=shape.sources)
    assert (app.raw("note"), app.raw("note_bidx")) == before
    # again with the envelope's column in the run
    app.sql("UPDATE bf_person SET email = NULL, email_bidx = NULL")
    app.sql(f"UPDATE bf_person SET {shape.column} = :v",
            {"v": plaintext("b@x.com") if shape.in_place else "b@x.com"})
    run = app.go(columns=["email", "note"], sources=shape.sources,
                 tenant="tenant").run
    assert (run.values_written, run.values_current) == (2, 2)
    assert (app.raw("note"), app.raw("note_bidx")) == before
    assert app.find("email", "b@x.com") == [0, 1]


# -- the version column (docs/31 §12.4, decision 4) ------------------------

class Versioned:
    """A mapped `bf_person` with a `version_id_col`."""

    def __init__(self, engine: sa.Engine, server: bool = False,
                 generator: Any = None, version_type: Any = None,
                 **index: Any) -> None:
        class Base(DeclarativeBase):
            pass

        class Person(Base):
            __tablename__ = "bf_person"
            __table_args__ = {"info": fieldseal_table(T_PERSON)}
            id: Mapped[int] = mapped_column(primary_key=True,
                                            autoincrement=False)
            email: Mapped[str | None] = mapped_column(
                Encrypted(str, column=U_EMAIL))
            email_bidx: Mapped[bytes | None] = mapped_column(
                IndexColumn(email_index(**index)))
            email_old: Mapped[str | None]
            region: Mapped[str | None]
            touched: Mapped[int] = mapped_column(version_type or sa.Integer)
            __mapper_args__ = {"version_id_col": touched,
                               **({"version_id_generator": False}
                                  if server else {}),
                               **({"version_id_generator": generator}
                                  if generator else {})}

        self.Person, self.md, self.engine = Person, Base.metadata, engine
        install(engine, metadata=self.md, client={
            **client_kwargs(), "read_mode": "permissive"})
        self.site = plan.site(engine)
        self.registry = Base.registry

    def go(self) -> runner.Outcome:
        from fieldseal_sqlalchemy.backfill import earlier
        p = plan.encrypt_plan(self.site, "bf_person", ["email"],
                              {"email": "email_old"})
        return drive(p, earlier.new_run(p))


def test_encrypt_advances_the_version_column(
        open_app: Callable[..., App], tmp_path: Path) -> None:
    raw = open_app()
    raw.seed("email_old", ["a@x.com", None])
    raw.sql("UPDATE bf_person SET touched = 1")
    v = Versioned(sa.create_engine(database_url(tmp_path),
                                   hide_parameters=True))
    try:
        with Session(v.engine) as s:
            loaded = s.get(v.Person, 0)
            s.expunge(loaded)
            pending = s.get(v.Person, 0)
            s.expunge(pending)
        v.go()
        # the row it wrote, and not the one it had nothing to write in
        assert raw.raw("touched") == {0: 2, 1: 1}
        # `merge()` of what was loaded before the run would set `email` back
        # to NULL; the version stops it
        with Session(v.engine) as s, pytest.raises(StaleDataError):
            s.merge(loaded)
            s.flush()
        with Session(v.engine) as s:
            s.add(pending)
            pending.region = "eu"
            with pytest.raises(StaleDataError):
                s.flush()
        assert raw.values("email")[0] == "a@x.com"
    finally:
        v.registry.dispose()
        v.engine.dispose()


def test_reindex_does_not_advance_the_version_column(
        open_app: Callable[..., App], tmp_path: Path) -> None:
    """It changes no value the application reads (`docs/31` §12.4)."""
    from fieldseal_sqlalchemy.backfill import earlier
    raw = open_app(has_index=False)
    raw.seed("email_old", ["a@x.com"])
    raw.go(sources={"email": "email_old"})
    raw.sql("UPDATE bf_person SET touched = 1")
    v = Versioned(sa.create_engine(database_url(tmp_path),
                                   hide_parameters=True), building=True)
    try:
        p = plan.reindex_plan(v.site, "bf_person", [("email", "exact")])
        assert drive(p, earlier.new_run(p)).run.values_written == 1
    finally:
        v.registry.dispose()
        v.engine.dispose()
    assert raw.raw("touched") == {0: 1}


def test_a_version_the_database_makes_is_left_to_it(
        open_app: Callable[..., App], tmp_path: Path) -> None:
    raw = open_app()
    raw.seed("email_old", ["a@x.com"])
    raw.sql("UPDATE bf_person SET touched = 1")
    v = Versioned(sa.create_engine(database_url(tmp_path),
                                   hide_parameters=True), server=True)
    try:
        assert v.go().run.values_written == 1
        assert raw.raw("touched") == {0: 1}
    finally:
        v.registry.dispose()
        v.engine.dispose()


class Below100(sa.types.TypeDecorator[int]):
    impl = sa.Integer
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value >= 100:
            raise ValueError("out of range")
        return value


def _raises_at_99(current: int | None) -> int:
    if current == 99:
        raise ValueError("no next version")
    return (current or 0) + 1


@pytest.mark.parametrize("kw", [
    {"generator": _raises_at_99}, {"version_type": Below100()}],
    ids=["the generator raises", "its type refuses the value"])
def test_a_version_that_cannot_advance_fails_its_own_row(
        open_app: Callable[..., App], tmp_path: Path, kw: Any) -> None:
    raw = open_app()
    raw.seed("email_old", emails(3))
    raw.sql("UPDATE bf_person SET touched = 1")
    raw.sql("UPDATE bf_person SET touched = 99 WHERE id = 1")
    v = Versioned(sa.create_engine(database_url(tmp_path),
                                   hide_parameters=True), **kw)
    try:
        run = v.go().run
        assert (run.status, run.values_written, run.values_failed) == (
            "complete", 2, 1)
        assert raw.failures() == [("1", U_EMAIL, "INTERNAL")]
        assert raw.raw("email")[1] is None
        assert raw.raw("touched") == {0: 2, 1: 99, 2: 2}
    finally:
        v.registry.dispose()
        v.engine.dispose()


# -- a key that is not in the cache (docs/31 §12.7) ------------------------



def test_a_missing_key_is_warmed_once_and_the_value_written(
        open_app: Callable[..., App], monkeypatch: Any) -> None:
    from fieldseal.errors import KeyUnavailable
    app = open_app()
    app.seed("note_old", ["x"] * 5, tenant="acme")
    warmed: list[list[Any]] = []
    uses = {"left": 0}
    real = type(app.client).encrypt

    def encrypt(self: Any, value: Any, ctx: Any) -> bytes:
        if not uses["left"]:
            raise KeyUnavailable("not cached")
        uses["left"] -= 1
        return real(self, value, ctx)

    def warm(self: Any, contexts: Any) -> None:
        warmed.append(list(contexts))
        uses["left"] = 2

    monkeypatch.setattr(type(app.client), "encrypt", encrypt)
    monkeypatch.setattr(type(app.client), "warm_blocking", warm)
    kw: dict[str, Any] = dict(columns=["note"], tenant="tenant",
                              sources={"note": "note_old"})
    outcome = app.go(**kw)
    assert outcome.run.values_written == 5
    assert len(warmed) == 3
    assert {c.tenant_id for one in warmed for c in one} == {b"acme"}
    # the data key and the index key, which is not derived from it
    assert [len(one) for one in warmed] == [2, 2, 2]
    assert len({c.purpose for c in warmed[0]}) == 2

    def broken(self: Any, contexts: Any) -> None:
        raise OSError("the key service, naming a secret")

    monkeypatch.setattr(type(app.client), "warm_blocking", broken)
    uses["left"] = 0
    app.sql("UPDATE bf_person SET note = NULL")
    assert app.go(**kw).failures_by_code == {"KEY_UNAVAILABLE": 5}


# -- output and state hold no value (BF-16) --------------------------------

def test_bf16_no_value_reaches_the_state_tables(
        open_app: Callable[..., App], shape: Shape) -> None:
    app = open_app()
    values = [*emails(12), "bad\u0378value"]
    shape.seed(app, values)
    app.go(sources=shape.sources)
    dump = json.dumps([list(map(str, r)) for t in state._TABLES
                       for r in app.sql(f"SELECT * FROM {t.name}")])
    assert "INVALID_ARGUMENT" in dump
    assert leaks(dump, app, values) == []
