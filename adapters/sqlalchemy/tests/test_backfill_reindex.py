"""The `reindex` job and its sample check over a live database: PROCEDURE
§13's scenarios (`docs/31` §12.9), each test citing the ids it covers.

`A` is `email`'s index `exact`, which serves lookups, and `B` its index `v2`,
in `email_new`.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from typing import Any

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import tenant_scope
from fieldseal_sqlalchemy.backfill import (
    BackfillError,
    plan,
    runner,
    sample,
    state,
)
from fieldseal_sqlalchemy.backfill.plan import Limits

from .backfill_harness import (
    FAST,
    U_EMAIL,
    U_NOTE,
    App,
    Kill,
    drive,
    emails,
    in_thread,
    kill_after,
    leaks,
)
from .conftest import DB

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
#: B in the deployment that fills it, and after the switch.
B: dict[str, Any] = {"email_new": {"normalize": "identity"}}
SWITCHED: dict[str, Any] = {
    "index": {"building": True},
    "email_new": {"normalize": "identity", "building": False}}
NOTE = ("note", "exact")


def converted(open_app: Open, values: list[Any], **kw: Any) -> App:
    """The application with B, over rows an `encrypt` run converted before B
    was declared."""
    before = open_app(**kw)
    before.seed("email_old", values)
    before.go(sources={"email": "email_old"})
    return open_app(**{**B, **kw})


def notes(open_app: Open, tenants: list[str | None], value: str = "same",
          ) -> App:
    """Envelopes in `note`, each under its row's tenant, with no index value;
    its one index is building."""
    app = open_app(note_index={"building": True})
    app.seed("note_old", [value] * len(tenants),
             tenant=lambda i: tenants[i] or "acme")
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    app.sql("UPDATE bf_person SET note_bidx = NULL")
    app.sql("DELETE FROM fieldseal_backfill_runs")
    for i, t in enumerate(tenants):
        app.sql("UPDATE bf_person SET tenant = :t WHERE id = :i",
                {"t": t, "i": i})
    return app


def refused(app: App, match: str, *targets: tuple[str, str],
            tenant: str | None = None) -> str:
    """A new run that is refused leaves nothing behind."""
    count = "SELECT count(*) FROM fieldseal_backfill_columns"
    before = app.stored(), app.runs(), app.sql(count)
    with pytest.raises(BackfillError, match=match) as e:
        app.begin_reindex(*targets, tenant=tenant)
    assert (app.stored(), app.runs(), app.sql(count)) == before
    return str(e.value)


# -- a run to its end, and the switch --------------------------------------

def test_bf33_a_new_index_is_filled_and_the_switch_finds_every_row(
        open_app: Open) -> None:
    values = emails(25)
    app = converted(open_app, values)
    app.sql("UPDATE bf_person SET touched = 1")
    before = app.stored()
    run = app.reindex().run
    assert (run.status, run.rows_scanned, run.values_written,
            run.values_failed) == ("complete", 25, 25, 0)
    after = app.stored()
    assert None not in after["email_new"].values()
    for column in set(before) - {"email_new"}:
        assert after[column] == before[column], column
    switched = open_app(**SWITCHED)
    for i, v in enumerate(values):
        assert switched.find("email", v) == [i]


def test_bf33_the_value_is_the_one_a_write_derives(open_app: Open) -> None:
    app = converted(open_app, ["Ann@X.com"])
    app.reindex()
    ours = app.raw("email_new")[0]
    with app.engine.begin() as c:
        c.execute(sa.update(app.t).where(app.t.c.id == sa.bindparam("k")),
                  [{"k": 0, "email": "Ann@X.com"}])
    assert app.raw("email_new")[0] == ours is not None


def test_bf33_a_first_index_on_a_column_that_holds_envelopes(
        open_app: Open) -> None:
    app = open_app(has_index=False)
    app.seed("email_old", emails(5))
    app.go(sources={"email": "email_old"})
    building = open_app(index={"building": True})
    building.reindex(("email", "exact"))
    assert open_app().find("email", emails(5)[3]) == [3]


def test_bf34_killed_and_resumed_then_a_new_run_writes_nothing(
        open_app: Open) -> None:
    app = converted(open_app, emails(25))
    p, run = app.begin_reindex()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(3))  # 1 + 2 + 4 rows
    assert app.run(run.run_id).cursor_value == '["6"]'
    before = app.raw("email_new")
    assert [i for i, v in before.items() if v] == list(range(7))
    outcome = open_app(**B).resume(run.run_id)
    assert (outcome.run.status, outcome.run.values_written,
            outcome.process_rows) == ("complete", 25, 18)
    after = app.raw("email_new")
    assert {i: after[i] for i in range(7)} == {i: before[i] for i in range(7)}
    again = app.reindex().run
    assert (again.values_written, again.values_current) == (0, 25)
    assert app.raw("email_new") == after


# -- what each value is (PROCEDURE §13.2) ----------------------------------

def test_bf36_null_anomalous_and_stale(open_app: Open) -> None:
    app = converted(open_app, ["a@x.com", None, None])
    app.seed("email", [b"plain@x.com"], start=3)
    app.sql("UPDATE bf_person SET email_new = :v WHERE id = 2",
            {"v": b"\x01\x02"})
    before = app.stored()
    outcome = app.reindex()
    run = outcome.run
    assert (run.values_written, run.values_null, run.values_anomalous,
            run.values_failed) == (1, 1, 1, 1)
    assert outcome.failures_by_code == {"STALE_INDEX": 1}
    assert app.failures() == [("2", U_EMAIL, "STALE_INDEX")]
    after = app.stored()
    filled = after.pop("email_new")
    assert filled.pop(0) is not None
    assert filled == {1: None, 2: b"\x01\x02", 3: None}
    del before["email_new"]
    assert after == before


@pytest.mark.skipif(not SQLITE, reason="Postgres enforces a column's type")
def test_bf36_values_sqlite_keeps_in_another_type(open_app: Open) -> None:
    """Text is no envelope, and text in the index column is a value that is
    present: neither is read, and neither is written."""
    app = converted(open_app, ["a@x.com"])
    app.sql("INSERT INTO bf_person (id, email) VALUES (1, CAST(X'FF' AS TEXT))"
            )
    app.sql("UPDATE bf_person SET email_new = CAST(X'FE' AS TEXT) "
            "WHERE id = 0")
    run = app.reindex().run
    assert (run.values_current, run.values_anomalous, run.values_written) == (
        1, 1, 0)
    t, = app.check().targets
    assert (t.eligible, t.mismatched, t.failed) == (1, 1, {})


def test_bf41_a_value_the_index_refuses_fails_and_the_run_goes_on(
        open_app: Open) -> None:
    unassigned = "a\u0378b"  # no character in any Unicode version
    a = {"index": {"normalize": "identity"}}  # which takes it
    before = open_app(**a)
    before.seed("email_old", ["a@x.com", unassigned, "b@x.com"])
    before.go(sources={"email": "email_old"})
    app = open_app(email_new={}, **a)
    outcome = app.reindex()
    assert (outcome.run.status, outcome.run.values_written) == ("complete", 2)
    assert outcome.failures_by_code == {"INVALID_ARGUMENT": 1}
    assert app.raw("email_new")[1] is None


def test_an_envelope_that_does_not_decrypt_fails_alone(open_app: Open
                                                       ) -> None:
    app = converted(open_app, emails(3))
    damaged = bytearray(app.raw("email")[1])
    damaged[-1] ^= 1
    app.sql("UPDATE bf_person SET email = :v WHERE id = 1",
            {"v": bytes(damaged)})
    outcome = app.reindex()
    assert outcome.run.values_written == 2
    assert outcome.failures_by_code == {"COMMITMENT_INVALID": 1}
    assert app.raw("email_new")[1] is None
    assert app.check().targets[0].failed == {}  # it is not eligible


# -- tenants (PROCEDURE §5.5) ----------------------------------------------

def test_bf37_each_value_is_derived_under_its_own_rows_tenant(
        open_app: Open) -> None:
    app = notes(open_app, ["acme", "globex", None, "globex"])
    with tenant_scope("someone-else"):  # never used by the run
        outcome = app.reindex(NOTE, tenant="tenant")
    assert outcome.run.values_written == 3
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 1}
    stored = app.raw("note_bidx")
    assert stored[2] is None
    assert stored[0] != stored[1] == stored[3]
    switched = open_app()
    assert switched.find("note", "same", "acme") == [0]
    assert switched.find("note", "same", "globex") == [1, 3]
    t, = switched.check(NOTE, tenant="tenant").targets
    assert (t.envelopes, t.sampled, t.matched) == (4, 3, 3)
    # a check that names a wrong tenant column shows it as failures
    app.sql("UPDATE bf_person SET region = 'north'")
    t, = switched.check(NOTE, tenant="region").targets
    assert (t.matched, sum(t.failed.values())) == (0, 3)


def test_bf37_a_tenant_bound_target_needs_a_tenant_column(
        open_app: Open) -> None:
    app = open_app(note_index={"building": True}, **B)
    refused(app, "names no tenant column", NOTE)
    refused(app, "no column of this run is tenant-bound", tenant="tenant")


def test_a_missing_key_is_warmed_once(open_app: Open, monkeypatch: Any
                                      ) -> None:
    from fieldseal.errors import KeyUnavailable
    app = notes(open_app, ["acme"] * 3)
    warmed: list[Any] = []
    real = type(app.client).blind_index

    def derive(self: Any, *args: Any, **kw: Any) -> bytes:
        if not warmed:
            raise KeyUnavailable("not cached")
        return real(self, *args, **kw)

    monkeypatch.setattr(type(app.client), "blind_index", derive)
    monkeypatch.setattr(type(app.client), "warm_blocking",
                        lambda self, contexts: warmed.append(list(contexts)))
    assert app.reindex(NOTE, tenant="tenant").run.values_written == 3
    # one warm, of the data key and the target index's key
    (contexts,) = warmed
    assert len({c.purpose for c in contexts}) == 2
    assert {c.tenant_id for c in contexts} == {b"acme"}


# -- against the application -----------------------------------------------

def test_bf38_an_application_write_to_a_selected_row_is_not_lost(
        open_app: Open) -> None:
    app, other = converted(open_app, emails(3)), open_app(**B)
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

    app.reindex(hooks=runner.Hooks(after_select=after_select))
    thread, box = writes[0]
    thread.join(30)
    assert "error" not in box
    assert app.values("email")[0] == "theirs@x.com"
    for serving in (app, open_app(**SWITCHED)):
        assert serving.find("email", "theirs@x.com") == [0]
        assert serving.find("email", emails(1)[0]) == []


def test_bf42_a_new_run_finds_what_another_writer_left(open_app: Open
                                                       ) -> None:
    app = converted(open_app, emails(3))
    app.reindex()
    old = open_app()  # a process that does not derive B
    with old.engine.begin() as c:
        c.execute(sa.insert(old.t), [{"id": 3, "email": "late@x.com"}])
        c.execute(sa.update(old.t).where(old.t.c.id == sa.bindparam("k")),
                  [{"k": 1, "email": None}])
    outcome = app.reindex()
    assert outcome.run.values_written == 1
    assert outcome.failures_by_code == {"STALE_INDEX": 1}
    assert app.raw("email_new")[3] is not None


# -- refused starts and resumes --------------------------------------------

@pytest.mark.parametrize("targets, match", [
    ([("email", "exact")], "'exact' serves bf_person.email's lookups"),
    ([("email", "v3")], r"declares no index 'v3' \(it declares 'exact', 'v2'"),
    ([("email", "v2"), ("email", "exact")], "names email twice"),
    ([("region", "v2")], "region: not an encrypted column")])
def test_bf39_a_target_that_cannot_be_filled_is_refused(
        open_app: Open, targets: list[tuple[str, str]], match: str) -> None:
    refused(converted(open_app, emails(2)), match, *targets)


def test_bf39_a_resume_whose_target_now_serves_lookups(open_app: Open
                                                       ) -> None:
    app = converted(open_app, emails(20))
    p, run = app.begin_reindex()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(2))
    before = app.stored()
    for declared, match in ((SWITCHED, "'v2' serves bf_person.email's"),
                            ({}, r"indexes\['v2'\]")):
        with pytest.raises(BackfillError, match=match) as e:
            open_app(**declared).resume(run.run_id)
        assert "cannot be resumed" in str(e.value)
    assert (app.stored(), app.run(run.run_id).status) == (before, "running")


def test_a_readonly_client_runs_the_check_and_not_the_job(open_app: Open
                                                          ) -> None:
    converted(open_app, emails(3)).reindex()
    app = open_app(mode="readonly", **B)
    refused(app, "the client is `readonly`, and `reindex` writes")
    assert app.check().targets[0].matched == 3
    open_app(mode="strict", **B).reindex()


def test_bf35_a_changed_declaration_is_refused(open_app: Open) -> None:
    app = converted(open_app, emails(20))
    p, run = app.begin_reindex()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(2))
    before = app.stored()
    changed = open_app(email_new={"normalize": "identity",
                                  "truncate_bits": 14})
    with pytest.raises(BackfillError, match="truncate_bits"):
        changed.resume(run.run_id)
    assert app.stored() == before
    app.abandon(run.run_id)
    text = refused(changed, "truncate_bits")
    assert run.run_id in text and "new index_id" in text


def test_bf43_runs_of_either_job_hold_the_other(open_app: Open) -> None:
    first = open_app(**B)
    first.seed("email_old", emails(3))
    run = first.go(sources={"email": "email_old"}).run
    other = open_app(email_new={"normalize": "identity", "truncate_bits": 14})
    text = refused(other, "truncate_bits")
    assert run.run_id in text


def test_bf43_an_encrypt_run_after_a_reindex_run(open_app: Open) -> None:
    app = converted(open_app, emails(3))
    # the encrypt run that converted the rows recorded no B
    run = app.reindex().run
    other = open_app(email_new={"normalize": "identity", "truncate_bits": 14})
    with pytest.raises(BackfillError, match="truncate_bits") as e:
        other.begin(sources={"email": "email_old"})
    assert run.run_id in str(e.value)
    assert len(app.runs()) == 2


def test_bf43_a_reindex_run_under_another_tenant_column(open_app: Open
                                                        ) -> None:
    app = open_app(note_index={"building": True})
    app.seed("note_old", ["x"], tenant="acme")
    run = app.go(columns=["note"], sources={"note": "note_old"},
                 tenant="tenant").run
    text = refused(app, "tenant", NOTE, tenant="region")
    assert run.run_id in text


def test_bf40_a_reindex_run_lets_an_added_index_serve(open_app: Open) -> None:
    """The whole route: a run before the index existed, the fill, the switch,
    and a later `encrypt` run."""
    app = open_app(has_index=False)
    app.seed("email_old", emails(3))
    app.go(sources={"email": "email_old"})
    building = open_app(index={"building": True})
    building.reindex(("email", "exact"))
    serving = open_app()
    serving.seed("email_old", ["new@x.com"], start=3)
    assert serving.go(sources={"email": "email_old"}).run.values_written == 1
    assert [serving.find("email", v) for v in (*emails(3), "new@x.com")] == [
        [0], [1], [2], [3]]


@pytest.mark.parametrize("ids", ["ab", "ba"])
def test_bf40_runs_of_one_second_are_not_a_window(open_app: Open, ids: str
                                                  ) -> None:
    """An `encrypt` run without B and a `reindex` run of B that started in the
    same second: B was not declared, dropped and declared again."""
    app = converted(open_app, emails(2))
    app.reindex()
    for new, (old, _) in zip(ids, app.sql(
            "SELECT run_id, job FROM fieldseal_backfill_runs ORDER BY job"),
            strict=True):
        for table in ("runs", "columns"):
            app.sql(f"UPDATE fieldseal_backfill_{table} SET run_id = :new "
                    "WHERE run_id = :old", {"new": new, "old": old})
    app.sql("UPDATE fieldseal_backfill_runs "
            "SET started_at = '2026-01-01T00:00:00Z'")
    app.reindex()
    assert app.said == []


# -- the per-column counts -------------------------------------------------

def test_bf44_two_columns_keep_their_sums(open_app: Open) -> None:
    app = open_app(note_index={"building": True}, **B)
    app.seed("email_old", [v if i % 4 else None
                           for i, v in enumerate(emails(25))],
             tenant="acme")
    app.sql("UPDATE bf_person SET note_old = 'n' WHERE id % 3 > 0")
    app.go(columns=["email", "note"], tenant="tenant",
           sources={"email": "email_old", "note": "note_old"})
    app.sql("UPDATE bf_person SET email_new = NULL WHERE id % 5 > 0")
    app.sql("UPDATE bf_person SET note_bidx = NULL")
    app.sql("UPDATE bf_person SET tenant = NULL WHERE id % 6 = 5")
    seen: list[bool] = []

    def agree(conn: Any, seq: int) -> None:
        now = state.load_run(conn, run.run_id)
        columns = state.load_column_counts(conn, run.run_id)
        seen.append({n: sum(c[n] for c in columns.values())
                     for n in state.VALUE_COUNTS}
                    == {n: getattr(now, n) for n in state.VALUE_COUNTS})

    p, run = app.begin_reindex(("email", "v2"), NOTE, tenant="tenant")
    hooks = kill_after(3)
    hooks.before_commit = agree
    with pytest.raises(Kill):
        drive(p, run, hooks=hooks)
    counts, before = app.column_counts(run.run_id), app.stored()

    def die(conn: Any, seq: int) -> None:
        raise Kill

    with pytest.raises(Kill):
        app.resume(run.run_id, hooks=runner.Hooks(before_commit=die))
    assert (app.column_counts(run.run_id), app.stored()) == (counts, before)
    app.resume(run.run_id, hooks=runner.Hooks(before_commit=agree))
    counts = app.column_counts(run.run_id)
    assert set(counts) == {U_EMAIL, U_NOTE}
    assert min(counts[U_EMAIL][f"values_{k}"] for k in (
        "written", "current", "null")) > 0
    assert min(counts[U_NOTE][f"values_{k}"] for k in (
        "written", "null", "failed")) > 0
    assert len(seen) > 4 and all(seen)


# -- what a run records ----------------------------------------------------

def test_the_configuration_names_the_target_index_alone(open_app: Open
                                                        ) -> None:
    app = converted(open_app, emails(2))
    p, run = app.begin_reindex()
    doc = json.loads(app.run(run.run_id).config)
    assert (doc["job"], doc["write_suite"]) == ("reindex", None)
    (column,) = doc["columns"]
    assert [i["index_id"] for i in column["indexes"]] == ["v2"]
    assert (column["source"], column["tenant"]) == (None, None)
    assert p.versions == ()


def test_bf16_no_value_reaches_the_state_tables(open_app: Open) -> None:
    values = emails(12)
    app = converted(open_app, values)
    app.sql("UPDATE bf_person SET email = NULL, email_new = :v WHERE id = 3",
            {"v": b"\x01\x02"})
    app.reindex()
    dump = json.dumps([list(map(str, r)) for t in state._TABLES
                       for r in app.sql(f"SELECT * FROM {t.name}")])
    assert "STALE_INDEX" in dump
    assert leaks(dump, app, values) == []


# -- the sample check (PROCEDURE §13.5) ------------------------------------

def test_bf45_a_planted_value_is_one_mismatch(open_app: Open) -> None:
    app = converted(open_app, emails(25))
    app.reindex()
    planted = app.raw("email_new")
    assert planted[3] != planted[9]
    app.sql("UPDATE bf_person SET email_new = :v WHERE id = 3",
            {"v": planted[9]})
    before = app.stored(), app.runs()
    result = app.check()
    t, = result.targets
    assert (t.envelopes, t.eligible, t.sampled, t.matched, t.mismatched,
            t.failed, t.gone) == (25, 25, 25, 24, 1, {}, 0)
    assert result.rows_scanned == 25
    assert (app.stored(), app.runs()) == before


def test_bf45_the_check_needs_no_state_tables(open_app: Open) -> None:
    app = converted(open_app, emails(3))
    app.reindex()
    state.state_metadata.drop_all(app.engine)
    assert app.check().targets[0].matched == 3
    assert not sa.inspect(app.engine).has_table("fieldseal_backfill_runs")


def test_bf45_a_row_whose_value_is_damaged_is_a_failure(open_app: Open
                                                        ) -> None:
    app = converted(open_app, emails(3))
    app.reindex()
    damaged = bytearray(app.raw("email")[1])
    damaged[-1] ^= 1
    app.sql("UPDATE bf_person SET email = :v WHERE id = 1",
            {"v": bytes(damaged)})
    t, = app.check().targets
    assert (t.sampled, t.matched, t.failed) == (3, 2, {"COMMITMENT_INVALID": 1})


def test_bf45_the_sample_is_bounded_and_every_row_can_be_in_it(
        open_app: Open) -> None:
    app = converted(open_app, emails(30))
    app.reindex()
    app.sql("UPDATE bf_person SET email_new = :v WHERE id = 29",
            {"v": b"\x00\x00"})
    found = 0
    for seed in range(40):
        t, = app.check(n=8, rng=random.Random(seed)).targets
        assert (t.eligible, t.sampled) == (30, 8)
        assert t.matched + t.mismatched == 8
        found += t.mismatched
    # 40 * 8 / 30 expected, 10.7, with a standard deviation under 3
    assert 2 <= found <= 20


def test_bf45_the_check_is_rate_limited(open_app: Open) -> None:
    app = converted(open_app, emails(20))
    app.reindex()
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    p = plan.reindex_plan(app.site, "bf_person", [("email", "v2")],
                          check=True)
    sample.run(p, 1000, Limits(batch_size=10, rows_per_second=10),
               clock=lambda: now[0], sleep=sleep)
    # three reads of ten rows and twenty comparisons, less the first ten rows
    # the bucket starts with
    assert now[0] == pytest.approx(4.0)


def test_bf45_a_sample_below_one_is_refused(open_app: Open) -> None:
    with pytest.raises(BackfillError, match="at least 1"):
        converted(open_app, emails(1)).check(n=0)


def test_bf64_a_batch_cut_off_leaves_its_rest_for_the_next(
        open_app: Open, monkeypatch: Any) -> None:
    app = converted(open_app, emails(20))
    now, calls = [0.0], list[int]()
    real = type(app.client).blind_index

    def derive(self: Any, *args: Any, **kw: Any) -> bytes:
        calls.append(1)
        now[0] += 0.001 if len(calls) <= 7 else 0.6
        return real(self, *args, **kw)

    monkeypatch.setattr(type(app.client), "blind_index", derive)
    p, run = app.begin_reindex()
    outcome = drive(p, run, limits=FAST, clock=lambda: now[0])
    assert outcome.run.values_written == 20
    # 1, 2 and 4 cheap rows, then a batch of 8 cut off after its second
    assert outcome.batch_rows_max == 4
    assert (outcome.run.status, len(calls)) == ("complete", 20)
