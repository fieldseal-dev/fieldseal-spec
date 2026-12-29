"""`verify` over a live database: PROCEDURE §8's scenarios (`docs/31` §12.9),
each test citing the ids it covers."""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import read_header
from fieldseal.keyprovider import StaticKeyProvider

from fieldseal_sqlalchemy.backfill import BackfillError, plan, state, verify
from fieldseal_sqlalchemy.backfill.plan import Limits

from .backfill_harness import U_EMAIL, App, emails
from .conftest import DB, DEK, INDEX_KEY, KEY_ID

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
TWO = {"email": "email_old"}
NEW_KEY = bytes(range(16, 32))


def converted(open_app: Open, values: Iterable[Any]) -> App:
    """The writing application, after an `encrypt` run in two columns."""
    app = open_app()
    app.seed("email_old", values)
    app.go(sources=TWO)
    return app


def plant(app: App, i: int, value: bytes | None) -> None:
    app.sql("UPDATE bf_person SET email = :v WHERE id = :i",
            {"v": value, "i": i})


# -- the census and the sample ---------------------------------------------

def test_a_converted_table_is_at_the_strict_gate(open_app: Open) -> None:
    app = converted(open_app, [*emails(25), None])
    before = app.stored(), app.runs()
    result = open_app(mode="readonly").verify(sources=TWO)
    c, = result.columns
    assert (c.current, c.null, c.pending, c.anomalous) == (25, 1, 0, 0)
    assert (c.sampled, c.sampled_null, c.decrypted, c.compared, c.mismatched,
            c.failed) == (26, 1, 25, 25, 0, {})
    assert (result.rows_scanned, result.rows_sampled, result.rows_gone) == (
        26, 26, 0)
    assert result.sample_clean and result.strict_gate and result.state_tables
    assert (app.stored(), app.runs()) == before


def test_bf15_a_planted_plaintext_is_pending(open_app: Open) -> None:
    app = open_app()
    app.seed("email", [v.encode() for v in emails(5)])
    app.go()
    plant(app, 3, b"plain@x.com")
    result = open_app(mode="readonly").verify(in_place=["email"])
    c, = result.columns
    assert (c.current, c.pending, c.anomalous) == (4, 1, 0)
    assert (c.sampled_not_current, c.decrypted, c.compared) == (1, 4, 0)
    assert result.sample_clean and not result.strict_gate


def test_bf15_a_planted_mismatch_in_two_columns(open_app: Open) -> None:
    app = converted(open_app, emails(5))
    app.sql("UPDATE bf_person SET email_old = 'other@x.com' WHERE id = 1")
    app.sql("UPDATE bf_person SET email_old = NULL WHERE id = 2")
    result = open_app(mode="readonly").verify(sources=TWO)
    c, = result.columns
    assert (c.current, c.pending, c.compared, c.mismatched, c.failed) == (
        5, 0, 5, 2, {})
    assert not result.sample_clean and not result.strict_gate


def test_something_else_in_the_target_is_anomalous(open_app: Open) -> None:
    app = converted(open_app, emails(3))
    plant(app, 1, b"stray")
    c, = open_app(mode="readonly").verify(sources=TWO).columns
    assert (c.current, c.anomalous, c.sampled_not_current, c.mismatched) == (
        2, 1, 1, 0)


class TwoVersions:
    """A key provider that holds two data keys, one of them active."""

    def __init__(self, active: bytes = KEY_ID) -> None:
        self.deks = {KEY_ID: DEK, NEW_KEY: bytes(range(64, 96))}
        self.active = active
        self._static = StaticKeyProvider(
            key_id=KEY_ID, tenant_dek=DEK, tenant_index_key=INDEX_KEY)

    def encryption_key(self, ctx: Any) -> Any:
        if ctx.purpose != "encrypt":
            return self._static.encryption_key(ctx)
        return self.deks[self.active], self.active

    def decryption_keys(self, header: Any) -> Any:
        dek = self.deks.get(bytes(header.key_id))
        return [] if dek is None else [dek]

    def index_key(self, ctx: Any, version: int) -> Any:
        return self._static.index_key(ctx, version)


@pytest.mark.parametrize("in_place", [True, False])
def test_bf15k_the_census_by_suite_and_key(open_app: Open, in_place: bool
                                           ) -> None:
    app = converted(open_app, emails(4))
    app.seed("email_old", emails(4, "new"), start=4)
    open_app(client={"key_provider": TwoVersions(NEW_KEY)}).go(sources=TWO)
    # another suite's header, which the census cannot tell from its envelope
    blob = app.raw("email")[7]
    plant(app, 7, blob[:1] + b"\xff\x02" + blob[3:])
    app.sql("INSERT INTO bf_person (id, email) VALUES (8, :v)",
            {"v": b"\x02" + b"\x00" * 130})
    assert read_header(app.raw("email")[7]) is not None
    result = open_app(mode="readonly", client={
        "key_provider": TwoVersions()}).verify(
            sources=None if in_place else TWO)
    c, = result.columns
    assert c.by_key == {("ff01", KEY_ID.hex()): 4, ("ff01", NEW_KEY.hex()): 3,
                        ("ff02", NEW_KEY.hex()): 1}
    assert c.current == 8
    # the reserved version is no envelope: §6.2's class, and under no key
    assert (c.pending, c.anomalous) == ((1, 0) if in_place else (0, 1))
    # the altered header is counted, and does not decrypt
    assert (c.decrypted, sum(c.failed.values())) == (7, 1)


def test_a_destroyed_key_is_a_failure_and_still_counted(open_app: Open
                                                        ) -> None:
    converted(open_app, emails(3))
    provider = TwoVersions(NEW_KEY)
    del provider.deks[KEY_ID]
    c, = open_app(mode="readonly", client={
        "key_provider": provider}).verify(sources=TWO).columns
    assert (c.current, c.decrypted, c.failed) == (3, 0, {"KEY_UNAVAILABLE": 3})


def test_each_value_is_read_under_its_own_rows_tenant(open_app: Open) -> None:
    app = open_app()
    app.seed("note_old", ["same"] * 4,
             tenant=lambda i: ("acme", "globex")[i % 2])
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    app.sql("UPDATE bf_person SET tenant = NULL WHERE id = 3")
    app.sql("UPDATE bf_person SET region = 'north'")
    reader = open_app(mode="readonly")
    c, = reader.verify(["note"], {"note": "note_old"}, "tenant").columns
    assert (c.compared, c.mismatched, c.failed) == (
        3, 0, {"CONTEXT_UNAVAILABLE": 1})
    # nothing compares the column with the runs': a wrong one is failures
    c, = reader.verify(["note"], {"note": "note_old"}, "region").columns
    assert (c.decrypted, sum(c.failed.values())) == (0, 4)


def test_bf59_rows_no_run_has_reached_are_pending(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(5))
    reader = open_app(mode="readonly")
    result = reader.verify(sources=TWO)
    c, = result.columns
    assert (c.pending, c.null, c.mismatched, c.sampled_null) == (5, 0, 0, 5)
    assert result.sample_clean and not result.strict_gate
    app.sql("UPDATE bf_person SET email_old = :v WHERE id = 2",
            {"v": "a\u0378b"})  # a value `encrypt` refuses
    app.go(sources=TWO)
    result = reader.verify(sources=TWO)
    c, = result.columns
    assert (c.current, c.pending, c.null, c.mismatched) == (4, 1, 0, 0)
    assert not result.strict_gate


def test_a_run_and_verify_classify_alike(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", [*emails(3), None, "a\u0378b", "x@x.com"])
    plant(app, 5, b"stray")
    run = app.go(sources=TWO).run
    c, = open_app(mode="readonly").verify(sources=TWO).columns
    assert (c.current, c.null, c.pending, c.anomalous) == (
        run.values_written + run.values_current, run.values_null,
        run.values_failed, run.values_anomalous) == (3, 1, 1, 1)


# -- the sample's read -----------------------------------------------------

def test_bf61_a_write_after_the_pass_is_not_a_mismatch(open_app: Open) -> None:
    app = converted(open_app, emails(3))

    def write_both() -> None:
        with app.engine.begin() as c:
            c.execute(sa.update(app.t).where(app.t.c.id == sa.bindparam("k")),
                      [{"k": 1, "email": "new@x.com",
                        "email_old": "new@x.com"}])
        app.sql("DELETE FROM bf_person WHERE id = 2")

    result = open_app(mode="readonly").verify(sources=TWO,
                                              after_pass=write_both)
    c, = result.columns
    assert (result.rows_sampled, result.rows_gone, c.sampled) == (3, 1, 2)
    assert (c.compared, c.mismatched) == (2, 0)


def test_a_legacy_value_that_cannot_be_read_is_a_failure(open_app: Open
                                                         ) -> None:
    """Not a mismatch, and the rows beside it are still compared."""
    if not SQLITE:
        pytest.skip("Postgres enforces a column's type")
    app = converted(open_app, emails(3))
    app.sql("UPDATE bf_person SET email_old = CAST(X'FF' AS TEXT) "
            "WHERE id = 1")
    c, = open_app(mode="readonly").verify(sources=TWO).columns
    assert (c.decrypted, c.compared, c.mismatched, c.failed) == (
        3, 2, 0, {"RENDERING_REFUSED": 1})


def test_the_census_reads_no_legacy_value(open_app: Open) -> None:
    """Only whether it is NULL: reading and converting every one would cost
    a pass over the plaintext."""
    converted(open_app, emails(3))
    reader = open_app(mode="readonly")
    seen: list[str] = []

    @sa.event.listens_for(reader.engine, "before_cursor_execute")
    def note(conn: Any, cur: Any, sql: str, *rest: Any) -> None:
        if "email_old" in sql:
            seen.append(sql)

    reader.verify(sources=TWO)
    census, *sample = seen
    assert "email_old IS NULL" in census and "email_old AS" not in census
    assert len(sample) == 3 and all("email_old AS" in s for s in sample)


def test_a_legacy_value_the_codec_refuses_is_a_failure(open_app: Open
                                                       ) -> None:
    app = converted(open_app, emails(2))
    app.sql("UPDATE bf_person SET touched = 7")
    c, = open_app(mode="readonly").verify(
        sources={"email": "touched"}).columns  # an integer, for text
    assert (c.compared, c.mismatched, c.failed) == (
        0, 0, {"RENDERING_REFUSED": 2})


def test_the_comparison_is_of_renderings() -> None:
    """Equal as values, and two different things in an envelope."""
    assert 0.0 == -0.0
    assert verify._rendering("float", 0.0) != verify._rendering("float", -0.0)


def test_the_sample_is_bounded_and_uniform(open_app: Open) -> None:
    app = converted(open_app, emails(30))
    app.sql("UPDATE bf_person SET email_old = 'x' WHERE id = 29")
    reader = open_app(mode="readonly")
    found = 0
    for seed in range(40):
        result = reader.verify(sources=TWO, n=8, rng=random.Random(seed))
        assert (result.rows_sampled, result.columns[0].current) == (8, 30)
        found += result.columns[0].mismatched
    # 40 * 8 / 30 expected, 10.7, with a standard deviation under 3
    assert 2 <= found <= 20


def test_both_halves_are_rate_limited(open_app: Open) -> None:
    converted(open_app, emails(20))
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    v = verify.plan(open_app(mode="readonly").site, "bf_person", ["email"],
                    TWO)
    verify.run(v, 1000, Limits(batch_size=10, rows_per_second=10),
               clock=lambda: now[0], sleep=sleep)
    # three reads of ten rows and twenty of one, less the bucket's first ten
    assert now[0] == pytest.approx(4.0)


# -- the shape (PROCEDURE §8) ----------------------------------------------

def test_bf63_a_shape_not_stated_is_not_determinable(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(3))
    reader = open_app(mode="readonly")
    state.state_metadata.drop_all(app.engine)
    result = reader.verify()
    c, = result.columns
    # what makes the shape matter: the rows no run has reached look empty
    assert (c.null, c.pending, c.census_clean, c.stated) == (3, 0, True, False)
    assert not result.state_tables and not result.strict_gate
    assert not sa.inspect(app.engine).has_table("fieldseal_backfill_runs")
    with app.engine.begin() as conn:
        state.init(conn)
    result = reader.verify()
    assert result.state_tables and not result.strict_gate
    assert result.columns[0].recorded_source is None


def test_bf63_a_recorded_legacy_column_contradicts_in_place(open_app: Open
                                                            ) -> None:
    app = converted(open_app, emails(3))
    app.sql("UPDATE fieldseal_backfill_runs "
            "SET started_at = '2020-01-01T00:00:00Z'")
    # a later run over another column hides nothing
    app.sql("UPDATE bf_person SET note_old = 'n', tenant = 'acme'")
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    reader = open_app(mode="readonly")
    for kw in ({}, {"in_place": ["email"]}):
        result = reader.verify(**kw)
        assert result.columns[0].recorded_source == "email_old"
        assert not result.strict_gate
    assert reader.verify(sources=TWO).strict_gate


@pytest.mark.parametrize("in_place_last", [True, False])
@pytest.mark.parametrize("tie", [True, False])
def test_bf63_every_run_of_the_latest_second_counts(
        open_app: Open, tie: bool, in_place_last: bool) -> None:
    app = converted(open_app, emails(3))
    app.go()  # in place, with nothing to write
    # runs of one second are read in the order of their ids
    app.sql("UPDATE fieldseal_backfill_runs SET started_at = "
            "'2020-01-01T00:00:00Z', run_id = CASE WHEN values_written = 0 "
            f"THEN '{'c' if in_place_last else 'a'}' ELSE 'b' END")
    if not tie:  # the in-place run is the later
        app.sql("UPDATE fieldseal_backfill_runs SET started_at = "
                "'2020-01-01T00:00:01Z' WHERE values_written = 0")
    result = open_app(mode="readonly").verify(in_place=["email"])
    assert result.columns[0].recorded_source == ("email_old" if tie else None)
    assert result.strict_gate is not tie


def test_bf63_an_in_place_table_needs_no_state_tables(open_app: Open) -> None:
    app = open_app()
    app.seed("email", [v.encode() for v in emails(3)])
    app.go()
    state.state_metadata.drop_all(app.engine)
    result = open_app(mode="readonly").verify(in_place=["email"])
    assert result.strict_gate and not result.state_tables
    assert not sa.inspect(app.engine).has_table("fieldseal_backfill_runs")


def test_a_missing_state_table_is_refused(open_app: Open) -> None:
    app = open_app()
    app.sql("DROP TABLE fieldseal_backfill_columns")
    with pytest.raises(BackfillError, match="backfill init"):
        open_app(mode="readonly").verify()


# -- what is refused -------------------------------------------------------

def test_a_client_that_can_write_is_refused(open_app: Open) -> None:
    for mode in ("permissive", "strict"):
        with pytest.raises(BackfillError, match=f"`{mode}`.*readonly"):
            open_app(mode=mode).verify()


@pytest.mark.parametrize("kw, match", [
    ({"in_place": ["note"]}, "--in-place names note"),
    ({"in_place": ["email"], "sources": TWO}, "both --source and --in-place"),
    ({"sources": {"email": "email_bidx"}}, "not a plaintext column"),
    ({"columns": ["note"]}, "names no tenant column"),
    ({"tenant": "tenant"}, "no column of this run is tenant-bound"),
    ({"n": 0}, "at least 1")])
def test_bad_arguments_are_refused(open_app: Open, kw: dict[str, Any],
                                   match: str) -> None:
    with pytest.raises(BackfillError, match=match):
        open_app(mode="readonly").verify(**kw)


def test_the_plan_is_verifys_own(open_app: Open) -> None:
    p = plan.verify_plan(open_app(mode="readonly").site, "bf_person",
                         ["email"])
    assert p.job == "verify" and p.targets[0].uuid == U_EMAIL
