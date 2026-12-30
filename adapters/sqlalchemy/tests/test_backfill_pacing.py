"""How long a run holds its locks and how fast it goes (PROCEDURE §5.2, §5.3:
BF-14, BF-58, BF-64).

The sizing and the cutoff are pinned on a clock the test moves, which a row
advances as the runner takes it. BF-58 runs on the wall clock, with its writer
in another process: in this one it would share the interpreter with the
derivations.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from fieldseal_sqlalchemy.backfill import BackfillError, report, runner, state
from fieldseal_sqlalchemy.backfill.plan import Limits
from fieldseal_sqlalchemy.backfill.ratelimit import TokenBucket

from .backfill_harness import App, database_url, drive, emails
from .conftest import DB

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
Open = Callable[..., App]
TWO: dict[str, Any] = {"sources": {"email": "email_old"}}
ARGON = {"idf": "argon2id"}


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


class Paced:
    """A run on a clock where taking a row costs what `cost` says of it."""

    def __init__(self, monkeypatch: Any, app: App,
                 cost: Callable[[Any], float], **limits: Any) -> None:
        self.clock = Clock()
        self.asked: list[int] = []
        self.sizes: list[int] = []
        real_each, real_batch = runner.Runner._each, runner.Runner._batch

        def each(this: Any, rows: Any, begun: float) -> Iterator[Any]:
            for row in real_each(this, rows, begun):
                self.clock.now += cost(row)
                yield row

        def batch(this: Any, n: int) -> Any:
            self.asked.append(n)
            out = real_batch(this, n)
            self.sizes.append(out[2])
            return out

        monkeypatch.setattr(runner.Runner, "_each", each)
        monkeypatch.setattr(runner.Runner, "_batch", batch)
        self.limits = Limits(rows_per_second=1e6, **limits)
        self.app = app

    def go(self, hooks: runner.Hooks | None = None) -> runner.Outcome:
        p, run = self.app.begin(**TWO)
        return drive(p, run, limits=self.limits, clock=self.clock,
                     sleep=self.clock.sleep, hooks=hooks)


def test_bf64_a_batch_doubles_up_to_the_cap(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(100))
    paced = Paced(monkeypatch, app, lambda row: 2.0 ** -10, batch_size=50)
    out = paced.go()
    assert paced.sizes == [1, 2, 4, 8, 16, 32, 37]
    assert out.run.values_written == 100
    doc = report.final(out)["process"]
    assert (doc["batch_rows_min"], doc["batch_rows_max"]) == (1, 37)


def test_bf64_the_size_settles_at_batch_seconds_over_the_cost_of_a_row(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(100))
    paced = Paced(monkeypatch, app, lambda row: 0.0625)
    paced.go()
    assert paced.sizes[:7] == [1, 2, 4, 8, 16, 16, 16]
    assert max(paced.sizes) == 16


def test_bf64_dear_rows_after_cheap_ones_are_cut_off(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", [None] * 126)
    app.seed("email_old", emails(20), start=126)
    paced = Paced(monkeypatch, app,
                  lambda row: 0.0 if row.source_null[0] else 0.25)
    out = paced.go()
    # 1 + 2 + … + 64 = 127 rows, the last of them pending; the next batch
    # asks for many and stops after a second's worth
    assert paced.sizes[:7] == [1, 2, 4, 8, 16, 32, 64]
    assert paced.asked[7] > 4
    assert set(paced.sizes[7:-1]) == {4}
    assert (out.run.values_written, out.run.rows_scanned) == (20, 146)


def test_bf64_a_batch_cut_off_is_not_the_last(
        open_app: Open, monkeypatch: Any) -> None:
    """Its select ran short and rows remain, so the run is not complete."""
    app = open_app()
    app.seed("email_old", emails(3))
    paced = Paced(monkeypatch, app, lambda row: 1.0, batch_seconds=1.0)
    monkeypatch.setattr(runner.Runner, "_next_size",
                        lambda self, n, hold, done: 10)
    out = paced.go()
    assert (paced.asked, paced.sizes) == ([1, 10, 10], [1, 1, 1])
    assert (out.run.status, out.run.values_written) == ("complete", 3)


def test_bf64_a_batch_takes_a_row_however_long_it_waited(
        open_app: Open, monkeypatch: Any) -> None:
    """The time a batch waits for its locks counts. One that waited longer
    than `batch_seconds` still moves on."""
    app = open_app()
    app.seed("email_old", emails(3))
    paced = Paced(monkeypatch, app, lambda row: 0.0, batch_seconds=1.0)

    def waited(rows: Any) -> None:
        paced.clock.now += 5.0
        assert len(paced.asked) < 10

    out = paced.go(runner.Hooks(after_select=waited))
    assert paced.sizes == [1, 1, 1, 0]
    assert (out.run.status, out.run.values_written) == ("complete", 3)


def test_the_largest_batch_seconds_is_no_error(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(30))
    out = app.go(**TWO, limits=Limits(
        batch_size=10, rows_per_second=1e6, batch_seconds=1e308))
    assert (out.run.values_written, out.batch_rows_max) == (30, 10)


def test_bf64_a_batch_rolled_back_is_retried_at_half_the_size(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(40))
    paced = Paced(monkeypatch, app, lambda row: 0.0)
    real, failed = state.record, []

    def record(*args: Any, **kw: Any) -> None:
        if kw["batch_seq"] == 4 and not failed:
            failed.append(1)
            raise OperationalError("x", None, Exception())
        real(*args, **kw)

    monkeypatch.setattr(state, "record", record)
    out = paced.go()
    assert paced.asked[:6] == [1, 2, 4, 8, 4, 8]
    assert out.run.values_written == 40


def test_a_resumed_run_starts_again_at_one_row(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    run_id = app.killed(3, **TWO)
    paced = Paced(monkeypatch, app, lambda row: 0.0)
    app.resume(run_id)
    assert paced.asked[:3] == [1, 2, 4]


def test_bf14_the_rate_is_a_limit(open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(100))
    p, run = app.begin(**TWO)
    clock = Clock()
    out = drive(p, run, limits=Limits(batch_size=10, rows_per_second=20),
                clock=clock, sleep=clock.sleep)
    assert out.run.values_written == 100
    # beyond one batch of burst
    assert out.process_seconds >= (100 - 10) / 20
    rate = report.final(out)["process"]["rows_per_second"]
    assert rate is not None and rate <= 20 * 100 / 90 + 0.01


def test_the_bucket_never_holds_more_than_one_batch() -> None:
    clock = Clock()
    bucket = TokenBucket(10, 5, clock, clock.sleep)
    clock.now = 1000.0
    bucket.take(5)
    bucket.take(5)
    assert clock.now == pytest.approx(1000.5)


@pytest.mark.parametrize("bad", [
    {"batch_size": 0}, {"max_failures": 0}, {"sqlite_yield": 0.05},
    {"sqlite_yield": float("nan")}, {"batch_seconds": 0},
    {"batch_seconds": float("inf")}, {"rows_per_second": 0},
    {"rows_per_second": float("inf")}, {"rows_per_second": float("nan")}])
def test_a_limit_out_of_range_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(BackfillError):
        Limits(**bad)


def test_the_yield_is_sqlites_and_overlaps_the_rate_limit(
        open_app: Open) -> None:
    app = open_app()
    app.seed("email_old", emails(3))
    p, run = app.begin(**TWO)
    clock = Clock()
    drive(p, run, clock=clock, sleep=clock.sleep,
          limits=Limits(rows_per_second=1e6, sqlite_yield=0.5))
    # 1 + 2 rows, then an empty batch: two gaps
    assert clock.waits.count(0.5) == (2 if SQLITE else 0)


# -- BF-58: a write waits about one batch ---------------------------------

WRITER = """
import json, sys, time
import sqlalchemy as sa
engine = sa.create_engine(sys.argv[1])
write = sa.text("UPDATE bf_person SET touched = touched + 1 WHERE id = :i")
waits = []
print("ready", flush=True)
end = time.monotonic() + 120
while time.monotonic() < end:
    t0 = time.perf_counter()
    with engine.begin() as c:
        c.execute(write, {"i": int(sys.argv[2])})
    waits.append([time.time(), time.perf_counter() - t0])
    with engine.connect() as c:
        if c.scalar(sa.text("SELECT count(*) FROM fieldseal_backfill_runs "
                            "WHERE status = 'complete'")):
            break
    time.sleep(0.02)
print(json.dumps(waits), flush=True)
"""


def test_bf58_an_application_write_waits_about_one_batch(
        open_app: Open, tmp_path: Path) -> None:
    app = open_app(index=ARGON)
    app.seed("email_old", emails(60))
    app.sql("UPDATE bf_person SET touched = 0")
    p, run = app.begin(**TWO)
    writer = subprocess.Popen(
        [sys.executable, "-c", WRITER, database_url(tmp_path), "30"],
        stdout=subprocess.PIPE, text=True)
    try:
        assert writer.stdout is not None
        assert writer.stdout.readline() == "ready\n"
        started = time.time()
        # `batch_seconds` is far above any hold: this is about what a hold
        # costs the writer, and the only gap is the one the runner leaves
        out = runner.Runner(p, run, Limits(
            batch_size=10, rows_per_second=1e6, batch_seconds=1e9)).run()
        ended = time.time()
        waits = json.loads(writer.stdout.readline())
        assert writer.wait(30) == 0
    finally:
        writer.kill()
    assert out.run.values_written == 60
    assert out.max_batch_seconds is not None
    longest = max(w for _, w in waits)
    # the hold, the busy handler's longest sleep and room for the machine
    assert longest <= out.max_batch_seconds + 0.6, (longest, out)
    during = [at for at, _ in waits if started < at < ended]
    assert len(during) > 3, (len(waits), ended - started)
    assert app.raw("touched")[30] == len(waits)  # and none was lost


def test_bf64_on_the_wall_clock_no_row_is_taken_after_batch_seconds(
        open_app: Open, monkeypatch: Any) -> None:
    app = open_app(index=ARGON)
    app.seed("email_old", emails(40))
    taken: list[tuple[int, float]] = []
    real = runner.Runner._each

    def each(this: Any, rows: Any, begun: float) -> Iterator[Any]:
        for k, row in enumerate(real(this, rows, begun)):
            taken.append((k, time.monotonic() - begun))
            yield row

    monkeypatch.setattr(runner.Runner, "_each", each)
    p, run = app.begin(**TWO)
    out = drive(p, run, limits=Limits(rows_per_second=1e6,
                                      batch_seconds=0.2))
    assert out.run.values_written == len(taken) == 40
    # a later row only while less than `batch_seconds` has passed; 50 ms is
    # room for a shared machine
    assert [t for t in taken if t[0] and t[1] >= 0.25] == []
