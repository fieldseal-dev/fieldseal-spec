"""How long an application write waits for a backfill run (#370).

`tools/backfill/PROCEDURE.md` §1 says a batch blocks the application's
writes to its rows for as long as it holds them, and §5.2 step 4 that
`batch_size` bounds that hold. On SQLite the hold is the whole database, and
#366's `bench/backfill-rate` probe found that a write waited out the whole
run, not one batch: the runner committed and began its next `BEGIN
IMMEDIATE` within a few statements, so a writer sleeping in SQLite's busy
handler never found the database free. §5.2 step 9's yield is the gap that
lets it in, and BF-58 is the probe, rebuilt as a test: an application write
to a row the run will reach completes within about one batch's hold while an
Argon2id `encrypt` run goes on.

BF-58 runs on Postgres too, where the row lock queues the writer and
`batch_size` alone bounds the wait; there the runner does not yield.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest
from django.db import connection
from django.db.models import F

from fieldseal_django.backfill import BackfillError, encrypt, report
from fieldseal_django.backfill.report import start_lines
from tests.models import PacedArgon

from .test_backfill import (
    FakeTime,
    TwoColumn,
    batches_for,
    begin,
    command,
    drive,
    emails,
    in_thread,
    state_tables,  # noqa: F401 - the autouse fixture
)

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]

SQLITE = connection.vendor == "sqlite"

#: Six batches, so a write that waits out the run waits about six holds.
ROWS, BATCH = 60, 10


def _seed_paced(n):
    PacedArgon.objects.bulk_create(
        [PacedArgon(email_legacy=v) for v in emails(n)])
    return list(PacedArgon.objects.order_by("pk").values_list("pk", flat=True))


# -- BF-58: a write waits about one batch ----------------------------------

def test_bf58_an_application_write_waits_about_one_batch():
    pks = _seed_paced(ROWS)
    target = pks[len(pks) // 2]
    p, run = begin(PacedArgon, columns=["email"],
                   sources={"email": "email_legacy"})
    # The rate never binds, as at the defaults over an Argon2id column: the
    # only gap between batches is the one the runner leaves.
    # `batch_seconds` is far above any hold, so the sizing only ramps (1, 2,
    # 4, 8, then the cap): this test is about what a hold costs a writer.
    limits = encrypt.Limits(batch_size=BATCH, rows_per_second=100_000,
                            batch_seconds=1e9)

    holds: list[float] = []
    selected: list[float] = []

    def after_select(rows):
        selected.append(time.perf_counter())

    def before_commit(seq):
        holds.append(time.perf_counter() - selected[-1])

    stop = threading.Event()
    waits: list[float] = []

    def probe():
        # `bench/backfill-rate`'s probe: its own connection, Django's
        # default busy timeout (5 s), a write every 20 ms to a plaintext
        # column of one row in the middle of the table.
        while not stop.is_set():
            t0 = time.perf_counter()
            PacedArgon.objects.filter(pk=target).update(
                touched=F("touched") + 1)
            waits.append(time.perf_counter() - t0)
            stop.wait(0.02)

    thread, box = in_thread(probe)
    try:
        started = time.perf_counter()
        outcome = encrypt.Runner(
            p, run, limits,
            hooks=encrypt.Hooks(after_select=after_select,
                                before_commit=before_commit)).run()
        elapsed = time.perf_counter() - started
    finally:
        stop.set()
        thread.join(60)

    assert "error" not in box, box.get("error")
    assert outcome.run.status == "complete"
    assert outcome.run.values_written == ROWS
    # 1 + 2 + 4 + 8 + 10 * 3 + 5 rows.
    assert len(holds) == batches_for(ROWS, BATCH)
    longest_hold = max(holds)
    # About one batch: the longest hold, plus the busy handler's longest
    # sleep (100 ms) and room for a shared machine. A write that waited
    # out the run would wait about six holds.
    assert max(waits) <= longest_hold + 0.6, (max(waits), holds, elapsed)
    assert max(waits) < elapsed / 2
    # It got in between batches, not only before and after the run.
    during = PacedArgon.objects.get(pk=target).touched
    assert during == len(waits)
    assert len(waits) > ROWS // BATCH


# -- BF-64: a batch is cut off at `batch_seconds` ----------------------------

#: The statements between the cutoff's check of a row and the start of that
#: row's value: the generator resuming the batch's loop and the loop over the
#: row's targets. Microseconds; this is room for a shared machine.
SLACK = 0.05

#: Django's SQLite busy timeout. #370's failure was a batch that held its locks
#: for 6.3 s, past it, so an application write gave up while it waited.
BUSY_TIMEOUT = 5.0


def _spy_batches(monkeypatch):
    """The size each batch asked for, the rows it processed and its hold, and,
    for each value, the index of its row in the batch and how long after the
    batch began the value started, on the runner's own clock."""
    asked: list[int] = []
    sizes: list[int] = []
    holds: list[float] = []
    starts: list[tuple[int, float]] = []
    batch: dict[str, Any] = {}
    real_batch = encrypt.Runner._batch
    real_each = encrypt.Runner._each
    real_encrypt = encrypt.Runner._encrypt

    def spy(self, n):
        done, hold, processed = real_batch(self, n)
        if processed:
            asked.append(n)
            sizes.append(processed)
            holds.append(hold)
        return done, hold, processed

    def each(self, rows, begun):
        batch["begun"] = begun
        for k, row in enumerate(real_each(self, rows, begun)):
            batch["k"] = k
            yield row

    def timed(self, *args):
        starts.append((batch["k"], self._clock() - batch["begun"]))
        return real_encrypt(self, *args)

    monkeypatch.setattr(encrypt.Runner, "_batch", spy)
    monkeypatch.setattr(encrypt.Runner, "_each", each)
    monkeypatch.setattr(encrypt.Runner, "_encrypt", timed)
    return asked, sizes, holds, starts


def _assert_cut_off(target, starts, holds):
    """§5.2 step 6, as this machine ran it: a batch takes its first row
    whenever it began, and every later row only while fewer than
    `batch_seconds` have passed since it began, so no value after a batch's
    first row starts later than that. Time the batch spends outside its values
    (the claim, the select, the legacy read, the record, the commit) is not the
    cutoff's to bound, and a shared machine can stall there for most of a
    second (#440), so the hold itself is bounded only by #370's failure: no
    batch holds its locks as long as the busy timeout. The fake-clock tests in
    `test_backfill_sizing.py` pin the cutoff exactly; this checks it on a real
    clock, with real Argon2id costs."""
    late = [(k, since) for k, since in starts if k > 0 and since >= target + SLACK]
    assert late == [], (late, target)
    assert max(holds) < BUSY_TIMEOUT, holds


def test_bf64_a_batch_holds_its_locks_about_batch_seconds(monkeypatch):
    """#370 item 3: at the defaults a 200-row batch over an Argon2id column
    held its locks for 6.3 s, past Django's 5 s busy timeout. A batch now
    stops once `batch_seconds` have passed, so no value after its first starts
    later than that, and the next batch is sized from the cost per row this
    one processed."""
    rows = 80
    _seed_paced(rows)
    p, run = begin(PacedArgon, columns=["email"],
                   sources={"email": "email_legacy"})
    target = 0.2
    # The default `batch_size` (200), and a smaller `batch_seconds` to keep
    # the run short; the rate never binds.
    limits = encrypt.Limits(rows_per_second=100_000, batch_seconds=target)
    assert limits.batch_size == 200
    asked, sizes, holds, starts = _spy_batches(monkeypatch)

    outcome = encrypt.Runner(p, run, limits).run()

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == rows
    assert outcome.run.values_failed == 0
    assert outcome.run.rows_scanned == rows
    assert sum(sizes) == rows
    assert asked[0] == 1
    assert all(b <= 2 * a for a, b in zip(asked, asked[1:], strict=False))
    assert len(starts) == rows
    _assert_cut_off(target, starts, holds)
    # The sizing left one row, and the cap was never the bound.
    assert max(sizes) > 1
    assert max(sizes) < limits.batch_size
    # The final report says so, in rows processed.
    doc = report.final(outcome)["process"]
    assert doc["batch_rows_min"] == min(sizes)
    assert doc["batch_rows_max"] == max(sizes)
    assert doc["max_batch_seconds"] == pytest.approx(max(holds), abs=1e-3)


def test_bf64_most_rows_already_encrypted_the_batches_grow(monkeypatch):
    """Most rows hold no pending value (NULL, or already written through the
    adapter), a few do. A batch's size comes from its cost per row, so it
    grows past a handful of rows instead of following the dear rows. Then a
    stretch of pending rows: the batch grown large over the cheap rows reaches
    it, and the cutoff ends that batch, leaving the rest to the next (BF-64's
    stretch, #440)."""
    # Twenty rows written through the adapter, a hundred and sixty NULL ones,
    # and every fortieth row left as legacy plaintext, still pending; then a
    # stretch of thirty pending rows.
    pending = list(range(40, 200, 40))
    stretch = list(range(200, 230))
    objs = []
    for i in range(230):
        if i in pending or i in stretch:
            objs.append(PacedArgon(email_legacy=f"row-{i:03d}@backfill.example"))
        elif i < 20:
            objs.append(PacedArgon(email=f"done-{i:03d}@backfill.example"))
        else:
            objs.append(PacedArgon())
    PacedArgon.objects.bulk_create(objs)
    p, run = begin(PacedArgon, columns=["email"],
                   sources={"email": "email_legacy"})
    target = 0.2
    limits = encrypt.Limits(rows_per_second=100_000, batch_seconds=target)
    asked, sizes, holds, starts = _spy_batches(monkeypatch)

    outcome = encrypt.Runner(p, run, limits).run()

    assert outcome.run.status == "complete"
    assert outcome.run.values_written == len(pending) + len(stretch)
    assert outcome.run.values_failed == 0
    assert outcome.run.values_current == 20
    assert outcome.run.rows_scanned == 230
    assert sum(sizes) == 230
    assert asked[0] == 1
    assert all(b <= 2 * a for a, b in zip(asked, asked[1:], strict=False))
    assert max(sizes) > 8
    assert len(starts) == len(pending) + len(stretch)
    # The stretch did not go in the batch that reached it: a batch ended with
    # fewer rows than it selected before the run ran dry.
    cut = [size < n for n, size in zip(asked[:-1], sizes[:-1], strict=True)]
    assert any(cut), (asked, sizes)
    _assert_cut_off(target, starts, holds)


# -- the yield itself ------------------------------------------------------

def test_the_runner_yields_between_batches_on_sqlite_only():
    TwoColumn().seed(emails(25))
    p, run = begin(TwoColumn())
    t = FakeTime()

    outcome = drive(p, run, limits=encrypt.Limits(
        batch_size=10, rows_per_second=100_000, sqlite_yield=0.4), clock=t)

    assert outcome.run.status == "complete"
    # Batches of 1, 2, 4, 8 and 10 rows, then an empty one: a yield after
    # each but the last, which ended the run.
    assert t.sleeps.count(0.4) == (batches_for(25) - 1 if SQLITE else 0)


def test_the_rate_limit_and_the_yield_overlap():
    TwoColumn().seed(emails(30))
    p, run = begin(TwoColumn())
    t = FakeTime()

    drive(p, run, limits=encrypt.Limits(
        batch_size=10, rows_per_second=10, sqlite_yield=0.25), clock=t)

    # Batches of 1, 2, 4, 8, 10 and 10 rows take 35 tokens from a bucket that
    # starts with 10 and refills 10 a second: 2.5 s of waiting, which is the
    # whole of it without a yield. On SQLite the bucket refills during each
    # yield, so a yield costs only what it adds beyond the wait it overlaps
    # (0.2 s, where five yields in series would add 1.25 s).
    assert sum(t.sleeps) == pytest.approx(2.7 if SQLITE else 2.5)


def test_the_yield_has_a_floor():
    for bad in (0, 0.05, -1, float("nan"), float("inf")):
        with pytest.raises(BackfillError):
            encrypt.Limits(sqlite_yield=bad)
    assert encrypt.Limits(sqlite_yield=encrypt.MIN_SQLITE_YIELD)
    assert encrypt.Limits().sqlite_yield == 0.25


def test_the_start_lines_name_the_yield_on_sqlite_only():
    TwoColumn().seed(emails(3))
    p, run = begin(TwoColumn())
    limits = encrypt.Limits(sqlite_yield=0.5)
    on = start_lines(run, False, limits, sqlite=True)
    assert any("sqlite_yield=0.5" in line for line in on)
    off = start_lines(run, False, limits)
    assert not any("sqlite_yield" in line for line in off)
    # The runner says which applies.
    runner = encrypt.Runner(p, run, limits)
    assert runner.sqlite_yield == (0.5 if SQLITE else 0.0)


def test_the_command_takes_and_checks_the_yield():
    TwoColumn().seed(emails(3))
    args = ["encrypt", "tests.LegacyTwoColumn", "--columns", "email",
            "--source=email=email_legacy", "--rows-per-second", "100000",
            "--acknowledge-preexisting-backups"]

    _, _, error = command(*args, "--sqlite-yield", "0.01")
    assert error is not None and "--sqlite-yield" in str(error)

    out, _, error = command(*args, "--sqlite-yield", "0.3")
    assert error is None
    assert ("sqlite_yield=0.3" in out) == SQLITE
