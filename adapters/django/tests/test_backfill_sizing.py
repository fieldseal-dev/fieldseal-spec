"""PROCEDURE §5.2 steps 5 to 7 and §5.3: a batch is cut off at `batch_seconds`
and sized from the cost per row it processed.

The unit tests drive the runner on a fake clock, which advances as the batch
takes each row: `cost` for a row holding a pending value, `cost_other` for any
other. A batch's hold is then exactly what the rule divides. The first batch
has one row, no batch grows by more than 2x, a retry halves the size, and
with a cost `c` per processed row the size settles at
`floor(batch_seconds / c)`, capped at `batch_size`.
"""

from __future__ import annotations

import json
import math

import pytest
from django.apps import apps as django_apps
from django.db import connection
from django.db.utils import OperationalError

from fieldseal_django.backfill import BackfillError, cursor, encrypt, report, state

from .test_backfill import (
    FakeTime,
    Kill,
    TwoColumn,
    begin,
    command,
    emails,
    kill_after_batch,
    state_tables,  # noqa: F401 - the autouse fixture
)

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings(
        "ignore::fieldseal.errors.FieldsealWarning"),
]


class Sized:
    """A run on a fake clock. Each row the batch takes costs `cost` if it
    holds a pending value and `cost_other` if not; `selected` is the rows each
    batch's select returned and `sizes` the rows it processed."""

    def __init__(self, monkeypatch, cost: float, cost_other: float = 0.0):
        self.t = FakeTime()
        self.cost = cost
        self.cost_other = cost_other
        self.sizes: list[int] = []
        self.selected: list[list] = []
        real = encrypt.Runner._each
        sized = self

        def each(runner, rows, begun):
            for row in real(runner, rows, begun):
                yield row
                sized.t.now += (sized.cost_other if row.source_null[0]
                                else sized.cost)
            if runner._processed:
                sized.sizes.append(runner._processed)

        monkeypatch.setattr(encrypt.Runner, "_each", each)

    def hooks(self, then=None, between=None) -> encrypt.Hooks:
        def after_select(rows):
            self.selected.append(list(rows))
            if then is not None:
                then(rows)
        return encrypt.Hooks(after_select=after_select,
                             between_batches=between)

    def drive(self, p, run, limits, **kwargs):
        return encrypt.Runner(
            p, run, limits, clock=self.t.clock, sleep=self.t.sleep,
            hooks=kwargs.pop("hooks", None) or self.hooks(), **kwargs).run()


def limits(**kwargs) -> encrypt.Limits:
    return encrypt.Limits(rows_per_second=1_000_000, **kwargs)


def seed(n_pending, n_null=0):
    TwoColumn().seed(emails(n_pending) + [None] * n_null)
    return begin(TwoColumn())


def test_the_first_batch_has_one_row_and_a_batch_grows_by_at_most_double(
        monkeypatch):
    # Each row costs 1/1024 s, so `floor(1 / c)` is 1024 and the cap binds.
    sized = Sized(monkeypatch, 2.0 ** -10)
    p, run = seed(100)

    outcome = sized.drive(p, run, limits(batch_size=50))

    assert sized.sizes[0] == 1
    assert sized.sizes[:6] == [1, 2, 4, 8, 16, 32]
    assert all(b <= 2 * a for a, b in zip(sized.sizes, sized.sizes[1:], strict=False))
    assert outcome.run.values_written == 100


def test_the_size_converges_to_batch_seconds_over_the_cost_of_a_processed_row(
        monkeypatch):
    sized = Sized(monkeypatch, 0.0625)
    p, run = seed(100)

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    # 1 s / 0.0625 s = 16 rows, reached by doubling: 1, 2, 4, 8, 16.
    assert sized.sizes[:7] == [1, 2, 4, 8, 16, 16, 16]
    assert set(sized.sizes[4:-1]) == {16}
    assert outcome.run.values_written == 100


def test_the_cost_is_per_processed_row_pending_or_not(monkeypatch):
    # A pending row costs 0.25 s and a NULL one 0.0625 s; they alternate, so
    # a row costs 0.15625 s on average and the size settles at 6 or 7.
    sized = Sized(monkeypatch, 0.25, 0.0625)
    TwoColumn().seed([v for e in emails(60) for v in (e, None)])
    p, run = begin(TwoColumn())

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    assert sized.sizes[:3] == [1, 2, 4]
    assert set(sized.sizes[3:-1]) <= {5, 6, 7}
    assert outcome.run.values_written == 60
    assert outcome.run.values_null == 60


def test_a_slow_row_shrinks_the_batch_below_the_last_one(monkeypatch):
    sized = Sized(monkeypatch, 0.125)
    p, run = seed(60)

    def slow_down(rows):
        # From the fifth batch on, a row costs four times as much.
        if len(sized.selected) == 5:
            sized.cost = 0.5

    sized.drive(p, run, limits(batch_size=200),
                hooks=sized.hooks(slow_down))

    # The fifth batch (16 rows) is cut off after 2 rows, which took 1 s:
    # c = 0.5, so the next holds 2 rows.
    assert sized.sizes[:7] == [1, 2, 4, 8, 2, 2, 2]


def test_the_size_is_capped_by_batch_size(monkeypatch):
    sized = Sized(monkeypatch, 0.0078125)
    p, run = seed(40)

    sized.drive(p, run, limits(batch_size=6, batch_seconds=1.0))

    assert sized.sizes[:5] == [1, 2, 4, 6, 6]
    assert max(sized.sizes) == 6


def test_a_batch_that_cost_nothing_is_not_a_division_by_zero(monkeypatch):
    # Nothing advances the clock: a hold of zero, so no cutoff and no cost.
    sized = Sized(monkeypatch, 0.0)
    p, run = seed(30)

    outcome = sized.drive(p, run, limits(batch_size=10))

    assert sized.sizes[:5] == [1, 2, 4, 8, 10]
    assert outcome.run.values_written == 30


def test_a_batch_stops_once_batch_seconds_have_passed(monkeypatch):
    # Rows cost 1/64 s, so the size grows to 64; then each costs 0.5 s and
    # the 64-row batch is cut off after two rows, at 1 s.
    sized = Sized(monkeypatch, 0.015625)
    p, run = seed(200)
    seen: list[tuple[int, str | None, str, int]] = []

    def slow_down(rows):
        if len(sized.selected) == 7:
            sized.cost = 0.5

    def between(seq):
        r = state.load_run(connection, run.run_id)
        seen.append((seq, r.cursor_value, r.status, r.rows_scanned))

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0),
                          hooks=sized.hooks(slow_down, between))

    # 1, 2, 4, 8, 16 and 32 rows at 1/64 s, the next asks for 64 and stops after 2.
    assert sized.sizes[:7] == [1, 2, 4, 8, 16, 32, 2]
    assert len(sized.selected[6]) == 64
    # The cursor is the last row processed, and the count only those rows.
    _, cursor_value, _, scanned = seen[6]
    assert cursor_value == cursor.encode_key(
        p.key_type, sized.selected[6][1].key)
    assert scanned == sum(sized.sizes[:7])
    # The rest were left for the next batch, which selected them again.
    assert sized.selected[7][0].key == sized.selected[6][2].key
    assert all(s == "running" for _, _, s, _ in seen)
    # Every row was converted exactly once.
    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 200
    assert outcome.run.rows_scanned == 200
    assert sum(sized.sizes) == 200
    assert outcome.max_batch_seconds <= 1.0 + 0.5


def test_a_sparse_table_does_not_collapse_the_size(monkeypatch):
    """The review's case: most rows are already converted (cheap) and a few
    are pending (dear). An estimate from the pending rows fell to one row
    after the first pending batch; a cost per processed row does not."""
    sized = Sized(monkeypatch, 0.25, 0.0009765625)
    TwoColumn().seed([e if i % 100 == 0 else None
                      for i, e in enumerate(emails(1000))])
    p, run = begin(TwoColumn())

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    asked = [len(rows) for rows in sized.selected]
    assert asked[:3] == [1, 2, 4]
    assert max(asked) == 200
    # Never collapsing once the size is up.
    assert min(asked[8:-1]) >= 20
    # No batch's hold is more than batch_seconds plus one row's cost.
    assert outcome.max_batch_seconds <= 1.0 + 0.25
    assert outcome.run.values_written == 10
    assert outcome.run.values_null == 990


def test_a_dense_stretch_after_a_sparse_one_is_cut_off(monkeypatch):
    """PROCEDURE used to flag this as an overshoot: a batch sized on a cheap
    stretch meets rows that cost a lot."""
    sized = Sized(monkeypatch, 0.125, 0.001953125)
    TwoColumn().seed([None] * 655 + emails(300))
    p, run = begin(TwoColumn())

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    asked = [len(rows) for rows in sized.selected]
    # 1, 2, ..., 128 (255 rows), then 200 and 200 (655): the next batch asks
    # for 200 dense rows and stops after 8 (1 s).
    assert asked[:11] == [1, 2, 4, 8, 16, 32, 64, 128, 200, 200, 200]
    assert sized.sizes[10] == 8
    assert outcome.max_batch_seconds <= 1.0 + 0.125
    assert outcome.run.values_written == 300
    assert outcome.run.values_null == 655


def test_a_batch_cut_off_is_not_complete_though_the_select_ran_short(
        monkeypatch):
    sized = Sized(monkeypatch, 0.001)
    p, run = seed(5)
    seen: list[str] = []

    def slow_down(rows):
        # Batches of 1 and 2 rows, then a select of the last 2 rows asked as
        # 4: each row now takes 1.5 s, so the batch stops after one.
        if len(sized.selected) == 3:
            sized.cost = 1.5

    def between(seq):
        seen.append(state.load_run(connection, run.run_id).status)

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0),
                          hooks=sized.hooks(slow_down, between))

    assert [len(r) for r in sized.selected] == [1, 2, 2, 1, 0]
    assert sized.sizes == [1, 2, 1, 1]
    # After the third batch, whose select ran short but was cut off, 4 of 5
    # rows are done and the run is still `running`; so it is after the next.
    assert seen == ["running"] * 4
    assert outcome.run.status == "complete"
    assert outcome.run.values_written == 5


def test_a_batch_rolled_back_on_a_database_error_is_retried_at_half_the_size(
        monkeypatch):
    t = FakeTime()
    p, run = seed(40)
    real = cursor.select_batch
    asked: list[int] = []

    def flaky(*args, **kwargs):
        asked.append(kwargs["limit"])
        rows = real(*args, **kwargs)
        # Each row costs 0.01 s.
        t.now += 0.01 * len(rows)
        if len(asked) == 3:
            # The third select is the 4-row batch's first try: it fails
            # after a long time, which no later size may be computed from.
            t.now += 100.0
            raise OperationalError("connection reset")
        return rows

    monkeypatch.setattr(cursor, "select_batch", flaky)

    outcome = encrypt.Runner(
        p, run, limits(batch_size=200, batch_seconds=1.0),
        clock=t.clock, sleep=t.sleep).run()

    assert outcome.run.values_written == 40
    # 1, 2, then the 4-row batch fails and is asked for again as 2 rows; the
    # 100 s it took was not used (it would have made c = 25 and every later
    # batch one row). The retry's own hold then allows 4 again.
    assert asked[:6] == [1, 2, 4, 2, 4, 8]
    assert min(asked[4:-1]) >= 4


def test_a_one_row_batch_that_fails_is_retried_as_one_row(monkeypatch):
    t = FakeTime()
    p, run = seed(10)
    real = cursor.select_batch
    asked: list[int] = []

    def flaky(*args, **kwargs):
        asked.append(kwargs["limit"])
        if len(asked) == 1:
            raise OperationalError("connection reset")
        return real(*args, **kwargs)

    monkeypatch.setattr(cursor, "select_batch", flaky)

    outcome = encrypt.Runner(p, run, limits(), clock=t.clock,
                             sleep=t.sleep).run()

    assert asked[:3] == [1, 1, 2]
    assert outcome.run.values_written == 10


@pytest.mark.parametrize("bad", [0, 0.0, -1.0, math.nan, math.inf, -math.inf])
def test_batch_seconds_must_be_finite_and_above_zero(bad):
    with pytest.raises(BackfillError, match="--batch-seconds"):
        encrypt.Limits(batch_seconds=bad)
    assert encrypt.Limits().batch_seconds == 1.0
    assert encrypt.Limits(batch_seconds=1e-9).batch_seconds == 1e-9


def test_the_command_refuses_a_bad_batch_seconds_and_names_the_setting():
    TwoColumn().seed(emails(3))
    args = ["encrypt", "tests.LegacyTwoColumn", "--columns", "email",
            "--source=email=email_legacy", "--rows-per-second", "100000",
            "--acknowledge-preexisting-backups"]

    for bad in ("0", "-1", "nan", "inf"):
        _, _, error = command(*args, "--batch-seconds", bad)
        assert error is not None and "--batch-seconds" in str(error)

    out, _, error = command(*args, "--batch-seconds", "0.5")
    assert error is None
    assert "batch_seconds=0.5" in out
    assert "batch_size=200" in out


def test_a_resumed_run_starts_again_at_one_row(monkeypatch):
    TwoColumn().seed(emails(100))
    p, run = begin(TwoColumn())
    first = Sized(monkeypatch, 0.0625)
    with pytest.raises(Kill):
        first.drive(p, run, limits(batch_size=200),
                    hooks=first.hooks(
                        between=kill_after_batch(5).between_batches))
    assert first.sizes == [1, 2, 4, 8, 16]

    second = Sized(monkeypatch, 0.0625)
    stored = state.load_run(connection, run.run_id)
    p = encrypt.plan_for(stored, list(django_apps.get_models()))
    outcome = second.drive(p, stored, limits(batch_size=200), resumed=True)

    assert second.sizes[:5] == [1, 2, 4, 8, 16]
    assert outcome.resumed and outcome.run.status == "complete"


def test_the_final_report_names_the_rows_processed_and_the_longest_hold(
        monkeypatch):
    sized = Sized(monkeypatch, 0.125)
    p, run = seed(30)

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    # 1, 2, 4, 8 and 8 rows to a batch, then 7.
    assert sized.sizes == [1, 2, 4, 8, 8, 7]
    assert outcome.batch_rows_min == 1 and outcome.batch_rows_max == 8
    assert outcome.max_batch_seconds == pytest.approx(1.0)
    doc = report.final(outcome)
    assert doc["process"]["batch_rows_min"] == 1
    assert doc["process"]["batch_rows_max"] == 8
    assert doc["process"]["max_batch_seconds"] == pytest.approx(1.0)
    lines = report.final_lines(outcome)
    assert json.loads(lines[-1])["process"]["batch_rows_max"] == 8
    assert any("1 to 8 rows" in line and "longest hold 1.0 s" in line
               for line in lines)


def test_the_start_lines_name_batch_seconds_with_the_other_limits():
    TwoColumn().seed(emails(3))
    p, run = begin(TwoColumn())
    lines = report.start_lines(run, False, encrypt.Limits(batch_seconds=0.75))
    assert any("batch_size=200" in line and "batch_seconds=0.75" in line
               for line in lines)
