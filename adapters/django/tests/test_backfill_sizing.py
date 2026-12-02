"""PROCEDURE §5.3: a batch is sized to hold its locks about `batch_seconds`.

The unit tests drive the runner on a fake clock, which a hook advances by
`COST` for each row the batch selected that holds a pending value: a batch's
hold is then exactly what the rule divides. The first batch has one row, no
batch grows by more than 2x, and with an estimate `c` the size settles at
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
    """A run on a fake clock whose batches cost `cost` a pending row."""

    def __init__(self, cost: float) -> None:
        self.t = FakeTime()
        self.cost = cost
        self.sizes: list[int] = []

    def hooks(self, then=None) -> encrypt.Hooks:
        def after_select(rows):
            self.sizes.append(len(rows))
            pending = sum(1 for r in rows if not r.source_null[0])
            self.t.now += self.cost * pending
            if then is not None:
                then(rows)
        return encrypt.Hooks(after_select=after_select)

    def drive(self, p, run, limits, **kwargs):
        return encrypt.Runner(
            p, run, limits, clock=self.t.clock, sleep=self.t.sleep,
            hooks=kwargs.pop("hooks", None) or self.hooks(), **kwargs).run()


def limits(**kwargs) -> encrypt.Limits:
    return encrypt.Limits(rows_per_second=1_000_000, **kwargs)


def seed(n_pending, n_null=0):
    TwoColumn().seed(emails(n_pending) + [None] * n_null)
    return begin(TwoColumn())


def test_the_first_batch_has_one_row_and_a_batch_grows_by_at_most_double():
    # Each row costs 0.001 s, so `floor(1 / c)` is 1000 and the cap binds.
    sized = Sized(0.001)
    p, run = seed(100)

    outcome = sized.drive(p, run, limits(batch_size=50))

    assert sized.sizes[0] == 1
    assert sized.sizes[:6] == [1, 2, 4, 8, 16, 32]
    assert all(b <= 2 * a for a, b in zip(sized.sizes, sized.sizes[1:], strict=False))
    assert outcome.run.values_written == 100


def test_the_size_converges_to_batch_seconds_over_the_cost_of_a_pending_row():
    sized = Sized(0.1)
    p, run = seed(100)

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    # 1 s / 0.1 s = 10 rows, reached by doubling: 1, 2, 4, 8, then 10.
    assert sized.sizes[:8] == [1, 2, 4, 8, 10, 10, 10, 10]
    assert set(sized.sizes[4:-1]) == {10}
    assert outcome.run.values_written == 100


def test_a_slow_row_shrinks_the_batch_below_the_last_one():
    sized = Sized(0.1)
    p, run = seed(60)

    def slow_down(rows):
        # From the fifth batch on, a row costs four times as much.
        if len(sized.sizes) == 5:
            sized.cost = 0.4

    sized.drive(p, run, limits(batch_size=200),
                hooks=sized.hooks(slow_down))

    # The fifth batch (10 rows) took 4 s: c = 0.4, so the next holds 2 rows.
    assert sized.sizes[:7] == [1, 2, 4, 8, 10, 10, 2]


def test_the_size_is_capped_by_batch_size():
    sized = Sized(0.01)
    p, run = seed(40)

    sized.drive(p, run, limits(batch_size=6, batch_seconds=1.0))

    assert sized.sizes[:5] == [1, 2, 4, 6, 6]
    assert max(sized.sizes) == 6


def test_a_batch_that_cost_less_than_a_unit_of_time_is_not_a_division_by_zero():
    # Nothing advances the clock: a hold of zero, an estimate of zero.
    sized = Sized(0.0)
    p, run = seed(30)

    outcome = sized.drive(p, run, limits(batch_size=10))

    assert sized.sizes[:5] == [1, 2, 4, 8, 10]
    assert outcome.run.values_written == 30


def test_without_an_estimate_the_size_doubles():
    # No row holds a pending value, so there is never an estimate.
    sized = Sized(5.0)
    p, run = seed(0, n_null=70)

    outcome = sized.drive(p, run, limits(batch_size=20, batch_seconds=0.001))

    assert sized.sizes[:6] == [1, 2, 4, 8, 16, 20]
    assert outcome.run.values_null == 70


def test_a_batch_with_no_pending_row_keeps_the_earlier_estimate():
    # Seven pending rows, then rows that are already NULL. c = 0.25 s, so
    # the size settles at floor(1 / 0.25) = 4; the NULL rows say nothing
    # about cost, so it stays 4 and does not jump to the cap.
    sized = Sized(0.25)
    p, run = seed(7, n_null=20)

    outcome = sized.drive(p, run, limits(batch_size=100, batch_seconds=1.0))

    assert sized.sizes[:3] == [1, 2, 4]
    assert sized.sizes[3:-1] == [4] * (len(sized.sizes) - 4)
    assert outcome.run.values_written == 7
    assert outcome.run.values_null == 20


def test_a_batch_rolled_back_on_a_database_error_is_retried_with_the_same_size(
        monkeypatch):
    t = FakeTime()
    p, run = seed(40)
    real = cursor.select_batch
    asked: list[int] = []

    def flaky(*args, **kwargs):
        asked.append(kwargs["limit"])
        rows = real(*args, **kwargs)
        # Each pending row costs 0.1 s.
        t.now += 0.1 * len(rows)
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
    # 1, 2, then the 4-row batch fails and is asked for again as 4 rows; the
    # 100 s it took was not used (it would have made c = 25 and every later
    # batch one row).
    assert asked[:5] == [1, 2, 4, 4, 8]
    assert min(asked[3:-1]) >= 4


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


def test_a_resumed_run_starts_again_at_one_row():
    TwoColumn().seed(emails(60))
    p, run = begin(TwoColumn())
    first = Sized(0.1)
    with pytest.raises(Kill):
        first.drive(p, run, limits(batch_size=200),
                    hooks=encrypt.Hooks(
                        after_select=first.hooks().after_select,
                        between_batches=kill_after_batch(5).between_batches))
    assert first.sizes == [1, 2, 4, 8, 10]

    second = Sized(0.1)
    stored = state.load_run(connection, run.run_id)
    p = encrypt.plan_for(stored, list(django_apps.get_models()))
    outcome = second.drive(p, stored, limits(batch_size=200), resumed=True)

    assert second.sizes[:5] == [1, 2, 4, 8, 10]
    assert outcome.resumed and outcome.run.status == "complete"


def test_the_final_report_names_the_sizes_and_the_longest_hold():
    sized = Sized(0.1)
    p, run = seed(30)

    outcome = sized.drive(p, run, limits(batch_size=200, batch_seconds=1.0))

    assert outcome.batch_rows_min == 1 and outcome.batch_rows_max == 10
    assert outcome.max_batch_seconds == pytest.approx(1.0)
    doc = report.final(outcome)
    assert doc["process"]["batch_rows_min"] == 1
    assert doc["process"]["batch_rows_max"] == 10
    assert doc["process"]["max_batch_seconds"] == pytest.approx(1.0)
    lines = report.final_lines(outcome)
    assert json.loads(lines[-1])["process"]["batch_rows_max"] == 10
    assert any("1 to 10 rows" in line and "longest hold 1.0 s" in line
               for line in lines)


def test_the_start_lines_name_batch_seconds_with_the_other_limits():
    TwoColumn().seed(emails(3))
    p, run = begin(TwoColumn())
    lines = report.start_lines(run, False, encrypt.Limits(batch_seconds=0.75))
    assert any("batch_size=200" in line and "batch_seconds=0.75" in line
               for line in lines)
