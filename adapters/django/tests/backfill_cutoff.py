"""A backfill run on a fake clock, shared by the cutoff tests of every job.

PROCEDURE §5.2 step 6 stops a batch once `batch_seconds` have passed since it
began, with selected rows remaining; step 7 records the last row processed as
the cursor and counts processed rows only. `Cutoff` advances a fake clock as
the batch takes each row, so a batch's hold is exactly what the rule divides.
The cost of a row is `cost_of(row)`, `cost` unless a subclass prices rows
otherwise. The jobs all take their rows through `Runner._each`, so the harness
is job-agnostic; `drive_cut_off` is the cutoff scenario every job's test runs.
"""

from __future__ import annotations

from typing import Any

from django.db import connection

from fieldseal_django.backfill import cursor, encrypt, state

from .test_backfill import FakeTime


def limits(**kwargs: Any) -> encrypt.Limits:
    return encrypt.Limits(rows_per_second=1_000_000, **kwargs)


class Cutoff:
    """A run on a fake clock. Each row the batch takes costs `cost_of(row)`;
    `selected` is the rows each batch's select returned and `sizes` the rows
    it processed."""

    def __init__(self, monkeypatch, cost: float = 0.0):
        self.t = FakeTime()
        self.cost = cost
        self.sizes: list[int] = []
        self.selected: list[list] = []
        real = encrypt.Runner._each
        sized = self

        def each(runner, rows, begun):
            for row in real(runner, rows, begun):
                yield row
                sized.t.now += sized.cost_of(row)
            if runner._processed:
                sized.sizes.append(runner._processed)

        monkeypatch.setattr(encrypt.Runner, "_each", each)

    def cost_of(self, row: cursor.Row) -> float:
        return self.cost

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


def drive_cut_off(monkeypatch, p, run):
    """Run `p` to the end on a clock where rows cost 1/64 s, so the batches
    grow 1, 2, 4, 8 and 16 rows; then each row costs 0.5 s from the sixth
    select, which asks for 32, and `batch_seconds` of 1.0 cuts that batch off
    after two rows. Asserts what §5.2 steps 6 and 7 say of that batch and
    returns `(outcome, cut_off)`, `cut_off` being the batch's index.

    The table must hold 31 rows of work and more than 33 in all: the sixth
    select then returns rows that the batch does not reach."""
    cut = Cutoff(monkeypatch, 0.015625)
    cut_off = 5
    seen: list[tuple[int, str | None, str, int]] = []

    def slow_down(rows):
        if len(cut.selected) == cut_off + 1:
            cut.cost = 0.5

    def between(seq):
        r = state.load_run(connection, run.run_id)
        seen.append((seq, r.cursor_value, r.status, r.rows_scanned))

    outcome = cut.drive(p, run, limits(batch_size=200, batch_seconds=1.0),
                        hooks=cut.hooks(slow_down, between))

    assert cut.sizes[:cut_off + 1] == [1, 2, 4, 8, 16, 2]
    # Rows were selected and not processed.
    selected = cut.selected[cut_off]
    assert len(selected) > cut.sizes[cut_off]
    # The cursor is the last row processed, and the count only those rows.
    _, cursor_value, status, scanned = seen[cut_off]
    assert cursor_value == cursor.encode_key(
        p.key_type, selected[cut.sizes[cut_off] - 1].key)
    assert scanned == sum(cut.sizes[:cut_off + 1])
    assert status == "running"
    assert all(s == "running" for _, _, s, _ in seen[:cut_off + 1])
    # The rows it did not reach were selected again by the next batch.
    assert cut.selected[cut_off + 1][0].key == selected[cut.sizes[cut_off]].key
    assert outcome.run.status == "complete"
    assert outcome.run.rows_scanned == sum(cut.sizes)
    return outcome, cut_off
