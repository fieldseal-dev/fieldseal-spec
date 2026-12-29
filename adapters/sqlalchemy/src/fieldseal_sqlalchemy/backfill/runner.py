"""One process's work on one run (PROCEDURE §5, §6; `docs/31` §12.4, §12.7).

One batch is one transaction: claim the run, select and lock the rows,
classify each value from its stored bytes, seal and write the pending ones,
and record the counts and the cursor. A process killed at any point leaves the
whole batch or none of it.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

import sqlalchemy as sa
from fieldseal import HeaderFields, read_header
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, StatementError

from ..binding import ColumnBinding
from ..types import IndexValue, Sealed
from . import state
from .base import BackfillError
from .catalog import decode_key, tenant_bytes
from .plan import Limits, Plan, Target
from .ratelimit import TokenBucket
from .rows import Reader, Row, Unreadable
from .values import Refused, derive, work_on
from .write import ColumnWrite

#: PROCEDURE §5.4: consecutive database errors before the process exits.
_MAX_DB_ERRORS = 8


@dataclass
class Hooks:
    """Points a test stops or interleaves a run at. Unused in production."""

    after_select: Callable[[list[Row]], None] | None = None
    before_commit: Callable[[Connection, int], None] | None = None
    between_batches: Callable[[int], None] | None = None


@dataclass
class Outcome:
    """What one process did, for the final report (PROCEDURE §9 item 4)."""

    run: state.Run
    resumed: bool
    stopped_by_max_failures: bool
    process_rows: int
    process_seconds: float
    #: This process's smallest and largest batch (rows processed) and its
    #: longest hold in seconds (PROCEDURE §5.3). None: no batch committed.
    batch_rows_min: int | None = None
    batch_rows_max: int | None = None
    max_batch_seconds: float | None = None
    failures_by_code: dict[str, int] = field(default_factory=dict)
    #: The run's per-column counts (§3), by `column_uuid`.
    column_counts: dict[str, dict[str, int]] = field(default_factory=dict)


class LostRun(BackfillError):
    """§5.2 step 3 changed no row."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"run {run_id} is owned by another process, or has ended "
            "(PROCEDURE §5.2 step 3). Nothing was written by this batch.")


@dataclass
class _Tally:
    """A batch's counts, the run's and each column's, and its failures."""

    counts: dict[str, int]
    by_column: dict[str, dict[str, int]]
    failures: list[tuple[str, str, str]] = field(default_factory=list)

    @classmethod
    def of(cls, targets: Sequence[Target]) -> _Tally:
        return cls(dict.fromkeys(state.COUNTS, 0),
                   {t.uuid: dict.fromkeys(state.VALUE_COUNTS, 0)
                    for t in targets})

    def add(self, target: Target, kind: str) -> None:
        self.counts[f"values_{kind}"] += 1
        self.by_column[target.uuid][f"values_{kind}"] += 1

    def fail(self, target: Target, row: Row, code: str) -> None:
        self.add(target, "failed")
        self.failures.append((row.row_key, target.uuid, code))


class Runner:
    """One process's work on one run."""

    def __init__(
        self,
        p: Plan,
        run: state.Run,
        limits: Limits,
        *,
        resumed: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        hooks: Hooks | None = None,
    ) -> None:
        self.plan = p
        self.limits = limits
        self.resumed = resumed
        self.hooks = hooks or Hooks()
        self._db = p.site.db
        self._client = p.site.client
        self._clock = clock
        self._sleep = sleep
        self._run_id = run.run_id
        # The `batch_seq` this process last read or wrote (§5.2 step 3).
        self._batch_seq = run.batch_seq
        self._after = (None if run.cursor_value is None
                       else decode_key(p.key, run.cursor_value))
        self._reader = Reader(
            p.table, p.key, [(t.column, t.source) for t in p.targets],
            tenant=p.tenant, versions=[v.column for v in p.versions],
            indexes=p.index_columns, only=p.scope_value, sqlite=self._db.sqlite)
        self._job = {"encrypt": self._encrypt, "rotate": self._rotate,
                     "reindex": self._reindex, "clear": self._clear}[p.job]
        #: `rotate`'s write key ids, of the batch in progress
        self._probes: dict[tuple[str, bytes | None], bytes | Refused] = {}
        self._failures = 0
        self._rows = 0
        # §5.3: the rows each committed batch processed, which a resume
        # starts over, and the count the batch in progress has reached.
        self._processed = 0
        self._sizes: list[int] = []
        self._max_hold = 0.0

    @property
    def sqlite_yield(self) -> float:
        """The pause this run takes between batches (§5.2 step 9). On SQLite
        the batch's lock is the whole database, and a writer waiting in its
        busy handler gets it only in a gap. Postgres queues its waiters."""
        return self.limits.sqlite_yield if self._db.sqlite else 0.0

    def run(self) -> Outcome:
        bucket = TokenBucket(self.limits.rows_per_second,
                             self.limits.batch_size, self._clock, self._sleep)
        started = self._clock()
        errors = 0
        stopped = False
        n = 1
        while True:
            bucket.take(n)
            try:
                done, hold, processed = self._batch(n)
            except DBAPIError as e:
                # §5.4. The rolled-back batch changed nothing, so the retry
                # starts from the same cursor with the same `batch_seq`, at
                # half the size, and the failed batch's time is not used.
                errors += 1
                if errors >= _MAX_DB_ERRORS:
                    raise BackfillError(
                        f"{errors} consecutive database errors, the last a "
                        f"{error_name(e)}. The run is still `running`; resume "
                        "it when the database is healthy.") from None
                self._sleep(min(60.0, 2.0 ** (errors - 1)))
                n = max(1, n // 2)
                continue
            errors = 0
            if processed:
                # An empty select (the end of the table) sizes nothing.
                self._sizes.append(processed)
                self._max_hold = max(self._max_hold, hold)
                n = self._next_size(n, hold, processed)
            if done:
                break
            # §7.4: tested once per batch, and the batch that reached it is
            # committed, so the resume starts beyond the rows that failed.
            if self._failures >= self.limits.max_failures:
                stopped = True
                break
            if self.hooks.between_batches is not None:
                self.hooks.between_batches(self._batch_seq)
            if self.sqlite_yield:
                # The bucket refills meanwhile, so the gap is the longer of
                # this and the rate limit's wait, not their sum.
                self._sleep(self.sqlite_yield)
        seconds = self._clock() - started
        with self._db.reading() as conn:
            final = state.load_run(conn, self._run_id)
            assert final is not None
            return Outcome(
                run=final,
                resumed=self.resumed,
                stopped_by_max_failures=stopped,
                process_rows=self._rows,
                process_seconds=seconds,
                batch_rows_min=min(self._sizes) if self._sizes else None,
                batch_rows_max=max(self._sizes) if self._sizes else None,
                max_batch_seconds=self._max_hold if self._sizes else None,
                failures_by_code=state.failures_by_code(conn, self._run_id),
                column_counts=state.load_column_counts(conn, self._run_id),
            )

    # -- one batch (PROCEDURE §5.2 steps 2 to 8) ----------------------------

    def _next_size(self, n: int, hold: float, processed: int) -> int:
        """§5.3: the next batch's size, from the batch that committed: its
        hold over the rows it processed is the cost of a row."""
        cap = min(self.limits.batch_size, 2 * n)
        cost = hold / processed
        if cost <= 0:
            return cap
        # the cap first: the quotient can be infinite, which no int() takes
        return max(1, int(min(cap, self.limits.batch_seconds / cost)))

    def _each(self, rows: list[Row], begun: float) -> Iterator[Row]:
        """§5.2 steps 5 to 7: the selected rows one at a time, in key order,
        stopping once `batch_seconds` have passed since the batch began and
        rows remain. The first row is always taken. `self._processed` is the
        number taken."""
        self._processed = 0
        for k, row in enumerate(rows):
            if k and self._clock() - begun >= self.limits.batch_seconds:
                return
            self._processed = k + 1
            yield row

    def _batch(self, n: int) -> tuple[bool, float, int]:
        """One batch of at most `n` rows. Returns whether the run is done,
        the batch's hold in seconds (§5.3) and how many rows it processed."""
        begun = self._clock()
        with self._db.transaction() as conn:
            if not state.claim(conn, self._run_id, self._batch_seq):
                raise LostRun(self._run_id)
            seq = self._batch_seq + 1
            rows = self._reader.select(conn, after=self._after, limit=n,
                                       lock=True)
            if self.hooks.after_select is not None:
                self.hooks.after_select(rows)
            tally = _Tally.of(self.plan.targets)
            # A key version activated during the run is picked up here (§7.2).
            self._probes.clear()
            for row in self._each(rows, begun):
                self._job(conn, row, tally)
            processed = self._processed
            tally.counts["rows_scanned"] = processed
            # Complete only if the select ran dry and every row it returned
            # was processed.
            done = len(rows) < n and processed == len(rows)
            last = rows[processed - 1] if processed else None
            state.record(
                conn, self._run_id, batch_seq=seq, counts=tally.counts,
                column_counts=tally.by_column,
                cursor_value=None if last is None else last.row_key,
                failures=tally.failures, complete=done)
            if self.hooks.before_commit is not None:
                self.hooks.before_commit(conn, seq)
        hold = self._clock() - begun
        # Committed. Nothing above this line may be kept from a batch that
        # rolled back.
        self._batch_seq = seq
        if last is not None:
            self._after = last.key
        self._failures += len(tally.failures)
        self._rows += processed
        return done, hold, processed

    # -- the `encrypt` job (PROCEDURE §6) -----------------------------------

    def _encrypt(self, conn: Connection, row: Row, tally: _Tally) -> None:
        """One row: every pending value of it, sealed one at a time and
        written in one statement, so its version advances once."""
        sealed: list[tuple[Target, dict[str, Any]]] = []
        for i, target in enumerate(self.plan.targets):
            kind = classify(row, i, target, self._client.is_ciphertext)
            if kind != "pending":
                tally.add(target, kind)
                continue
            try:
                sealed.append((target, self._seal(row, i, target)))
            except Refused as e:
                tally.fail(target, row, e.code)
        if not sealed:
            return
        code = self._write(conn, row, [v for _, v in sealed])
        for target, _ in sealed:
            if code is None:
                tally.add(target, "written")
            else:
                tally.fail(target, row, code)

    def _seal(self, row: Row, i: int, target: Target) -> dict[str, Any]:
        """The adapter's own sealing of one legacy value: what the statement
        sets, by column key. Raises `Refused` with the value's code."""
        b = target.binding
        stored = row.stored[i]
        legacy = row.legacy[i]
        for value in (stored, legacy):
            if isinstance(value, Unreadable):
                raise Refused(value.code)
        # In place, the adapter's own permissive read of the bytes this batch
        # selected and locked.
        envelope, derived = work_on(
            self._client, b, row, self.plan.tenant_kind, b.indexes,
            lambda: b.seal(b.decrypt(stored) if isinstance(stored, bytes)
                           else legacy))
        return {target.column.key: Sealed(envelope, b),
                **{key: IndexValue(derived[index], index)
                   for key, index in target.indexes}}

    def _write(self, conn: Connection, row: Row,
               values: Sequence[dict[str, Any]]) -> str | None:
        """That row's pending columns, their indexes and the version, in one
        statement (`docs/31` §12.4)."""
        p = self.plan
        sets = {k: v for one in values for k, v in one.items()}
        for version, current in zip(p.versions, row.versions, strict=True):
            if isinstance(current, Unreadable):
                return "INTERNAL"
            try:
                sets[version.column.key] = version.advance(current)
            except Exception:  # noqa: BLE001 - the application's generator
                return "INTERNAL"
        return self._set(conn, row, sets)

    def _set(self, conn: Connection, row: Row,
             sets: dict[str, Any]) -> str | None:
        """Those columns of that row and nothing else of it. Returns None, or
        the failure's code. A database error is not caught: it aborts the
        batch (§5.2 step 6)."""
        p = self.plan
        write = ColumnWrite(p.table, [k.column.key for k in p.key], list(sets))
        stmt = write.statement()
        try:
            with p.site.installation.private_write(stmt):
                done = conn.execute(stmt, [write.row(row.key, sets)])
        except DBAPIError:
            raise
        except StatementError:
            return "INTERNAL"  # a type refused its parameter: nothing ran
        return None if done.rowcount == 1 else "INTERNAL"

    # -- the `reindex` job (PROCEDURE §13) ----------------------------------

    def _reindex(self, conn: Connection, row: Row, tally: _Tally) -> None:
        """One row: each pending value's target index, derived from the
        adapter's own read and written alone."""
        for i, target in enumerate(self.plan.targets):
            kind = reindex_class(row, i, self._client.is_ciphertext)
            if kind == "STALE_INDEX":
                tally.fail(target, row, kind)
                continue
            if kind == "pending":
                try:
                    code = self._fill(conn, row, i, target)
                except Refused as e:
                    code = e.code
                if code is not None:
                    tally.fail(target, row, code)
                    continue
                kind = "written"
            tally.add(target, kind)

    def _fill(self, conn: Connection, row: Row, i: int,
              target: Target) -> str | None:
        assert target.fill is not None
        key, index = target.fill
        b, stored = target.binding, row.stored[i]
        assert isinstance(stored, bytes)
        value = work_on(self._client, b, row, self.plan.tenant_kind, [index],
                        lambda: derive(b, index, stored))
        return self._set(conn, row, {key: IndexValue(value, index)})


    # -- the `rotate` job (PROCEDURE §7) ------------------------------------

    def _rotate(self, conn: Connection, row: Row, tally: _Tally) -> None:
        for i, target in enumerate(self.plan.targets):
            stored = row.stored[i]
            if stored is None:
                tally.add(target, "null")
            elif not isinstance(stored, bytes) or (
                    header := read_header(stored)) is None:
                # A reserved version too (spec §3.4): it is no envelope here.
                tally.add(target, "anomalous")
            else:
                try:
                    kind, code = self._rotate_value(conn, row, target, stored,
                                                    header), None
                except Refused as e:
                    kind, code = "failed", e.code
                if code is None:
                    tally.add(target, kind)
                else:
                    tally.fail(target, row, code)

    def _rotate_value(self, conn: Connection, row: Row, target: Target,
                      stored: bytes, header: HeaderFields) -> str:
        """§7.1's last two rows and §7.3 for one envelope: `current` or
        `written`."""
        client, b, kind = self._client, target.binding, self.plan.tenant_kind
        probe = self._write_key_id(row, b)
        if (header.suite_id, header.key_id) == (client.write_suite, probe):
            return "current"
        # The core's own rotate, so the plaintext passes through no codec.
        out = work_on(client, b, row, kind, (),
                      lambda: client.rotate(stored, b.context()))
        written = read_header(out)
        if written is None:
            raise Refused("INTERNAL")
        if written.key_id != probe:
            raise KeyIdMismatch(self._run_id)
        code = self._set(conn, row, {target.column.key: Sealed(out, b)})
        if code is not None:
            raise Refused(code)
        return "written"

    def _write_key_id(self, row: Row, b: ColumnBinding) -> bytes:
        """§7.2: the key id a write under the row's context carries, from an
        encryption of the empty plaintext that is then discarded. Once per
        batch for each context: the column and the row's tenant."""
        client, kind = self._client, self.plan.tenant_kind
        key = b.column_uuid.hex(), tenant_bytes(
            kind or "", row.tenant) if b.tenant_bound else None
        if key not in self._probes:
            try:
                header = read_header(work_on(
                    client, b, row, kind, (),
                    lambda: client.encrypt(b"", b.context())))
                self._probes[key] = (Refused("INTERNAL") if header is None
                                     else header.key_id)
            except Refused as e:
                self._probes[key] = e
        probe = self._probes[key]
        if isinstance(probe, Refused):
            raise Refused(probe.code)
        return probe

    # -- the `clear` job (PROCEDURE §14) ------------------------------------

    def _clear(self, conn: Connection, row: Row, tally: _Tally) -> None:
        """One row of the scope: the index columns that hold anything, set to
        NULL. It reads no envelope and uses no key."""
        if not self.plan.in_scope(row):
            return  # the select's condition is a speed-up, not the test
        values = iter(row.index_stored)
        for i, target in enumerate(self.plan.targets):
            held = [key for key, _ in target.indexes
                    if next(values) is not None]
            if not held:
                tally.add(target, "null" if row.stored[i] is None
                          else "current")
            elif self._set(conn, row, dict.fromkeys(held)) is None:
                tally.add(target, "written")
            else:
                tally.fail(target, row, "INTERNAL")


class KeyIdMismatch(BackfillError):
    """PROCEDURE §7.3 step 2: a rotated envelope's key id is not the write
    key id the batch found for its context."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"run {run_id} stopped: an envelope it rotated carries a key id "
            "other than the one this batch's encryption under the same "
            "context carried (PROCEDURE §7.2, §7.3 step 2). The batch was "
            "rolled back and nothing was recorded for it; the run is still "
            "`running`. There are two causes. If a key version was activated "
            "while this batch ran, nothing is wrong: `resume` reads the write "
            "key id again and carries on. If the stop comes back on `resume` "
            "with no new version activated, the key provider's key id "
            "depends on something the context does not carry, and no run "
            "could ever find a value current: abandon the run, or resume it "
            "once the key id depends on the context alone.")


def reindex_class(row: Row, i: int,
                  is_ciphertext: Callable[[bytes], bool]) -> str:
    """PROCEDURE §13.2's class, from the stored bytes alone: `null`,
    `anomalous`, `current`, `pending`, or `STALE_INDEX` for a failure."""
    stored, index = row.stored[i], row.index_stored[i]
    if stored is None:
        return "null" if index is None else "STALE_INDEX"
    if not isinstance(stored, bytes) or not is_ciphertext(stored):
        return "anomalous"
    return "pending" if index is None else "current"


def classify(row: Row, i: int, target: Target,
             is_ciphertext: Callable[[bytes], bool]) -> str:
    """PROCEDURE §6.2's class of `row`'s value for its `i`th target, from the
    stored bytes alone: `current`, `null`, `pending` or `anomalous`."""
    stored = row.stored[i]
    if stored is not None:
        if isinstance(stored, bytes) and is_ciphertext(stored):
            return "current"
        # Two columns: the target holds something this tool did not put
        # there. In place: the legacy value.
        return "pending" if target.source is None else "anomalous"
    if target.source is None or row.source_null[i]:
        return "null"
    return "pending"


def error_name(e: Exception) -> str:
    """A database error's type, the driver's where SQLAlchemy wrapped it.
    Never its message, which can quote a stored value (PROCEDURE §9)."""
    orig = getattr(e, "orig", None)
    return type(e if orig is None else orig).__name__


def table_has_rows(p: Plan) -> bool:
    twin = sa.table(p.table.name, schema=p.table.schema)
    with p.site.db.reading() as conn:
        return conn.execute(sa.select(sa.literal(1)).select_from(twin)
                            .limit(1)).first() is not None
