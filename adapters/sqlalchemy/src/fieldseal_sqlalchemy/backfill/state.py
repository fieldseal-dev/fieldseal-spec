"""The three state tables (PROCEDURE §3).

They live in the **target** database, so a batch's data writes and its
progress record commit in one transaction. No table ever holds a plaintext
value, an envelope, an index value or key material.

They belong to a `MetaData` of the package's own, `state_metadata`, which an
application that uses Alembic adds to its `target_metadata`.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError

from .base import BackfillError

#: The `MetaData` of the state tables, for Alembic's `target_metadata`.
state_metadata = sa.MetaData()

#: The five per-value counts: the run row's, and each column row's (§3).
VALUE_COUNTS = ("values_written", "values_current", "values_null",
                "values_anomalous", "values_failed")
COUNTS = ("rows_scanned", *VALUE_COUNTS)


def _counts(names: Sequence[str]) -> list[sa.Column[Any]]:
    return [sa.Column(n, sa.BigInteger, nullable=False) for n in names]


RUNS = sa.Table(
    "fieldseal_backfill_runs", state_metadata,
    sa.Column("run_id", sa.String(36), primary_key=True),
    sa.Column("procedure_version", sa.Integer, nullable=False),
    sa.Column("job", sa.String(16), nullable=False),
    sa.Column("table_uuid", sa.CHAR(32), nullable=False),
    # = table_uuid while the run is running, else NULL: one per table
    sa.Column("running_table_uuid", sa.CHAR(32), unique=True),
    sa.Column("table_name", sa.String(255), nullable=False),
    sa.Column("config_hash", sa.CHAR(64), nullable=False),
    sa.Column("config", sa.Text, nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("batch_seq", sa.BigInteger, nullable=False),
    sa.Column("cursor_value", sa.Text),
    *_counts(COUNTS),
    sa.Column("started_at", sa.String(20), nullable=False),
    sa.Column("updated_at", sa.String(20), nullable=False),
    sa.Column("completed_at", sa.String(20)),
    sa.Column("frontend", sa.String(64), nullable=False),
)

FAILURES = sa.Table(
    "fieldseal_backfill_failures", state_metadata,
    sa.Column("run_id", sa.String(36), primary_key=True),
    sa.Column("row_key", sa.Text, primary_key=True),
    sa.Column("column_uuid", sa.CHAR(32), primary_key=True),
    sa.Column("error_code", sa.String(32), nullable=False),
    sa.Column("batch_seq", sa.BigInteger, nullable=False),
    sa.Column("recorded_at", sa.String(20), nullable=False),
)

COLUMNS = sa.Table(
    "fieldseal_backfill_columns", state_metadata,
    sa.Column("run_id", sa.String(36), primary_key=True),
    sa.Column("column_uuid", sa.CHAR(32), primary_key=True),
    *_counts(VALUE_COUNTS),
)

_TABLES = (RUNS, FAILURES, COLUMNS)


@dataclass(frozen=True)
class Run:
    run_id: str
    procedure_version: int
    job: str
    table_uuid: str
    running_table_uuid: str | None
    table_name: str
    config_hash: str
    config: str
    status: str
    batch_seq: int
    cursor_value: str | None
    rows_scanned: int
    values_written: int
    values_current: int
    values_null: int
    values_anomalous: int
    values_failed: int
    started_at: str
    updated_at: str
    completed_at: str | None
    frontend: str


class RunHeld(BackfillError):
    """Another run is `running` on the table (§3's unique constraint)."""

    def __init__(self, holder: str | None) -> None:
        self.holder = holder
        super().__init__(
            f"run {holder or '(unknown)'} is already running on this table. "
            "Resume it with `fieldseal-sqlalchemy backfill resume`, or mark "
            "it abandoned with `fieldseal-sqlalchemy backfill abandon`, and "
            "start again.")


class RunRowRefused(Exception):
    """The run row's insert hit §3's unique constraint. The transaction is
    lost; the caller rolls it back and names the holder with `RunHeld`."""


def now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str) -> dt.datetime:
    return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.UTC)


def missing_tables(conn: Connection) -> list[sa.Table]:
    inspector = sa.inspect(conn)
    return [t for t in _TABLES if not inspector.has_table(t.name)]


def none_exists(conn: Connection) -> bool:
    """Whether the database has none of the state tables, so that no run was
    ever recorded in it. With some of them, `require_tables` refuses."""
    return len(missing_tables(conn)) == len(_TABLES)


def init(conn: Connection) -> list[str]:
    """Create whichever state table is missing. Returns the names created.
    Never alters a table that exists (§3)."""
    missing = missing_tables(conn)
    state_metadata.create_all(conn, tables=missing, checkfirst=False)
    return [t.name for t in missing]


def require_tables(conn: Connection) -> None:
    """Refuse to run when a table is missing or lacks a column (§3)."""
    absent = [t.name for t in missing_tables(conn)]
    if absent:
        many = len(absent) > 1
        raise BackfillError(
            f"the state table{'s' if many else ''} {', '.join(absent)} "
            f"{'do' if many else 'does'} not exist in the engine's database. "
            f"Create {'them' if many else 'it'} with `fieldseal-sqlalchemy "
            "backfill init` (it creates what is missing and alters nothing "
            "that exists), or by your own migration, with "
            "fieldseal_sqlalchemy.backfill.state_metadata in Alembic's "
            "target_metadata.")
    inspector = sa.inspect(conn)
    for t in _TABLES:
        have = {c["name"] for c in inspector.get_columns(t.name)}
        lacking = sorted(set(t.c.keys()) - have)
        if lacking:
            raise BackfillError(
                f"the state table {t.name} lacks {', '.join(lacking)} "
                "(tools/backfill/PROCEDURE.md §3). `backfill init` does not "
                "alter an existing table; add the column by your own "
                "migration.")


def insert_run(conn: Connection, run: Run,
               column_uuids: Sequence[str]) -> None:
    """Record a new `running` run and its zero-count column rows (§3), in the
    caller's transaction, or raise `RunRowRefused`.

    The refusal is the database's, not a read before the insert: two starts
    at once cannot both pass. The run row goes in first, and only its refusal
    is "the table is held": an error on a column row is what it is.
    """
    try:
        conn.execute(sa.insert(RUNS), [
            {f.name: getattr(run, f.name) for f in fields(run)}])
    except IntegrityError:
        raise RunRowRefused from None
    conn.execute(sa.insert(COLUMNS), [
        {"run_id": run.run_id, "column_uuid": u,
         **dict.fromkeys(VALUE_COUNTS, 0)} for u in column_uuids])


def running_run(conn: Connection, table_uuid: str) -> str | None:
    """The `run_id` of the run `running` on the table, if any (§3)."""
    return conn.execute(sa.select(RUNS.c.run_id).where(
        RUNS.c.running_table_uuid == table_uuid)).scalar_one_or_none()


def load_run(conn: Connection, run_id: str) -> Run | None:
    row = conn.execute(
        sa.select(RUNS).where(RUNS.c.run_id == run_id)).one_or_none()
    return None if row is None else Run(**row._mapping)


def load_column_counts(conn: Connection,
                       run_id: str) -> dict[str, dict[str, int]]:
    """A run's per-column counts (§3), by `column_uuid`."""
    rows = conn.execute(sa.select(COLUMNS).where(COLUMNS.c.run_id == run_id)
                        .order_by(COLUMNS.c.column_uuid)).mappings()
    return {r["column_uuid"]: {n: int(r[n]) for n in VALUE_COUNTS}
            for r in rows}


def _runs(conn: Connection, *where: Any) -> list[Run]:
    rows = conn.execute(sa.select(RUNS).where(*where).order_by(
        RUNS.c.started_at, RUNS.c.run_id)).mappings()
    return [Run(**r) for r in rows]


def converting_runs(conn: Connection, table_uuid: str) -> list[Run]:
    """Every `encrypt` or `reindex` run on the table that wrote a value, in
    any status, oldest first: the runs a new one must match (§4)."""
    return _runs(conn, RUNS.c.table_uuid == table_uuid,
                 RUNS.c.job.in_(["encrypt", "reindex"]),
                 RUNS.c.values_written > 0)


def completed_reindex_runs(conn: Connection, table_uuid: str) -> list[Run]:
    """Every `complete` `reindex` run on the table, whatever it wrote: one
    that found every value `current` filled the index all the same (§4)."""
    return _runs(conn, RUNS.c.table_uuid == table_uuid,
                 RUNS.c.job == "reindex", RUNS.c.status == "complete")


def encrypt_runs(conn: Connection, table_uuid: str) -> list[Run]:
    """Every `encrypt` run on the table, in any status, oldest first (§8)."""
    return _runs(conn, RUNS.c.table_uuid == table_uuid,
                 RUNS.c.job == "encrypt")


def ended_at(run: Run) -> str:
    """When a terminal run ended: `completed_at`, or for an abandoned run
    the `updated_at` the abandon set."""
    return run.completed_at or run.updated_at


def claim(conn: Connection, run_id: str, batch_seq: int) -> bool:
    """§5.2 step 3. False when another process owns the run or it has ended.
    Also locks the run row until commit, so two processes cannot interleave.
    """
    done = conn.execute(
        sa.update(RUNS)
        .where(RUNS.c.run_id == run_id, RUNS.c.batch_seq == batch_seq,
               RUNS.c.status == "running")
        .values(batch_seq=RUNS.c.batch_seq + 1))
    return done.rowcount == 1


def record(
    conn: Connection,
    run_id: str,
    *,
    batch_seq: int,
    counts: Mapping[str, int],
    column_counts: Mapping[str, Mapping[str, int]],
    cursor_value: str | None,
    failures: Sequence[tuple[str, str, str]],
    complete: bool,
) -> None:
    """§5.2 step 7: the batch's failure rows, counts, cursor and status.

    `column_counts` holds the same five value counts per `column_uuid`, added
    in the same transaction, so at every commit each count summed over a
    run's column rows equals the run row's (§3). `failures` is `(row_key,
    column_uuid, error_code)`: no message, which can carry part of a value
    (§7.4).
    """
    at = now()
    if failures:
        conn.execute(sa.insert(FAILURES), [
            {"run_id": run_id, "row_key": key, "column_uuid": column,
             "error_code": code, "batch_seq": batch_seq, "recorded_at": at}
            for key, column, code in failures])
    values: dict[str, Any] = {n: RUNS.c[n] + counts[n] for n in COUNTS}
    values["updated_at"] = at
    if cursor_value is not None:
        values["cursor_value"] = cursor_value
    if complete:
        # one statement for the status and the release of the table (§3)
        values |= {"status": "complete", "running_table_uuid": None,
                   "completed_at": at}
    conn.execute(sa.update(RUNS).where(RUNS.c.run_id == run_id)
                 .values(values))
    for column, added in column_counts.items():
        done = conn.execute(
            sa.update(COLUMNS)
            .where(COLUMNS.c.run_id == run_id,
                   COLUMNS.c.column_uuid == column)
            .values({n: COLUMNS.c[n] + added[n] for n in VALUE_COUNTS}))
        if done.rowcount != 1:
            raise BackfillError(
                f"run {run_id} has no {COLUMNS.name} row for column "
                f"{column}, so the batch's per-column counts cannot be "
                "recorded (PROCEDURE §3). Nothing was written by this batch.")


def abandon(conn: Connection, run_id: str) -> bool:
    """Mark a `running` run abandoned and release its table, in one
    statement."""
    done = conn.execute(
        sa.update(RUNS)
        .where(RUNS.c.run_id == run_id, RUNS.c.status == "running")
        .values(status="abandoned", running_table_uuid=None,
                updated_at=now()))
    return done.rowcount == 1


def failures_by_code(conn: Connection, run_id: str) -> dict[str, int]:
    rows = conn.execute(
        sa.select(FAILURES.c.error_code, sa.func.count())
        .where(FAILURES.c.run_id == run_id)
        .group_by(FAILURES.c.error_code).order_by(FAILURES.c.error_code))
    return {code: int(n) for code, n in rows}
