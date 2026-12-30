"""The check of a `clear` scope (PROCEDURE §14.5).

Reads only: no run row, no lock, no write, under any read mode. One keyset
pass over the whole table with no condition on the tenant, rate-limited as a
run is (§5.3), and each row's tenant compared with the scope byte for byte. So
a row that a run's select missed is counted here. Only counts leave this
module: never a value, an envelope, an index value or the tenant (§9 item 5).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from . import state
from .earlier import check_clear_tenant
from .plan import Limits, Plan
from .ratelimit import TokenBucket
from .rows import Reader


@dataclass
class ColumnResult:
    """One covered column's counts over the scope."""

    column: str
    #: the scope's rows
    values: int = 0
    null: int = 0
    envelopes: int = 0
    #: stored and no envelope: plaintext, or damage
    not_envelopes: int = 0
    #: per declared index, its values that are not NULL
    index_values: dict[str, int] = field(default_factory=dict)

    @property
    def at_gate(self) -> bool:
        return not self.not_envelopes and not any(self.index_values.values())


@dataclass
class CheckResult:
    #: the digest a run's `config` records, or None for every row
    scope: str | None
    rows_scanned: int
    rows_in_scope: int
    columns: list[ColumnResult]
    #: False where there are no state tables, so the tenant column was
    #: compared with no earlier run (§14.6)
    earlier_runs_compared: bool

    @property
    def at_gate(self) -> bool:
        return all(c.at_gate for c in self.columns)


def check(p: Plan, limits: Limits | None = None, *,
          clock: Callable[[], float] = time.monotonic,
          sleep: Callable[[float], None] = time.sleep) -> CheckResult:
    """§14.5 over `p`, a `clear_plan` built with `check=True`."""
    limits = limits or Limits()
    db, is_ciphertext = p.site.db, p.site.client.is_ciphertext
    with db.reading() as conn:
        compared = not state.none_exists(conn)
        if compared:
            state.require_tables(conn)
            check_clear_tenant(conn, p)
    size = limits.batch_size
    bucket = TokenBucket(limits.rows_per_second, size, clock, sleep)
    reader = Reader(p.table, p.key, [(t.column, None) for t in p.targets],
                    tenant=p.tenant, indexes=p.index_columns, sqlite=db.sqlite)
    results = [ColumnResult(t.column.key, index_values={
        i.index_id: 0 for _, i in t.indexes}) for t in p.targets]
    scanned = in_scope = 0
    after = None
    while True:
        bucket.take(size)
        with db.reading() as conn:
            rows = reader.select(conn, after=after, limit=size, lock=False)
        for row in rows:
            if not p.in_scope(row):
                continue
            in_scope += 1
            values = iter(row.index_stored)
            for stored, target, result in zip(row.stored, p.targets, results,
                                              strict=True):
                result.values += 1
                for _, index in target.indexes:
                    if next(values) is not None:
                        result.index_values[index.index_id] += 1
                if stored is None:
                    result.null += 1
                elif isinstance(stored, bytes) and is_ciphertext(stored):
                    result.envelopes += 1
                else:
                    result.not_envelopes += 1
        scanned += len(rows)
        if len(rows) < size:
            break
        after = rows[-1].key
    return CheckResult(p.config["scope"], scanned, in_scope, results, compared)
