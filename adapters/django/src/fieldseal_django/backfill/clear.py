"""The check of a `clear` scope (PROCEDURE §14.5).

Reads only: no run row, no lock, no write, under any read mode. One keyset
pass over the whole table, with no prefilter, rate-limited as a run is
(§5.3). Each row's tenant column is rendered as §5.5 says and compared with
the scope byte for byte, as a `clear` run's is (§14.2), so a row the run's
prefilter missed is counted here. For each covered column the check counts,
over the scope's rows, the non-NULL values of each declared index, the
envelopes, and the stored values that are not envelopes. Only counts leave
this module: never a value, an envelope, an index value or the tenant (§9
item 5).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from django.db import connections

from ..apps import get_client
from . import BackfillError, cursor, state
from .encrypt import Limits, Plan, check_clear_tenant
from .ratelimit import TokenBucket


@dataclass
class ColumnResult:
    """One covered column's counts over the scope (§14.5)."""

    column: str
    #: The scope's rows: the values of this column the check looked at.
    values: int = 0
    null: int = 0
    envelopes: int = 0
    #: Stored values that are not envelopes: plaintext, or damage (§6.2).
    not_envelopes: int = 0
    #: Per declared index, by `index_id`, the non-NULL values (§14.1).
    index_values: dict[str, int] = field(default_factory=dict)

    @property
    def at_gate(self) -> bool:
        """§14.5's gate for this column: no index value and no value that
        is not an envelope, in the scope."""
        return self.not_envelopes == 0 and not any(self.index_values.values())


@dataclass
class CheckResult:
    #: True for a check over every row (a table with no tenant-bound
    #: column), False for one tenant's rows.
    all_rows: bool
    rows_scanned: int
    columns: list[ColumnResult]
    #: The scope as `config.scope` records it: the SHA-256 of the tenant's
    #: rendering, hex, or None for every row. Never the tenant (§14.5).
    scope: str | None = None
    #: The table's rows in the scope.
    rows_in_scope: int = 0
    #: False when no state table was found, so the tenant column was
    #: compared with no earlier run (§14.6). The report says so.
    earlier_runs_compared: bool = True

    @property
    def at_gate(self) -> bool:
        return all(c.at_gate for c in self.columns)


def check(p: Plan, limits: Limits | None = None, *,
          clock: Callable[[], float] = time.monotonic,
          sleep: Callable[[float], None] = time.sleep) -> CheckResult:
    """§14.5 over `p`, a `clear` plan built with `check=True`."""
    if p.job != "clear":
        raise BackfillError("the clear check is a check of a clear scope.")
    connection = connections[p.alias]
    # The scope is read through the tenant column: one that differs from
    # the earlier runs' names other rows (§14.6). A database with no state
    # table recorded no run, so there is nothing to compare, and the check
    # stays usable where no backfill ever ran. One with some of the tables
    # gets `init`'s message rather than a database error.
    compared = not state.has_no_tables(connection)
    if compared:
        state.require_tables(connection)
        check_clear_tenant(p)
    limits = limits or Limits()
    client = get_client()
    bucket = TokenBucket(limits.rows_per_second, limits.batch_size,
                         clock, sleep)
    results = [ColumnResult(column=t.name,
                            index_values={i: 0 for _, i in group})
               for (t, _), group in zip(p.targets, p.clear_indexes,
                                        strict=True)]
    offsets = []
    at = 0
    for group in p.clear_indexes:
        offsets.append((at, at + len(group)))
        at += len(group)
    scanned = 0
    in_scope = 0
    after = None
    while True:
        bucket.take(limits.batch_size)
        # No prefilter (§14.5): the check is what catches the rows a run's
        # prefilter missed.
        rows = cursor.select_batch(
            connection, p.model, p.pk, p.targets, after=after,
            limit=limits.batch_size, lock=False, tenant=p.tenant,
            index_columns=p.select_index_columns)
        for row in rows:
            if not p.in_scope(row):
                continue
            in_scope += 1
            for i, (target, _) in enumerate(p.targets):
                result = results[i]
                result.values += 1
                start, end = offsets[i]
                for (_, index_id), value in zip(
                        p.clear_indexes[i], row.index_stored[start:end],
                        strict=True):
                    if value is not None:
                        result.index_values[index_id] += 1
                stored = row.stored[i]
                if stored is None:
                    result.null += 1
                    continue
                blob = cursor.stored_bytes(stored, target.storage)
                if blob is not None and client.is_ciphertext(blob):
                    result.envelopes += 1
                else:
                    result.not_envelopes += 1
        scanned += len(rows)
        if len(rows) < limits.batch_size:
            break
        after = rows[-1].key
    return CheckResult(all_rows=p.scope is None, rows_scanned=scanned,
                       columns=results, scope=p.config["scope"],
                       rows_in_scope=in_scope,
                       earlier_runs_compared=compared)
