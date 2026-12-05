"""The sample check of a `reindex` target (PROCEDURE §13.5).

Reads only: no run row, no lock, no write, under any read mode. One keyset
pass over the table, rate-limited as a run is (§5.3), keeps for each target
a uniform random sample of `N` rows among those whose value is an envelope
and whose target index value is not NULL (reservoir sampling, Algorithm R).
Each sampled row's value is read through the adapter under the row's tenant,
its target index derived by the adapter's own derivation, and the result
compared with the stored index value. The pass also counts the envelopes,
so a column whose envelopes have no target index value yet, which fails the
check, reads apart from one with no envelope, which passes it. Only counts
leave this module: never a value, an envelope or an index value (§9 item 5).
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from django.db import Error as DatabaseError
from django.db import connections

from ..apps import get_client
from ..context import tenant_scope
from . import BackfillError, cursor
from .encrypt import Limits, Plan, _error_code
from .ratelimit import TokenBucket

#: PROCEDURE §13.5's default `N`.
DEFAULT_N = 1000

METHOD = ("reservoir sampling (Algorithm R) over one keyset pass of the "
          "table, uniform among the rows whose value is an envelope and "
          "whose target index value is not NULL")


@dataclass
class TargetResult:
    """One target's counts (§13.5)."""

    column: str
    index_id: str
    #: Rows whose value is an envelope, seen in the pass, whatever their
    #: target index value: none means switching the column loses no lookup.
    envelopes: int = 0
    #: Rows the sample could be drawn from, seen in the pass.
    eligible: int = 0
    sampled: int = 0
    matched: int = 0
    mismatched: int = 0
    failed: dict[str, int] = field(default_factory=dict)
    #: Sampled rows changed or deleted before their comparison. Always 0
    #: here: the comparison derives from the `T` bytes the pass selected
    #: beside `I`, one read (§13.5), and reads no row again.
    gone: int = 0

    @property
    def compared_nothing(self) -> bool:
        """Envelopes in the column, and no row compared: no envelope has a
        value in the target index, or every sampled row was gone. The check
        proves nothing, and is not a pass (§13.5)."""
        return self.envelopes > 0 and self.sampled == 0


@dataclass
class SampleResult:
    n: int
    method: str
    rows_scanned: int
    targets: list[TargetResult]


def run(p: Plan, n: int = DEFAULT_N, limits: Limits | None = None, *,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> SampleResult:
    """§13.5 over `p`, a `reindex` plan built with `check=True`."""
    if p.job != "reindex":
        raise BackfillError("the sample check is a check of a reindex target.")
    if n < 1:
        raise BackfillError("--sample must be at least 1 (PROCEDURE §13.5).")
    limits = limits or Limits()
    rng = rng or random.SystemRandom()
    connection = connections[p.alias]
    client = get_client()
    bucket = TokenBucket(limits.rows_per_second, limits.batch_size,
                         clock, sleep)
    results = [TargetResult(column=t.name, index_id=index_id)
               for (t, _), (_, index_id) in zip(p.targets, p.index_targets,
                                                strict=True)]
    reservoirs: list[list[cursor.Row]] = [[] for _ in p.targets]
    scanned = 0
    after = None
    while True:
        bucket.take(limits.batch_size)
        rows = cursor.select_batch(
            connection, p.model, p.pk, p.targets, after=after,
            limit=limits.batch_size, lock=False, tenant=p.tenant,
            index_columns=[c for c, _ in p.index_targets])
        for row in rows:
            for i, (target, _) in enumerate(p.targets):
                if not _envelope(client, row, i, target):
                    continue
                result, reservoir = results[i], reservoirs[i]
                result.envelopes += 1
                if row.index_stored[i] is None:
                    continue
                result.eligible += 1
                if len(reservoir) < n:
                    reservoir.append(row)
                else:
                    j = rng.randrange(result.eligible)
                    if j < n:
                        reservoir[j] = row
        scanned += len(rows)
        if len(rows) < limits.batch_size:
            break
        after = rows[-1].key

    for i, (target, _) in enumerate(p.targets):
        result = results[i]
        for row in reservoirs[i]:
            bucket.take(1)
            result.sampled += 1
            outcome = _compare(p, row, i, target)
            if outcome == "matched":
                result.matched += 1
            elif outcome == "mismatched":
                result.mismatched += 1
            else:
                result.failed[outcome] = result.failed.get(outcome, 0) + 1
    return SampleResult(n=n, method=METHOD, rows_scanned=scanned,
                        targets=results)


def _envelope(client: Any, row: cursor.Row, i: int, target: Any) -> bool:
    """Whether the row's value is an envelope; it is eligible when its
    target index value is not NULL as well."""
    if row.stored[i] is None:
        return False
    blob = cursor.stored_bytes(row.stored[i], target.storage)
    return blob is not None and client.is_ciphertext(blob)


def _compare(p: Plan, row: cursor.Row, i: int, target: Any) -> str:
    """`matched`, `mismatched`, or the failure's error code (§7.4)."""
    sibling, _ = p.index_targets[i]
    connection = connections[p.alias]
    try:
        if target._is_tenant_bound():
            tenant = cursor.tenant_bytes(p.tenant_kind or "", row.tenant)
            if tenant is None:
                return "CONTEXT_UNAVAILABLE"
            with tenant_scope(tenant):
                derived = sibling.derive(
                    target.from_db_value(row.stored[i], None, connection))
        else:
            derived = sibling.derive(
                target.from_db_value(row.stored[i], None, connection))
    except DatabaseError:
        raise
    except Exception as e:  # noqa: BLE001 - a value failure, by its code
        return _error_code(e)
    if derived is None:
        return "INTERNAL"
    stored = cursor.stored_bytes(row.index_stored[i], "binary")
    return "matched" if stored == bytes(derived) else "mismatched"
