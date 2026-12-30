"""The sample check of a `reindex` target (PROCEDURE §13.5; `docs/31` §12.7).

Reads only: no run row, no lock, no write, under any read mode. One keyset
pass over the table, rate-limited as a run is (§5.3), keeps for each target a
uniform random sample of `N` rows among those whose value is an envelope and
whose target index value is not NULL (reservoir sampling, Algorithm R). Each
sampled value is derived again as a run derives it and compared with what is
stored beside it: both came from the pass's own read. Only counts leave this
module: never a value, an envelope or an index value (§9 item 5).
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Generic, TypeVar

from .base import BackfillError
from .plan import Limits, Plan, Target
from .ratelimit import TokenBucket
from .rows import Reader, Row
from .values import Refused, derive, work_on

_T = TypeVar("_T")

#: PROCEDURE §8's and §13.5's default `N`.
DEFAULT_N = 1000

METHOD = ("reservoir sampling (Algorithm R) over one keyset pass of the "
          "table, uniform among the rows whose value is an envelope and "
          "whose target index value is not NULL")


class Reservoir(Generic[_T]):
    """`n` of the items added, or all if there are fewer, each set of `n`
    equally likely (Algorithm R)."""

    def __init__(self, n: int, rng: random.Random) -> None:
        self._n, self._rng = n, rng
        self.items: list[_T] = []
        self.seen = 0

    def add(self, item: _T) -> None:
        self.seen += 1
        if len(self.items) < self._n:
            self.items.append(item)
        elif (j := self._rng.randrange(self.seen)) < self._n:
            self.items[j] = item


@dataclass
class TargetResult:
    """One target's counts (§13.5)."""

    column: str
    index_id: str
    #: rows whose value is an envelope, whatever their index value: none
    #: means switching the column to the index loses no lookup
    envelopes: int = 0
    #: of those, the rows with an index value, which the sample is drawn from
    eligible: int = 0
    sampled: int = 0
    matched: int = 0
    mismatched: int = 0
    failed: dict[str, int] = field(default_factory=dict)
    #: always 0: the pair compared is the one the pass read, so no row is
    #: read again (§13.5)
    gone: int = 0

    @property
    def compared_nothing(self) -> bool:
        """Envelopes, and none of them compared: the check proves nothing,
        and is not a pass (§13.5)."""
        return self.envelopes > 0 and self.sampled == 0


@dataclass
class SampleResult:
    n: int
    rows_scanned: int
    targets: list[TargetResult]


def run(p: Plan, n: int = DEFAULT_N, limits: Limits | None = None, *,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> SampleResult:
    """§13.5 over `p`, a `reindex_plan` built with `check=True`."""
    if n < 1:
        raise BackfillError("--sample must be at least 1 (PROCEDURE §13.5).")
    limits = limits or Limits()
    rng = rng or random.SystemRandom()
    size = limits.batch_size
    bucket = TokenBucket(limits.rows_per_second, size, clock, sleep)
    reader = Reader(p.table, p.key, [(t.column, None) for t in p.targets],
                    tenant=p.tenant, indexes=p.index_columns,
                    sqlite=p.site.db.sqlite)
    results = [TargetResult(t.column.key, t.fill[1].index_id)
               for t in p.targets if t.fill is not None]
    kept = [Reservoir[Row](n, rng) for _ in results]
    is_ciphertext = p.site.client.is_ciphertext
    scanned = 0
    after = None
    while True:
        bucket.take(size)
        with p.site.db.reading() as conn:
            rows = reader.select(conn, after=after, limit=size, lock=False)
        for row in rows:
            for i, result in enumerate(results):
                stored = row.stored[i]
                if not isinstance(stored, bytes) or not is_ciphertext(stored):
                    continue
                result.envelopes += 1
                if row.index_stored[i] is None:
                    continue
                kept[i].add(row)
        scanned += len(rows)
        if len(rows) < size:
            break
        after = rows[-1].key

    for i, (target, result) in enumerate(zip(p.targets, results, strict=True)):
        result.eligible = kept[i].seen
        for row in kept[i].items:
            bucket.take(1)
            result.sampled += 1
            try:
                same = _compare(p, target, row, i)
            except Refused as e:
                result.failed[e.code] = result.failed.get(e.code, 0) + 1
                continue
            if same:
                result.matched += 1
            else:
                result.mismatched += 1
    return SampleResult(n, scanned, results)


def _compare(p: Plan, target: Target, row: Row, i: int) -> bool:
    assert target.fill is not None
    b, index, stored = target.binding, target.fill[1], row.stored[i]
    assert isinstance(stored, bytes)
    derived = work_on(p.site.client, b, row, p.tenant_kind, [index],
                      lambda: derive(b, index, stored))
    return derived == row.index_stored[i]
