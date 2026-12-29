"""`verify` (PROCEDURE §8; `docs/31` §12.7): a census of every row and a
sampled decrypt.

Reads only, under a `readonly` client: no run row, no lock, no write.

- **The census** is one keyset pass over the table, rate-limited as a run is
  (§5.3). It classifies every value of every covered column from its stored
  bytes, without a key, with the same `runner.classify` a run's batch calls,
  and counts each `current` one under its `(suite_id, key_id)`.
- **The sample** is `N` rows chosen uniformly at random among those the pass
  scanned. Each is read again by key after the pass, in one statement: its
  stored values, tenant and legacy values. So a write between two reads
  cannot show as a mismatch, unless the application itself writes the two
  columns in separate transactions.
  A row with a value the driver cannot convert takes several statements, so
  there a write in between can: run it again.

Only counts, codes and header identifiers leave this module: never a value, an
envelope or an index value (§9 item 5). A `key_id` is the header's key
identifier, which §8 asks for; it is not key material.
"""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from fieldseal import read_header

from .. import codec
from . import state
from .base import BackfillError
from .plan import Limits, Plan, Site, Target, verify_plan
from .ratelimit import TokenBucket
from .rows import Reader, Row, Unreadable
from .runner import classify
from .sample import DEFAULT_N, Reservoir
from .values import Refused, error_code, work_on

METHOD = ("reservoir sampling (Algorithm R) over one keyset pass of the "
          "table, uniform among every row the pass scanned")


@dataclass
class ColumnResult:
    """One covered column's shape, census and sample (§8)."""

    column: str
    column_uuid: str
    #: the legacy column the operator named, or None: verified in place
    legacy: str | None = None
    #: whether the operator stated the shape. Nothing read here tells a
    #: two-column table no run has reached from an in-place table of NULLs
    stated: bool = False
    #: for a column verified in place, the legacy column that the latest
    #: `encrypt` runs covering it recorded
    recorded_source: str | None = None
    # -- the census: §6.2's four classes, over every row scanned
    current: int = 0
    null: int = 0
    pending: int = 0
    anomalous: int = 0
    #: `current` values per `(suite_id, key_id)`, both in lowercase hex
    by_key: dict[tuple[str, str], int] = field(default_factory=dict)
    # -- the sample, over the sampled rows still there
    sampled: int = 0
    sampled_null: int = 0
    #: neither decrypted nor a mismatch: the census counts them
    sampled_not_current: int = 0
    decrypted: int = 0
    compared: int = 0
    mismatched: int = 0
    failed: dict[str, int] = field(default_factory=dict)

    @property
    def shape(self) -> str:
        return "in place" if self.legacy is None else "two columns"

    @property
    def shape_known(self) -> bool:
        return self.stated and self.recorded_source is None

    @property
    def census_clean(self) -> bool:
        return not (self.pending or self.anomalous)


@dataclass
class VerifyResult:
    table: str
    n: int
    rows_scanned: int
    rows_sampled: int
    #: sampled rows deleted before they were read again
    rows_gone: int
    columns: list[ColumnResult]
    #: False where none of the state tables exists: the shape was compared
    #: with no earlier run
    state_tables: bool

    @property
    def sample_clean(self) -> bool:
        return not any(c.mismatched or c.failed for c in self.columns)

    @property
    def strict_gate(self) -> bool:
        """Every requirement of §8's strict-switch row that can be seen here.
        The plaintext-read count is per process and cannot."""
        return self.sample_clean and all(
            c.census_clean and c.shape_known for c in self.columns)


@dataclass(frozen=True)
class VerifyPlan:
    plan: Plan
    #: the covered columns declared in place, by key
    in_place: frozenset[str]


def plan(at: Site, table: str, columns: Sequence[str] | None = None,
         sources: Mapping[str, str] | None = None,
         tenant: str | None = None,
         in_place: Sequence[str] = ()) -> VerifyPlan:
    """Resolve and check what `verify` over `table` would read."""
    p = verify_plan(at, table, columns, sources, tenant)
    covered = {t.column.key for t in p.targets}
    stray = sorted(set(in_place) - covered)
    if stray:
        raise BackfillError(
            f"--in-place names {', '.join(stray)}, which this verify does "
            "not cover.")
    both = sorted(set(in_place) & set(sources or {}))
    if both:
        raise BackfillError(
            f"{', '.join(both)}: named with both --source and --in-place. A "
            "column has one shape (PROCEDURE §6.1, §8).")
    return VerifyPlan(p, frozenset(in_place))


def run(v: VerifyPlan, n: int = DEFAULT_N, limits: Limits | None = None, *,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        after_pass: Callable[[], None] | None = None) -> VerifyResult:
    """§8 over `v`. `after_pass` is a test's way in between the two halves."""
    if n < 1:
        raise BackfillError("--sample must be at least 1 (PROCEDURE §8).")
    p, limits = v.plan, limits or Limits()
    db, is_ciphertext = p.site.db, p.site.client.is_ciphertext
    results = [ColumnResult(
        t.column.key, t.uuid, None if t.source is None else t.source.key,
        stated=t.source is not None or t.column.key in v.in_place)
        for t in p.targets]
    recorded = _check_shape(p, results)
    size = limits.batch_size
    bucket = TokenBucket(limits.rows_per_second, size, clock, sleep)
    reader = Reader(p.table, p.key, [(t.column, t.source) for t in p.targets],
                    tenant=p.tenant, sqlite=db.sqlite)
    kept = Reservoir[tuple[Any, ...]](n, rng or random.SystemRandom())
    after = None
    while True:
        bucket.take(size)
        with db.reading() as conn:
            rows = reader.select(conn, after=after, limit=size, lock=False,
                                 classes=True)
        for row in rows:
            for i, (target, result) in enumerate(
                    zip(p.targets, results, strict=True)):
                _tally(result, row, i, classify(row, i, target,
                                                is_ciphertext))
            kept.add(row.key)
        if len(rows) < size:
            break
        after = rows[-1].key
    if after_pass is not None:
        after_pass()

    gone = 0
    for key in kept.items:
        bucket.take(1)
        # A connection for each: a read transaction held open over many rows
        # keeps other connections from committing on SQLite (§8).
        with db.reading() as conn:
            again = reader.again(conn, key)
        if again is None:
            gone += 1
            continue
        for i, (target, result) in enumerate(
                zip(p.targets, results, strict=True)):
            _sample(p, again, i, target, result)
    return VerifyResult(p.table.fullname, n, kept.seen, len(kept.items), gone,
                        results, recorded)


def _check_shape(p: Plan, results: list[ColumnResult]) -> bool:
    """§8's shape check, for each column verified in place: a legacy column
    recorded by any of the latest `encrypt` runs that cover it. `started_at`
    has one-second resolution, so several runs can be the latest, and all of
    them are taken. Returns False where there are no state tables."""
    with p.site.db.reading() as conn:
        if state.none_exists(conn):
            return False
        state.require_tables(conn)
        runs = state.encrypt_runs(conn, p.config["table_uuid"])
    # `config` names a column as the database does (§4)
    keys = {c.name: c.key for c in p.table.c}
    latest: dict[str, tuple[str, set[str]]] = {}
    for r in runs:
        for entry in json.loads(r.config)["columns"]:
            uuid_hex, source = entry["column_uuid"], entry.get("source")
            if uuid_hex not in latest or latest[uuid_hex][0] < r.started_at:
                latest[uuid_hex] = (r.started_at, set())
            if source is not None:
                latest[uuid_hex][1].add(source)
    for result in results:
        named = latest.get(result.column_uuid, ("", set()))[1]
        if result.legacy is None and named:
            first = min(named)
            result.recorded_source = keys.get(first, first)
    return True


def _tally(result: ColumnResult, row: Row, i: int, kind: str) -> None:
    setattr(result, kind, getattr(result, kind) + 1)
    stored = row.stored[i]
    if kind != "current" or not isinstance(stored, bytes):
        return
    header = read_header(stored)
    assert header is not None  # `is_ciphertext` said that it is an envelope
    key = f"{header.suite_id:04x}", bytes(header.key_id).hex()
    result.by_key[key] = result.by_key.get(key, 0) + 1


def _sample(p: Plan, row: Row, i: int, target: Target,
            result: ColumnResult) -> None:
    """One sampled value: decrypted if it is `current`, and compared with its
    legacy value where the operator named one."""
    client, b, stored = p.site.client, target.binding, row.stored[i]
    result.sampled += 1
    if stored is None:
        result.sampled_null += 1
        return
    if not isinstance(stored, bytes) or not client.is_ciphertext(stored):
        result.sampled_not_current += 1
        return
    try:
        value = work_on(client, b, row, p.tenant_kind, (),
                        lambda: b.decrypt(stored))
        result.decrypted += 1
        if target.source is None:
            return
        legacy = row.legacy[i]
        if isinstance(legacy, Unreadable):
            raise Refused(legacy.code)
        # Bytes and not values, so that every frontend finds the same
        # mismatches (§8).
        same = legacy is not None and _rendering(
            b.kind, legacy) == _rendering(b.kind, value)
    except Refused as e:
        result.failed[e.code] = result.failed.get(e.code, 0) + 1
        return
    result.compared += 1
    if not same:
        result.mismatched += 1


def _rendering(kind: str, value: Any) -> bytes:
    """The bytes a write of `value` encrypts. One the codec refuses is a
    failure, and not a mismatch."""
    try:
        return codec.render(kind, value)
    except Exception as e:  # noqa: BLE001 - a value failure, by its code
        raise Refused(error_code(e)) from None
