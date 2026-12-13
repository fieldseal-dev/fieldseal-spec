"""`verify` (PROCEDURE §8): a census of every row and a sampled decrypt.

Reads only, under a `readonly` client (PROCEDURE §2 item 4): no run row, no
lock, no write.

- **The shape.** The operator states each covered column's shape: two
  columns, naming the legacy column (`--source`), or in place (`--in-place`).
  A column whose shape is not stated is verified in place, and its strict
  gate is not determinable: nothing read here tells a two-column table no
  run has reached from an in-place table of NULLs. Where the state tables
  exist, each column verified in place is compared with the `encrypt` runs
  whose `config` covers it, those with the latest `started_at` (all of
  them, where several share it): if any names a legacy column, the report
  warns and that column's strict gate is not determinable, whatever was
  stated. With none of the state tables, nothing is compared, refused or
  created, and the report says so (§14.6's precedent).
- **The census.** One keyset pass over the table, rate-limited as a run is
  (§5.3), classifies every value of every covered column from its stored
  bytes, without a key, by §6.2's table: the same `encrypt.classify` a
  run's batch calls, so `verify` and `encrypt` cannot classify a row
  differently. Each `current` value is also counted under its
  `(suite_id, key_id)` from the core's header accessor (`read_header`, D-1
  in PROCEDURE §11). A reserved-version value is not an envelope to
  `is_ciphertext`, so it is `pending` in place, `anomalous` in two columns,
  and under no key (§8).
- **The sample.** `N` rows chosen uniformly at random among the rows the
  pass scanned (reservoir sampling, Algorithm R). After the pass, in chunks:
  each chunk's stored target values and tenant are read again by key, then
  its legacy values by the ORM's ordinary read, and each `current` value is
  decrypted through the adapter's read path, under the row's tenant for a
  tenant-bound column (§5.5). In the two-column shape, the plaintext is
  compared with the legacy value as the adapter's write path converts it
  (`codec.to_bytes`, which `Encrypted.get_db_prep_value` encrypts): the
  value an `encrypt` run would have sealed. The two renderings are compared
  byte for byte, not as values (§8).

Only counts, codes and header identifiers leave this module: never a value,
an envelope or an index value (§9 item 5). A `key_id` is the header's key
identifier, which §8 asks the census to report; it is not key material.

**Not a snapshot.** The pass runs while the application writes, so its
counts are exact only for rows no one wrote during it (§8). The sample's
two reads of a chunk are separate statements: a write between them can
still show as a mismatch, and a second run does not repeat it.
"""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from django.db import Error as DatabaseError
from django.db import connections, router
from fieldseal import read_header

from .. import codec
from ..apps import get_client, get_settings
from ..context import tenant_scope
from ..fields import Encrypted
from ..query import FieldsealQuerySet
from . import BackfillError, cursor, state
from .encrypt import Limits, _error_code, _tenant_field, classify
from .legacy import Unreadable
from .legacy import checked as legacy_checked
from .legacy import read as legacy_read
from .ratelimit import TokenBucket

#: PROCEDURE §8's default `N`.
DEFAULT_N = 1000

METHOD = ("reservoir sampling (Algorithm R) over one keyset pass of the "
          "table, uniform among every row the pass scanned")


@dataclass(frozen=True)
class VerifyPlan:
    """A table, its key, the columns `verify` covers, and how to read them."""

    model: Any
    alias: str
    pk: Any
    #: `(Encrypted field, legacy source field or None)`: a source is named
    #: for the two-column shape while the legacy column still exists (§8).
    targets: list[tuple[Any, Any]]
    #: The tenant column (a model field) and its §5.5 type, or None when no
    #: covered column is tenant-bound.
    tenant: Any = None
    tenant_kind: str | None = None
    #: The covered columns the operator declared in place (§8): with the
    #: columns a source names, the columns whose shape is stated.
    in_place: frozenset[str] = frozenset()


@dataclass
class ColumnResult:
    """One covered column's shape, census and sample (§8)."""

    column: str
    column_uuid: str
    #: The legacy column the operator named, which makes the column's shape
    #: two columns, or None: in place.
    legacy: str | None = None
    #: Whether the operator stated the shape: a legacy column named, or the
    #: column declared in place. An unstated shape is verified in place and
    #: its strict gate is not determinable (§8).
    stated: bool = False
    #: The legacy column the most recent `encrypt` runs covering this column
    #: recorded for it (one of them, where several share the latest
    #: `started_at`), when it is verified in place: the shape verified may
    #: not be the column's, so its strict gate is not determinable (§8).
    recorded_source: str | None = None
    # -- the census, over every row scanned: §6.2's four classes
    current: int = 0
    null: int = 0
    pending: int = 0
    anomalous: int = 0
    #: `current` values per `(suite_id, key_id)`, both in lowercase hex.
    by_key: dict[tuple[str, str], int] = field(default_factory=dict)
    # -- the sample, over the sampled rows still there when it read them
    sampled: int = 0
    sampled_null: int = 0
    #: Sampled values that are not `current`: not decrypted, and not a
    #: mismatch; the census counts them (§8).
    sampled_not_current: int = 0
    decrypted: int = 0
    #: Of `decrypted`, those compared with the legacy value, and those that
    #: differed from it.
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
        """The census half of §8's strict-switch row."""
        return not (self.pending or self.anomalous)


@dataclass
class VerifyResult:
    table: str
    n: int
    method: str
    rows_scanned: int
    rows_sampled: int
    #: Sampled rows gone by the time the sample read them again: nothing was
    #: decrypted or compared for them.
    rows_gone: int
    columns: list[ColumnResult]
    #: False when none of the state tables exists, so the shape was compared
    #: with no earlier run (§8, after §14.6). The report says so.
    state_tables: bool = True

    @property
    def sample_clean(self) -> bool:
        """No failure and no mismatch in the sample: the default exit."""
        return not any(c.mismatched or c.failed for c in self.columns)

    @property
    def strict_gate(self) -> bool:
        """Every requirement of §8's strict-switch row this command can
        see, in every covered column: zero `pending` and zero `anomalous`,
        a clean sample, and a shape stated and not contradicted. The third
        input, the plaintext-read count, is per process and not visible
        here."""
        return self.sample_clean and all(
            c.census_clean and c.shape_known for c in self.columns)


def plan(model: Any, columns: list[str] | None,
         sources: dict[str, str] | None = None,
         tenant: str | None = None,
         in_place: list[str] | None = None) -> VerifyPlan:
    """Resolve and check what `verify` over `model` would read. Reads
    nothing from the table.

    Refused: a client that is not `readonly` (§2 item 4); a column that is
    not an `Encrypted` column of the model; a legacy column that is not a
    plaintext column of it; a column declared in place that is not covered,
    or that a legacy column is also named for; and, as for a run (§5.5), a
    tenant-bound column
    with no tenant column, or a tenant column with no tenant-bound column.
    """
    name = model.__name__
    sources = sources or {}
    encrypted = {f.name: f for f in model._meta.fields
                 if isinstance(f, Encrypted)}
    names = list(encrypted) if columns is None else columns
    if not names:
        raise BackfillError(f"{name} declares no Encrypted column.")
    unknown = sorted(set(names) - set(encrypted))
    if unknown:
        raise BackfillError(
            f"{', '.join(unknown)}: not an Encrypted column of {name}.")
    repeated = sorted({c for c in names if names.count(c) > 1})
    if repeated:
        raise BackfillError(
            f"{', '.join(repeated)}: named more than once in --columns.")
    stray = sorted(set(sources) - set(names))
    if stray:
        raise BackfillError(
            f"--source names {', '.join(stray)}, which this verify does not "
            "cover.")
    declared = set(in_place or [])
    stray = sorted(declared - set(names))
    if stray:
        raise BackfillError(
            f"--in-place names {', '.join(stray)}, which this verify does "
            "not cover.")
    both = sorted(declared & set(sources))
    if both:
        raise BackfillError(
            f"{', '.join(both)}: named with both --source and --in-place. A "
            "column has one shape (PROCEDURE §6.1, §8).")

    client = get_client()
    if client.read_mode != "readonly":
        # With a supplied client, FIELDSEAL['READ_MODE'] is refused (#322),
        # so the remedy is in the client the CLIENT setting builds.
        remedy = ("Build the client FIELDSEAL['CLIENT'] supplies with "
                  "read_mode='readonly'"
                  if "CLIENT" in get_settings()
                  else "Set FIELDSEAL['READ_MODE'] = 'readonly'")
        raise BackfillError(
            f"the client is `{client.read_mode}`, and verify runs under a "
            f"`readonly` client, which cannot write (PROCEDURE §2 item 4). "
            f"{remedy} for this process.")

    plain = {f.name: f for f in model._meta.concrete_fields
             if not isinstance(f, Encrypted)}
    targets = []
    for column in names:
        source = None
        if column in sources:
            source = plain.get(sources[column])
            if source is None:
                raise BackfillError(
                    f"--source {column}={sources[column]}: {sources[column]} "
                    f"is not a plaintext column of {name}.")
        targets.append((encrypted[column], source))

    tenant_field, tenant_kind = _tenant_field(model, tenant)
    bound = [f.name for f, _ in targets if f._is_tenant_bound()]
    if bound and tenant_field is None:
        raise BackfillError(
            f"{', '.join(bound)} of {name} is tenant-bound, and this verify "
            "names no tenant column for it. The sample decrypts each value "
            "under its row's own tenant, which the procedure takes from a "
            "column of the row: name it with --tenant FIELD (PROCEDURE §5.5, "
            "§8).")
    if tenant_field is not None and not bound:
        raise BackfillError(
            f"--tenant {tenant}: no column this verify covers is "
            "tenant-bound, and a column that is not tenant-bound has no "
            "tenant column (PROCEDURE §5.5).")

    pk, _ = cursor.key_field(model)
    return VerifyPlan(model=model, alias=router.db_for_write(model), pk=pk,
                      targets=targets, tenant=tenant_field,
                      tenant_kind=tenant_kind,
                      in_place=frozenset(declared))


def run(p: VerifyPlan, n: int = DEFAULT_N, limits: Limits | None = None, *,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> VerifyResult:
    """§8 over `p`: the shape, the census in one pass, then the sample."""
    if n < 1:
        raise BackfillError("--sample must be at least 1 (PROCEDURE §8).")
    limits = limits or Limits()
    rng = rng or random.SystemRandom()
    connection = connections[p.alias]
    client = get_client()
    if client.read_mode != "readonly":
        # Checked again here: a client rebuilt since `plan` could write.
        raise BackfillError(
            "verify runs under a `readonly` client (PROCEDURE §2 item 4).")
    results = [ColumnResult(column=t.name, column_uuid=t.column_uuid.hex(),
                            legacy=None if s is None else s.name,
                            stated=s is not None or t.name in p.in_place)
               for t, s in p.targets]
    tables = _check_shape(p, connection, results)
    bucket = TokenBucket(limits.rows_per_second, limits.batch_size,
                         clock, sleep)
    reservoir: list[Any] = []
    scanned = 0
    after = None
    while True:
        bucket.take(limits.batch_size)
        rows = cursor.select_batch(
            connection, p.model, p.pk, p.targets, after=after,
            limit=limits.batch_size, lock=False, tenant=p.tenant)
        for row in rows:
            for i, ((target, source), result) in enumerate(
                    zip(p.targets, results, strict=True)):
                _tally(result, row, i, target, source, client.is_ciphertext)
            scanned += 1
            # Algorithm R: the k-th row replaces a uniformly chosen slot
            # with probability n/k. Only the key is kept: the sample reads
            # the row again (§8).
            if len(reservoir) < n:
                reservoir.append(row.key)
            else:
                j = rng.randrange(scanned)
                if j < n:
                    reservoir[j] = row.key
        if len(rows) < limits.batch_size:
            break
        after = rows[-1].key

    gone = 0
    names = [s.name for _, s in p.targets if s is not None]
    for at in range(0, len(reservoir), limits.batch_size):
        keys = reservoir[at:at + limits.batch_size]
        bucket.take(len(keys))
        # The stored target values and tenant again, then the legacy
        # values: the value decrypted and the value it is compared with are
        # read together, not hours apart (§8).
        fresh = {row.key: row for row in _reselect(p, connection, keys)}
        legacy = _legacy_values(p, keys, names)
        for key in keys:
            again = fresh.get(key)
            record = None if legacy is None else legacy.get(key)
            if again is None or (legacy is not None and record is None):
                gone += 1
                continue
            if record is not None and _nulled_since(p, again, record, names):
                # A legacy value read as NULL that the re-select, run just
                # before the legacy read, saw hold a value: the application
                # may have set it NULL in between, which is not a misread
                # (review of #452). Selected again after the read, the row
                # says which.
                again = next(iter(_reselect(p, connection, [key])), None)
                if again is None:
                    gone += 1
                    continue
            for i, ((target, source), result) in enumerate(
                    zip(p.targets, results, strict=True)):
                _sample(p, connection, again, i, target, source, result,
                        None if record is None or source is None
                        else legacy_checked(
                            source, record[names.index(source.name)],
                            again.source_null[i],
                            bool(again.source_misread)
                            and again.source_misread[i]),
                        client.is_ciphertext)
    return VerifyResult(table=p.model.__name__, n=n, method=METHOD,
                        rows_scanned=scanned, rows_sampled=len(reservoir),
                        rows_gone=gone, columns=results,
                        state_tables=tables)


def _check_shape(p: VerifyPlan, connection: Any,
                 results: list[ColumnResult]) -> bool:
    """§8's shape check. Returns False when none of the state tables
    exists, which is said and not refused (§14.6's precedent); refuses as
    §3 does when only some exist. Reads only.

    Per column verified in place: the `encrypt` runs whose `config` covers
    it, those with the latest `started_at`. `started_at` has one-second
    resolution, so several runs can share it; §8 takes them all rather than
    choosing among them, and any that recorded a legacy column makes the
    shape not determinable. A run that does not cover a column says nothing
    about it."""
    if state.has_no_tables(connection):
        return False
    state.require_tables(connection)
    table_uuid = p.model.fieldseal.table_uuid_bytes.hex()
    with connection.cursor() as cur:
        cur.execute(
            f"SELECT started_at, config FROM {state.RUNS} "
            "WHERE table_uuid = %s AND job = 'encrypt'", [table_uuid])
        runs = cur.fetchall()
    # Per column_uuid: the latest started_at covering it, and the sources
    # every run at that started_at recorded for it.
    latest: dict[str, tuple[str, set[str]]] = {}
    for started_at, config in runs:
        for entry in json.loads(config)["columns"]:
            uuid, source = entry["column_uuid"], entry.get("source")
            seen = latest.get(uuid)
            if seen is None or started_at > seen[0]:
                seen = latest[uuid] = (started_at, set())
            elif started_at < seen[0]:
                continue
            if source is not None:
                seen[1].add(str(source))
    # `config` names a column by its database name (§4); the report names
    # the model field where one still has it.
    fields = {f.column: f.name for f in p.model._meta.concrete_fields}
    for result in results:
        if result.legacy is not None or result.column_uuid not in latest:
            continue
        recorded = sorted(latest[result.column_uuid][1])
        if recorded:
            result.recorded_source = fields.get(recorded[0], recorded[0])
    return True


def _tally(result: ColumnResult, row: cursor.Row, i: int, target: Any,
           source: Any, is_ciphertext: Callable[[bytes], bool]) -> None:
    """The census of one stored value (§8): its §6.2 class, by the
    classifier a run uses, and a `current` value's key."""
    kind = classify(row, i, target, source is not None, is_ciphertext)
    setattr(result, kind, getattr(result, kind) + 1)
    if kind != "current":
        return
    blob = cursor.stored_bytes(row.stored[i], target.storage)
    header = None if blob is None else read_header(blob)
    if header is None:  # pragma: no cover - is_ciphertext said it is one
        return
    key = (f"{header.suite_id:04x}", bytes(header.key_id).hex())
    result.by_key[key] = result.by_key.get(key, 0) + 1


def _reselect(p: VerifyPlan, connection: Any,
              keys: list[Any]) -> list[cursor.Row]:
    """The stored target values and tenant of the rows `keys`, by key."""
    if not keys:
        return []
    q = connection.ops.quote_name
    marks = ", ".join(["%s"] * len(keys))
    where = (f"{q(p.pk.column)} IN ({marks})",
             [p.pk.get_db_prep_value(k, connection) for k in keys])
    return cursor.select_batch(
        connection, p.model, p.pk, p.targets, after=None, limit=len(keys),
        lock=False, tenant=p.tenant, where=where)


def _nulled_since(p: VerifyPlan, row: cursor.Row, record: tuple[Any, ...],
                  names: list[str]) -> bool:
    """Whether some legacy value of `record` read as NULL where `row`, the
    re-select made before that read, saw the column hold a value."""
    return any(
        source is not None and row.source_null[i] is False
        and record[names.index(source.name)] is None
        for i, (_, source) in enumerate(p.targets))


def _legacy_values(p: VerifyPlan, keys: list[Any], names: list[str],
                   ) -> dict[Any, tuple[Any, ...]] | None:
    """The rows' legacy columns, by the ORM's ordinary read (§6.3 step 1),
    or None when no covered column names one. Not the default manager,
    which may hide rows (a soft-delete manager) that the raw select saw. A
    value the client cannot convert is an `Unreadable` in its own row and
    field, as in a run (#436)."""
    if not names:
        return None
    queryset = FieldsealQuerySet(model=p.model, using=p.alias)
    return legacy_read(queryset, keys, names)


def _sample(p: VerifyPlan, connection: Any, row: cursor.Row, i: int,
            target: Any, source: Any, result: ColumnResult, legacy: Any,
            is_ciphertext: Callable[[bytes], bool]) -> None:
    """One sampled value: decrypt it if it is `current`, and compare it
    with its legacy value where the operator named one."""
    result.sampled += 1
    stored = row.stored[i]
    if stored is None:
        result.sampled_null += 1
        return
    blob = cursor.stored_bytes(stored, target.storage)
    if blob is None or not is_ciphertext(blob):
        # The census counts it: a `pending` two-column row is not a
        # mismatch, and there is nothing here to decrypt (§8).
        result.sampled_not_current += 1
        return
    try:
        if target._is_tenant_bound():
            tenant = cursor.tenant_bytes(p.tenant_kind or "", row.tenant)
            if tenant is None:
                _fail(result, "CONTEXT_UNAVAILABLE")
                return
            with tenant_scope(tenant):
                value = target.from_db_value(stored, None, connection)
        else:
            value = target.from_db_value(stored, None, connection)
    except DatabaseError:
        raise
    except Exception as e:  # noqa: BLE001 - a value failure, by its code
        _fail(result, _error_code(e))
        return
    result.decrypted += 1
    if source is None:
        return
    if isinstance(legacy, Unreadable):
        # A legacy value the client cannot convert is a failure with its
        # code, not a mismatch, and the sample goes on (§8, #436).
        _fail(result, legacy.code)
        return
    if legacy is None:
        # The legacy column is NULL and the target holds a value: they
        # disagree, and there is nothing to convert.
        result.compared += 1
        result.mismatched += 1
        return
    try:
        # What `Encrypted.get_db_prep_value` encrypts: the legacy value as
        # the adapter's write path converts it (§6.3 step 2). A refusal is
        # a failure with its code, never a mismatch, and carries no value.
        same = renders_alike(target.inner, legacy, value)
    except DatabaseError:
        raise
    except Exception as e:  # noqa: BLE001 - a value failure, by its code
        _fail(result, _error_code(e))
        return
    result.compared += 1
    if not same:
        result.mismatched += 1


def renders_alike(inner: Any, legacy: Any, value: Any) -> bool:
    """§8's comparison: the spec §3.6 rendering of the legacy value as the
    write path converts it, byte for byte against the decrypted value's.
    Bytes, not values, so that every frontend finds the same mismatches:
    `-0.0` and `0.0` are equal as values and render differently."""
    return bytes(codec.to_bytes(inner, legacy)) == bytes(
        codec.to_bytes(inner, value))


def _fail(result: ColumnResult, code: str) -> None:
    result.failed[code] = result.failed.get(code, 0) + 1
