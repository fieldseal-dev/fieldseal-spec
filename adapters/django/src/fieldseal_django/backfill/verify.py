"""`verify` (PROCEDURE §8): a census of every row and a sampled decrypt.

Reads only, under a `readonly` client (PROCEDURE §2 item 4): no run row, no
lock, no write. One keyset pass over the table, rate-limited as a run is
(§5.3), does both parts at once:

- **The census.** Every value of every covered column is classified from
  its stored bytes, without a key: NULL, envelope or not an envelope, and
  each envelope counted under its `(suite_id, key_id)` from the core's
  header accessor (`read_header`, D-1 in PROCEDURE §11). A reserved-version
  value is not an envelope to the accessor, so it is counted as a
  non-envelope and under no key (§7.1).
- **The sample.** `N` rows chosen uniformly at random among the rows the
  pass scanned (reservoir sampling, Algorithm R). After the pass, each
  envelope in a sampled row is decrypted through the adapter's read path,
  under the row's tenant for a tenant-bound column (§5.5); in the
  two-column shape, where the operator names the legacy column, the result
  is compared with the legacy value read through the ORM.

Only counts, codes and header identifiers leave this module: never a value,
an envelope or an index value (§9 item 5). A `key_id` is the header's key
identifier, which §8 asks the census to report; it is not key material.

**Not a snapshot.** The pass runs while the application writes, so its
counts are exact only for rows no one wrote during it (§8). The sample
decrypts the bytes the pass read, and reads the legacy value when it
compares, so a row the application rewrote in between can show as a
mismatch: run it again before acting on one.
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from django.db import Error as DatabaseError
from django.db import connections, router
from fieldseal import read_header

from ..apps import get_client, get_settings
from ..context import tenant_scope
from ..fields import Encrypted
from ..query import FieldsealQuerySet
from . import BackfillError, cursor
from .encrypt import Limits, _error_code, _tenant_field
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


@dataclass
class ColumnResult:
    """One covered column's census and sample (§8)."""

    column: str
    column_uuid: str
    #: The legacy column the sample compares with, or None.
    legacy: str | None = None
    # -- the census, over every row scanned
    null: int = 0
    envelopes: int = 0
    not_envelopes: int = 0
    #: Envelopes per `(suite_id, key_id)`, both in lowercase hex.
    by_key: dict[tuple[str, str], int] = field(default_factory=dict)
    # -- the sample, over the sampled rows
    sampled: int = 0
    sampled_null: int = 0
    sampled_not_envelopes: int = 0
    decrypted: int = 0
    #: Of `decrypted`, those compared with the legacy value, and those that
    #: differed from it.
    compared: int = 0
    mismatched: int = 0
    failed: dict[str, int] = field(default_factory=dict)


@dataclass
class VerifyResult:
    n: int
    method: str
    rows_scanned: int
    rows_sampled: int
    #: Sampled rows gone by the time the legacy value was read: their
    #: decrypt counts, and nothing was compared for them.
    rows_gone: int
    columns: list[ColumnResult]

    @property
    def sample_clean(self) -> bool:
        """No failure and no mismatch in the sample."""
        return not any(c.mismatched or c.failed for c in self.columns)

    @property
    def strict_gate(self) -> bool:
        """The two parts of §8's first row this command can see: zero
        non-envelopes in every column, and a clean sample. The third, the
        plaintext-read count, is per process and not visible here."""
        return (self.sample_clean
                and not any(c.not_envelopes for c in self.columns))


def plan(model: Any, columns: list[str] | None,
         sources: dict[str, str] | None = None,
         tenant: str | None = None) -> VerifyPlan:
    """Resolve and check what `verify` over `model` would read. Reads
    nothing from the table.

    Refused: a client that is not `readonly` (§2 item 4); a column that is
    not an `Encrypted` column of the model; a legacy column that is not a
    plaintext column of it; and, as for a run (§5.5), a tenant-bound column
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
                      tenant_kind=tenant_kind)


def run(p: VerifyPlan, n: int = DEFAULT_N, limits: Limits | None = None, *,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep) -> VerifyResult:
    """§8 over `p`: the census and the sample, in one pass."""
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
    bucket = TokenBucket(limits.rows_per_second, limits.batch_size,
                         clock, sleep)
    results = [ColumnResult(column=t.name, column_uuid=t.column_uuid.hex(),
                            legacy=None if s is None else s.name)
               for t, s in p.targets]
    reservoir: list[cursor.Row] = []
    scanned = 0
    after = None
    while True:
        bucket.take(limits.batch_size)
        rows = cursor.select_batch(
            connection, p.model, p.pk, p.targets, after=after,
            limit=limits.batch_size, lock=False, tenant=p.tenant)
        for row in rows:
            for (target, _), result, stored in zip(
                    p.targets, results, row.stored, strict=True):
                _tally(result, target, stored)
            scanned += 1
            if len(reservoir) < n:
                reservoir.append(row)
            else:
                j = rng.randrange(scanned)
                if j < n:
                    reservoir[j] = row
        if len(rows) < limits.batch_size:
            break
        after = rows[-1].key

    legacy = _legacy_values(p, reservoir, limits.batch_size)
    gone = 0
    for row in reservoir:
        bucket.take(1)
        record = legacy.get(row.key) if legacy is not None else None
        if legacy is not None and record is None:
            gone += 1
        for i, ((target, source), result) in enumerate(
                zip(p.targets, results, strict=True)):
            _sample(p, row, i, target, source, result, record)
    return VerifyResult(n=n, method=METHOD, rows_scanned=scanned,
                        rows_sampled=len(reservoir), rows_gone=gone,
                        columns=results)


def _tally(result: ColumnResult, target: Any, stored: Any) -> None:
    """The census of one stored value (§8), from its bytes alone."""
    if stored is None:
        result.null += 1
        return
    blob = cursor.stored_bytes(stored, target.storage)
    header = None if blob is None else read_header(blob)
    if header is None:
        # Not an envelope: plaintext, damage, or a newer format version
        # (spec §3.4), which is under no `(suite_id, key_id)`.
        result.not_envelopes += 1
        return
    result.envelopes += 1
    key = (f"{header.suite_id:04x}", bytes(header.key_id).hex())
    result.by_key[key] = result.by_key.get(key, 0) + 1


def _legacy_values(p: VerifyPlan, rows: list[cursor.Row],
                   chunk: int) -> dict[Any, tuple[Any, ...]] | None:
    """The sampled rows' legacy columns, by the ORM's ordinary read, or None
    when no covered column names one. Not the default manager, which may
    hide rows (a soft-delete manager) that the pass's raw select saw."""
    names = [s.name for _, s in p.targets if s is not None]
    if not names:
        return None
    queryset = FieldsealQuerySet(model=p.model, using=p.alias)
    keys = [row.key for row in rows]
    found: dict[Any, tuple[Any, ...]] = {}
    for at in range(0, len(keys), chunk):
        for record in queryset.filter(pk__in=keys[at:at + chunk]).values_list(
                "pk", *names):
            found[record[0]] = record[1:]
    return found


def _sample(p: VerifyPlan, row: cursor.Row, i: int, target: Any,
            source: Any, result: ColumnResult,
            record: tuple[Any, ...] | None) -> None:
    """One sampled value: decrypt it if it is an envelope, and compare it
    with its legacy value where there is one."""
    result.sampled += 1
    stored = row.stored[i]
    if stored is None:
        result.sampled_null += 1
        return
    blob = cursor.stored_bytes(stored, target.storage)
    if blob is None or read_header(blob) is None:
        # The census counts it; there is nothing here to decrypt.
        result.sampled_not_envelopes += 1
        return
    connection = connections[p.alias]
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
    if source is None or record is None:
        return
    names = [s.name for _, s in p.targets if s is not None]
    result.compared += 1
    if value != record[names.index(source.name)]:
        result.mismatched += 1


def _fail(result: ColumnResult, code: str) -> None:
    result.failed[code] = result.failed.get(code, 0) + 1
