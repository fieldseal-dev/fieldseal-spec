"""The `encrypt` job (PROCEDURE §5, §6): plaintext becomes envelopes.

One batch is one transaction: claim the run, select and lock the rows, read
each target column's stored bytes, classify with `is_ciphertext` alone, write
the pending values through `FieldsealQuerySet.bulk_update` so the envelope
and its blind index go in one statement, and record the counts and the
cursor. A process killed at any point leaves the whole batch or none of it.

**What this frontend does not do.** It takes a tenant only from a column of
the row (PROCEDURE §5.5, #244): one tenant field per run, named by the
operator and applied to every tenant-bound target. A tenant that is not in
the row (a schema per tenant, a join) cannot be backfilled, and a tenant the
process already had bound is never used, since one carried over from
elsewhere is a guess (§6.3). Replication-lag throttling is not implemented.
"""

from __future__ import annotations

import base64
import json
import math
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any

from django.core.exceptions import ValidationError
from django.db import Error as DatabaseError
from django.db import connections, router, transaction
from fieldseal import read_header
from fieldseal.errors import FieldsealError, InvalidArgument

from .. import __version__
from ..apps import get_client, get_settings
from ..context import tenant_scope
from ..errors import FieldsealNotSupported
from ..fields import Encrypted, index_siblings, resolved_index_id
from ..query import FieldsealManager, FieldsealQuerySet
from . import PROCEDURE_VERSION, BackfillError, config, cursor, state
from .confighash import sha256_hex
from .legacy import Unreadable
from .legacy import checked as legacy_checked
from .legacy import read as legacy_read
from .ratelimit import TokenBucket

#: PROCEDURE §7.4: the codes a core error may be recorded under.
_CORE_CODES = frozenset({
    "KEY_UNAVAILABLE", "SUITE_NOT_ALLOWED", "AAD_MISMATCH", "TAG_INVALID",
    "COMMITMENT_INVALID", "UNKNOWN_FORMAT_VERSION", "NOT_CIPHERTEXT",
    "LENGTH_EXCEEDED", "SUITE_PROVISIONAL", "MODE_VIOLATION",
    "CONTEXT_LENGTH_EXCEEDED", "INVALID_ARGUMENT",
})

#: PROCEDURE §5.4: consecutive database errors before the process exits.
_MAX_DB_ERRORS = 8

#: PROCEDURE §5.3: the least `sqlite_yield`. SQLite's default busy handler,
#: which a waiting writer sleeps in, sleeps at most 100 ms between retries
#: (`sqliteDefaultBusyCallback` in SQLite's `src/main.c`), so a shorter gap
#: can pass with no retry inside it.
MIN_SQLITE_YIELD = 0.1


@dataclass(frozen=True)
class Limits:
    """The operator settings. Not stored, not hashed, changeable on resume."""

    batch_size: int = 200
    rows_per_second: float = 200.0
    max_failures: int = 100
    #: Seconds between one batch's commit and the next batch's begin, on
    #: SQLite only (PROCEDURE §5.2 step 9, #370).
    sqlite_yield: float = 0.25
    #: The hold target (PROCEDURE §5.3): the time a batch should hold its
    #: locks. `batch_size` is the cap on a batch's rows.
    batch_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.batch_size < 1:
            raise BackfillError("--batch-size must be at least 1")
        if not (math.isfinite(self.batch_seconds)
                and self.batch_seconds > 0):
            raise BackfillError(
                "--batch-seconds must be a finite number greater than 0: "
                "it is the time a batch should hold its locks, and sizes "
                "every batch (PROCEDURE §5.3).")
        if not (math.isfinite(self.sqlite_yield)
                and self.sqlite_yield >= MIN_SQLITE_YIELD):
            raise BackfillError(
                f"--sqlite-yield must be at least {MIN_SQLITE_YIELD:g} "
                "seconds: a shorter gap between batches can pass without a "
                "waiting writer's retry, and the writer then waits out the "
                "whole run (PROCEDURE §5.2 step 9).")
        # Infinity is refused with zero and NaN: the bucket would refill to
        # full on every call, which is the unlimited setting by another name.
        if not (self.rows_per_second > 0
                and math.isfinite(self.rows_per_second)):
            raise BackfillError(
                "--rows-per-second must be greater than 0. There is always "
                "a limit (PROCEDURE §5.3).")
        if self.max_failures < 1:
            raise BackfillError("--max-failures must be at least 1")


@dataclass
class Hooks:
    """Points a test stops or interleaves a run at. Unused in production."""

    after_select: Callable[[list[cursor.Row]], None] | None = None
    before_commit: Callable[[int], None] | None = None
    between_batches: Callable[[int], None] | None = None


@dataclass(frozen=True)
class Plan:
    """A table, its key, its target columns and the `config` they make."""

    model: Any
    alias: str
    pk: Any
    key_type: str
    #: `(Encrypted field, legacy source field or None)`.
    targets: list[tuple[Any, Any]]
    config: dict[str, Any]
    config_text: str
    config_hash: str
    #: The run's tenant column (a model field) and its §5.5 type, or None
    #: when no target is tenant-bound.
    tenant: Any = None
    tenant_kind: str | None = None
    #: `encrypt`, `rotate`, `reindex` or `clear`.
    job: str = "encrypt"
    #: For `reindex`, one `(index column, index_id)` per target, in the
    #: order of `targets` (PROCEDURE §13.1). Empty for `encrypt`.
    index_targets: list[tuple[Any, str]] = field(default_factory=list)
    #: For `clear`, per target, every declared index's `(index column,
    #: index_id)`, serving and building (PROCEDURE §14.1). Empty otherwise.
    clear_indexes: list[list[tuple[Any, str]]] = field(default_factory=list)
    #: For a `clear` run by tenant, the tenant's `tenant_id` bytes (§5.5);
    #: None for a run over all rows, and for every other job (§14.2).
    scope: bytes | None = None
    #: The prefilter a `clear` run adds to its select (§14.2), or None.
    scope_where: tuple[str, list[Any]] | None = None

    @property
    def select_index_columns(self) -> list[Any] | None:
        """The index columns a batch selects: `reindex`'s targets, or every
        declared index column of every `clear` target, flattened in target
        order (§5.2 step 4)."""
        if self.job == "clear":
            return [c for group in self.clear_indexes for c, _ in group]
        return [c for c, _ in self.index_targets] or None

    @property
    def prefilter_line(self) -> str | None:
        """§14.2: a `clear` run states at start whether its select is
        prefiltered, and how. Names the column, never the tenant."""
        if self.job != "clear":
            return None
        if self.scope_where is None:
            return "prefilter: none (every row is in the scope)"
        column = self.tenant.column if self.tenant is not None else "?"
        return (f"prefilter: an equality on {column} in the select; each "
                "selected row is then compared with the scope byte for "
                "byte, and a row outside it is skipped (PROCEDURE §14.2)")

    def in_scope(self, row: cursor.Row) -> bool:
        """§14.2: the row's tenant column, rendered as §5.5 says, equals the
        scope's tenant, byte for byte. Every row, for a run over all rows."""
        if self.scope is None:
            return True
        return cursor.tenant_bytes(self.tenant_kind or "",
                                   row.tenant) == self.scope


@dataclass
class Outcome:
    """What one process did, for the final report (PROCEDURE §9 item 4)."""

    run: state.Run
    resumed: bool
    stopped_by_max_failures: bool
    process_rows: int
    process_seconds: float
    #: This process's smallest and largest batch (rows processed) and its
    #: longest hold in seconds (PROCEDURE §5.3, §9 item 4). None: no batch
    #: committed.
    batch_rows_min: int | None = None
    batch_rows_max: int | None = None
    max_batch_seconds: float | None = None
    failures_by_code: dict[str, int] = field(default_factory=dict)
    #: The run's per-column counts (§3), by `column_uuid`.
    column_counts: dict[str, dict[str, int]] = field(default_factory=dict)


def plan(model: Any, columns: list[str] | None,
         sources: dict[str, str], tenant: str | None = None) -> Plan:
    """Resolve and check what a run over `model` would do. Writes nothing.

    `tenant` is the model field that holds each row's tenant (PROCEDURE
    §5.5). This frontend takes one per run and applies it to every
    tenant-bound target.
    """
    return _plan(model, columns, sources, tenant)


def _plan(model: Any, columns: list[str] | None, sources: dict[str, str],
          tenant: str | None,
          members: dict[str, dict[str, str] | None] | None = None,
          *,
          job: str = "encrypt",
          reindex: dict[str, str] | None = None,
          check: bool = False,
          scope_text: str | None = None,
          scope_hex: str | None = None,
          all_rows: bool = False) -> Plan:
    """`plan`. A resume passes `members`, each column's `tenant` member as
    `plan_for` computed it from the live fields; the start refusals that say
    a tenant is missing or unused are then not made, because the comparison
    names the member.

    For `job="reindex"`, `reindex` maps each target field's name to its
    target `index_id` (PROCEDURE §13.1). `check` is §13.5's sample check,
    which writes nothing: it takes any read mode, and a target that serves
    lookups.

    For `job="clear"`, `scope_text` or `scope_hex` is the tenant the run
    clears, or `all_rows` says it clears every row (PROCEDURE §14.2); with
    `check`, the plan is §14.5's check, which writes nothing.
    """
    name = model.__name__
    meta = getattr(model, "fieldseal", None)
    if meta is None:
        raise BackfillError(
            f"{name} has no `fieldseal = FieldsealMeta(table_uuid=...)`.")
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
            f"{', '.join(repeated)}: named more than once in the columns of "
            "this run. A column is converted once per run (PROCEDURE §3 keys "
            "its counts by column).")
    stray = sorted(set(sources) - set(names))
    if stray:
        raise BackfillError(
            f"--source names {', '.join(stray)}, which this run does not "
            "cover.")
    if sources and job != "encrypt":
        raise BackfillError(
            f"a {job} run reads no legacy column; it has no --source "
            "(PROCEDURE §4).")

    # A building index counts (#327): the job's `bulk_update` derives it
    # like the serving one, and only the manager does. `clear` writes NULL
    # and derives nothing, and `rotate` writes the envelope column alone and
    # never an index (§7.3, spec §5.8), so the manager is neither's concern.
    indexed = sorted(c for c in names if encrypted[c].indexes)
    if (indexed and job not in ("clear", "rotate")
            and not isinstance(model._default_manager, FieldsealManager)):
        raise BackfillError(
            f"{name}'s default manager is a "
            f"{type(model._default_manager).__name__}, not a FieldsealManager, "
            f"and {', '.join(indexed)} carries a blind index. The "
            "application's `update` and `bulk_update` through a plain "
            "manager leave the index stale (docs/12 §6, system check "
            "fieldseal.E008). Fix the manager before converting the table.")

    plain = {f.name: f for f in model._meta.concrete_fields
             if not isinstance(f, Encrypted)}
    targets = []
    for column in names:
        target = encrypted[column]
        source = None
        if column in sources:
            source = plain.get(sources[column])
            if source is None:
                raise BackfillError(
                    f"--source {column}={sources[column]}: {sources[column]} "
                    f"is not a plaintext column of {name}.")
        targets.append((target, source))
    index_targets = (_reindex_targets(model, targets, reindex or {}, check)
                     if job == "reindex" else [])

    client = get_client()
    mode = client.read_mode
    if mode == "readonly" and not check:
        raise BackfillError(
            f"the client is `readonly`, and `{job}` writes "
            "(PROCEDURE §2 item 4).")
    in_place = [f.name for f, s in targets if s is None]
    if job == "encrypt" and in_place and mode != "permissive":
        # With a supplied client, FIELDSEAL['READ_MODE'] is refused (#322),
        # so the remedy is in the client the CLIENT setting builds.
        remedy = ("Build the client FIELDSEAL['CLIENT'] supplies with "
                  "read_mode='permissive'"
                  if "CLIENT" in get_settings()
                  else "Set FIELDSEAL['READ_MODE'] = 'permissive'")
        raise BackfillError(
            f"{', '.join(in_place)}: encrypting in place reads the legacy "
            "value through the adapter, and in `strict` that read raises "
            f"NOT_CIPHERTEXT. {remedy} for this process, or name a legacy "
            "column with --source (PROCEDURE §2 item 4).")

    tenant_field, tenant_kind = _tenant_field(model, tenant)
    bound = [f.name for f, _ in targets if f._is_tenant_bound()]
    if members is None:
        if bound and tenant_field is None:
            raise BackfillError(
                f"{', '.join(bound)} of {name} is tenant-bound, and this run "
                "names no tenant column for it. A tenant-bound column is "
                "written under each row's own tenant, which the procedure "
                "takes from a column of the row: name it with "
                "--tenant FIELD (PROCEDURE §5.5).")
        if tenant_field is not None and not bound:
            raise BackfillError(
                f"--tenant {tenant}: no column of this run is tenant-bound, "
                "and a column that is not tenant-bound has no tenant column "
                "(PROCEDURE §5.5).")
    if members is None:
        recorded = (None if tenant_field is None else
                    {"column": tenant_field.column, "type": tenant_kind})
        members = {f.column_uuid.hex(): recorded if f._is_tenant_bound()
                   else None for f, _ in targets}
    if not any(members.values()):
        tenant_field = tenant_kind = None

    scope = scope_digest = None
    scope_where = None
    clear_indexes: list[list[tuple[Any, str]]] = []
    if job == "clear":
        scope, scope_where = _clear_scope(
            model, targets, tenant_field, tenant_kind,
            scope_text, scope_hex, all_rows)
        scope_digest = None if scope is None else sha256_hex(scope)
        clear_indexes = _clear_indexes(model, targets)

    pk, key_type = cursor.key_field(model)
    document = config.build(
        job=job,
        table_uuid=meta.table_uuid_bytes,
        # `reindex` and `clear` write no envelope (PROCEDURE §4).
        write_suite=(client.write_suite if job in ("encrypt", "rotate")
                     else None),
        cursor=[(pk.column, key_type)],
        targets=[(f, None if s is None else s.column,
                  members[f.column_uuid.hex()])
                 for f, s in targets],
        indexes=client.indexes,
        reindex={f.column_uuid.hex(): index_id
                 for (f, _), (_, index_id) in zip(
                     targets, index_targets, strict=True)}
        if job == "reindex" else None,
        scope=scope_digest,
    )
    text = config.serialize(document)
    return Plan(
        model=model,
        alias=router.db_for_write(model),
        pk=pk,
        key_type=key_type,
        targets=targets,
        config=document,
        config_text=text,
        config_hash=config.digest(text),
        tenant=tenant_field,
        tenant_kind=tenant_kind,
        job=job,
        index_targets=index_targets,
        clear_indexes=clear_indexes,
        scope=scope,
        scope_where=scope_where,
    )


def _reindex_targets(model: Any, targets: list[tuple[Any, Any]],
                     reindex: dict[str, str],
                     check: bool) -> list[tuple[Any, str]]:
    """PROCEDURE §13.1: each column's one target index, and its column.

    Refused: a target not declared on its column; one that serves lookups,
    read from the declaration (`Encrypted(index=...)` serves, an index in
    `building=[...]` does not, #327), except for the sample check, which
    writes nothing; and a target with no index column, or more than one,
    to write. Two targets on one column are refused where they are named
    (`reindex_plan`), since a mapping cannot hold them.
    """
    name = model.__name__
    out = []
    for target, source in targets:
        if source is not None:
            raise BackfillError(
                "a reindex run reads each value from its encrypted column; "
                "it has no --source (PROCEDURE §4).")
        index_id = reindex.get(target.name)
        if index_id is None:
            raise BackfillError(
                f"{name}.{target.name} is in this reindex run with no target "
                "index. Name one with --target FIELD=INDEX_ID "
                "(PROCEDURE §13.1).")
        declared = [d.index_id for d in target.indexes]
        if index_id not in declared:
            raise BackfillError(
                f"--target {target.name}={index_id}: {name}.{target.name} "
                f"declares no index {index_id!r} (it declares "
                f"{', '.join(map(repr, declared)) or 'none'}). The target is "
                "a building index declared beside the serving one, "
                "Encrypted(index=..., building=[BlindIndex(index_id=...)]) "
                "(PROCEDURE §13.1, docs/12 §7).")
        if (not check and target.index is not None
                and target.index.index_id == index_id):
            raise BackfillError(
                f"--target {target.name}={index_id}: {index_id!r} serves "
                f"{name}.{target.name}'s lookups (it is the column's index=). "
                "A reindex target must not serve lookups: until every row "
                "has it, a lookup through it misses every row the run has "
                "not reached, with nothing raised (PROCEDURE §13.1). Declare "
                "the new index in building=[...] and switch to it after the "
                "run (PROCEDURE §13.4).")
        columns = [s for s in index_siblings(model).get(target.name, ())
                   if resolved_index_id(s, target) == index_id]
        if len(columns) != 1:
            raise BackfillError(
                f"--target {target.name}={index_id}: {name} has "
                f"{len(columns)} index columns storing {index_id!r}, and a "
                "reindex run writes exactly one. Declare one "
                f"Encrypted.index_column({target.name!r}, "
                f"index_id={index_id!r}) (system checks fieldseal.E001, "
                "fieldseal.E003).")
        out.append((columns[0], index_id))
    return out


def reindex_plan(model: Any, targets: list[tuple[str, str]],
                 tenant: str | None = None, *, check: bool = False) -> Plan:
    """Resolve and check a `reindex` run over `model`. Writes nothing.

    `targets` is `(Encrypted field name, target index_id)` pairs as the
    operator named them (PROCEDURE §13.1); a column named twice is refused.
    With `check`, the plan is §13.5's sample check's.
    """
    seen: dict[str, str] = {}
    twice = []
    for column, index_id in targets:
        if column in seen:
            twice.append(f"{column} ({seen[column]!r} and {index_id!r})")
        seen.setdefault(column, index_id)
    if twice:
        raise BackfillError(
            f"{', '.join(twice)}: two targets on one column. A reindex run "
            "fills one index per column (PROCEDURE §13.1); run them one "
            "after the other.")
    if not seen:
        raise BackfillError(
            "a reindex run needs a target: --target FIELD=INDEX_ID "
            "(PROCEDURE §13.1).")
    return _plan(model, list(seen), {}, tenant, job="reindex",
                 reindex=seen, check=check)


def rotate_plan(model: Any, columns: list[str] | None,
                tenant: str | None = None) -> Plan:
    """Resolve and check a `rotate` run over `model` (PROCEDURE §7).
    Writes nothing.

    `rotate` reads no legacy column and writes no index, so its `config`
    records the client's write suite, no `source` and no index (§4).
    """
    return _plan(model, columns, {}, tenant, job="rotate")


def clear_plan(model: Any, columns: list[str] | None, tenant: str | None,
               *, scope: str | None = None, scope_hex: str | None = None,
               all_rows: bool = False, check: bool = False) -> Plan:
    """Resolve and check a `clear` run over `model` (PROCEDURE §14), or with
    `check` its check (§14.5). Writes nothing.

    `tenant` is the tenant column, and `scope` (text) or `scope_hex`
    (binary) the tenant whose rows are cleared; or `all_rows`, for columns
    that are not tenant-bound, whose one DEK scope is the whole column.
    """
    return _plan(model, columns, {}, tenant, job="clear", check=check,
                 scope_text=scope, scope_hex=scope_hex, all_rows=all_rows)


def _clear_scope(model: Any, targets: list[tuple[Any, Any]],
                 tenant_field: Any, tenant_kind: str | None,
                 scope_text: str | None, scope_hex: str | None,
                 all_rows: bool) -> tuple[bytes | None,
                                          tuple[str, list[Any]] | None]:
    """PROCEDURE §14.2: one run, one kind of scope. Returns the scope's
    `tenant_id` bytes and the prefilter, or `(None, None)` for all rows."""
    name = model.__name__
    bound = [f.name for f, _ in targets if f._is_tenant_bound()]
    unbound = [f.name for f, _ in targets if not f._is_tenant_bound()]
    given = scope_text is not None or scope_hex is not None
    if bound and unbound:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound and "
            f"{', '.join(unbound)} is not. A clear run clears one kind of "
            "scope, one tenant's rows or every row, so its columns are all "
            "tenant-bound under one tenant column or none is: name them "
            "with --columns and run one clear for each (PROCEDURE §14.2). "
            "Nothing was written.")
    if not bound:
        if given:
            raise BackfillError(
                "refused: no column of this run is tenant-bound, so its "
                "scope is every row (spec §5.2: the whole column is one DEK "
                "scope), and a tenant names nothing. Drop --scope and give "
                "--all-rows (PROCEDURE §14.2). Nothing was written.")
        if not all_rows:
            raise BackfillError(
                "refused: no column of this run is tenant-bound, so a clear "
                "run clears every row of the table. Say so with --all-rows "
                "(PROCEDURE §14.2). Nothing was written.")
        return None, None
    if all_rows:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound, and "
            "--all-rows would clear every tenant's index values. Name the "
            "tenant with --scope (or --scope-hex for a binary tenant "
            "column) (PROCEDURE §14.2). Nothing was written.")
    if not given:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound, and "
            "this run names no tenant to clear. Name it with --scope (or "
            "--scope-hex for a binary tenant column) (PROCEDURE §14.2). "
            "Nothing was written.")
    assert tenant_field is not None and tenant_kind is not None
    value = cursor.scope_value(tenant_kind, scope_text, scope_hex)
    scope = cursor.tenant_bytes(tenant_kind, value)
    assert scope is not None
    return scope, _prefilter(model, tenant_field, tenant_kind, value)


def _prefilter(model: Any, tenant_field: Any, kind: str,
               value: Any) -> tuple[str, list[Any]]:
    """The SQL condition a `clear` run adds to its select (§14.2).

    A speed-up only: it matches under the database's collation and type
    rules, so it can let rows of another tenant through (which `in_scope`
    skips) or miss rows (which the check finds). A UUID stored as text is
    matched in both forms Django writes, 32 hex digits and hyphenated.
    """
    connection = connections[router.db_for_write(model)]
    column = connection.ops.quote_name(tenant_field.column)
    if kind == "uuid" and not connection.features.has_native_uuid_field:
        return f"{column} IN (%s, %s)", [value.hex, str(value)]
    return f"{column} = %s", [tenant_field.get_db_prep_value(
        value, connection, prepared=False)]


def _clear_indexes(model: Any,
                   targets: list[tuple[Any, Any]]) -> list[list[tuple[Any, str]]]:
    """PROCEDURE §14.1: per target, each declared index's one column.

    Declared indexes only: an index whose declaration was removed and whose
    column still exists is not an index of the column to this adapter, and
    is neither cleared nor counted (§14.1).
    """
    name = model.__name__
    siblings = index_siblings(model)
    out = []
    for target, _ in targets:
        group = []
        for declared in target.indexes:
            columns = [s for s in siblings.get(target.name, ())
                       if resolved_index_id(s, target) == declared.index_id]
            if len(columns) != 1:
                raise BackfillError(
                    f"{name}.{target.name} declares index "
                    f"{declared.index_id!r}, and {name} has {len(columns)} "
                    "index columns storing it; a clear run clears exactly "
                    "one per declared index. Declare one "
                    f"Encrypted.index_column({target.name!r}, "
                    f"index_id={declared.index_id!r}) (system checks "
                    "fieldseal.E001, fieldseal.E003).")
            group.append((columns[0], declared.index_id))
        out.append(group)
    return out


def _tenant_field(model: Any, tenant: str | None) -> tuple[Any, str | None]:
    """The tenant column named by the operator, and its §5.5 type."""
    if tenant is None:
        return None, None
    name = model.__name__
    fields = {f.name: f for f in model._meta.concrete_fields}
    field = fields.get(tenant)
    if field is None:
        raise BackfillError(
            f"--tenant {tenant}: {tenant} is not a column of {name}.")
    return field, cursor.tenant_type(field)


def in_place_conversion_columns(p: Plan) -> list[str]:
    """The targets PROCEDURE §6.1 and §9 item 6 name for this binding.

    On PostgreSQL, Django's own `AlterField` into `bytea` decodes backslash
    escapes in legacy text without an error (#252), so an in-place run
    reads what that migration left, which a run cannot check. Every
    in-place target is named, whatever its `storage`: a `base64` column
    converted from `bytea` by a path the `pre_migrate` guard cannot see (a
    `RunPython` calling `alter_field`, hand-applied `sqlmigrate` SQL) holds
    `\\x4142`-style text, and the run would encrypt that. Nothing is named
    on SQLite, whose conversion keeps the value.
    """
    if connections[p.alias].vendor != "postgresql":
        return []
    return [f.name for f, source in p.targets if source is None]


def plan_for(run: state.Run, models: list[Any], *,
             scope: str | None = None,
             scope_hex: str | None = None) -> Plan:
    """The plan a stored run resumes under, rebuilt from the live code.

    The column set and each column's legacy source are the run's own, read
    from its stored `config`; everything else is rebuilt from the live client
    and declarations and compared (PROCEDURE §4, *On resume*).

    A `clear` run by tenant stores only the digest of its tenant, so the
    operator names the tenant again with `scope` or `scope_hex`, and the
    comparison refuses one whose digest differs (PROCEDURE §14.2).
    """
    if run.procedure_version != PROCEDURE_VERSION:
        raise BackfillError(
            f"run {run.run_id} was written under procedure version "
            f"{run.procedure_version}. This frontend implements version "
            f"{PROCEDURE_VERSION} and will not resume it.")
    if run.job not in ("encrypt", "rotate", "reindex", "clear"):
        raise BackfillError(
            f"run {run.run_id} is a `{run.job}` job, which this frontend "
            "does not implement.")
    stored = json.loads(run.config)
    given = scope is not None or scope_hex is not None
    all_rows = False
    if run.job == "clear":
        all_rows = stored.get("scope") is None
        if all_rows and given:
            raise BackfillError(
                f"run {run.run_id} clears every row of its table; it has no "
                "tenant, so --scope names nothing. Resume it without one "
                "(PROCEDURE §14.2). Nothing was written.")
        if not all_rows and not given:
            raise BackfillError(
                f"run {run.run_id} clears one tenant's rows, and records "
                "only a digest of that tenant. Name the tenant again with "
                "--scope (or --scope-hex for a binary tenant column); a "
                "tenant other than the run's is refused (PROCEDURE §14.2). "
                "Nothing was written.")
    elif given:
        raise BackfillError(
            f"run {run.run_id} is a `{run.job}` job, which has no scope; "
            "--scope is for a `clear` run (PROCEDURE §14.2).")
    model = next(
        (m for m in models
         if getattr(getattr(m, "fieldseal", None), "table_uuid_bytes",
                    b"").hex() == run.table_uuid), None)
    if model is None:
        raise BackfillError(
            f"no installed model has table_uuid {run.table_uuid}. "
            "Differs: table_uuid.")
    by_uuid = {f.column_uuid.hex(): f for f in model._meta.fields
               if isinstance(f, Encrypted)}
    by_column = {f.column: f for f in model._meta.concrete_fields}
    columns, sources, gone = [], {}, []
    members: dict[str, dict[str, str] | None] = {}
    unplaced: list[str] = []
    tenant_name: str | None = None
    entries: list[tuple[Any, dict[str, str] | None]] = []
    reindex: dict[str, str] = {}
    for entry in stored["columns"]:
        uuid_hex = entry["column_uuid"]
        target = by_uuid.get(uuid_hex)
        if target is None:
            gone.append(f"columns[{uuid_hex}]")
            continue
        if run.job == "reindex":
            # The targets are the run's own, from its stored `config`
            # (PROCEDURE §13.1), checked against the live declarations.
            recorded_ids = [i.get("index_id") for i in entry["indexes"]]
            if len(recorded_ids) != 1:
                gone.append(f"columns[{uuid_hex}].indexes")
                continue
            (index_id,) = recorded_ids
            if index_id not in [d.index_id for d in target.indexes]:
                gone.append(f"columns[{uuid_hex}].indexes[{index_id}]"
                            + config.REMOVED)
                continue
            if target.index is not None and target.index.index_id == index_id:
                raise BackfillError(
                    f"run {run.run_id} cannot be resumed: its target index "
                    f"{index_id!r} on {model.__name__}.{target.name} serves "
                    "lookups now (it is the column's index=). A lookup "
                    "through it misses every row the run has not reached, "
                    "with nothing raised; the switch comes after a complete "
                    "run (PROCEDURE §13.1, §13.4). Move it back to "
                    "building=[...] and resume, or abandon the run. Nothing "
                    "was written.")
            reindex[target.name] = index_id
        columns.append(target.name)
        if entry["source"] is not None:
            source = by_column.get(entry["source"])
            if source is None:
                gone.append(f"columns[{uuid_hex}].source")
                continue
            sources[target.name] = source.name
        recorded = entry.get("tenant")
        if recorded is None:
            entries.append((target, None))
            continue
        # The tenant column is the run's own, as `source` is: never the
        # operator's (PROCEDURE §5.5), so a resume cannot rebind it.
        column = by_column.get(recorded.get("column"))
        try:
            if column is None:
                raise BackfillError("gone")
            kind = cursor.tenant_type(column)
        except BackfillError:
            # Gone, `Encrypted` now, or of a type §5.5 does not take: a
            # changed member, named as such.
            gone.append(f"columns[{uuid_hex}].tenant")
            continue
        tenant_name = tenant_name or column.name
        entries.append((target, {"column": column.column, "type": kind}))
    if gone:
        raise BackfillError(_refusal(run.run_id, gone))
    # One tenant field per run: a column recorded without a tenant that is
    # tenant-bound now takes the run's, and with none recorded at all it has
    # nothing to take, which is itself the difference.
    shared = next((m for _, m in entries if m is not None), None)
    # The runner reads one tenant per row for every target, so a stored run
    # whose columns name two tenant columns (another frontend's, or a hand
    # edit) would have its later columns written under the first one's.
    split = sorted(f"columns[{t.column_uuid.hex()}].tenant"
                   for t, own in entries
                   if own is not None and own != shared)
    if split:
        raise BackfillError(
            f"run {run.run_id} cannot be resumed: its columns record more "
            "than one tenant column, and this frontend binds one tenant "
            "column per run, so it would write them under the first one's "
            f"tenant (PROCEDURE §5.5). Differs: {', '.join(split)}.")
    for target, own in entries:
        uuid_hex = target.column_uuid.hex()
        if not target._is_tenant_bound():
            members[uuid_hex] = None
        elif own or shared:
            members[uuid_hex] = own or shared
        else:
            members[uuid_hex] = None
            unplaced.append(f"columns[{uuid_hex}].tenant")
    live = _plan(model, columns, sources, tenant_name, members,
                 job=run.job,
                 reindex=reindex if run.job == "reindex" else None,
                 scope_text=scope, scope_hex=scope_hex, all_rows=all_rows)
    differing = sorted(set(config.differences(stored, live.config)
                           + unplaced))
    if differing or live.config_hash != run.config_hash:
        raise BackfillError(_refusal(run.run_id, differing or ["config"]))
    return live


def _refusal(run_id: str, members: list[str]) -> str:
    return (f"run {run_id} cannot be resumed: the configuration it was "
            "started with differs from the live one, so the rest of the "
            "table would be written differently from the part already "
            f"done (PROCEDURE §4). Differs: {', '.join(members)}."
            + config.unrecorded_note(members))


#: The earlier-run versions this frontend can compare (PROCEDURE §4, §12).
_COMPARABLE = (1, 2, 3, 4, PROCEDURE_VERSION)
#: The versions whose `reindex` runs lift §4's refusal of an added serving
#: index: every version that has the job.
_REINDEX_VERSIONS = (4, PROCEDURE_VERSION)


def check_earlier_runs(p: Plan) -> list[str]:
    """PROCEDURE §4, *On a new `encrypt` or `reindex` run*: refuse a new run
    whose index declarations or tenant columns differ from those of an
    earlier run that wrote values.

    A value an earlier `encrypt` run converted is `current` to every later
    one and is never rewritten (§6.2), and an index value an earlier
    `reindex` run wrote is `current` to every later one (§13.2). So without
    this check, abandoning a run that a resume refused, then starting a new
    one, would walk around the refusal and leave index values under two
    declarations, or values under two tenants' contexts, in one column.

    What is compared depends on the earlier run's `procedure_version` (§4,
    §12): versions 3 and 4, each shared column in which that run's own
    per-column `values_written` is above zero, so a column it covered but
    never wrote fixes nothing; version 2, which recorded no per-column
    count, each shared column, per run; version 1, which recorded no
    `tenant`, `indexes` only; any other version cannot be compared, and the
    new run is refused.

    `indexes` are compared per index, matched by `index_id` (§4, version 4):
    an index in both whose members differ is a difference; one removed
    since is not; one added since is not either, except one that serves
    lookups, which every row the earlier run converted lacks, unless a
    `reindex` run of it on that column, started after the earlier run ended,
    completed with no failure in the column. Added and removed are read
    against earlier `encrypt` runs only: a `reindex` run records its one
    target, so another index's absence from it says nothing about what was
    declared (a reading of §4; see `docs/12` §7).

    Only terminal runs are compared: `new_run` inserts its own run row
    first, in the same transaction, so §3's unique constraint has refused
    the start if any run was `running` on the table, which could still write
    a column this comparison skipped, and no run can start until the
    comparison has ended (§4, #308). The new run's own row wrote nothing, so
    `converting_runs` does not return it.

    Returns the lines to print: a version-3 or 4 run whose per-column
    counts do not add up to its own is compared per run and named (§4); a
    version-1 run that converted values cannot say whether it wrote a
    column that is tenant-bound now without a tenant (§12); a new `encrypt`
    run notes each index added since an earlier run that wrote the column
    and that does not serve lookups; and an index present in an earlier run,
    absent from a later `encrypt` run, and declared again now gets a warning
    naming both runs (§4). Each is a line, not a refusal: the earlier runs
    do not change, so a refusal could never be lifted.
    """
    lines: list[str] = []
    bound = [f for f, _ in p.targets if f._is_tenant_bound()]
    live = {c["column_uuid"]: c for c in p.config["columns"]}
    serving = {f.column_uuid.hex(): None if f.index is None
               else f.index.index_id for f, _ in p.targets}
    by_uuid = {f.column_uuid.hex(): f.name for f, _ in p.targets}
    connection = connections[p.alias]
    table = p.config["table_uuid"]
    reindexes: list[state.Run] | None = None
    #: Per column, each earlier run that wrote it, and the `index_id`s it
    #: recorded there, oldest first: for the declared-again warning.
    history: dict[str, list[tuple[state.Run, set[str]]]] = {}
    for run in state.converting_runs(connection, table):
        if run.procedure_version not in _COMPARABLE:
            raise BackfillError(
                f"refused: run {run.run_id} ({run.status}) wrote "
                f"{run.values_written} values of this table under procedure "
                f"version {run.procedure_version}. This frontend implements "
                f"version {PROCEDURE_VERSION} and compares earlier runs of "
                f"versions {', '.join(map(str, _COMPARABLE))}, so it cannot "
                "tell whether this run would write the index values and the "
                "tenant contexts that run did (PROCEDURE §4, §12). Nothing "
                "was written.")
        compare_tenant = run.procedure_version != 1
        try:
            stored = json.loads(run.config)
            columns = stored["columns"]
            covered = {c.get("column_uuid") for c in columns}
            recorded = {c.get("column_uuid"):
                        {i["index_id"]: _as_version_5_index(run, i)
                         for i in c.get("indexes", [])}
                        for c in columns}
        except (ValueError, TypeError, KeyError, AttributeError):
            raise BackfillError(
                f"refused: run {run.run_id} wrote values of this table and "
                "its recorded configuration cannot be read, so whether this "
                "run would write what it did cannot be checked "
                "(PROCEDURE §4). Nothing was written.") from None
        written: dict[str, int] | None = None
        if run.procedure_version >= 3:
            per_column = state.load_column_counts(connection, run.run_id)
            total = sum(c["values_written"] for c in per_column.values())
            if total != run.values_written:
                # Damage (a re-created columns table, a partial restore, a
                # bug): which columns it wrote cannot be told, so it is
                # compared per run, as a version-2 run is (§4).
                lines.append(
                    f"warning: run {run.run_id} ({run.status}) recorded "
                    f"{run.values_written} values written, but its "
                    f"per-column counts add up to {total}. Which columns it "
                    "wrote cannot be told, so it was compared per run, as a "
                    "version 2 run is (PROCEDURE §4).")
            else:
                written = {u: c["values_written"]
                           for u, c in per_column.items()}
        # Only the tenant-bound columns that run covered: one it never
        # covered, it cannot have written.
        named = [f.name for f in bound if f.column_uuid.hex() in covered]
        if run.procedure_version == 1 and named:
            lines.append(
                f"warning: run {run.run_id} ({run.status}) is a procedure "
                f"version 1 run that converted {run.values_written} values "
                "of this table, and covered the tenant-bound column(s) "
                f"{', '.join(named)}, which this run covers too. A version 1 "
                "run recorded no tenant, so the tool cannot tell whether that "
                "run wrote these columns without one. Values it wrote that "
                "way cannot be read under the application's tenant binding, "
                "and this run does not rewrite them (PROCEDURE §12).")
        members: list[str] = []
        for column in columns:
            uuid_hex = column.get("column_uuid")
            if written is not None and written.get(uuid_hex, 0) == 0:
                continue  # covered, never written: it fixes nothing (§4)
            if uuid_hex not in live:
                continue
            at = f"columns[{uuid_hex}]"
            if compare_tenant:
                members.extend(config.differences(
                    {k: column[k] for k in ("tenant",) if k in column},
                    {"tenant": live[uuid_hex]["tenant"]}, at))
            old = recorded[uuid_hex]
            new = {i["index_id"]: i for i in live[uuid_hex]["indexes"]}
            for index_id in sorted(set(old) & set(new)):
                members.extend(config.differences(
                    old[index_id], new[index_id],
                    f"{at}.indexes[{index_id}]"))
            history.setdefault(uuid_hex, []).append((run, set(old)))
            if run.job != "encrypt":
                continue
            for index_id in sorted(set(new) - set(old)):
                if index_id == serving.get(uuid_hex):
                    if reindexes is None:
                        reindexes = state.completed_reindex_runs(
                            connection, table)
                    if not _filled(connection, reindexes, uuid_hex,
                                   index_id, state.ended_at(run)):
                        members.append(
                            f"{at}.indexes[{index_id}] (added since the "
                            "recorded run, and it serves lookups)")
                elif p.job == "encrypt":
                    lines.append(
                        f"note: index {index_id!r} on column "
                        f"{by_uuid.get(uuid_hex, uuid_hex)} ({uuid_hex}) was "
                        f"added since run {run.run_id} ({run.status}) wrote "
                        "values in it. The rows that run converted have no "
                        f"value in {index_id!r} until a reindex run fills "
                        "it: `fieldseal_backfill reindex --target "
                        f"{by_uuid.get(uuid_hex, uuid_hex)}={index_id}` "
                        "(PROCEDURE §4, §13).")
        if members:
            raise BackfillError(
                f"refused: run {run.run_id} ({run.status}), a {run.job} "
                f"run, wrote {run.values_written} values of this table under "
                "index "
                "declarations or a tenant column that differ from the live "
                "ones. A value or an index value an earlier run wrote is "
                "never rewritten (PROCEDURE §6.2, §13.2), and its tenant is "
                "never rebound, so a new run would leave index values "
                "under two declarations, or values under two tenants' "
                "contexts, in one column, and reads or lookups would miss "
                f"one half (PROCEDURE §4). Differs: {', '.join(members)}."
                + config.unrecorded_note(members)
                + _route(members)
                + " Nothing was written.")
    lines.extend(_declared_again(history, live, by_uuid))
    return lines


def check_clear_tenant(p: Plan) -> None:
    """PROCEDURE §14.6: refuse a `clear` scope read through a tenant column
    other than the one an earlier `encrypt` or `reindex` run recorded for a
    column it wrote.

    The scope is a tenant's rows, so a wrong tenant column names other
    rows: `--tenant region --scope 7` would clear every row whose region is
    7, whatever tenant it belongs to. The earlier runs recorded which column
    their values were bound to, and that is the scope's column. Index
    declarations are not compared: `clear` writes no index value. A
    version-1 run recorded no tenant and is skipped; a version this frontend
    cannot read refuses, as it does for the other jobs (§4). Called by
    `new_run`, inside its transaction, and by the check (§14.5), which
    reads the same scope.
    """
    live = {c["column_uuid"]: c for c in p.config["columns"]}
    connection = connections[p.alias]
    for run in state.converting_runs(connection, p.config["table_uuid"]):
        if run.procedure_version not in _COMPARABLE:
            raise BackfillError(
                f"refused: run {run.run_id} ({run.status}) wrote "
                f"{run.values_written} values of this table under procedure "
                f"version {run.procedure_version}. This frontend implements "
                f"version {PROCEDURE_VERSION} and cannot read which tenant "
                "column that run bound its values to, so it cannot tell "
                "whether the scope names that tenant's rows (PROCEDURE §4, "
                "§14.6). Nothing was written.")
        if run.procedure_version == 1:
            continue
        try:
            columns = json.loads(run.config)["columns"]
            recorded = {c["column_uuid"]: c for c in columns}
        except (ValueError, TypeError, KeyError, AttributeError):
            raise BackfillError(
                f"refused: run {run.run_id} wrote values of this table and "
                "its recorded configuration cannot be read, so whether the "
                "scope's tenant column is the one that run bound its values "
                "to cannot be checked (PROCEDURE §14.6). Nothing was "
                "written.") from None
        written: dict[str, int] | None = None
        if run.procedure_version >= 3:
            per_column = state.load_column_counts(connection, run.run_id)
            if (sum(c["values_written"] for c in per_column.values())
                    == run.values_written):
                written = {u: c["values_written"]
                           for u, c in per_column.items()}
        members: list[str] = []
        for uuid_hex, column in recorded.items():
            if uuid_hex not in live:
                continue
            if written is not None and written.get(uuid_hex, 0) == 0:
                continue  # covered, never written: it bound nothing (§4)
            members.extend(config.differences(
                {k: column[k] for k in ("tenant",) if k in column},
                {"tenant": live[uuid_hex]["tenant"]},
                f"columns[{uuid_hex}]"))
        if members:
            raise BackfillError(
                f"refused: run {run.run_id} ({run.status}), a {run.job} "
                f"run, wrote {run.values_written} values of this table bound "
                "to a tenant column other than the one named here. The "
                "scope is read through that column, so this run would clear "
                "the index values of rows that are not the tenant's, and "
                "leave the tenant's own (PROCEDURE §14.6). Name the tenant "
                f"column that run recorded. Differs: {', '.join(members)}. "
                "Nothing was written.")


def _as_version_5_index(run: state.Run, index: dict[str, Any]
                        ) -> dict[str, Any]:
    """An index element of an earlier run, as version 5 records it. Before
    version 5 no run recorded `index_key_version`, and no declaration could
    derive under any version but 1 (spec §5.6, #332), so it is read as 1
    (PROCEDURE §4, §12). An element of a version-5 run is read as it is: one
    without the member is a difference, as any unrecorded member is."""
    if run.procedure_version < 5 and "index_key_version" not in index:
        return {**index, "index_key_version": 1}
    return index


def _route(members: list[str]) -> str:
    """The way out a refusal names, for the kind of member that differs."""
    if any(m.endswith("serves lookups)") for m in members):
        return (" An index added since a run converted the column has no "
                "value in the rows that run converted: declare it in "
                "building=[...], fill it with `fieldseal_backfill reindex`, "
                "and switch to it once that run completes with no failure "
                "in the column (PROCEDURE §13.4).")
    if any(".indexes[" in m for m in members):
        return (" A changed declaration under the same index_id is never "
                "the way to change an index: declare the new one under a "
                "new index_id in building=[...] and fill it with "
                "`fieldseal_backfill reindex` (spec §7.8; PROCEDURE §13).")
    return ""


def _filled(connection: Any, reindexes: list[state.Run], uuid_hex: str,
            index_id: str, ended: str) -> bool:
    """PROCEDURE §4's exception: a complete `reindex` run that targeted
    `index_id` on the column, started after the earlier run ended, with no
    failure in the column. A version-4 run counts as a version-5 one does:
    `reindex` appeared in version 4, and its runs mean the same in both
    (§12)."""
    for run in reindexes:
        if (run.procedure_version not in _REINDEX_VERSIONS
                or run.started_at < ended):
            continue
        try:
            columns = json.loads(run.config)["columns"]
        except (ValueError, TypeError, KeyError):
            continue
        targeted = any(
            c.get("column_uuid") == uuid_hex
            and [i.get("index_id") for i in c.get("indexes", [])] == [index_id]
            for c in columns)
        if not targeted:
            continue
        counts = state.load_column_counts(connection, run.run_id).get(uuid_hex)
        if counts is not None and counts["values_failed"] == 0:
            return True
    return False


def _declared_again(history: dict[str, list[tuple[state.Run, set[str]]]],
                    live: dict[str, Any], names: dict[str, str]) -> list[str]:
    """PROCEDURE §4's warning: an index the new run declares that an
    earlier run recorded, a later `encrypt` run that wrote the column did
    not, and the new run declares again under the same `index_id`."""
    out = []
    for uuid_hex, runs in history.items():
        for entry in live.get(uuid_hex, {}).get("indexes", []):
            index_id = entry["index_id"]
            first = next((r for r, ids in runs if index_id in ids), None)
            if first is None:
                continue
            gap = next((r for r, ids in runs
                        if r.job == "encrypt" and index_id not in ids
                        and (r.started_at, r.run_id)
                        > (first.started_at, first.run_id)), None)
            if gap is None:
                continue
            out.append(
                f"warning: index {index_id!r} on column "
                f"{names.get(uuid_hex, uuid_hex)} ({uuid_hex}) was recorded "
                f"by run {first.run_id}, absent from the later run "
                f"{gap.run_id}, and is declared again now under the same "
                "index_id. Its column may hold values that the writers of "
                "the window in which it was not declared left stale, and "
                "nothing re-derives them: run `fieldseal_backfill reindex "
                "--check` over it, or declare it under a new index_id "
                "(PROCEDURE §4, §13.2).")
    return out


def table_has_rows(p: Plan) -> bool:
    connection = connections[p.alias]
    q = connection.ops.quote_name
    with connection.cursor() as cur:
        cur.execute(f"SELECT 1 FROM {q(p.model._meta.db_table)} LIMIT 1")
        return cur.fetchone() is not None


def new_run(p: Plan, warn: Callable[[str], None] | None = None) -> state.Run:
    """Insert the run row, then compare, in one transaction. Raises
    `state.RunHeld` if the table is taken.

    Refuses, inserting nothing, if an earlier run converted values of the
    table under other index declarations or another tenant column
    (`check_earlier_runs`). Its warnings, about a version-1 run or damaged
    per-column counts (§4, §12), go to `warn` once the run row is committed.
    """
    at = state.now()
    run = state.Run(
        run_id=str(uuid.uuid4()),
        procedure_version=PROCEDURE_VERSION,
        job=p.job,
        table_uuid=p.config["table_uuid"],
        running_table_uuid=p.config["table_uuid"],
        table_name=p.model._meta.db_table,
        config_hash=p.config_hash,
        config=p.config_text,
        status="running",
        batch_seq=0,
        cursor_value=None,
        rows_scanned=0,
        values_written=0,
        values_current=0,
        values_null=0,
        values_anomalous=0,
        values_failed=0,
        started_at=at,
        updated_at=at,
        completed_at=None,
        frontend=f"django/{__version__}",
    )
    # §4: the run row first. Once it is in, §3's unique constraint holds
    # the table until this transaction ends, so no other run is `running`
    # and none can start: every run the comparison reads is terminal, with
    # frozen counts, and none can start and complete between the comparison
    # and the insert (#308). A refusal raises out of the transaction, which
    # takes the run row and its column rows back, so nothing is inserted.
    #
    # Each statement of the comparison must also see every run committed
    # before that statement began. Under a snapshot taken at the insert
    # (PostgreSQL's REPEATABLE READ, which a deployment can configure), a run
    # that completed while the insert waited on the unique constraint would
    # be read as it was, `running` with counts that are not its last, and a
    # column it wrote last could be skipped. So on PostgreSQL this one
    # transaction is READ COMMITTED whatever the connection's default. On
    # SQLite the transaction is IMMEDIATE (`check_connection`): it holds the
    # write lock from its start, and nothing else commits during it.
    connection = connections[p.alias]
    with transaction.atomic(using=p.alias):
        if connection.vendor == "postgresql":
            with connection.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        state.insert_run(connection, run,
                         [c["column_uuid"] for c in p.config["columns"]])
        # A `clear` run writes no value an earlier run's index declarations
        # bear on, so only its tenant column is compared (PROCEDURE §14.6).
        # A new `rotate` run is compared with none (§4: the comparison is
        # for a new `encrypt` or `reindex` run). It writes no index, and a
        # value it rotates under a tenant other than the one that wrote it
        # fails to decrypt and is recorded, never rewritten (§7.3).
        lines: list[str] = []
        if p.job == "clear":
            check_clear_tenant(p)
        elif p.job != "rotate":
            lines = check_earlier_runs(p)
    if warn is not None:
        for line in lines:
            warn(line)
    return run


def check_connection(connection: Any) -> None:
    """The batch must be its own transaction, and on SQLite an immediate one."""
    if connection.in_atomic_block:
        raise BackfillError(
            "the backfill was started inside a transaction. A batch is one "
            "transaction of its own (PROCEDURE §5.2); run it outside "
            "`atomic()`.")
    # With autocommit off, Django's `atomic()` outside a block is only a
    # savepoint inside a transaction the connection opened implicitly, and
    # it commits nothing on exit. So the start's insert and comparison
    # (§4, #308) would not be one transaction of their own, a batch would
    # not be committed when it ends (§5.2), and on PostgreSQL the start's
    # SET TRANSACTION would run after earlier queries and fail.
    if not connection.get_autocommit():
        raise BackfillError(
            "the backfill needs a connection in autocommit mode, so that each "
            "transaction it opens is its own and commits when it ends "
            "(PROCEDURE §4, §5.2). Remove DATABASES[...]['AUTOCOMMIT'] = "
            "False for this process.")
    if connection.vendor == "sqlite":
        connection.ensure_connection()
        if getattr(connection, "transaction_mode", None) != "IMMEDIATE":
            raise BackfillError(
                "on SQLite a batch must take the write lock when it begins "
                "(PROCEDURE §5.2 step 2). Set "
                "DATABASES[...]['OPTIONS']['transaction_mode'] = 'IMMEDIATE' "
                "for this process.")


class LostRun(BackfillError):
    """§5.2 step 3 changed no row."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"run {run_id} is owned by another process, or has ended "
            "(PROCEDURE §5.2 step 3). Nothing was written by this batch.")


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
        self._connection = connections[p.alias]
        # Not the default manager, which may filter (a soft-delete manager):
        # `select_batch` is raw SQL and sees every row, and a row it selects
        # that the manager hides would be neither read nor written.
        self._queryset = FieldsealQuerySet(model=p.model, using=p.alias)
        self._client = get_client()
        self._clock = clock
        self._sleep = sleep
        self._run_id = run.run_id
        # The `batch_seq` this process last read or wrote (§5.2 step 3).
        self._batch_seq = run.batch_seq
        self._after = (None if run.cursor_value is None
                       else cursor.decode_key(p.key_type, run.cursor_value))
        self._failures = 0
        self._rows = 0
        # §5.3: the rows each committed batch processed, which a resume
        # starts over, and the count the batch in progress has reached.
        self._processed = 0
        self._sizes: list[int] = []
        self._max_hold = 0.0
        # §5.2 step 9. On SQLite the batch's lock is the whole database, and
        # a writer waiting in its busy handler gets it only in a gap between
        # batches. Other databases queue their waiters, and need none.
        self._yield = (limits.sqlite_yield
                       if self._connection.vendor == "sqlite" else 0.0)

    @property
    def sqlite_yield(self) -> float:
        """The pause this run takes between batches: §5.2 step 9's on
        SQLite, none on other databases."""
        return self._yield

    def run(self) -> Outcome:
        check_connection(self._connection)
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
            except DatabaseError as e:
                # §5.4. The rolled-back batch changed nothing, so the retry
                # starts from the same cursor with the same `batch_seq`.
                errors += 1
                if errors >= _MAX_DB_ERRORS:
                    raise BackfillError(
                        f"{errors} consecutive database errors, the last a "
                        f"{type(e).__name__}. The run is still `running`; "
                        "resume it when the database is healthy.") from None
                self._sleep(min(60.0, 2.0 ** (errors - 1)))
                # §5.4: half the size, and the failed batch's time is not
                # used.
                n = max(1, n // 2)
                continue
            errors = 0
            if processed:
                # An empty select (the end of the table) processed nothing
                # and sizes nothing.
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
            if self._yield:
                # The bucket refills meanwhile, so the gap is the longer of
                # this and the rate limit's wait, not their sum.
                self._sleep(self._yield)
        seconds = self._clock() - started
        final = state.load_run(self._connection, self._run_id)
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
            failures_by_code=state.failures_by_code(
                self._connection, self._run_id),
            column_counts=state.load_column_counts(
                self._connection, self._run_id),
        )

    # -- one batch (PROCEDURE §5.2 steps 2 to 8) ----------------------------

    def _next_size(self, n: int, hold: float, processed: int) -> int:
        """§5.3: the next batch's size, from the batch that committed: its
        hold over the rows it processed is the cost of a row."""
        cap = min(self.limits.batch_size, 2 * n)
        cost = hold / processed
        if cost <= 0:
            return cap
        return max(1, min(cap, int(self.limits.batch_seconds / cost)))

    def _each(self, rows: list[cursor.Row],
              begun: float) -> Iterator[cursor.Row]:
        """§5.2 steps 5 to 7: the selected rows one at a time, in key order,
        stopping once `batch_seconds` have passed since the batch began and
        rows remain. The first row is always taken. `self._processed` is
        the number taken."""
        self._processed = 0
        for k, row in enumerate(rows):
            if k and self._clock() - begun >= self.limits.batch_seconds:
                return
            self._processed = k + 1
            yield row

    def _batch(self, n: int) -> tuple[bool, float, int]:
        """One batch of at most `n` rows. Returns whether the run is done,
        the batch's hold in seconds (§5.3) and how many rows it processed."""
        p = self.plan
        begun = self._clock()
        with transaction.atomic(using=p.alias):
            if not state.claim(self._connection, self._run_id,
                               self._batch_seq):
                raise LostRun(self._run_id)
            seq = self._batch_seq + 1
            rows = cursor.select_batch(
                self._connection, p.model, p.pk, p.targets,
                after=self._after, limit=n, lock=True, tenant=p.tenant,
                index_columns=p.select_index_columns, where=p.scope_where)
            if self.hooks.after_select is not None:
                self.hooks.after_select(rows)
            counts, column_counts, failures = self._process(rows, begun)
            processed = self._processed
            # Complete only if the select ran dry and every row it
            # returned was processed.
            done = len(rows) < n and processed == len(rows)
            last = rows[processed - 1].key if processed else None
            state.record(
                self._connection, self._run_id,
                batch_seq=seq,
                counts=counts,
                column_counts=column_counts,
                cursor_value=(None if last is None
                              else cursor.encode_key(p.key_type, last)),
                failures=failures,
                complete=done,
            )
            if self.hooks.before_commit is not None:
                self.hooks.before_commit(seq)
        hold = self._clock() - begun
        # Committed. Nothing above this line may be kept from a batch that
        # rolled back.
        self._batch_seq = seq
        if last is not None:
            self._after = last
        self._failures += len(failures)
        self._rows += processed
        return done, hold, processed

    def _process(
        self, rows: list[cursor.Row], begun: float,
    ) -> tuple[dict[str, int], dict[str, dict[str, int]],
               list[tuple[str, str, str]]]:
        p = self.plan
        counts = dict.fromkeys(state.COUNTS, 0)
        # The same five counts per column (§3): every value counted below is
        # counted once in each, so the sums agree at the commit.
        by_column = {t.column_uuid.hex(): dict.fromkeys(state.VALUE_COUNTS, 0)
                     for t, _ in p.targets}
        failures: list[tuple[str, str, str]] = []
        if p.job == "reindex":
            self._reindex(rows, begun, counts, by_column, failures)
            counts["rows_scanned"] = self._processed
            return counts, by_column, failures
        if p.job == "clear":
            self._clear(rows, begun, counts, by_column, failures)
            counts["rows_scanned"] = self._processed
            return counts, by_column, failures
        if p.job == "rotate":
            self._rotate(rows, begun, counts, by_column, failures)
            counts["rows_scanned"] = self._processed
            return counts, by_column, failures

        # §6.2, from the stored bytes alone: no decrypt and no key. Every
        # selected row is classified here only to know which legacy values to
        # read; a row not processed is neither counted nor written.
        kinds = [[self._classify(row, i, target, source)
                  for i, (target, source) in enumerate(p.targets)]
                 for row in rows]
        pending = [(row, i) for row, ks in zip(rows, kinds, strict=True)
                   for i, kind in enumerate(ks) if kind == "pending"]
        legacy = self._legacy_values(pending)
        for k, row in enumerate(self._each(rows, begun)):
            for i, (target, source) in enumerate(p.targets):
                column = by_column[target.column_uuid.hex()]
                kind = kinds[k][i]
                if kind != "pending":
                    counts[f"values_{kind}"] += 1
                    column[f"values_{kind}"] += 1
                    continue
                code = self._encrypt(row, i, target, source, legacy)
                if code is None:
                    counts["values_written"] += 1
                    column["values_written"] += 1
                else:
                    counts["values_failed"] += 1
                    column["values_failed"] += 1
                    failures.append((cursor.encode_key(p.key_type, row.key),
                                     target.column_uuid.hex(), code))
        counts["rows_scanned"] = self._processed
        return counts, by_column, failures

    def _classify(self, row: cursor.Row, i: int, target: Any,
                  source: Any) -> str:
        return classify(row, i, target, source is not None,
                        self._client.is_ciphertext)

    def _legacy_values(
        self, pending: list[tuple[cursor.Row, int]],
    ) -> dict[Any, tuple[Any, ...]]:
        """The legacy columns of the pending rows, by the ORM's ordinary
        read; a value the client cannot convert is an `Unreadable` in its
        own row and field, not an error for the batch (#436)."""
        p = self.plan
        names = [s.name for _, s in p.targets if s is not None]
        keys = [row.key for row, i in pending if p.targets[i][1] is not None]
        return legacy_read(self._queryset, keys, names)

    def _encrypt(self, row: cursor.Row, i: int, target: Any, source: Any,
                 legacy: dict[Any, tuple[Any, ...]]) -> str | None:
        """§6.3 for one value. Returns None, or the failure's error code.

        A database error is not caught: it aborts the batch (§5.2 step 6).
        """
        p = self.plan
        try:
            if not target._is_tenant_bound():
                return self._write(row, i, target, source, legacy)
            # The row's own tenant, from the row's own column (§5.5). A
            # tenant the process already had bound is never used: one
            # carried over from elsewhere is a guess (§6.3).
            tenant = cursor.tenant_bytes(p.tenant_kind or "", row.tenant)
            if tenant is None:
                return "CONTEXT_UNAVAILABLE"
            with tenant_scope(tenant):
                return self._write(row, i, target, source, legacy)
        except DatabaseError:
            raise
        except Exception as e:  # noqa: BLE001 - a value failure, by its code
            return _error_code(e)

    def _write(self, row: cursor.Row, i: int, target: Any, source: Any,
               legacy: dict[Any, tuple[Any, ...]]) -> str | None:
        p = self.plan
        if source is None:
            # In place: the adapter's own permissive read, applied to the
            # bytes this batch selected and locked.
            value = target.from_db_value(
                row.stored[i], None, self._connection)
        else:
            names = [s.name for _, s in p.targets if s is not None]
            record = legacy.get(row.key)
            if record is None:
                return "INTERNAL"
            # Pending in two columns means the raw select saw a legacy
            # value (§6.2), so a None here is a misread too (#445).
            value = legacy_checked(source, record[names.index(source.name)],
                                   row.source_null[i],
                                   bool(row.source_misread)
                                   and row.source_misread[i])
            if isinstance(value, Unreadable):
                # §5.2 step 6, §7.4: this value fails alone, by its code.
                return value.code
        obj = p.model(pk=row.key)
        setattr(obj, target.attname, value)
        # A savepoint, because Django's `bulk_update` runs in
        # `atomic(savepoint=False)`: without one, a refusal raised while
        # the statement is compiled would mark the whole batch for
        # rollback.
        with transaction.atomic(using=p.alias):
            updated = self._queryset.bulk_update([obj], [target.name])
        return None if updated == 1 else "INTERNAL"


    # -- the `reindex` job (PROCEDURE §13.2, §13.3) -------------------------

    def _reindex(self, rows: list[cursor.Row], begun: float,
                 counts: dict[str, int],
                 by_column: dict[str, dict[str, int]],
                 failures: list[tuple[str, str, str]]) -> None:
        p = self.plan
        for row in self._each(rows, begun):
            for i, (target, _) in enumerate(p.targets):
                kind = self._reindex_class(row, i, target)
                code: str | None = None
                if kind == "STALE_INDEX":
                    code = kind
                elif kind == "pending":
                    code = self._derive_and_write(row, i, target)
                    if code is None:
                        kind = "written"
                column = by_column[target.column_uuid.hex()]
                if code is not None:
                    counts["values_failed"] += 1
                    column["values_failed"] += 1
                    failures.append((cursor.encode_key(p.key_type, row.key),
                                     target.column_uuid.hex(), code))
                else:
                    counts[f"values_{kind}"] += 1
                    column[f"values_{kind}"] += 1

    def _reindex_class(self, row: cursor.Row, i: int, target: Any) -> str:
        """§13.2, from the stored bytes alone: no decrypt and no key."""
        stored = row.stored[i]
        has_index = row.index_stored[i] is not None
        if stored is None:
            return "STALE_INDEX" if has_index else "null"
        blob = cursor.stored_bytes(stored, target.storage)
        if blob is None or not self._client.is_ciphertext(blob):
            return "anomalous"
        return "current" if has_index else "pending"

    def _derive_and_write(self, row: cursor.Row, i: int,
                          target: Any) -> str | None:
        """§13.3 for one value. Returns None, or the failure's error code.

        A database error is not caught: it aborts the batch (§5.2 step 6).
        """
        p = self.plan
        try:
            if not target._is_tenant_bound():
                return self._derive(row, i, target)
            tenant = cursor.tenant_bytes(p.tenant_kind or "", row.tenant)
            if tenant is None:
                return "CONTEXT_UNAVAILABLE"
            with tenant_scope(tenant):
                return self._derive(row, i, target)
        except DatabaseError:
            raise
        except Exception as e:  # noqa: BLE001 - a value failure, by its code
            return _error_code(e)

    def _derive(self, row: cursor.Row, i: int, target: Any) -> str | None:
        p = self.plan
        sibling, _ = p.index_targets[i]
        # Step 1: the adapter's own read, under the row's tenant, applied to
        # the bytes this batch selected and locked.
        value = target.from_db_value(row.stored[i], None, self._connection)
        # Step 2: the adapter's own derivation, the one its write path uses.
        derived = sibling.derive(value)
        if derived is None:
            # An envelope that reads as NULL: nothing to index, and no
            # index value would be right (spec §10.2).
            return "INTERNAL"
        # Step 3: that row's index column alone, as a bound parameter, in the
        # batch's transaction; never the column's write path, which would
        # re-encrypt the envelope (D-6). A savepoint, so a refusal raised
        # while the statement is compiled fails this value, not the batch.
        with transaction.atomic(using=p.alias):
            updated = self._queryset.filter(pk=row.key).update(
                **{sibling.name: derived})
        return None if updated == 1 else "INTERNAL"


    # -- the `clear` job (PROCEDURE §14.3) ------------------------------------

    def _clear(self, rows: list[cursor.Row], begun: float,
               counts: dict[str, int],
               by_column: dict[str, dict[str, int]],
               failures: list[tuple[str, str, str]]) -> None:
        """§14.3: for each row of the scope, each target whose declared
        index columns hold anything has them all set to NULL. No envelope
        is read or written, and no key is used, so a value never fails on
        its own; the counts are over the scope's values only."""
        p = self.plan
        offsets = []
        at = 0
        for group in p.clear_indexes:
            offsets.append((at, at + len(group)))
            at += len(group)
        for row in self._each(rows, begun):
            # §14.2: the prefilter is a speed-up; membership is this test.
            if not p.in_scope(row):
                continue
            for i, (target, _) in enumerate(p.targets):
                start, end = offsets[i]
                held = [sibling for (sibling, _), value in zip(
                    p.clear_indexes[i], row.index_stored[start:end],
                    strict=True) if value is not None]
                column = by_column[target.column_uuid.hex()]
                if held:
                    code = self._null_indexes(row, held)
                    if code is not None:
                        counts["values_failed"] += 1
                        column["values_failed"] += 1
                        failures.append((
                            cursor.encode_key(p.key_type, row.key),
                            target.column_uuid.hex(), code))
                        continue
                    kind = "written"
                elif row.stored[i] is None:
                    kind = "null"
                else:
                    kind = "current"
                counts[f"values_{kind}"] += 1
                column[f"values_{kind}"] += 1

    def _null_indexes(self, row: cursor.Row, siblings: list[Any]) -> str | None:
        """That row's index columns, set to NULL in one statement in the
        batch's transaction; never the envelope column. A database error is
        not caught: it aborts the batch (§5.2 step 6)."""
        with transaction.atomic(using=self.plan.alias):
            updated = self._queryset.filter(pk=row.key).update(
                **{sibling.name: None for sibling in siblings})
        return None if updated == 1 else "INTERNAL"


    # -- the `rotate` job (PROCEDURE §7) ------------------------------------

    def _rotate(self, rows: list[cursor.Row], begun: float,
                counts: dict[str, int],
                by_column: dict[str, dict[str, int]],
                failures: list[tuple[str, str, str]]) -> None:
        p = self.plan
        # §7.2: the write key id, at most once per batch for each distinct
        # context. Django's context has no `row_id`, so a context is the
        # column and the row's tenant. A new dict per batch, so a key
        # version activated during the run is picked up at the next batch.
        probes: dict[tuple[str, bytes | None], bytes | str] = {}
        for row in self._each(rows, begun):
            for i, (target, _) in enumerate(p.targets):
                code = None
                kind = self._rotate_class(row, i, target)
                if kind == "pending":
                    result = self._rotate_value(row, i, target, probes)
                    if result in ("current", "written"):
                        kind = result
                    else:
                        code = result
                column = by_column[target.column_uuid.hex()]
                if code is not None:
                    counts["values_failed"] += 1
                    column["values_failed"] += 1
                    failures.append((cursor.encode_key(p.key_type, row.key),
                                     target.column_uuid.hex(), code))
                else:
                    counts[f"values_{kind}"] += 1
                    column[f"values_{kind}"] += 1

    def _rotate_class(self, row: cursor.Row, i: int, target: Any) -> str:
        """§7.1's first two rows, from the stored bytes alone: `null`,
        `anomalous`, or an envelope, which `_rotate_value` classifies
        `current` or rotates once it has the write key id."""
        stored = row.stored[i]
        if stored is None:
            return "null"
        blob = cursor.stored_bytes(stored, target.storage)
        if blob is None or not self._client.is_ciphertext(blob):
            # Reserved-version input included (spec §3.4): not an envelope
            # to `is_ciphertext`, so left as it is.
            return "anomalous"
        return "pending"

    def _rotate_value(
        self, row: cursor.Row, i: int, target: Any,
        probes: dict[tuple[str, bytes | None], bytes | str],
    ) -> str:
        """§7.1's last two rows and §7.3 for one envelope. Returns
        `current`, `written`, or the failure's error code.

        A database error is not caught: it aborts the batch (§5.2 step 6).
        Nor is §7.3 step 2's key-id mismatch, which stops the process with
        the batch rolled back and nothing recorded (§7.4).
        """
        p = self.plan
        blob = cursor.stored_bytes(row.stored[i], target.storage)
        header = None if blob is None else read_header(blob)
        if blob is None or header is None:
            return "INTERNAL"
        tenant = None
        if target._is_tenant_bound():
            # The row's own tenant, from the row's own column (§5.5). A
            # tenant the process already had bound is never used (§6.3).
            tenant = cursor.tenant_bytes(p.tenant_kind or "", row.tenant)
            if tenant is None:
                return "CONTEXT_UNAVAILABLE"
        try:
            with (nullcontext() if tenant is None
                  else tenant_scope(tenant)):
                ctx = target.fieldseal_context()
                key = (target.column_uuid.hex(), tenant)
                if key not in probes:
                    probes[key] = self._probe(ctx)
                probe = probes[key]
                if isinstance(probe, str):
                    return probe
                if (header.suite_id == self._client.write_suite
                        and header.key_id == probe):
                    return "current"
                # Step 1: the core's own rotate, under the row's context.
                out = self._client.rotate(blob, ctx)
        except DatabaseError:
            raise
        except Exception as e:  # noqa: BLE001 - a value failure, by its code
            return _error_code(e)
        # Step 2, through the core's header accessor (`is_ciphertext` is
        # true exactly when it returns a header).
        written = read_header(out)
        if written is None:
            return "INTERNAL"
        if written.key_id != probe:
            raise KeyIdMismatch(self._run_id)
        # Step 3: that row and column alone, in the column's storage form,
        # as a bound parameter, in the batch's transaction; never the
        # column's write path, which would encrypt the envelope again and
        # derive its indexes (§7.3, spec §5.8).
        value: Any = (base64.b64encode(out).decode("ascii")
                      if target.storage == "base64" else out)
        connection = self._connection
        q = connection.ops.quote_name
        with connection.cursor() as cur:
            cur.execute(
                f"UPDATE {q(p.model._meta.db_table)} SET {q(target.column)} "
                f"= %s WHERE {q(p.pk.column)} = %s",
                [value, p.pk.get_db_prep_value(row.key, connection)])
            updated = cur.rowcount
        return "written" if updated == 1 else "INTERNAL"

    def _probe(self, ctx: Any) -> bytes | str:
        """§7.2: the `key_id` a write under `ctx` carries, from an
        encryption of the empty plaintext, whose output is discarded. A
        failure is the error code of every envelope under this context in
        this batch."""
        try:
            header = read_header(self._client.encrypt(b"", ctx))
        except DatabaseError:
            raise
        except Exception as e:  # noqa: BLE001 - a value failure, by its code
            return _error_code(e)
        return "INTERNAL" if header is None else header.key_id


class KeyIdMismatch(BackfillError):
    """PROCEDURE §7.3 step 2: a rotated envelope's key id is not the write
    key id the probe found for its context."""

    def __init__(self, run_id: str) -> None:
        super().__init__(
            f"run {run_id} stopped: an envelope this run rotated carries a "
            "key id other than the one this batch's encryption under the "
            "same context carried (PROCEDURE §7.2, §7.3 step 2). The batch "
            "was rolled back and nothing was recorded for it; the run is "
            "still `running`. There are two causes. If a key version was "
            "activated while this batch ran, nothing is wrong: `resume` "
            "reads the write key id again and carries on. If the stop comes "
            "back on `resume` with no new version activated, the key "
            "provider's key id depends on something the context does not "
            "carry, and no run could ever find a value current: abandon the "
            "run, or resume it once the provider's key id depends on the "
            "context alone.")


def classify(row: cursor.Row, i: int, target: Any, two_column: bool,
             is_ciphertext: Callable[[bytes], bool]) -> str:
    """PROCEDURE §6.2's class of `row`'s value for its `i`th target, from
    the stored bytes alone: `current`, `null`, `pending` or `anomalous`.

    The one classifier: a run's batch and `verify`'s census both call it,
    because §8 requires them to classify a row identically (the census half
    of the strict-switch row says that `encrypt` has nothing left to do).
    `two_column` is the shape the column is read in: a legacy source column
    is named, and `row.source_null[i]` says whether it is NULL.
    """
    stored = row.stored[i]
    if stored is not None:
        blob = cursor.stored_bytes(stored, target.storage)
        if blob is not None and is_ciphertext(blob):
            return "current"
        # Two columns: the target holds something this tool did not put
        # there. In place: the legacy value.
        return "anomalous" if two_column else "pending"
    if not two_column or row.source_null[i]:
        return "null"
    return "pending"


def _error_code(e: Exception) -> str:
    """PROCEDURE §7.4. Only ever a code: a message can carry a value."""
    if isinstance(e, FieldsealNotSupported):
        return "RENDERING_REFUSED"
    if isinstance(e, ValidationError):
        # `EncryptedIndex.derive` raises this for a value the index refuses.
        return ("INVALID_ARGUMENT" if isinstance(e.__cause__, InvalidArgument)
                else "INTERNAL")
    if isinstance(e, FieldsealError) and e.code in _CORE_CODES:
        return str(e.code)
    return "INTERNAL"
