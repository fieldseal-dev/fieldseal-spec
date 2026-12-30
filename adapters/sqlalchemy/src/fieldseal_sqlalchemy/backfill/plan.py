"""What a run would do: its table, key, targets and the `config` they make
(PROCEDURE §2, §4). Nothing here writes."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import sqlalchemy as sa
from fieldseal import Fieldseal
from sqlalchemy.engine import Engine

from ..binding import ColumnBinding, IndexBinding
from ..hook import Installation, TableState
from ..install import _by_engine, _by_metadata, _OrmView, _root_engine
from ..types import Encrypted, IndexColumn
from . import config, state
from .base import PROCEDURE_VERSION, BackfillError
from .catalog import (
    Catalog,
    KeyColumn,
    scope_value,
    tenant_bytes,
    tenant_kind,
)
from .confighash import sha256_hex
from .database import Database, check_engine
from .rows import Row

#: PROCEDURE §5.3: the least `sqlite_yield`. SQLite's default busy handler,
#: which a waiting writer sleeps in, sleeps at most 100 ms between retries,
#: so a shorter gap can pass with no retry inside it.
MIN_SQLITE_YIELD = 0.1

#: The jobs this version runs.
JOBS = ("encrypt", "rotate", "reindex", "clear")

#: §3.6 types whose legacy column already holds the rendering, so that a
#: value converted to bytes by a migration can be encrypted in place.
_IN_PLACE_KINDS = ("string", "bytes")


@dataclass(frozen=True)
class Limits:
    """The operator settings. Not stored, not hashed, changeable on resume."""

    batch_size: int = 200
    rows_per_second: float = 200.0
    max_failures: int = 100
    #: Seconds between one batch's commit and the next batch's begin, on
    #: SQLite only (PROCEDURE §5.2 step 9).
    sqlite_yield: float = 0.25
    #: The hold target (PROCEDURE §5.3): the time a batch should hold its
    #: locks. `batch_size` is the cap on a batch's rows.
    batch_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.batch_size < 1:
            raise BackfillError("--batch-size must be at least 1")
        if not (math.isfinite(self.batch_seconds) and self.batch_seconds > 0):
            raise BackfillError(
                "--batch-seconds must be a finite number greater than 0: it "
                "is the time a batch should hold its locks, and sizes every "
                "batch (PROCEDURE §5.3).")
        if not (math.isfinite(self.sqlite_yield)
                and self.sqlite_yield >= MIN_SQLITE_YIELD):
            raise BackfillError(
                f"--sqlite-yield must be at least {MIN_SQLITE_YIELD:g} "
                "seconds: a shorter gap between batches can pass without a "
                "waiting writer's retry, and the writer then waits out the "
                "whole run (PROCEDURE §5.2 step 9).")
        # Infinity is refused with zero and NaN: the bucket would refill to
        # full on every call, which is the unlimited setting by another name.
        if not (math.isfinite(self.rows_per_second)
                and self.rows_per_second > 0):
            raise BackfillError(
                "--rows-per-second must be greater than 0. There is always a "
                "limit (PROCEDURE §5.3).")
        if self.max_failures < 1:
            raise BackfillError("--max-failures must be at least 1")


@dataclass(frozen=True)
class Site:
    """An installed engine, and what `install()` attached to it."""

    db: Database
    client: Fieldseal
    installation: Installation
    metadata: sa.MetaData

    def table(self, name: str) -> TableState:
        found = self.installation.tables.get(name)
        if found is None:
            known = sorted(self.installation.tables)
            raise BackfillError(
                f"{name!r} is not a table with encrypted columns in the "
                "installed MetaData. Name one as Table.fullname gives it, "
                f"with its schema if it has one: {', '.join(known)}.")
        return found


def site(engine: Engine) -> Site:
    """The installation behind `engine`, or a refusal."""
    check_engine(engine)
    metadata = _by_engine.get(_root_engine(engine))
    entry = None if metadata is None else _by_metadata.get(metadata)
    if metadata is None or entry is None:
        raise BackfillError(
            "the setup function returned an engine that install() was never "
            "called on. Call fieldseal_sqlalchemy.install(engine, ...) in it "
            "and return that engine (docs/31 §12.3).")
    client, installation = entry
    return Site(Database(engine), client, installation, metadata)


@dataclass(frozen=True)
class Version:
    """A mapper's `version_id_col`, which `encrypt` advances (`docs/31`
    §12.4 decision 4)."""

    column: sa.Column[Any]
    #: the mapper's `version_id_generator`
    advance: Any


@dataclass(frozen=True)
class Target:
    """One encrypted column of the run."""

    column: sa.Column[Any]
    binding: ColumnBinding
    #: its legacy column, or None in place
    source: sa.Column[Any] | None
    #: every declared index, serving and building, and the key of its column
    indexes: tuple[tuple[str, IndexBinding], ...]
    #: for `reindex`, the one it fills
    fill: tuple[str, IndexBinding] | None = None

    @property
    def uuid(self) -> str:
        return self.binding.column_uuid.hex()

    @property
    def serving(self) -> str | None:
        """The `index_id` that serves the column's lookups."""
        return next((i.index_id for _, i in self.indexes if not i.building),
                    None)


@dataclass(frozen=True)
class Plan:
    site: Site
    job: str
    table: sa.Table
    key: tuple[KeyColumn, ...]
    targets: tuple[Target, ...]
    tenant: sa.Column[Any] | None
    tenant_kind: str | None
    versions: tuple[Version, ...]
    config: dict[str, Any]
    config_text: str
    config_hash: str
    #: what the operator should know before the run starts
    notes: tuple[str, ...] = ()
    #: `clear`'s tenant, as a value of the tenant column's type, and as the
    #: `tenant_id` a row's renders to (PROCEDURE §14.2). None: every row
    scope_value: Any = None
    scope: bytes | None = None

    def indexes(self, target: Target) -> tuple[tuple[str, IndexBinding], ...]:
        """`target`'s indexes whose values a batch reads."""
        if self.job == "clear":
            return target.indexes
        return () if target.fill is None else (target.fill,)

    @property
    def index_columns(self) -> list[sa.Column[Any]]:
        return [self.table.c[key] for t in self.targets
                for key, _ in self.indexes(t)]

    @property
    def prefilter(self) -> str | None:
        """What a `clear` run says of its select (PROCEDURE §14.2)."""
        if self.job != "clear":
            return None
        if self.scope is None or self.tenant is None:
            return "prefilter: none (every row is in the scope)"
        return (f"prefilter: an equality on {self.tenant.key} in the select; "
                "each selected row is then compared with the scope byte for "
                "byte, and a row outside it is skipped (PROCEDURE §14.2)")

    def in_scope(self, row: Row) -> bool:
        """Whether `clear` covers the row: its tenant is the scope's, byte
        for byte (PROCEDURE §14.2)."""
        return self.scope is None or tenant_bytes(
            self.tenant_kind or "", row.tenant) == self.scope

    @property
    def in_place_conversions(self) -> list[str]:
        """The targets PROCEDURE §6.1 and §9 item 6 name for this binding:
        every in-place one on Postgres, where a cast to `bytea` decodes
        backslash escapes without an error, and none on SQLite (`docs/31`
        §12.7)."""
        if self.site.db.sqlite:
            return []
        return [t.column.key for t in self.targets if t.source is None]


def encrypt_plan(at: Site, table: str, columns: Sequence[str] | None = None,
                 sources: Mapping[str, str] | None = None,
                 tenant: str | None = None) -> Plan:
    """Resolve and check an `encrypt` run over `table`. Writes nothing.

    `columns` are encrypted columns by key, all of them by default.
    `sources` maps one to its legacy column (the two-column shape). `tenant`
    is the column that holds each row's tenant (PROCEDURE §5.5).
    """
    return _plan("encrypt", at, at.table(table), columns, tenant,
                 sources=sources)


def reindex_plan(at: Site, table: str, targets: Sequence[tuple[str, str]],
                 tenant: str | None = None, *, check: bool = False) -> Plan:
    """Resolve and check a `reindex` run over `table` (PROCEDURE §13), or
    with `check` §13.5's sample check, which writes nothing: it runs under
    any read mode, and also over an index that serves lookups.

    `targets` are `(encrypted column, index_id)` pairs, one per column.
    """
    fill: dict[str, str] = {}
    for column, index_id in targets:
        if column in fill:
            raise BackfillError(
                f"--target names {column} twice ({fill[column]!r} and "
                f"{index_id!r}). A reindex run fills one index per column "
                "(PROCEDURE §13.1); run them one after the other.")
        fill[column] = index_id
    if not fill:
        raise BackfillError(
            "a reindex run needs a target: --target COLUMN=INDEX_ID "
            "(PROCEDURE §13.1).")
    return _plan("reindex", at, at.table(table), list(fill), tenant,
                 fill=fill, check=check)


def rotate_plan(at: Site, table: str, columns: Sequence[str] | None = None,
                tenant: str | None = None) -> Plan:
    """Resolve and check a `rotate` run over `table` (PROCEDURE §7)."""
    return _plan("rotate", at, at.table(table), columns, tenant)


@dataclass(frozen=True)
class Scope:
    """What the operator said a `clear` covers: one tenant, as text or in
    hex, or every row."""

    text: str | None = None
    hex: str | None = None
    all_rows: bool = False

    @property
    def tenant_given(self) -> bool:
        return self.text is not None or self.hex is not None


def clear_plan(at: Site, table: str, columns: Sequence[str] | None = None,
               tenant: str | None = None, scope: Scope = Scope(),  # noqa: B008
               *, check: bool = False) -> Plan:
    """Resolve and check a `clear` run over `table` (PROCEDURE §14), or with
    `check` §14.5's check of its scope, which runs under any read mode."""
    return _plan("clear", at, at.table(table), columns, tenant, scope=scope,
                 check=check)


def verify_plan(at: Site, table: str, columns: Sequence[str] | None = None,
                sources: Mapping[str, str] | None = None,
                tenant: str | None = None) -> Plan:
    """Resolve and check what `verify` reads of `table` (PROCEDURE §8), with
    `encrypt_plan`'s arguments."""
    mode = at.client.read_mode
    if mode != "readonly":
        raise BackfillError(
            f"the client is `{mode}`, and verify runs under a `readonly` one, "
            "which cannot write (PROCEDURE §2 item 4). In the setup "
            "function, build it with read_mode='readonly' for this job.")
    return _plan("verify", at, at.table(table), columns, tenant,
                 sources=sources, check=True)


def _plan(job: str, at: Site, installed: TableState,
          columns: Sequence[str] | None, tenant: str | None, *,
          sources: Mapping[str, str] | None = None,
          fill: Mapping[str, str] | None = None, check: bool = False,
          scope: Scope | None = None,
          members: dict[str, dict[str, str] | None] | None = None) -> Plan:
    """Every job's plan. With `check`, it is for a check, which writes
    nothing. A resume passes `members`, each column's `tenant` member as
    `plan_for` read it from the live declarations; the refusals that a tenant
    is missing or unused are then not made, because the comparison names the
    member."""
    sources, fill = sources or {}, fill or {}
    table: sa.Table = installed.table
    name = table.fullname
    names = list(installed.encrypted) if columns is None else list(columns)
    unknown = sorted(set(names) - set(installed.encrypted))
    if unknown or not names:
        raise BackfillError(
            f"{', '.join(unknown) or 'no column'}: not an encrypted column "
            f"of {name}, by its key. It has "
            f"{', '.join(installed.encrypted)}.")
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
    targets = tuple(Target(
        table.c[c], installed.encrypted[c], _source(table, c, sources.get(c)),
        tuple(installed.siblings.get(c, ()))) for c in names)
    if at.client.read_mode == "readonly" and not check:
        raise BackfillError(
            f"the client is `readonly`, and `{job}` writes (PROCEDURE §2 "
            "item 4). In the setup function, build it with "
            "read_mode='permissive' for this job.")
    if job == "encrypt":
        _check_shapes(at, name, targets)
    if job == "reindex":
        targets = tuple(replace(t, fill=_fill(name, t, fill[t.column.key],
                                              check)) for t in targets)

    if scope is not None and members is None:
        _check_scope(name, targets, scope)

    dialect = at.db.engine.dialect
    tenant_column, kind = None, None
    if tenant is not None:
        tenant_column = table.c.get(tenant)
        if tenant_column is None:
            raise BackfillError(
                f"--tenant {tenant}: {name} has no column with that key.")
        kind = tenant_kind(table, tenant_column, dialect)
    bound = [t.column.key for t in targets if t.binding.tenant_bound]
    if members is None and bound and tenant is None:
        raise BackfillError(
            f"{', '.join(bound)} of {name} is tenant-bound, and this run "
            "names no tenant column for it. A tenant-bound column is written "
            "under each row's own tenant, which the procedure takes from a "
            "column of the row: name it with --tenant COLUMN (PROCEDURE "
            "§5.5).")
    if members is None and tenant is not None and not bound:
        raise BackfillError(
            f"--tenant {tenant}: no column of this run is tenant-bound, and "
            "a column that is not tenant-bound has no tenant column "
            "(PROCEDURE §5.5).")

    value = tenant_id = None
    if scope is not None and scope.tenant_given and kind is not None:
        value = scope_value(kind, scope.text, scope.hex)
        tenant_id = tenant_bytes(kind, value)

    with at.db.reading() as conn:
        catalog = Catalog(conn, table)
        key = catalog.key()
        if members is None:
            recorded = None if tenant_column is None or kind is None else {
                "column": catalog.name(tenant_column), "type": kind}
            members = {t.uuid: recorded if t.binding.tenant_bound else None
                       for t in targets}
        for t in targets:
            for c in (t.column, *(table.c[k] for k, _ in t.indexes)):
                catalog.name(c)  # refused here, and not at the first write
        document = config.build(
            job=job,
            table_uuid=targets[0].binding.table_uuid,
            # a job that writes no envelope records none (PROCEDURE §4)
            write_suite=(at.client.write_suite
                         if job in ("encrypt", "rotate") else None),
            cursor=[(k.name, k.kind) for k in key],
            targets=[config.Target(
                t.uuid, t.binding.kind,
                None if t.source is None else catalog.name(t.source),
                tuple(i.index_id for _, i in (
                    [t.fill] if t.fill is not None else
                    t.indexes if job in ("encrypt", "clear") else [])),
                members[t.uuid])
                for t in targets],
            indexes=at.client.indexes,
            scope=None if tenant_id is None else sha256_hex(tenant_id),
        )
    if not any(members.values()):
        tenant_column = kind = None
    versions, notes = _versions(at, table) if job == "encrypt" else ((), [])
    text = config.serialize(document)
    return Plan(
        site=at, job=job, table=table, key=key, targets=targets,
        tenant=tenant_column, tenant_kind=kind, versions=versions,
        config=document, config_text=text, config_hash=config.digest(text),
        notes=(*notes, *_naive_datetimes(at, targets)),
        scope_value=value, scope=tenant_id)


def _check_scope(name: str, targets: Sequence[Target], scope: Scope) -> None:
    """PROCEDURE §14.2: one run, one kind of scope."""
    bound = [t.column.key for t in targets if t.binding.tenant_bound]
    unbound = [t.column.key for t in targets if not t.binding.tenant_bound]
    if bound and unbound:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound and "
            f"{', '.join(unbound)} is not. A clear run clears one kind of "
            "scope, one tenant's rows or every row: name the columns with "
            "--columns and run one clear for each kind (PROCEDURE §14.2). "
            "Nothing was written.")
    if not bound:
        if scope.tenant_given:
            raise BackfillError(
                "refused: no column of this run is tenant-bound, so its "
                "scope is every row (spec §5.2: the whole column is one key "
                "scope), and a tenant names nothing. Drop --scope and give "
                "--all-rows (PROCEDURE §14.2). Nothing was written.")
        if not scope.all_rows:
            raise BackfillError(
                "refused: no column of this run is tenant-bound, so a clear "
                "run clears every row of the table. Say so with --all-rows "
                "(PROCEDURE §14.2). Nothing was written.")
        return
    how = ("with --scope (or --scope-hex for a binary tenant column) "
           "(PROCEDURE §14.2). Nothing was written.")
    if scope.all_rows:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound, and "
            "--all-rows would clear every tenant's index values. Name the "
            f"tenant {how}")
    if not scope.tenant_given:
        raise BackfillError(
            f"refused: {', '.join(bound)} of {name} is tenant-bound, and "
            f"this run names no tenant to clear. Name it {how}")


def _source(table: sa.Table, target: str,
            source: str | None) -> sa.Column[Any] | None:
    if source is None:
        return None
    found = table.c.get(source)
    if found is None or isinstance(found.type, Encrypted | IndexColumn):
        raise BackfillError(
            f"--source {target}={source}: {source} is not a plaintext column "
            f"of {table.fullname}, by its key. A legacy column has to stay "
            "declared in the Table until the run is verified.")
    return found


def _fill(table: str, t: Target, index_id: str,
          check: bool) -> tuple[str, IndexBinding]:
    """The index a `reindex` run fills on `t` (PROCEDURE §13.1)."""
    label = f"--target {t.column.key}={index_id}"
    found = next((i for i in t.indexes if i[1].index_id == index_id), None)
    if found is None:
        raise BackfillError(
            f"{label}: {table}.{t.column.key} declares no index "
            f"{index_id!r} (it declares "
            f"{', '.join(repr(i.index_id) for _, i in t.indexes) or 'none'})."
            " Declare it beside the serving one, in its own IndexColumn, with "
            "building=True (PROCEDURE §13.1, docs/31 §2.3).")
    if not found[1].building and not check:
        raise BackfillError(f"{label}: " + _SERVES.format(
            index=repr(index_id), column=f"{table}.{t.column.key}"))
    return found


_SERVES = (
    "{index} serves {column}'s lookups. A reindex target must not: until "
    "every row has it, a lookup through it misses every row the run has not "
    "reached, with nothing raised (PROCEDURE §13.1). Declare it with "
    "building=True, and remove that only once the conditions of PROCEDURE "
    "§13.4 hold.")


def _check_shapes(at: Site, name: str, targets: Sequence[Target]) -> None:
    mode = at.client.read_mode
    in_place = [t for t in targets if t.source is None]
    refused = [f"{t.column.key} ({t.binding.kind})" for t in in_place
               if t.binding.kind not in _IN_PLACE_KINDS]
    if refused:
        raise BackfillError(
            f"{', '.join(refused)} of {name} cannot be encrypted in place: "
            "only a str or a bytes column's old values are already the bytes "
            "the adapter encrypts. Add the encrypted column beside the old "
            "one and name the old one with --source COLUMN=LEGACY_COLUMN "
            "(docs/31 §12.7).")
    if in_place and mode != "permissive":
        raise BackfillError(
            f"{', '.join(t.column.key for t in in_place)}: encrypting in "
            "place reads the legacy value through the adapter, and in "
            f"`{mode}` that read raises NOT_CIPHERTEXT. In the setup "
            "function, build the client with read_mode='permissive' for this "
            "job, or name a legacy column with --source (PROCEDURE §2 item "
            "4).")


def _versions(at: Site,
              table: sa.Table) -> tuple[tuple[Version, ...], list[str]]:
    """The version columns of `table` that its mappers advance themselves."""
    found: dict[str, Version] = {}
    notes: list[str] = []
    for mapper in _OrmView(at.metadata).mappers:
        column = mapper.version_id_col
        if column is None or not mapper.version_id_generator:
            continue  # none, or the database's own
        if getattr(column, "table", None) is table:
            found.setdefault(
                column.key, Version(column, mapper.version_id_generator))
        elif table in mapper.tables:
            notes.append(
                f"note: {mapper.class_.__name__}'s version column is in "
                f"another table, {column.table}, so this run does not "
                "advance it. A session that merges an object it loaded "
                "before the run can set the new column back to what it held "
                "then, with nothing raised (docs/31 §12.4).")
    return tuple(found.values()), notes


def _naive_datetimes(at: Site, targets: Sequence[Target]) -> list[str]:
    """`docs/31` §12.7: legacy date-times that every row will fail on."""
    out = []
    for t in targets:
        if t.source is None or t.binding.kind != "datetime":
            continue
        typ = t.source.type
        if isinstance(typ, sa.DateTime) and (at.db.sqlite
                                             or not typ.timezone):
            out.append(
                f"warning: {t.source.key} is read without a time zone "
                f"{'on SQLite' if typ.timezone else 'as it is declared'}, "
                f"and {t.column.key} takes only date-times that have one, so "
                "every value will fail with RENDERING_REFUSED. Declare the "
                "legacy column with a TypeDecorator that states the zone its "
                "values are in (docs/31 §12.7).")
    return out


def plan_for(at: Site, run: state.Run, scope: Scope = Scope(),  # noqa: B008
             ) -> Plan:
    """The plan a stored run resumes under, rebuilt from the live code.

    The column set, each column's legacy column and the tenant column are the
    run's own, read from its stored `config`; everything else is rebuilt from
    the live client and declarations and compared (PROCEDURE §4, *On
    resume*). A `clear` run records a digest of its tenant, so the operator
    names it again in `scope`, and the comparison covers it (§14.2).
    """
    if run.procedure_version != PROCEDURE_VERSION:
        raise BackfillError(
            f"run {run.run_id} was written under procedure version "
            f"{run.procedure_version}. This frontend implements version "
            f"{PROCEDURE_VERSION} and will not resume it.")
    if run.job not in JOBS:
        raise BackfillError(
            f"run {run.run_id} is a `{run.job}` job, which this frontend "
            "does not implement.")
    stored = json.loads(run.config)
    if run.job != "clear" and scope.tenant_given:
        raise BackfillError(
            f"run {run.run_id} is a `{run.job}` job, which has no scope; "
            "--scope is for a `clear` run (PROCEDURE §14.2).")
    if run.job == "clear" and stored.get("scope") is None:
        if scope.tenant_given:
            raise BackfillError(
                f"run {run.run_id} clears every row of its table, so --scope "
                "names nothing. Resume it without one (PROCEDURE §14.2). "
                "Nothing was written.")
    elif run.job == "clear" and not scope.tenant_given:
        raise BackfillError(
            f"run {run.run_id} clears one tenant's rows, and records only a "
            "digest of that tenant. Name the tenant again with --scope (or "
            "--scope-hex for a binary tenant column); one other than the "
            "run's is refused (PROCEDURE §14.2). Nothing was written.")
    installed = next(
        (s for s in at.installation.tables.values()
         if any(b.table_uuid.hex() == run.table_uuid
                for b in s.encrypted.values())), None)
    if installed is None:
        raise BackfillError(
            f"no table of the installed MetaData has table_uuid "
            f"{run.table_uuid}. Differs: table_uuid.")
    table: sa.Table = installed.table
    with at.db.reading() as conn:
        catalog = Catalog(conn, table)
        by_name = {_name_or_none(catalog, c): c for c in table.c}
    by_uuid = {b.column_uuid.hex(): c for c, b in installed.encrypted.items()}

    gone: list[str] = []
    columns: list[str] = []
    sources: dict[str, str] = {}
    fill: dict[str, str] = {}
    tenants: dict[str, dict[str, str] | None] = {}
    tenant: str | None = None
    for entry in stored["columns"]:
        u = entry["column_uuid"]
        key = by_uuid.get(u)
        if key is None:
            gone.append(f"columns[{u}]")
            continue
        columns.append(key)
        if run.job == "reindex":
            # The targets are the run's own (PROCEDURE §13.1).
            ids = [i.get("index_id") for i in entry["indexes"]]
            declared = {i.index_id: i
                        for _, i in installed.siblings.get(key, ())}
            if len(ids) != 1 or ids[0] not in declared:
                gone.append(f"columns[{u}].indexes{ids}{config.REMOVED}")
                continue
            if not declared[ids[0]].building:
                raise BackfillError(
                    f"run {run.run_id} cannot be resumed: " + _SERVES.format(
                        index=repr(ids[0]), column=f"{table.fullname}.{key}")
                    + " Then resume, or abandon the run. Nothing was "
                    "written.")
            fill[key] = ids[0]
        if entry["source"] is not None:
            source = by_name.get(entry["source"])
            if source is None or isinstance(source.type,
                                            Encrypted | IndexColumn):
                gone.append(f"columns[{u}].source")
                continue
            sources[key] = source.key
        recorded = entry.get("tenant")
        tenants[u] = None
        if recorded is None:
            continue
        # The tenant column is the run's own, as `source` is: never the
        # operator's (PROCEDURE §5.5), so a resume cannot rebind it.
        column = by_name.get(recorded.get("column"))
        try:
            if column is None:
                raise BackfillError("gone")
            kind = tenant_kind(table, column, at.db.engine.dialect)
        except BackfillError:
            gone.append(f"columns[{u}].tenant")
            continue
        tenant = tenant or column.key
        tenants[u] = {"column": recorded["column"], "type": kind}
    if gone:
        raise BackfillError(_refusal(run.run_id, gone))

    # One tenant column per run: a column recorded without one that is
    # tenant-bound now takes the run's, and with none recorded at all it has
    # nothing to take, which is itself the difference.
    shared = next((t for t in tenants.values() if t is not None), None)
    split = sorted(f"columns[{u}].tenant" for u, t in tenants.items()
                   if t is not None and t != shared)
    if split:
        raise BackfillError(
            f"run {run.run_id} cannot be resumed: its columns record more "
            "than one tenant column, and this frontend binds one per run, so "
            "it would write them under the first one's tenant (PROCEDURE "
            f"§5.5). Differs: {', '.join(split)}.")
    members: dict[str, dict[str, str] | None] = {}
    unplaced = []
    for key in columns:
        b = installed.encrypted[key]
        u = b.column_uuid.hex()
        members[u] = shared if b.tenant_bound else None
        if b.tenant_bound and shared is None:
            unplaced.append(f"columns[{u}].tenant")
    live = _plan(run.job, at, installed, columns, tenant, sources=sources,
                 fill=fill, members=members,
                 scope=scope if run.job == "clear" else None)
    differing = sorted({*config.differences(stored, live.config), *unplaced})
    if differing or live.config_hash != run.config_hash:
        raise BackfillError(_refusal(run.run_id, differing or ["config"]))
    return live


def _name_or_none(catalog: Catalog, column: sa.Column[Any]) -> str | None:
    try:
        return catalog.name(column)
    except BackfillError:
        return None  # declared and not migrated: not this run's to refuse


def _refusal(run_id: str, members: list[str]) -> str:
    return (f"run {run_id} cannot be resumed: the configuration it was "
            "started with differs from the live one, so the rest of the "
            "table would be written differently from the part already done "
            f"(PROCEDURE §4). Differs: {', '.join(members)}."
            + config.unrecorded_note(members))
