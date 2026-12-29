"""`install()`: the startup checks, the client, the bindings and the engine
hook (`docs/31` §4.1, §5).

Every check runs before anything is bound or registered, and every finding is
reported at once, in one `FieldsealConfigurationError` that names each by its
FS-S id: a deployment fixes its configuration in one pass, not one restart per
mistake. `check_declarations` is the part that needs no engine and no client:
`fieldseal-sqlalchemy lock` (`cli.py`) runs it too, so what the command records
is what `install()` accepts.
"""

from __future__ import annotations

import os
import uuid as _uuid
import weakref
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fieldseal import (
    Argon2Params,
    CardinalityOverride,
    Fieldseal,
    IndexDeclaration,
    ValidatedIndex,
    validate_index_declaration,
)
from sqlalchemy import Column, MetaData, Table, UniqueConstraint, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Mapper, Session, configure_mappers
from sqlalchemy.sql import visitors
from sqlalchemy.sql.ddl import ExecutableDDLElement
from sqlalchemy.sql.dml import Insert, Update
from sqlalchemy.sql.elements import Label
from sqlalchemy.sql.selectable import FromClause
from sqlalchemy.sql.util import find_tables

from . import codec, unitofwork
from . import lock as lockfile_
from .binding import ColumnBinding, IndexBinding
from .errors import FieldsealConfigurationError, FieldsealNotSupported
from .hook import (
    ROW_LOGGING,
    Installation,
    TableState,
    logs_rows,
    named_like_any,
    raw_name,
)
from .lookups import verify
from .reads import check_expression, check_from, elements, executed
from .types import TABLE_INFO_KEY, UNBOUND, BlindIndex, Encrypted, IndexColumn

#: The `MetaData` objects already installed, with the client they were bound
#: to and their hook. One metadata may be installed on several engines (a
#: writer and a reader), always with that one client.
_by_metadata: weakref.WeakKeyDictionary[
    MetaData, tuple[Fieldseal, Installation]] = weakref.WeakKeyDictionary()
_by_engine: weakref.WeakKeyDictionary[Engine, MetaData] = (
    weakref.WeakKeyDictionary())


@dataclass
class _Findings:
    items: list[tuple[str, str]] = field(default_factory=list)
    #: What to do about the findings, said once after all of them.
    notes: list[str] = field(default_factory=list)

    def add(self, code: str, message: str) -> None:
        if (code, message) not in self.items:
            self.items.append((code, message))

    def raise_if_any(self, by: str = "fieldseal_sqlalchemy.install()",
                     what: str = "the configuration") -> None:
        if not self.items:
            return
        lines = "\n".join(
            [f"  {code}: {msg}" for code, msg in self.items]
            + [f"\n{note}" for note in self.notes])
        raise FieldsealConfigurationError(
            f"{by} refused {what} "
            f"({len(self.items)} finding{'s' if len(self.items) > 1 else ''}"
            f"; docs/31 §5):\n{lines}",
            findings=tuple(self.items))


def install(engine: Any, *, metadata: MetaData,
            lockfile: str | os.PathLike[str],
            client: Mapping[str, Any] | Fieldseal) -> Fieldseal:
    """Check the declarations, build or check the client, bind every
    encrypted and index column of `metadata`, and register the engine hook.

    `engine` is an `Engine` or an `AsyncEngine` (the hook goes on its
    `sync_engine`), created with `hide_parameters=True` (FS-S011). `lockfile`
    is the absolute path of the committed lockfile `fieldseal-sqlalchemy lock`
    wrote for `metadata`: the declarations are compared with it, and it is
    never written here (FS-S010, `docs/31` §2.4). `client` is
    the keyword arguments for `Fieldseal(...)` without `indexes`, which the
    adapter supplies from the declarations, or a prebuilt `Fieldseal` whose
    registry equals the declared one exactly (FS-S004). Returns the client;
    installing the same `metadata` on a second engine takes that client.
    """
    sync = getattr(engine, "sync_engine", engine)
    if not isinstance(sync, Engine):
        raise FieldsealConfigurationError(
            "install() takes an Engine or an AsyncEngine, got "
            f"{type(engine).__name__}")
    if not isinstance(metadata, MetaData):
        raise FieldsealConfigurationError(
            "install() takes metadata=<the MetaData holding every Table with "
            f"encrypted columns>, got {type(metadata).__name__}")
    if _root_engine(sync) is not sync:
        raise FieldsealConfigurationError(
            "install() takes the engine create_engine() returned, not an "
            "execution_options() copy of it. A copy shares its engine's "
            "installation: once the engine is installed every copy made from "
            "it is served, and a copy can never be installed for a MetaData "
            "of its own, since the guard reads the engine it was made from "
            "(docs/31 §5). Install the engine itself, with every table that "
            "has encrypted columns in its one MetaData.")
    if sync in _by_engine:
        raise FieldsealConfigurationError(
            "install() was already called on this engine; its hook is "
            "registered once. Put every table with encrypted columns in the "
            "one MetaData you install.")

    previous = _by_metadata.get(metadata)
    if previous is not None:
        prev_client, inst = previous
        if client is not prev_client:
            raise FieldsealConfigurationError(
                "this MetaData is already installed with another client. "
                "Install it on a further engine with client=<the Fieldseal "
                "the first install() returned>: two clients for one column "
                "would each seal what the other cannot verify.")
        again = _Findings()
        _check_logging(sync, again)
        orm, plan = check_declarations(metadata, again, bound=True)
        _check_lock(lockfile, metadata, plan, orm, again)
        again.raise_if_any()
        _register(sync, metadata, inst)
        return prev_client

    findings = _Findings()
    _check_logging(sync, findings)
    if not isinstance(client, (Mapping, Fieldseal)):
        raise FieldsealConfigurationError(
            "client= must be a dict of Fieldseal(...) keyword arguments or a "
            f"Fieldseal instance, got {type(client).__name__}")
    if isinstance(client, Mapping) and "indexes" in client:
        raise FieldsealConfigurationError(
            "client= must not carry 'indexes': the adapter builds the index "
            "registry from the IndexColumn declarations, so the core's "
            "construction-time gates run against what is declared "
            "(docs/31 §4.1). Pass a prebuilt Fieldseal to own the wiring.")

    orm, plan = check_declarations(metadata, findings)
    _check_lock(lockfile, metadata, plan, orm, findings)

    if isinstance(client, Fieldseal):
        _check_client_registry(
            client, {ip.validated.key: ip.validated for tp in plan
                     for ip in tp.indexes if ip.validated is not None},
            findings)
    findings.raise_if_any()

    if isinstance(client, Fieldseal):
        built = client
    else:
        built = Fieldseal(**dict(client), indexes=[
            ip.declaration for tp in plan for ip in tp.indexes
            if ip.declaration is not None])

    inst = Installation(_bind(plan, built))
    _watch_tenants(orm)
    _by_metadata[metadata] = (built, inst)
    _register(sync, metadata, inst)
    return built


def check_declarations(metadata: MetaData, findings: _Findings, *,
                       bound: bool = False,
                       ) -> tuple[_OrmView, list[_TablePlan]]:
    """Every startup check that reads only the declarations: §5's but FS-S004,
    FS-S010 and FS-S011. `bound=True` accepts columns an `install()` already
    bound: another engine's, or one the application ran when the command
    imported it."""
    configure_mappers()
    orm = _OrmView(metadata)
    plan = _plan(metadata, orm, findings, bound=bound)
    declared: dict[str, str] = {}
    for tp in plan:
        for ip in tp.indexes:
            if ip.declaration is None:
                continue
            try:
                v = validate_index_declaration(ip.declaration)
            except Exception as e:  # noqa: BLE001 - any refusal is FS-S003
                findings.add("FS-S003", f"{ip.label}: the core refused the "
                             f"index declaration: {e}")
                continue
            if v.key in declared:
                findings.add("FS-S003", f"{ip.label}: declares the same index "
                             f"as {declared[v.key]} ({v.key})")
                continue
            declared[v.key] = ip.label
            ip.validated = v
    return orm, plan


def _check_lock(lockfile: Any, metadata: MetaData, plan: list[_TablePlan],
                orm: _OrmView, findings: _Findings) -> None:
    """FS-S010 (`docs/31` §2.4): compare the declarations with the committed
    lockfile, and write nothing."""
    try:
        path = Path(lockfile)
    except TypeError:
        findings.add("FS-S010", (
            "lockfile= takes the path of the committed lockfile, got "
            f"{type(lockfile).__name__}."))
        return
    if not path.is_absolute():
        findings.add("FS-S010", (
            f"lockfile={str(path)!r} is not an absolute path. It would be "
            "looked up in whatever directory the process was started from; "
            "build it from a file of your own, as in "
            "Path(__file__).with_name('fieldseal.lock.json')."))
        return
    try:
        held = lockfile_.read(path)
    except FieldsealConfigurationError as e:
        findings.add("FS-S010", lockfile_.detail(e))
        return
    if held is None:
        findings.add("FS-S010", (
            f"the lockfile {path} does not exist. It records what the stored "
            "values are written under, and a declaration changed by mistake "
            "is caught only against it. Write it with "
            f"`{lockfile_.command(path)}`, commit it, and ship it with the "
            "application."))
        return
    found = lockfile_.compare(held, lockfile_.declared(metadata, plan, orm))
    for change in found.changes:
        findings.add("FS-S010", change.text(path))
    if found.changes:
        findings.notes.append(lockfile_.routes(found.changes, path))
    if found.unheld:
        findings.add("FS-S010", (
            f"the lockfile {path} does not hold {', '.join(found.unheld)}. A "
            "column that is not in the committed lock is not guarded against "
            "a change. If the lock is this MetaData's (it was written for "
            f"{held.metadata}), run "
            f"`{lockfile_.command(path, held.metadata)}` and commit the "
            "result; otherwise give this MetaData a lockfile of its own."))
    if found.unrecorded:
        findings.add("FS-S010", (
            f"the lockfile {path} still holds the index "
            f"{', '.join(found.unrecorded)}, which is no longer declared over "
            "a column that still is. No write derives it from now on, and the "
            "lock has to say so, or declaring it again later would pass and "
            "lookups would miss the rows written in between. Run "
            f"`{lockfile_.command(path, held.metadata)}` and commit the "
            "result."))


_S011 = (
    "the engine was created without hide_parameters=True. A refusal that "
    "reaches a bind processor is wrapped in StatementError, whose message "
    "lists every parameter of the row, plaintext included (docs/31 §1, "
    "§2.1). Create it with create_engine(url, hide_parameters=True).")


def _check_logging(sync: Engine, findings: _Findings) -> None:
    if not sync.hide_parameters:
        findings.add("FS-S011", _S011)
    if logs_rows(sync):
        findings.add("FS-S011", ROW_LOGGING.replace(" Nothing was executed.",
                                                    ""))


def _watch_tenants(orm: _OrmView) -> None:
    """Record the tenant at each assignment to a mapped `tenant_bound`
    attribute, so a flush under another tenant is refused (`unitofwork`)."""
    for mapper in orm.mappers:
        _watch_mapper(mapper)


def _watch_mapper(mapper: Any) -> None:
    for prop in mapper.column_attrs:
        if any(isinstance(c, Column) and isinstance(c.type, Encrypted)
               and c.type.tenant_bound for c in prop.columns):
            unitofwork.watch(getattr(mapper.class_, prop.key),
                             f"{mapper.class_.__name__}.{prop.key}")


def _register(sync: Engine, metadata: MetaData, inst: Installation) -> None:
    event.listen(sync, "before_execute", inst.before_execute, retval=True)
    _by_engine[sync] = metadata
    if not event.contains(Engine, "before_execute", _engine_guard):
        event.listen(Engine, "before_execute", _engine_guard)
    if not event.contains(Mapper, "mapper_configured", _late_mapper):
        event.listen(Mapper, "mapper_configured", _late_mapper)
    if not event.contains(Session, "do_orm_execute", verify):
        event.listen(Session, "do_orm_execute", verify)


NOT_INSTALLED = (
    "this engine was not passed to install(), and the statement reaches a "
    "table with encrypted or index columns. The binding lives on the "
    "column's type, so such an engine still decrypts, but without the hook "
    "and the startup checks: writes would not be sealed and checked, and an "
    "engine logging at DEBUG would log decrypted rows (docs/31 §5). Call "
    "install(engine, metadata=..., lockfile=..., client=<the installed "
    "client>) on every engine that touches these tables. Nothing was "
    "executed.")

OTHER_METADATA = (
    "this engine was installed for another MetaData, and the statement "
    "reaches a table with encrypted or index columns of a MetaData installed "
    "elsewhere. Its hook knows only its own tables, so writes there would "
    "not be sealed or checked (docs/31 §5). Put every such table in the one "
    "MetaData installed on this engine. Nothing was executed.")


UNBOUND_COLUMN = (
    "the statement reaches {label}, an encrypted or index column that "
    "install() never bound: its table or the column was added to the "
    "MetaData after install() ran (a new Table, or a column added with "
    "extend_existing=True), or its MetaData was never installed. No hook "
    "seals or checks a value written to it, so an inline value of another "
    "type would be stored as plaintext (#457). Declare every table and "
    "column before install() runs, and install its MetaData on the engine "
    "(docs/31 §5). Nothing was executed.")


def _root_engine(engine: Any) -> Any:
    """The engine an `execution_options()` copy was made from."""
    while getattr(engine, "_proxied", None) is not None:
        engine = engine._proxied
    return engine


def _engine_guard(conn: Any, clauseelement: Any, multiparams: Any,
                  params: Any, execution_options: Any) -> None:
    """Registered on the `Engine` class once anything is installed: refuse a
    statement that reaches a column bound by an installation other than the
    engine's own: on an engine `install()` never saw, or one installed for
    another MetaData. Refuse as well, on any engine, a statement that reaches
    an encrypted or index column no installation bound (#457): a table or
    column added to an installed MetaData after `install()`, or one whose
    MetaData was never installed. Its parameters and reads are refused by the
    type's guard already; an inline value of another type, `literal(b"...",
    LargeBinary)`, binds through no such guard and was stored as written."""
    md = _by_engine.get(_root_engine(conn.engine))
    entry = _by_metadata.get(md) if md is not None else None
    own = entry[1] if entry is not None else None
    others = [inst for _, inst in list(_by_metadata.values())
              if inst is not own]
    # DDL is served: creating or dropping a table writes no value, and a
    # MetaData is created before install() binds it
    ddl = isinstance(clauseelement, ExecutableDDLElement)
    unbound = bool(UNBOUND) and not ddl
    if not others and not unbound:
        return
    refusal = NOT_INSTALLED if own is None else OTHER_METADATA
    held = executed(clauseelement)
    walk = visitors.iterate if ddl else elements
    for el in walk(held) if held is not None else ():
        # a FROM's columns are not children of it in the traversal, and
        # `select(t)` names only the table
        cols = el.c if isinstance(el, FromClause) else (el,)
        for c in cols:
            t = getattr(c, "type", None)
            if not isinstance(t, (Encrypted, IndexColumn)):
                continue
            if t._slot.binding is None:
                if unbound:
                    raise FieldsealNotSupported(
                        UNBOUND_COLUMN.format(label=_column_label(c, t)))
                continue
            if others and (
                    own is None or id(t._slot.binding) not in own.bindings):
                raise FieldsealNotSupported(refusal)
        if not others:
            continue
        # an untyped stand-in (`sa.table()`, a Table of another MetaData)
        # for an installed table binds through no type; on an installed
        # engine its own hook refuses it, here nothing else would. A
        # `quote=False` name is raw SQL that no folding can match, so it is
        # refused here as the hook refuses it (fifth review of #448)
        if own is None and isinstance(el, (Insert, Update)):
            for table in find_tables(el.table, include_aliases=True):
                if named_like_any(table) is not None or raw_name(table):
                    raise FieldsealNotSupported(refusal)


def _column_label(c: Any, t: Any) -> str:
    table = getattr(getattr(c, "table", None), "fullname", None)
    name = getattr(c, "name", None)
    kind = type(t).__name__
    if isinstance(table, str) and isinstance(name, str):
        return f"{table}.{name} ({kind})"
    return f"an {kind} column"


def _late_mapper(mapper: Any, class_: Any) -> None:
    """Run the mapper checks (FS-S007, FS-S008, FS-S009) on a class mapped to
    an installed table after `install()` ran, refusing it when configured,
    and watch its `tenant_bound` attributes (`unitofwork`)."""
    installed = [md for md in list(_by_metadata.keys())
                 if any(isinstance(t, Table) and t.metadata is md
                        for t in mapper.tables)]
    if not installed:
        return
    findings = _Findings()
    _check_mapper(mapper, _OrmView(installed[0]), findings)
    if findings.items:
        # SQLAlchemy marks a mapper configured before this event fires and
        # skips configured mappers after, so the refusal would hold for one
        # configure_mappers() only (fourth review of #448); unmarked, every
        # later configure fails too (pinned by
        # test_a_mapper_unmarked_in_mapper_configured_stays_unconfigurable).
        mapper.configured = False
    findings.raise_if_any()
    _watch_mapper(mapper)


# -- what the ORM says about the tables -----------------------------------


class _OrmView:
    """Labels and ORM-level findings for the mapped columns of `metadata`."""

    def __init__(self, metadata: MetaData) -> None:
        from sqlalchemy.orm.mapper import _all_registries

        self.labels: dict[tuple[str, str], str] = {}
        self.mappers: list[Any] = []
        for registry in list(_all_registries()):
            for mapper in registry.mappers:
                tables = [t for t in mapper.tables
                          if isinstance(t, Table) and t.metadata is metadata]
                if not tables:
                    continue
                self.mappers.append(mapper)
                for prop in mapper.column_attrs:
                    for col in prop.columns:
                        if isinstance(col, Column) and col.table in tables:
                            self.labels.setdefault(
                                (col.table.fullname, col.name),
                                f"{mapper.class_.__name__}.{prop.key}")

    def label(self, col: Column[Any]) -> str:
        return self.labels.get((col.table.fullname, col.name),
                               f"{col.table.fullname}.{col.name}")


def _guarded(col: Any) -> bool:
    return isinstance(col, Column) and isinstance(
        col.type, (Encrypted, IndexColumn))


def _reads(expr: Any) -> Iterable[Column[Any]]:
    for el in visitors.iterate(expr):
        if isinstance(el, Column) and _guarded(el):
            yield el


# -- the plan: every check, before anything is bound ----------------------


@dataclass
class _IndexPlan:
    column: Column[Any]
    label: str
    spec: BlindIndex
    declaration: IndexDeclaration | None
    #: The core's reading of `declaration`, once it has accepted it.
    validated: ValidatedIndex | None = None


@dataclass
class _TablePlan:
    table: Table
    table_uuid: bytes
    #: Every encrypted and index column, the refused ones included.
    guarded: list[Column[Any]]
    encrypted: list[tuple[Column[Any], str, bytes]]
    indexes: list[_IndexPlan]


def _uuid_bytes(value: Any) -> bytes | None:
    try:
        return _uuid.UUID(str(value)).bytes
    except (ValueError, TypeError, AttributeError):
        return None


def _plan(metadata: MetaData, orm: _OrmView, findings: _Findings, *,
          bound: bool = False) -> list[_TablePlan]:
    plans: list[_TablePlan] = []
    slots: dict[int, str] = {}
    fk_targets = _fk_targets(metadata)
    version_cols = {id(m.version_id_col) for m in orm.mappers
                    if m.version_id_col is not None}

    for table in metadata.tables.values():
        cols = [c for c in table.columns if _guarded(c)]
        if not cols:
            continue
        tinfo = table.info.get(TABLE_INFO_KEY)
        table_uuid = _uuid_bytes(tinfo)
        if table_uuid is None:
            findings.add("FS-S001", (
                f"table {table.fullname} has encrypted or index columns but "
                f"no valid fieldseal_table(...) in its info (got {tinfo!r}). "
                "Give it info=fieldseal_table('<uuid>'), a literal UUID "
                "fixed for the life of the table (spec §6.1)."))
        enc: list[tuple[Column[Any], str, bytes]] = []
        uuids: dict[bytes, str] = {}
        for col in cols:
            label = orm.label(col)
            typ = col.type
            assert isinstance(typ, (Encrypted, IndexColumn))
            other = slots.setdefault(id(typ._slot), label)
            if other != label:
                findings.add("FS-S001", (
                    f"{label} and {other} share one {type(col.type).__name__}"
                    "(...) instance; give each column its own, so each binds "
                    "to its own context."))
            if typ._slot.binding is not None and not bound:
                findings.add("FS-S001", (
                    f"{label}: its type is already bound by another "
                    "install() (a copied Table or a shared type instance)."))
            _check_column(col, label, fk_targets, version_cols, findings)
            if not isinstance(col.type, Encrypted):
                continue
            if codec.logical_type_of(col.type.value_type) is None:
                findings.add("FS-S005",
                             f"{label}: {codec.unmapped_message(col.type.value_type)}")
            cu = _uuid_bytes(col.type.column)
            if cu is None:
                findings.add("FS-S001", (
                    f"{label}: Encrypted(column={col.type.column!r}) is not a "
                    "UUID. Give each encrypted column a literal UUID fixed "
                    "for its life (spec §6.1)."))
                continue
            if cu in uuids:
                findings.add("FS-S001", (
                    f"{label} and {uuids[cu]} declare the same column UUID; "
                    "two columns under one context could swap values "
                    "undetected (spec §6.1)."))
            uuids[cu] = label
            enc.append((col, label, cu))

        idx_plans = _plan_indexes(table, table_uuid, orm, findings)
        plans.append(_TablePlan(table, table_uuid or b"", cols, enc,
                                idx_plans))

    for mapper in orm.mappers:
        _check_mapper(mapper, orm, findings)
    return plans


def _plan_indexes(table: Table, table_uuid: bytes | None, orm: _OrmView,
                  findings: _Findings) -> list[_IndexPlan]:
    out: list[_IndexPlan] = []
    serving: dict[str, str] = {}
    ids: dict[tuple[str, str], str] = {}
    for col in table.columns:
        if not isinstance(col.type, IndexColumn):
            continue
        label = orm.label(col)
        spec = col.type.declaration
        source = table.c.get(spec.source)
        if source is None or not isinstance(source.type, Encrypted):
            findings.add("FS-S003", (
                f"{label}: BlindIndex(source={spec.source!r}) does not name "
                f"an Encrypted column of {table.fullname} by its column key."))
            out.append(_IndexPlan(col, label, spec, None))
            continue
        if not spec.building:
            if spec.source in serving:
                findings.add("FS-S003", (
                    f"{label} and {serving[spec.source]} are both serving "
                    f"indexes over {orm.label(source)}; one is served, any "
                    "other is building=True (docs/31 §2.3)."))
            serving.setdefault(spec.source, label)
        key = (spec.source, spec.index_id)
        if key in ids:
            findings.add("FS-S003", (
                f"{label} and {ids[key]} use index_id {spec.index_id!r} over "
                f"one source; spec §7.2 derives each index's key under its "
                "id, so the two would share a key."))
        ids.setdefault(key, label)
        decl = None
        source_uuid = _uuid_bytes(source.type.column)
        if table_uuid is not None and source_uuid is not None:
            decl = _declaration(spec, table_uuid, source_uuid, label, findings)
        out.append(_IndexPlan(col, label, spec, decl))
    return out


def _declaration(spec: BlindIndex, table_uuid: bytes, column_uuid: bytes,
                 label: str, findings: _Findings) -> IndexDeclaration | None:
    if spec.projected_population is None:
        findings.add("FS-S003", (
            f"{label}: BlindIndex has no projected_population. Spec §7.4 "
            "sizes the truncation band from the number of distinct values "
            "the column will hold, so there is no defensible default."))
        return None
    argon2 = None
    if spec.time_cost is not None or spec.memory_kib is not None:
        if spec.time_cost is None or spec.memory_kib is None:
            findings.add("FS-S003", (
                f"{label}: time_cost and memory_kib are given together when "
                "raising the spec §7.3 Argon2id cost above the minimum."))
            return None
        argon2 = Argon2Params(time_cost=spec.time_cost,
                              memory_kib=spec.memory_kib)
    for name in ("cardinality_override", "unindexable_override"):
        o = getattr(spec, name)
        if o is not None and not isinstance(o, CardinalityOverride):
            findings.add("FS-S003", (
                f"{label}: {name} takes Override(reason=..., approved_by=..., "
                f"date=...), got {type(o).__name__}."))
            return None
    try:
        return IndexDeclaration(
            table_uuid=table_uuid,
            column_uuid=column_uuid,
            suite_id=spec.suite_id,
            index_id=spec.index_id,
            idf=spec.idf,
            normalize=spec.normalize,
            truncate_bits=spec.truncate_bits,
            projected_population=spec.projected_population,
            argon2=argon2,
            cardinality_override=spec.cardinality_override,
            skewed=spec.skewed,
            on_unindexable=spec.on_unindexable,
            unindexable_override=spec.unindexable_override,
            index_key_version=spec.index_key_version,
        )
    except Exception as e:  # noqa: BLE001 - any refusal is FS-S003
        findings.add("FS-S003",
                     f"{label}: the core refused the index declaration: {e}")
        return None


def _fk_targets(metadata: MetaData) -> dict[int, str]:
    out: dict[int, str] = {}
    for t in metadata.tables.values():
        for fk in t.foreign_keys:
            try:
                target = fk.column
            except Exception:  # noqa: BLE001 - unresolvable: not ours to report
                continue
            out[id(target)] = f"{t.fullname}.{fk.parent.name}"
    return out


def _holds(columns: Iterable[Any], col: Column[Any]) -> bool:
    return any(c is col for c in columns)


def _check_column(col: Column[Any], label: str, fk_targets: dict[int, str],
                  version_cols: set[int], findings: _Findings) -> None:
    why = []
    if col.primary_key:
        why.append("a primary key")
    if col.unique:
        why.append("unique=True")
    table = col.table
    for c in table.constraints:
        if isinstance(c, UniqueConstraint) and _holds(c.columns, col):
            why.append(f"in UniqueConstraint {c.name or '(unnamed)'}")
    for ix in table.indexes:
        if ix.unique and _holds(ix.columns, col):
            why.append(f"in unique Index {ix.name}")
    if col.foreign_keys:
        why.append("a foreign key")
    if id(col) in fk_targets:
        why.append(f"the target of foreign key {fk_targets[id(col)]}")
    if id(col) in version_cols:
        why.append("a mapper's version_id_col")
    if why:
        findings.add("FS-S002", (
            f"{label} is {', '.join(why)}. An encrypted value is fresh "
            "ciphertext on every write and an index value collides by "
            "design, so neither can carry identity or uniqueness (spec "
            "§7.10, G12)."))
    gen = [name for name in ("default", "onupdate", "server_default",
                             "server_onupdate", "computed", "identity")
           if getattr(col, name, None) is not None]
    if gen:
        findings.add("FS-S006", (
            f"{label} has {', '.join(gen)}. A value the column generates "
            "itself never passes through the engine hook, so it would be "
            "stored unsealed or unindexed (docs/31 §2.1). Set the value "
            "in the application instead."))


def _check_mapper(mapper: Any, orm: _OrmView, findings: _Findings) -> None:
    name = mapper.class_.__name__
    has = any(_guarded(c) for t in mapper.tables for c in t.columns)
    if has and (mapper.inherits is not None
                or len(list(mapper._inheriting_mappers)) > 0):
        findings.add("FS-S008", (
            f"{name} maps encrypted or index columns in an inheritance "
            "hierarchy, which this version does not support (docs/31 §9)."))
    for comp in mapper.composites:
        cols = [c for p in comp.props for c in p.columns]
        for c in cols:
            if _guarded(c):
                findings.add("FS-S008", (
                    f"{name}.{comp.key} is a composite() over "
                    f"{orm.label(c)}, which this version does not support "
                    "(docs/31 §9)."))
    for prop in mapper.column_attrs:
        for expr in prop.columns:
            bare = expr
            while isinstance(bare, Label):
                bare = bare.element
            if isinstance(bare, Column):
                continue
            named = [*_reads(expr)]
            for c in named:
                findings.add("FS-S009", (
                    f"{name}.{prop.key} is an expression that reads "
                    f"{orm.label(c)}; the database sees only ciphertext, so "
                    "any SQL over it is wrong without an error (docs/31 §3)."))
            if not named and _join_reads_bytes(expr):
                # only a join along an alias's relationship names what it reads
                findings.add("FS-S009", (
                    f"{name}.{prop.key} joins along a relationship to a "
                    "subquery that reads an encrypted column; the database "
                    "sees only ciphertext, so any SQL over it is wrong "
                    "without an error (docs/31 §3)."))
    for rel in mapper.relationships:
        for join in (rel.primaryjoin, rel.secondaryjoin):
            if join is not None and _join_reads_bytes(join):
                labels = ", ".join(sorted({orm.label(c)
                                           for c in _reads(join)}))
                findings.add("FS-S012", (
                    f"{name}.{rel.key} joins on {labels}: each envelope is "
                    "fresh, so the join matches nothing with no error, and "
                    "the ORM adds it to a statement after the adapter has "
                    "checked it (docs/31 §3.3). Join on a plaintext key."))
        # `secondary` can be a subquery or a CTE too, and is joined the same way
        for frm in (rel.entity.selectable, rel.secondary):
            read = None if frm is None else _rows_read_bytes(frm)
            if read is None:
                continue
            findings.add("FS-S012", (
                f"{name}.{rel.key} loads its rows from a subquery that "
                f"cannot be served: {read}. joinedload() adds that subquery "
                "to a statement after the adapter has checked it (docs/31 "
                "§3.3)."))
        if any(_writes_guarded(part) for part in (
                rel.entity.selectable, rel.secondary, rel.primaryjoin,
                rel.secondaryjoin)):
            findings.add("FS-S012", (
                f"{name}.{rel.key} holds an INSERT or UPDATE on a table with "
                "encrypted columns, in a CTE it joins on or loads its rows "
                "from. The ORM adds it to a statement after the adapter has "
                "checked it, so its values would be stored unsealed "
                "(docs/31 §2.1, §3.3). Execute the write on its own."))
        for expr in rel.order_by or ():
            for c in _reads(expr):
                findings.add("FS-S007", (
                    f"{name}.{rel.key} orders by {orm.label(c)}; ordering "
                    "by ciphertext returns rows in an order unrelated to the "
                    "values (docs/31 §3.2)."))


def _join_reads_bytes(join: Any) -> bool:
    try:
        # a lookup too: the ORM would add it after the check, unverified
        return bool(check_expression(join))
    except FieldsealNotSupported:
        return True


def _rows_read_bytes(selectable: Any) -> str | None:
    """Why the subquery a relationship is mapped to is refused, or None."""
    try:
        terms = check_from(selectable)
    except FieldsealNotSupported as e:
        return str(e.args[0]).split(". ")[0]
    return "it holds a lookup, whose rows nothing would check" if terms \
        else None


def _writes_guarded(part: Any) -> bool:
    """Whether what a relationship adds to a statement writes to a table with
    encrypted or index columns, which `hook._check_nested` never sees."""
    return part is not None and any(
        _guarded(c) for el in elements(part)
        if isinstance(el, (Insert, Update))
        for t in find_tables(el.table, include_aliases=True)
        for c in getattr(t, "element", t).c)


def _check_client_registry(client: Fieldseal, declared: Mapping[Any, Any],
                           findings: _Findings) -> None:
    actual = dict(client.indexes)
    missing = sorted(map(str, set(declared) - set(actual)))
    extra = sorted(map(str, set(actual) - set(declared)))
    differing = sorted(str(k) for k in set(declared) & set(actual)
                       if declared[k] != actual[k])
    parts = []
    if missing:
        parts.append(f"declared but absent from the client: {missing}")
    if extra:
        parts.append(f"in the client but declared on no column: {extra}")
    if differing:
        parts.append(f"declared in both with different parameters: {differing}")
    if parts:
        findings.add("FS-S004", (
            "the client's index registry does not equal the declared one -- "
            + "; ".join(parts) + ". A missing index fails loudly; an extra "
            "one derives values under rules no column states, silently "
            "(docs/31 §4.1)."))


# -- binding ---------------------------------------------------------------


def _bind(plan: list[_TablePlan], client: Fieldseal) -> dict[str, TableState]:
    tables: dict[str, TableState] = {}
    for tp in plan:
        state = TableState(tp.table.fullname, tp.table)
        by_key: dict[str, ColumnBinding] = {}
        for col, label, cu in tp.encrypted:
            t = col.type
            assert isinstance(t, Encrypted)
            b = ColumnBinding(client=client, table_uuid=tp.table_uuid,
                              column_uuid=cu, tenant_bound=t.tenant_bound,
                              kind=t.logical_type, label=label)
            t._slot.binding = b
            state.encrypted[col.key] = b
            by_key[col.key] = b
        for ip in tp.indexes:
            source_col = tp.table.c[ip.spec.source]
            src = by_key[source_col.key]
            ib = IndexBinding(source=src, index_id=ip.spec.index_id,
                              normalize=ip.spec.normalize,
                              building=ip.spec.building, label=ip.label)
            src.indexes.append(ib)
            t = ip.column.type
            assert isinstance(t, IndexColumn)
            t._slot.binding = ib
            state.indexes[ip.column.key] = ib
            state.siblings.setdefault(source_col.key, []).append(
                (ip.column.key, ib))
            state.source_of[ip.column.key] = source_col.key
        tables[tp.table.fullname] = state
    return tables
