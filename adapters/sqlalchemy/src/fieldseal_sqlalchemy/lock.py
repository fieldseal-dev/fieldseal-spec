"""The declaration lockfile: what the stored values were written under
(`docs/31` §2.4, FS-S010).

Changing an `Encrypted` or `BlindIndex` declaration produces no migration. A
changed column or table UUID leaves every stored value undecryptable (spec
§6.1); a changed index declaration makes equality lookups silently return
nothing (spec §7.8, §10.2). So the attributes that must not change are
recorded in a small committed file, `fieldseal-sqlalchemy lock` writes it
(`cli.py`), and `install()` compares against it and writes nothing.

The format and the comparison are the Prisma adapter's
(`adapters/prisma/src/generator/lock.ts`, `docs/13` §1), with `metadata` in
place of `schema`, and one attribute more: `indexKeyVersion`, which a
`BlindIndex` here can name and a Prisma declaration cannot.

Tables are keyed by `Table.fullname` and columns by `Column.name`: the
physical names, so renaming a mapped attribute or a `Column.key` keeps the
entry. An index records its source's column UUID and `tenant_bound`, the parts
of the source's context its key is derived under, and those are compared
rather than the source's name: a renamed source is no change, and a changed
source identity is refused on the index too. An entry whose table or column is
gone is looked for under another name by its UUIDs, so that a rename does not
hide a change made in the same edit (#578). An index that was removed while its
source stayed encrypted is kept under `retired`, because the rows written
since have no value of it, and declaring it again is refused (#579).

This module builds, parses, compares and renders, and reads and writes one
file; only the command writes it. It imports nothing of the application.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import uuid as _uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from sqlalchemy import MetaData

from . import codec
from .errors import FieldsealConfigurationError
from .types import Encrypted

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .install import _OrmView, _TablePlan

LOCK_VERSION = 1

#: Always binary in v0 (`docs/31` §2.2).
STORAGE = "binary"


@dataclass(frozen=True)
class EncryptedEntry:
    column_uuid: str
    value_type: str
    storage: str
    tenant_bound: bool

    def json(self) -> dict[str, Any]:
        return {"kind": "encrypted", "columnUuid": self.column_uuid,
                "valueType": self.value_type, "storage": self.storage,
                "tenantBound": self.tenant_bound}


@dataclass(frozen=True)
class IndexEntry:
    #: The source column's physical name. For reading only: not compared.
    source: str
    source_column_uuid: str
    source_tenant_bound: bool
    index_id: str
    suite_id: int
    idf: str
    normalize: str
    truncate_bits: int
    index_key_version: int
    #: `(time_cost, memory_kib)` as derived: the spec §7.3 minima where the
    #: declaration states none, and None exactly when `idf` is not argon2id.
    argon2: tuple[int, int] | None

    def json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": "index", "source": self.source,
            "sourceColumnUuid": self.source_column_uuid,
            "sourceTenantBound": self.source_tenant_bound,
            "indexId": self.index_id, "suiteId": self.suite_id,
            "idf": self.idf, "normalize": self.normalize,
            "truncateBits": self.truncate_bits,
            "indexKeyVersion": self.index_key_version}
        if self.argon2 is not None:
            out["argon2"] = {"timeCost": self.argon2[0],
                             "memoryKib": self.argon2[1]}
        return out


Entry = EncryptedEntry | IndexEntry


@dataclass(frozen=True)
class TableEntry:
    #: None only in a lock edited by hand: the UUID is then not held.
    table_uuid: str | None
    columns: Mapping[str, Entry]
    #: Indexes removed while their source stayed encrypted, as last declared,
    #: by the physical column they were in (#579). No write derives such an
    #: index any more, so its values go stale.
    retired: Mapping[str, IndexEntry] = field(default_factory=dict)

    def json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "tableUuid": self.table_uuid,
            "columns": {c: self.columns[c].json()
                        for c in sorted(self.columns)}}
        if self.retired:  # absent otherwise, so other locks read as before
            out["retired"] = {c: self.retired[c].json()
                              for c in sorted(self.retired)}
        return out


@dataclass(frozen=True)
class Lock:
    #: The `<module>:<attribute>` the lock belongs to.
    metadata: str
    tables: Mapping[str, TableEntry]


@dataclass(frozen=True)
class Declared:
    """What a `MetaData` declares now: the entries it implies, and every
    column it holds, encrypted or not, with the name a message gives it."""

    tables: Mapping[str, TableEntry]
    labels: Mapping[tuple[str, str], str]
    #: Declared columns with no entry because another check refused them.
    refused: frozenset[tuple[str, str]]


def declared(metadata: MetaData, plan: list[_TablePlan],
             orm: _OrmView) -> Declared:
    """The entries `metadata` implies, from the checked declarations. A column
    whose declaration another startup check refused has no entry, and is
    neither compared nor reported here a second time."""
    tables: dict[str, TableEntry] = {}
    refused: set[tuple[str, str]] = set()
    for tp in plan:
        name = str(tp.table.fullname)
        columns: dict[str, Entry] = {}
        by_key: dict[str, tuple[str, EncryptedEntry]] = {}
        for col, _, raw in tp.encrypted:
            typ = col.type
            assert isinstance(typ, Encrypted)
            kind = codec.logical_type_of(typ.value_type)
            if kind is None:
                continue  # FS-S005
            entry = EncryptedEntry(
                column_uuid=str(_uuid.UUID(bytes=raw)), value_type=kind,
                storage=STORAGE, tenant_bound=bool(typ.tenant_bound))
            columns[str(col.name)] = entry
            by_key[col.key] = (str(col.name), entry)
        for ip in tp.indexes:
            v = ip.validated
            if v is None or ip.spec.source not in by_key:
                continue  # FS-S001, FS-S003 or FS-S005
            source, src = by_key[ip.spec.source]
            columns[str(ip.column.name)] = IndexEntry(
                source=source, source_column_uuid=src.column_uuid,
                source_tenant_bound=src.tenant_bound, index_id=v.index_id,
                suite_id=int(v.suite_id), idf=v.idf, normalize=v.normalize,
                truncate_bits=v.truncate_bits,
                index_key_version=v.index_key_version,
                argon2=None if v.argon2 is None else (
                    v.argon2.time_cost, v.argon2.memory_kib))
        tables[name] = TableEntry(
            str(_uuid.UUID(bytes=tp.table_uuid)) if tp.table_uuid else None,
            columns)
        refused.update(
            (name, str(c.name)) for c in tp.guarded
            if str(c.name) not in columns)
    return Declared(
        tables=tables,
        labels={(str(t.fullname), str(c.name)): orm.label(c)
                for t in metadata.tables.values() for c in t.columns},
        refused=frozenset(refused))


def render(lock: Lock) -> str:
    """The file's text. Stable: entries have a fixed key order, tables and
    columns are sorted, and it ends with a newline, so unchanged declarations
    give the same bytes."""
    return json.dumps({
        "version": LOCK_VERSION,
        "metadata": lock.metadata,
        "tables": {t: tv.json() for t, tv in sorted(lock.tables.items())},
    }, indent=2, ensure_ascii=False) + "\n"


def write(path: Path, lock: Lock) -> None:
    """Replace the lockfile in one step, so that a write that fails halfway
    (a full disk) leaves the old one, which the next run compares with (#575).
    The new text goes to a file beside it, which then takes its name."""
    target = Path(os.path.realpath(path))  # a symbolic link stays one
    held = target.exists()
    if held:
        with target.open("ab"):  # a read-only lockfile is still refused
            pass
    new = target.with_name(f"{target.name}.{_uuid.uuid4().hex}.tmp")
    try:
        with new.open("xb") as f:
            # bytes, so that a checkout on Windows gets the same file
            f.write(render(lock).encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        if held:
            shutil.copymode(target, new)
        new.replace(target)
    except BaseException:
        new.unlink(missing_ok=True)
        raise


# -- parsing: fail closed. A lock that cannot be read is never "missing" ----


def read(path: Path) -> Lock | None:
    """The lock at `path`, or None when there is no such file."""
    try:
        text = path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return None
    except OSError as e:
        raise FieldsealConfigurationError(
            f"the lockfile {path} cannot be read: "
            f"{e.strerror or type(e).__name__}. It is never treated as "
            "missing.") from None
    except ValueError:
        _bad(path, "not UTF-8 text")
    return parse(text, path)


def _bad(where: Any, why: str) -> NoReturn:
    raise FieldsealConfigurationError(
        f"the lockfile {where} is malformed: {why}. It is the baseline that "
        "guards declarations against a silent change, so it is never treated "
        "as missing. Restore it from version control; if it is genuinely "
        "lost, delete it and run `fieldseal-sqlalchemy lock` to start a new "
        "baseline, which forgoes the guard for what was in it, so review the "
        "diff.")


class _Duplicate(ValueError):
    pass


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            # json keeps the last one, so a merge that left both would drop a
            # baseline without a word
            raise _Duplicate(f"the key {quote(k)} appears twice in one object")
        out[k] = v
    return out


def parse(text: str, where: Any) -> Lock:
    try:
        raw = json.loads(text, object_pairs_hook=_object)
    except _Duplicate as e:
        _bad(where, str(e))
    except (ValueError, RecursionError) as e:
        _bad(where, f"not valid JSON ({e})")
    p = _Parser(where)
    top = p.object(raw, "the top level")
    version = top.get("version")
    if type(version) is not int or version != LOCK_VERSION:
        _bad(where, f"version is {json.dumps(version)}, and this package "
             f"reads version {LOCK_VERSION} only")
    p.keys(top, "the top level", ("version", "metadata", "tables"))
    metadata = p.string(top, "metadata", "")
    tables: dict[str, TableEntry] = {}
    for t, tv in p.object(top.get("tables"), '"tables"').items():
        at = f"tables[{quote(t)}]"
        tv = p.object(tv, at)
        p.keys(tv, at, ("tableUuid", "columns", "retired"))
        if "tableUuid" not in tv:
            _bad(where, f"{at}.tableUuid is missing")
        columns = {
            c: p.entry(cv, f"{at}.columns[{quote(c)}]")
            for c, cv in p.object(tv.get("columns"), f"{at}.columns").items()}
        retired: dict[str, IndexEntry] = {}
        for c, cv in p.object(tv.get("retired", {}), f"{at}.retired").items():
            entry = p.entry(cv, f"{at}.retired[{quote(c)}]")
            if not isinstance(entry, IndexEntry):
                _bad(where, f'{at}.retired[{quote(c)}].kind is not "index"')
            retired[c] = entry
        tables[t] = TableEntry(
            None if tv["tableUuid"] is None else p.uuid(tv, "tableUuid", at),
            columns, retired)
    return Lock(metadata=metadata, tables=tables)


class _Parser:
    def __init__(self, where: Any) -> None:
        self.where = where

    def object(self, v: Any, at: str) -> dict[str, Any]:
        if not isinstance(v, dict):
            _bad(self.where, f"{at} is not an object")
        return v

    def keys(self, v: dict[str, Any], at: str,
             allowed: tuple[str, ...]) -> None:
        for k in v:
            if k not in allowed:
                _bad(self.where, f"{at} has the unknown key {quote(k)}")

    def _typed(self, v: dict[str, Any], k: str, at: str, typ: type,
               name: str) -> Any:
        # `type() is`, since a JSON `true` is an int to isinstance
        if type(v.get(k)) is not typ:
            _bad(self.where, f"{at}{'.' if at else ''}{k} is not {name}")
        return v[k]

    def string(self, v: dict[str, Any], k: str, at: str) -> str:
        return str(self._typed(v, k, at, str, "a string"))

    def integer(self, v: dict[str, Any], k: str, at: str) -> int:
        return int(self._typed(v, k, at, int, "an integer"))

    def boolean(self, v: dict[str, Any], k: str, at: str) -> bool:
        return bool(self._typed(v, k, at, bool, "true or false"))

    def uuid(self, v: dict[str, Any], k: str, at: str) -> str:
        try:
            return str(_uuid.UUID(self.string(v, k, at)))
        except ValueError:
            _bad(self.where, f"{at}.{k} is not a UUID")

    def entry(self, v: Any, at: str) -> Entry:
        v = self.object(v, at)
        kind = v.get("kind")
        if kind == "encrypted":
            self.keys(v, at, ("kind", "columnUuid", "valueType", "storage",
                              "tenantBound"))
            return EncryptedEntry(
                column_uuid=self.uuid(v, "columnUuid", at),
                value_type=self.string(v, "valueType", at),
                storage=self.string(v, "storage", at),
                tenant_bound=self.boolean(v, "tenantBound", at))
        if kind != "index":
            _bad(self.where, f'{at}.kind is not "encrypted" or "index"')
        self.keys(v, at, (
            "kind", "source", "sourceColumnUuid", "sourceTenantBound",
            "indexId", "suiteId", "idf", "normalize", "truncateBits",
            "indexKeyVersion", "argon2"))
        idf = self.string(v, "idf", at)
        argon2 = None
        if idf == "argon2id":
            cost = self.object(v.get("argon2"), f"{at}.argon2")
            self.keys(cost, f"{at}.argon2", ("timeCost", "memoryKib"))
            argon2 = (self.integer(cost, "timeCost", f"{at}.argon2"),
                      self.integer(cost, "memoryKib", f"{at}.argon2"))
        elif "argon2" in v:
            _bad(self.where, f"{at}.argon2 is present, and idf is not argon2id")
        return IndexEntry(
            source=self.string(v, "source", at),
            source_column_uuid=self.uuid(v, "sourceColumnUuid", at),
            source_tenant_bound=self.boolean(v, "sourceTenantBound", at),
            index_id=self.string(v, "indexId", at),
            suite_id=self.integer(v, "suiteId", at), idf=idf,
            normalize=self.string(v, "normalize", at),
            truncate_bits=self.integer(v, "truncateBits", at),
            index_key_version=self.integer(v, "indexKeyVersion", at),
            argon2=argon2)


# -- comparing ---------------------------------------------------------------

_LOOKUPS = (
    "stored index values no longer match, so equality lookups would silently "
    "return no rows, which spec §10.2 forbids an adapter to do")
_WHY = {
    "restored": (
        "no write derived the index while it was gone, so a row written then "
        "has no index value or the one of its old value, and equality lookups "
        "would silently miss it, which spec §10.2 forbids an adapter to do"),
    "column": (
        "spec §6.1 binds each value's key derivation and context to the "
        "column UUID, so every stored value, written under the old one, no "
        "longer decrypts"),
    "value_type": (
        "spec §3.6 fixes each type's rendering, and the stored envelopes hold "
        "the old type's, so a read fails or misreads them"),
    "storage": (
        "spec §3.3 gives the envelope a binary or a base64 text form, and "
        "nothing converts the stored values into the new one"),
    "tenant_bound": (
        "the tenant is part of the key and context a value is encrypted under "
        "(spec §6), so values written under one setting do not decrypt under "
        "the other"),
    "table": (
        "spec §6.1 binds key derivation and context to the table UUID as "
        "well, so every stored value in the table, and every blind index "
        "over it, no longer decrypts or matches"),
    "kind": (
        "the column's stored values were written as the old kind, so they are "
        "not valid as the new one"),
    "undeclared": (
        "the column is still in the table and still holds envelopes, and "
        "without its declaration reads return the envelope bytes as the value "
        "and writes store plaintext beside them"),
    # in the index key's derivation context (spec §7.2)
    "context": ("spec §7.2 puts it in the index key's derivation context: "
                + _LOOKUPS),
    # named by spec §7.8, apart from the context
    "derivation": ("spec §7.8 says it MUST NOT change once an index is "
                   "written: " + _LOOKUPS),
}


@dataclass(frozen=True)
class Change:
    """One refused change to a recorded declaration."""

    table: str
    #: None for the table's own UUID.
    column: str | None
    label: str
    attribute: str
    before: str
    after: str
    why: str
    index: bool = False
    #: An index whose source's identity changed under it, or which moved to a
    #: source the lock did not hold under that identity (`moved_source`). Its
    #: stored values are stale and present, and its source no longer decrypts,
    #: so the reindex route does not apply (#329, #342).
    source_identity: bool = False
    #: An index moved to another source the lock already held under the
    #: identity the index now records: the route applies, and the old index
    #: stays the old source's own (#342).
    repoint: bool = False
    moved_source: bool = False
    #: Where the entry is declared now, when the same edit renamed its table
    #: or column (#578).
    renamed_to: str | None = None
    #: An index declared again after it was removed (#579).
    restored: bool = False

    @property
    def path(self) -> str:
        """Where to delete the entry to accept the change."""
        return entry_path(self.table, self.column,
                          "retired" if self.restored else "columns")

    def text(self, lockfile: Any) -> str:
        physical = (f"table {self.table}" if self.column is None
                    else f"{self.table}.{self.column}")
        if self.renamed_to is not None:
            physical += f", now {self.renamed_to}"
        where = (physical if self.label in ("", physical)
                 else f"{self.label} ({physical})")
        return (f"{where}: {self.attribute} changed from {self.before} to "
                f"{self.after}. {self.why[0].upper()}{self.why[1:]}. To "
                f"accept it, delete {self.path} from {lockfile}.")


def detail(e: FieldsealConfigurationError) -> str:
    """The message without the `[CODE]` that `str(e)` puts first, for a text
    it becomes part of."""
    return str(e.args[0])


def quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def entry_path(table: str, column: str | None = None,
               held: str = "columns") -> str:
    at = f"tables[{quote(table)}]"
    return at if column is None else f"{at}.{held}[{quote(column)}]"


@dataclass
class Comparison:
    #: Refused by `install()` and by the command.
    changes: list[Change] = field(default_factory=list)
    #: Declared and not in the lock: refused by `install()`, added by the
    #: command.
    unheld: list[str] = field(default_factory=list)
    #: Indexes removed over a source that is still encrypted, which the lock
    #: does not record as removed yet: refused by `install()`, recorded by the
    #: command (#579).
    unrecorded: list[str] = field(default_factory=list)


def _encrypted_uuids(t: TableEntry) -> set[str]:
    return {c.column_uuid for c in t.columns.values()
            if isinstance(c, EncryptedEntry)}


def _table_now(table: str, ot: TableEntry, old: Lock, now: Declared) -> str:
    """The name `table`'s entry is declared under now (#578): its own while
    the metadata still has such a table, else that of a table the lock did not
    hold with the same UUID, or with an encrypted column of the same UUID."""
    if any(t == table for t, _ in now.labels):
        return table
    added = [(t, nt) for t, nt in sorted(now.tables.items())
             if t not in old.tables]
    for t, nt in added:
        if ot.table_uuid is not None and nt.table_uuid == ot.table_uuid:
            return t
    for t, nt in added:
        if _encrypted_uuids(ot) & _encrypted_uuids(nt):
            return t
    return table


def _column_now(column: str, oc: Entry, ot: TableEntry, table: str,
                nt: TableEntry | None, now: Declared) -> str:
    """The name `column`'s entry is declared under now, in `table`, the name
    its own table has now: its own while the table still has such a column,
    else that of a column the lock did not hold with the same UUID, or for an
    index over the same source with the same `index_id` (#578)."""
    if nt is None or (table, column) in now.labels:
        return column
    for c, nc in sorted(nt.columns.items()):
        if c in ot.columns:
            continue
        if isinstance(oc, EncryptedEntry):
            same = (isinstance(nc, EncryptedEntry)
                    and nc.column_uuid == oc.column_uuid)
        else:
            same = (isinstance(nc, IndexEntry)
                    and nc.source_column_uuid == oc.source_column_uuid
                    and nc.index_id == oc.index_id)
        if same:
            return c
    return column


def compare(old: Lock, now: Declared) -> Comparison:
    out = Comparison()
    for table, ot in sorted(old.tables.items()):
        table_is = _table_now(table, ot, old, now)
        nt = now.tables.get(table_is)
        if nt is not None and ot.table_uuid is not None \
                and nt.table_uuid is not None \
                and ot.table_uuid != nt.table_uuid:
            out.changes.append(Change(
                table, None, f"table {table}", "the table UUID",
                ot.table_uuid, nt.table_uuid, _WHY["table"],
                renamed_to=None if table_is == table else table_is))
        for column, oc in sorted(ot.columns.items()):
            column_is = _column_now(column, oc, ot, table_is, nt, now)
            renamed_to = None if (table_is, column_is) == (table, column) \
                else f"{table_is}.{column_is}"
            nc = nt.columns.get(column_is) if nt is not None else None
            label = now.labels.get((table_is, column_is))
            if nc is None:
                # A column or an index declaration that is gone passes. An
                # encrypted column still in the table, undeclared, does not.
                if label is not None and isinstance(oc, EncryptedEntry) \
                        and (table_is, column_is) not in now.refused:
                    out.changes.append(Change(
                        table, column, _label(label, table_is, column_is),
                        "its declaration", "Encrypted",
                        "a column without one", _WHY["undeclared"],
                        renamed_to=renamed_to))
                if isinstance(oc, IndexEntry) and nt is not None \
                        and oc.source_column_uuid in _encrypted_uuids(nt):
                    out.unrecorded.append(f"{table}.{column}")
                continue
            if isinstance(oc, IndexEntry):
                # A source renamed in the edit is still the same source.
                source = ot.columns.get(oc.source)
                source_is = oc.source if source is None else _column_now(
                    oc.source, source, ot, table_is, nt, now)
            else:
                source_is = ""
            out.changes.extend(
                replace(c, renamed_to=renamed_to) for c in _entry_changes(
                    table, column, _label(label, table_is, column_is), oc, nc,
                    ot, source_is))
        for column, was in sorted(ot.retired.items()):
            for c, nc in sorted(nt.columns.items() if nt is not None else ()):
                if c in ot.columns or not isinstance(nc, IndexEntry) or not (
                        c == column or (nc.index_id == was.index_id and
                                        nc.source_column_uuid
                                        == was.source_column_uuid)):
                    continue
                out.changes.append(Change(
                    table, column,
                    _label(now.labels.get((table_is, c)), table_is, c),
                    "the index", f"{was.index_id}, removed earlier,",
                    "declared again", _WHY["restored"], index=True,
                    restored=True,
                    renamed_to=None if (table_is, c) == (table, column)
                    else f"{table_is}.{c}"))
                break
    for table, nt in sorted(now.tables.items()):
        held = old.tables.get(table)
        if held is not None and held.table_uuid is None \
                and nt.table_uuid is not None:
            out.unheld.append(f"{table} (its table UUID)")
        for column in sorted(nt.columns):
            if held is None or column not in held.columns:
                label = now.labels.get((table, column), "")
                physical = f"{table}.{column}"
                out.unheld.append(physical if label in ("", physical)
                                  else f"{label} ({physical})")
    return out


def with_retired(old: Lock, now: Declared) -> dict[str, TableEntry]:
    """The entries `now` implies, with the indexes each table has lost and not
    got back (#579): those the lock had retired, and those this edit removes.
    Kept only while the source is still encrypted under the same UUID; with it
    gone, there is nothing left for the index to be wrong about."""
    out = dict(now.tables)
    for table, ot in old.tables.items():
        table_is = _table_now(table, ot, old, now)
        nt = now.tables.get(table_is)
        if nt is None:
            continue
        gone = {c: oc for c, oc in ot.columns.items()
                if isinstance(oc, IndexEntry) and _column_now(
                    c, oc, ot, table_is, nt, now) not in nt.columns}
        uuids = _encrypted_uuids(nt)
        out[table_is] = replace(nt, retired={
            c: e for c, e in {**ot.retired, **gone}.items()
            if e.source_column_uuid in uuids})
    return out


def _label(label: str | None, table: str, column: str) -> str:
    """The mapped class and attribute, or "" where there is none."""
    return "" if label in (None, f"{table}.{column}") else str(label)


def _entry_changes(table: str, column: str, label: str, oc: Entry, nc: Entry,
                   ot: TableEntry, source_is: str) -> Iterator[Change]:
    if isinstance(oc, EncryptedEntry) and isinstance(nc, EncryptedEntry):
        for attribute, before, after, why in (
                ("the column UUID", oc.column_uuid, nc.column_uuid, "column"),
                ("the value type", oc.value_type, nc.value_type,
                 "value_type"),
                ("the storage", oc.storage, nc.storage, "storage"),
                ("tenant_bound", oc.tenant_bound, nc.tenant_bound,
                 "tenant_bound")):
            if before != after:
                yield Change(table, column, label, attribute, str(before),
                             str(after), _WHY[why])
        return
    if isinstance(oc, IndexEntry) and isinstance(nc, IndexEntry):
        yield from _index_changes(table, column, label, oc, nc, ot,
                                  source_is)
        return
    kinds = {EncryptedEntry: "an Encrypted column",
             IndexEntry: "an IndexColumn"}
    yield Change(table, column, label, "its kind", kinds[type(oc)],
                 kinds[type(nc)], _WHY["kind"], index=True)


def _index_changes(table: str, column: str, label: str, oc: IndexEntry,
                   nc: IndexEntry, ot: TableEntry,
                   source_is: str) -> Iterator[Change]:
    tags = _source_tags(source_is, nc, ot)
    if oc.source_column_uuid != nc.source_column_uuid:
        yield Change(table, column, label, "its source's column UUID",
                     f"{oc.source_column_uuid} ({oc.source})",
                     f"{nc.source_column_uuid} ({nc.source})",
                     _WHY["context"], index=True, **tags)
    if oc.source_tenant_bound != nc.source_tenant_bound:
        yield Change(table, column, label, "its source's tenant_bound",
                     str(oc.source_tenant_bound), str(nc.source_tenant_bound),
                     _WHY["context"], index=True, **tags)
    pairs: list[tuple[str, Any, Any, str]] = [
        ("index_id", oc.index_id, nc.index_id, "context"),
        ("suite_id", f"0x{oc.suite_id:04x}", f"0x{nc.suite_id:04x}",
         "context"),
        ("idf", oc.idf, nc.idf, "derivation"),
        ("normalize", oc.normalize, nc.normalize, "derivation"),
        ("truncate_bits", oc.truncate_bits, nc.truncate_bits, "derivation"),
        ("index_key_version", oc.index_key_version, nc.index_key_version,
         "derivation")]
    if oc.argon2 is not None and nc.argon2 is not None:
        pairs += [("time_cost", oc.argon2[0], nc.argon2[0], "derivation"),
                  ("memory_kib", oc.argon2[1], nc.argon2[1], "derivation")]
    for attribute, before, after, why in pairs:
        if before != after:
            yield Change(table, column, label, attribute, str(before),
                         str(after), _WHY[why], index=True)


def _source_tags(source_is: str, nc: IndexEntry,
                 ot: TableEntry) -> dict[str, Any]:
    """How to read a changed source identity (#342): a repoint, which the
    route for a changed index serves, only when the lock already held the new
    source under the identity the index now records, so that its values were
    written under it. Anything else is an index stale with its source: a
    source renamed physically in the same edit as its UUID reads this way,
    since the lock cannot tell it from a new column. `source_is` is the name
    the old source has now (#578)."""
    if source_is == nc.source:
        return {"source_identity": True}
    was = ot.columns.get(nc.source)
    if isinstance(was, EncryptedEntry) \
            and was.column_uuid == nc.source_column_uuid \
            and was.tenant_bound == nc.source_tenant_bound:
        return {"repoint": True}
    return {"source_identity": True, "moved_source": True}


# -- what to say -------------------------------------------------------------


def command(lockfile: Any, metadata: str | None = None) -> str:
    """The command that writes `lockfile`, for a message."""
    target = "<module>:<attribute>" if metadata is None \
        else shlex.quote(metadata)
    return (f"fieldseal-sqlalchemy lock {target} --lockfile "
            f"{shlex.quote(os.fspath(lockfile))}")


def routes(changes: list[Change], lockfile: Any) -> str:
    """What to do about refused changes, once for all of them: `docs/13` §1's
    routes and #342's notes, in this adapter's terms."""
    stale = {c.path for c in changes if c.source_identity}
    routed = {c.path for c in changes if c.index and not c.restored} - stale
    repointed = {c.path for c in changes if c.repoint} & routed
    sibling = bool(routed - repointed)
    out: list[str] = []
    if any(not c.index for c in changes):
        out.append(
            "For a changed identity of an encrypted column or its table, the "
            "stored values must be re-encrypted by other means, or the data "
            "moved to a new column; a blind index over the column must be "
            "rebuilt as well.")
    if routed:
        out.append(
            "A declaration changed under the same index_id is never the "
            "route: the index_id names one declaration (spec §7.8) and is "
            "part of the index key's derivation context (§7.2). "
            + ("The route is a new index column beside the old one, under a "
               "new index_id and declared building=True, which every write of "
               "the source derives while the old one keeps serving lookups "
               if sibling else
               # a repoint's source may have no index of its own meanwhile
               "The route is a new index column, under a new index_id and "
               "declared building=True, which every write of the source "
               "derives ")
            + "(docs/31 §2.3; tools/backfill/PROCEDURE.md §13). Fill it for "
            "the rows written before with a reindex run. This package has no "
            "backfill frontend yet (docs/31 §9), so run another frontend's "
            "over the same database, such as the Django adapter's `manage.py "
            "fieldseal_backfill reindex`. Only once all four conditions of "
            "PROCEDURE.md §13.4 hold, switch: "
            + ("remove building=True from the new index, and delete the old "
               "one or mark it building=True."
               if sibling else "remove building=True from the new index."))
    if repointed:
        out.append(
            "For an index repointed at another source, the new index is "
            "declared over that source, and the old index is not its sibling: "
            "it belongs to the old source, which keeps it for as long as it "
            "needs equality, and its declaration and column go once it does "
            "not.")
    if stale:
        out.append(
            "An index whose source column's identity changed is derived under "
            "the source's column UUID and tenant (spec §7.2), so its stored "
            "values go stale with the source's, and the reindex route does "
            "not repair them: a reindex run fills an index value that is "
            "missing and never rewrites one that is present (PROCEDURE.md "
            "§13.2), and reads each source value under the new identity "
            "(§13.3), which fails until the values are re-encrypted. Rebuild "
            "the index values by the same means that re-encrypt the column, "
            "or move the data to a new column, whose indexes are derived as "
            "each value is written.")
    if any(c.moved_source for c in changes):
        out.append(
            "An index moved to a source the lock did not record under that "
            "identity reads the same way, since the lock is keyed by physical "
            "name and cannot tell a column renamed or added in this edit from "
            "one whose identity changed (docs/31 §2.4): a source renamed in "
            "the same edit as its identity change, or an index repointed at a "
            "column renamed or added in this edit. If that column's identity "
            "did not change, its values are not stale and nothing needs "
            "re-encrypting: the route is a new index over it, under a new "
            "index_id and declared building=True, filled by a reindex run and "
            "switched once PROCEDURE.md §13.4 holds, and the old index stays "
            "the old source's own. Taken that way, the edit leaves the "
            "index's recorded entry as it was, so there is no entry to "
            "delete.")
    if any(c.restored for c in changes):
        out.append(
            "An index that was removed comes back as a new one, over an empty "
            "column. Drop its column with the declaration, or set it to NULL "
            "in every row, because a reindex run fills an index value that is "
            "missing and never rewrites one that is present (PROCEDURE.md "
            "§13.2). Then delete the `retired` entry, declare the index "
            "building=True, fill it with another frontend's reindex run (this "
            "package has none yet, docs/31 §9), and remove building=True once "
            "the four conditions of §13.4 hold. An index under a new index_id "
            "in a new column takes the same steps and leaves the old column "
            "alone.")
    out.append(
        f"Deleting an entry from {lockfile} and running `fieldseal-sqlalchemy "
        "lock` again is your reviewable statement that the stored values were "
        "rebuilt or re-encrypted by other means; the new declaration is then "
        "recorded.")
    return " ".join(out)


def differences(old: Lock, new: Lock) -> dict[str, list[str]]:
    """The entries a rewrite adds, drops and rewrites, by path."""
    def entries(lock: Lock) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for t, tv in sorted(lock.tables.items()):
            out[entry_path(t)] = tv.table_uuid
            out.update((entry_path(t, c), tv.columns[c])
                       for c in sorted(tv.columns))
            out.update((entry_path(t, c, "retired"), tv.retired[c])
                       for c in sorted(tv.retired))
        return out

    a, b = entries(old), entries(new)
    return {"added": [k for k in b if k not in a],
            "dropped": [k for k in a if k not in b],
            "rewritten": [k for k in b if k in a and a[k] != b[k]]}
