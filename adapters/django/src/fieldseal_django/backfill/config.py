"""The configuration document and its comparison (PROCEDURE §4).

A resumed run must write what the run it resumes was writing, so a run
records what decides its stored bytes and refuses to resume under anything
else. Nothing operational is in here: batch size, rate and `max_failures`
may change on resume.
"""

from __future__ import annotations

import json
from typing import Any

from fieldseal import index_registry_key

from . import PROCEDURE_VERSION, BackfillError
from .confighash import sha256_hex


def build(
    *,
    job: str,
    table_uuid: bytes,
    write_suite: int | None,
    cursor: list[tuple[str, str]],
    targets: list[tuple[Any, str | None, dict[str, str] | None]],
    indexes: Any,
    reindex: dict[str, str] | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    """The `config` object for a run.

    `targets` is `(Encrypted field, legacy column name or None, tenant or
    None)`, where a tenant is `{"column": <SQL name>, "type": <§5.5 type>}`
    for a tenant-bound column and None otherwise (PROCEDURE §4, §5.5);
    `indexes` is the client's **validated** registry, which is where an index's
    resolved parameters are read from, never the declaration as written.

    Which indexes a column records is the job's (§4): for `encrypt`, every
    index declared on the column, serving and building, since the job's
    write derives each of them (#327, #334 review item 7); for `reindex`,
    exactly the run's target, given in `reindex` by `column_uuid` hex
    (§13.1); for `clear`, every index declared on the column, serving and
    building, since the job clears each of them (§14.1). `write_suite` is
    None for `reindex` and `clear`, which write no envelope. `scope` is the
    SHA-256 hex of a `clear` run's tenant, or None: every other job, and a
    `clear` run over all rows (§4, §14.2).
    """
    columns = []
    for field, source, tenant in targets:
        if job in ("encrypt", "clear"):
            ids = [d.index_id for d in field.indexes]
        elif job == "reindex":
            if reindex is None or field.column_uuid.hex() not in reindex:
                raise BackfillError(
                    f"column {field.column_uuid.hex()} of a reindex run has "
                    "no target index (PROCEDURE §13.1).")
            ids = [reindex[field.column_uuid.hex()]]
        else:
            ids = []
        entries = [_index_entry(indexes[index_registry_key(
            table_uuid, field.column_uuid, index_id)]) for index_id in ids]
        columns.append({
            "column_uuid": field.column_uuid.hex(),
            "logical_type": field.logical_type,
            "storage": field.storage,
            "source": source,
            "indexes": sorted(entries, key=lambda e: str(e["index_id"])),
            "tenant": None if tenant is None else dict(tenant),
        })
    return {
        "procedure_version": PROCEDURE_VERSION,
        "job": job,
        "table_uuid": table_uuid.hex(),
        "write_suite": write_suite,
        "scope": scope,
        "cursor": [{"name": name, "type": kind} for name, kind in cursor],
        "columns": sorted(columns, key=lambda c: str(c["column_uuid"])),
    }


def _index_entry(validated: Any) -> dict[str, Any]:
    """One `indexes` element, from the validated registry (PROCEDURE §4)."""
    argon2 = validated.argon2
    return {
        "index_id": validated.index_id,
        "idf": validated.idf,
        "argon2": None if argon2 is None else {
            "memory_kib": argon2.memory_kib,
            "time_cost": argon2.time_cost,
        },
        "normalize": validated.normalize,
        "truncate_bits": validated.truncate_bits,
        "on_unindexable": validated.on_unindexable,
        # The registry has no storage member: `EncryptedIndex` is a
        # `BinaryField`, and this adapter has no hex form.
        "storage": "binary",
        # The DECLARED suite (spec §7.2, #213; PROCEDURE §4, #281), as the
        # core validated it. It keys every index value a run writes and is
        # independent of `write_suite`, so it is recorded here rather than
        # covered by it.
        "suite_id": validated.suite_id,
        # The tenant index key's version the index derives under (spec
        # §5.6, §7.2; #332), since procedure version 5: it selects the key
        # every index value is derived under, as `suite_id` does.
        "index_key_version": validated.index_key_version,
    }


def serialize(config: Any) -> str:
    """PROCEDURE §4's serialization. Refuses what it cannot write unescaped."""
    _check(config)
    return json.dumps(config, sort_keys=True, separators=(",", ":"))


def digest(text: str) -> str:
    return sha256_hex(text.encode("ascii"))


def _check(value: Any) -> None:
    if value is None:
        return
    if isinstance(value, bool):
        raise BackfillError("a configuration member is a boolean")
    if isinstance(value, int):
        if value < 0:
            raise BackfillError("a configuration integer is negative")
        return
    if isinstance(value, str):
        if any(not 0x20 <= ord(ch) <= 0x7E or ch in '"\\' for ch in value):
            raise BackfillError(
                f"the name {value!r} cannot be recorded: PROCEDURE §4 takes "
                "ASCII 0x20-0x7E without a double quote or a backslash, so "
                "that the configuration is hashed with no escape in it.")
        return
    if isinstance(value, list):
        for item in value:
            _check(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _check(key)
            _check(item)
        return
    raise BackfillError(
        f"a configuration member is a {type(value).__name__}")


#: Suffixes `differences` puts on what is present on one side only. A
#: member (an object key) the stored document lacks was never recorded: the
#: run predates the member (PROCEDURE §12). A column or an index (a list
#: element) on one side only was added or removed by the declarations.
NOT_RECORDED = " (not recorded)"
NOT_LIVE = " (not in the live configuration)"
ADDED = " (added since the recorded run)"
REMOVED = " (removed since the recorded run)"


def unrecorded_note(members: list[str]) -> str:
    """The sentence a refusal adds when a member was not recorded at all."""
    if not any(m.endswith(NOT_RECORDED) for m in members):
        return ""
    return (" A member marked 'not recorded' is one the recorded "
            "configuration does not have, not one whose value changed: the "
            "run was recorded under a construction of the configuration "
            "without that member (PROCEDURE §12). The tool cannot tell what "
            "the recorded run used for it.")


def differences(stored: Any, live: Any, path: str = "") -> list[str]:
    """The members at which `live` differs from `stored`, by name.

    Names and parameters only; there is nothing secret in `config`. What is
    present on one side only is marked: a member as `NOT_RECORDED` or
    `NOT_LIVE`, so one the stored document was recorded without does not
    read as a changed value; a column or index as `ADDED` or `REMOVED`.
    """
    if isinstance(stored, dict) and isinstance(live, dict):
        out: list[str] = []
        for key in sorted(set(stored) | set(live)):
            where = f"{path}.{key}" if path else str(key)
            if key not in stored:
                out.append(where + NOT_RECORDED)
            elif key not in live:
                out.append(where + NOT_LIVE)
            else:
                out.extend(differences(stored[key], live[key], where))
        return out
    if isinstance(stored, list) and isinstance(live, list):
        label = _label(path)
        if label is None:
            if len(stored) != len(live):
                return [path]
            out = []
            for i, (a, b) in enumerate(zip(stored, live, strict=True)):
                out.extend(differences(a, b, f"{path}[{i}]"))
            return out
        a_by = {item.get(label): item for item in stored}
        b_by = {item.get(label): item for item in live}
        out = []
        for key in sorted(set(a_by) | set(b_by), key=str):
            where = f"{path}[{key}]"
            if key not in a_by:
                out.append(where + ADDED)
            elif key not in b_by:
                out.append(where + REMOVED)
            else:
                out.extend(differences(a_by[key], b_by[key], where))
        return out
    return [] if stored == live and type(stored) is type(live) else [path]


def _label(path: str) -> str | None:
    """The member that identifies an element of the list at `path`."""
    if path == "columns":
        return "column_uuid"
    if path.endswith(".indexes"):
        return "index_id"
    return None
