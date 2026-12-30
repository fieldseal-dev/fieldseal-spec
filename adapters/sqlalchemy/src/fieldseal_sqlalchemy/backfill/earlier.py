"""A new run against the runs before it, and its run row (PROCEDURE §4)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from sqlalchemy.engine import Connection

from . import config, state
from .base import PROCEDURE_VERSION, BackfillError
from .confighash import new_run_id
from .plan import Plan

#: The earlier-run versions this frontend can compare (PROCEDURE §4, §12).
_COMPARABLE = (1, 2, 3, 4, PROCEDURE_VERSION)
#: The versions whose `reindex` runs lift §4's refusal of an added serving
#: index: every version that has the job.
_REINDEX_VERSIONS = (4, PROCEDURE_VERSION)


def compare(conn: Connection, p: Plan) -> list[str]:
    """What a new run of `p`'s job is held to (§4, §7, §14.6). Returns the
    lines to print."""
    if p.job in ("encrypt", "reindex"):
        return check_earlier_runs(conn, p)
    if p.job == "clear":
        check_clear_tenant(conn, p)
    return []  # `rotate` derives nothing and binds what the envelope binds


def check_clear_tenant(conn: Connection, p: Plan) -> None:
    """PROCEDURE §14.6: refuse a `clear` scope read through a tenant column
    other than the one an earlier `encrypt` or `reindex` run recorded for a
    column it wrote. A wrong one names other rows: `--tenant region --scope
    7` would clear every row whose region is 7, whatever its tenant. Index
    declarations are not compared, since `clear` writes no index value."""
    live = {c["column_uuid"]: c["tenant"] for c in p.config["columns"]}
    for run in state.converting_runs(conn, p.config["table_uuid"]):
        _comparable(run)
        if run.procedure_version == 1:
            continue  # it recorded no tenant
        columns = _columns(run)
        written, _ = _written(conn, run)
        members: list[str] = []
        for column in columns:
            uuid_hex = column["column_uuid"]
            if uuid_hex not in live or (
                    written is not None and not written.get(uuid_hex)):
                continue
            members += config.differences(
                {k: column[k] for k in ("tenant",) if k in column},
                {"tenant": live[uuid_hex]}, f"columns[{uuid_hex}]")
        if members:
            raise BackfillError(
                f"refused: run {run.run_id} ({run.status}), a {run.job} run, "
                f"wrote {run.values_written} values of this table bound to a "
                "tenant column other than the one named here. The scope is "
                "read through that column, so it would name rows that are "
                "not the tenant's, and leave out the tenant's own (PROCEDURE "
                "§14.6). Name the tenant column that run recorded. Differs: "
                f"{', '.join(members)}. Nothing was written.")


def _comparable(run: state.Run) -> None:
    if run.procedure_version not in _COMPARABLE:
        raise BackfillError(
            f"refused: run {run.run_id} ({run.status}) wrote "
            f"{run.values_written} values of this table under procedure "
            f"version {run.procedure_version}. This frontend implements "
            f"version {PROCEDURE_VERSION} and compares earlier runs of "
            f"versions {', '.join(map(str, _COMPARABLE))}, so it cannot tell "
            "which index declarations and tenant column that run wrote under "
            "(PROCEDURE §4, §12). Nothing was written.")


def _columns(run: state.Run) -> list[dict[str, Any]]:
    try:
        columns: list[dict[str, Any]] = json.loads(run.config)["columns"]
        for c in columns:
            c["column_uuid"], [i["index_id"] for i in c.get("indexes", [])]
    except (ValueError, TypeError, KeyError, AttributeError):
        raise BackfillError(
            f"refused: run {run.run_id} wrote values of this table and its "
            "recorded configuration cannot be read, so what this run would "
            "do cannot be compared with it (PROCEDURE §4). Nothing was "
            "written.") from None
    return columns


def _written(conn: Connection, run: state.Run
             ) -> tuple[dict[str, int] | None, int]:
    """The values `run` wrote in each column, or None where that cannot be
    told: it recorded no such counts (before version 3), or they do not add
    up to its own. And what they add up to."""
    if run.procedure_version < 3:
        return None, run.values_written
    counts = {u: c["values_written"] for u, c in
              state.load_column_counts(conn, run.run_id).items()}
    total = sum(counts.values())
    return counts if total == run.values_written else None, total


def check_earlier_runs(conn: Connection, p: Plan) -> list[str]:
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
    declared.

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
    bound = [t for t in p.targets if t.binding.tenant_bound]
    live = {c["column_uuid"]: c for c in p.config["columns"]}
    serving = {t.uuid: t.serving for t in p.targets}
    by_uuid = {t.uuid: t.column.key for t in p.targets}
    table = p.config["table_uuid"]
    reindexes: list[state.Run] | None = None
    #: Per column, each earlier run that wrote it, and the `index_id`s it
    #: recorded there, oldest first: for the declared-again warning.
    history: dict[str, list[tuple[state.Run, set[str]]]] = {}
    for run in state.converting_runs(conn, table):
        _comparable(run)
        compare_tenant = run.procedure_version != 1
        columns = _columns(run)
        covered = {c["column_uuid"] for c in columns}
        recorded = {c["column_uuid"]:
                    {i["index_id"]: _as_version_5_index(run, i)
                     for i in c.get("indexes", [])}
                    for c in columns}
        written, total = _written(conn, run)
        if total != run.values_written:
            # Damage (a re-created columns table, a partial restore, a bug).
            # It is compared per run, as a version-2 run is (§4).
            lines.append(
                f"warning: run {run.run_id} ({run.status}) recorded "
                f"{run.values_written} values written, but its per-column "
                f"counts add up to {total}. Which columns it wrote cannot be "
                "told, so it was compared per run, as a version 2 run is "
                "(PROCEDURE §4).")
        # Only the tenant-bound columns that run covered: one it never
        # covered, it cannot have written.
        named = [t.column.key for t in bound if t.uuid in covered]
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
            uuid_hex = column["column_uuid"]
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
                            conn, table)
                    if not _filled(conn, reindexes, uuid_hex,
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
                        "it: `fieldseal-sqlalchemy backfill reindex "
                        f"{p.table.fullname} --target "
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
                "value in the rows that run converted: declare it with "
                "building=True, fill it with `fieldseal-sqlalchemy backfill "
                "reindex`, and remove building=True once that run completes "
                "with no failure in the column (PROCEDURE §13.4).")
    if any(".indexes[" in m for m in members):
        return (" A changed declaration under the same index_id is never "
                "the way to change an index: declare the new one under a "
                "new index_id with building=True and fill it with "
                "`fieldseal-sqlalchemy backfill reindex` (spec §7.8; "
                "PROCEDURE §13).")
    return ""


def _filled(conn: Connection, reindexes: list[state.Run], uuid_hex: str,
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
        counts = state.load_column_counts(conn, run.run_id).get(uuid_hex)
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
                        # Times are whole seconds: of two runs started
                        # within one, neither is known to be the later.
                        and r.started_at > first.started_at), None)
            if gap is None:
                continue
            out.append(
                f"warning: index {index_id!r} on column "
                f"{names.get(uuid_hex, uuid_hex)} ({uuid_hex}) was recorded "
                f"by run {first.run_id}, absent from the later run "
                f"{gap.run_id}, and is declared again now under the same "
                "index_id. Its column may hold values that the writers of "
                "the window in which it was not declared left stale, and "
                "nothing re-derives them: run `fieldseal-sqlalchemy backfill "
                "reindex --check` over it, or declare it under a new index_id "
                "(PROCEDURE §4, §13.2).")
    return out


def new_run(p: Plan, warn: Callable[[str], None] | None = None) -> state.Run:
    """Insert the run row, then compare, in one transaction. Raises
    `state.RunHeld` if the table is taken.

    Refuses, inserting nothing, if an earlier run converted values of the
    table under other index declarations or another tenant column
    (`check_earlier_runs`). Its warnings go to `warn` once the row is
    committed.
    """
    from .. import __version__

    at = state.now()
    run = state.Run(
        run_id=new_run_id(),
        procedure_version=PROCEDURE_VERSION,
        job=p.job,
        table_uuid=p.config["table_uuid"],
        running_table_uuid=p.config["table_uuid"],
        table_name=p.table.fullname,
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
        frontend=f"sqlalchemy/{__version__}",
    )
    # §4: the run row first. Once it is in, §3's unique constraint holds the
    # table until this transaction ends, so every run the comparison reads is
    # terminal, with frozen counts, and none can start and complete between
    # the comparison and the insert (#308). A refusal takes the row back.
    # `Database.transaction` is READ COMMITTED on Postgres, so each statement
    # of the comparison sees every run committed before it, and holds the
    # write lock on SQLite.
    db = p.site.db
    try:
        with db.transaction() as conn:
            state.insert_run(conn, run,
                             [c["column_uuid"] for c in p.config["columns"]])
            lines = compare(conn, p)
    except state.RunRowRefused:
        with db.reading() as conn:
            holder = state.running_run(conn, run.table_uuid)
        raise state.RunHeld(holder) from None
    if warn is not None:
        for line in lines:
            warn(line)
    return run
