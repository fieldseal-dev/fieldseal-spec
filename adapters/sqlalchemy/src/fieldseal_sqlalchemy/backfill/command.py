"""`fieldseal-sqlalchemy backfill` (`docs/31` §12.2, §12.3).

The procedure is `tools/backfill/PROCEDURE.md`, version 5: `init`, `encrypt`,
`rotate`, `reindex` and `clear`, each with what checks it, `verify`, `resume`
and `abandon`.

`--setup <module>:<function>` names a function of the application's that takes
the job's name and returns an engine `install()` was called on. It is a
function of the job because the client's read mode has to be: `encrypt` in
place needs `permissive`, `verify` needs `readonly`, and one process holds one
client.

**What it does not do for you.** Encrypting a table that already held
plaintext does nothing about the copies that already exist, which is why a new
run on a table that holds rows prints PROCEDURE §9's text and refuses to
proceed without `--acknowledge-preexisting-backups`. The command runs inside a
process that holds the keys, and protects nothing against that process (spec
§2.2).

Exit status: 0 when the job did what it was asked, 1 when it was refused or
stopped, 2 when the setup function cannot be used.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
from collections.abc import Callable
from typing import Any

from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from . import clear, report, sample, state, verify
from .base import BackfillError
from .earlier import new_run
from .plan import (
    Limits,
    Plan,
    Scope,
    Site,
    clear_plan,
    encrypt_plan,
    plan_for,
    reindex_plan,
    rotate_plan,
    site,
)
from .runner import Runner, error_name, table_has_rows


class SetupUnusable(Exception):
    """The function `--setup` names cannot be loaded or used."""


def add_parser(commands: Any) -> None:
    """The `backfill` command, on `fieldseal-sqlalchemy`'s parser."""
    parser = commands.add_parser(
        "backfill", help="encrypt a table's old plaintext through the "
        "adapter, resumably and rate-limited")
    jobs = parser.add_subparsers(dest="job", required=True)

    init = jobs.add_parser(
        "init", help="create the state tables that are missing")
    _add_setup(init)

    encrypt = jobs.add_parser("encrypt", help="start a new encrypt run")
    encrypt.add_argument("table", metavar="TABLE",
                         help="the table, as Table.fullname gives it")
    _add_setup(encrypt)
    _add_columns(encrypt)
    encrypt.add_argument(
        "--source", action="append", default=[],
        metavar="COLUMN=LEGACY_COLUMN",
        help="read COLUMN's plaintext from LEGACY_COLUMN (the two-column "
        "shape); repeatable; without it, COLUMN is encrypted in place")
    _add_tenant(encrypt)
    encrypt.add_argument(
        "--acknowledge-preexisting-backups", action="store_true",
        help="required to start a run on a table that holds rows")
    encrypt.add_argument(
        "--acknowledge-in-place-conversion", action="store_true",
        help="required to start an in-place run on PostgreSQL, on a table "
        "that holds rows")
    _add_limits(encrypt)

    reindex = jobs.add_parser(
        "reindex", help="start a new reindex run: fill a new blind index "
        "for the rows written before it")
    reindex.add_argument("table", metavar="TABLE",
                         help="the table, as Table.fullname gives it")
    _add_setup(reindex)
    reindex.add_argument(
        "--target", action="append", required=True, default=[],
        metavar="COLUMN=INDEX_ID",
        help="the encrypted column, by key, and the index of it to fill, "
        "declared building=True; repeatable, one index per column")
    _add_tenant(reindex)
    reindex.add_argument(
        "--check", action="store_true",
        help="run the sample check instead: derive the index again for a "
        "random sample of rows, compare, and write nothing")
    reindex.add_argument(
        "--sample", type=int, metavar="N",
        help="with --check, how many rows to sample per target (default "
        f"{sample.DEFAULT_N})")
    _add_limits(reindex)

    rotate = jobs.add_parser(
        "rotate", help="start a new rotate run: move every value to the "
        "current key and suite")
    rotate.add_argument("table", metavar="TABLE",
                        help="the table, as Table.fullname gives it")
    _add_setup(rotate)
    _add_columns(rotate)
    _add_tenant(rotate)
    _add_limits(rotate)

    clearing = jobs.add_parser(
        "clear", help="start a new clear run: set one tenant's blind-index "
        "values to NULL, for a crypto-shred. Its lookups end")
    clearing.add_argument("table", metavar="TABLE",
                          help="the table, as Table.fullname gives it")
    _add_setup(clearing)
    _add_columns(clearing)
    _add_tenant(clearing)
    _add_scope(clearing, "the tenant whose rows are cleared, as the tenant "
               "column holds it: text as written, an integer in decimal, a "
               "UUID in either form")
    clearing.add_argument(
        "--all-rows", action="store_true",
        help="clear every row: for columns that are not tenant_bound, whose "
        "one key scope is the whole column")
    clearing.add_argument(
        "--acknowledge-lookups-end", action="store_true",
        help="required to start a run")
    clearing.add_argument(
        "--check", action="store_true",
        help="count what the scope's rows still hold, and write nothing; "
        "exits 1 unless no index value and no plaintext is left")
    _add_limits(clearing)

    check = jobs.add_parser(
        "verify", help="count every value by kind and by key, and decrypt a "
        "sample; writes nothing")
    check.add_argument("table", metavar="TABLE",
                       help="the table, as Table.fullname gives it")
    _add_setup(check)
    _add_columns(check)
    check.add_argument(
        "--source", action="append", default=[],
        metavar="COLUMN=LEGACY_COLUMN",
        help="COLUMN was encrypted from LEGACY_COLUMN: compare the sample "
        "with it; repeatable")
    check.add_argument(
        "--in-place", action="append", default=[],
        metavar="COLUMN[,COLUMN...]",
        help="COLUMN was encrypted in place, or never held plaintext; "
        "repeatable. A column with neither this nor --source is read as in "
        "place, and the strict gate does not hold for it")
    _add_tenant(check)
    check.add_argument(
        "--sample", type=int, metavar="N", default=sample.DEFAULT_N,
        help=f"how many rows to decrypt (default {sample.DEFAULT_N})")
    check.add_argument(
        "--gate", choices=["strict"],
        help="exit 1 unless everything `strict` reads need, as far as this "
        "can see it, holds for every covered column")
    _add_pace(check)

    resume = jobs.add_parser(
        "resume", help="continue a run from where it stopped")
    resume.add_argument("run_id", metavar="RUN_ID")
    _add_setup(resume)
    _add_scope(resume, "again, the tenant of the clear run being resumed")
    _add_limits(resume)

    abandon = jobs.add_parser(
        "abandon", help="give up a run and free its table for a new one")
    abandon.add_argument("run_id", metavar="RUN_ID")
    _add_setup(abandon)


def _add_columns(parser: Any) -> None:
    parser.add_argument(
        "--columns", metavar="COLUMN[,COLUMN...]",
        help="the encrypted columns to cover, by key (default: all)")


def _add_tenant(parser: Any) -> None:
    parser.add_argument(
        "--tenant", metavar="COLUMN",
        help="the column that holds each row's tenant; required when a "
        "covered column is tenant_bound, refused otherwise")


def _add_scope(parser: Any, what: str) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--scope", metavar="VALUE", help=what)
    group.add_argument("--scope-hex", metavar="HEX",
                       help="the same, in hex, for a binary tenant column")


def _scope(args: argparse.Namespace) -> Scope:
    return Scope(args.scope, args.scope_hex, getattr(args, "all_rows", False))


def _add_setup(parser: Any) -> None:
    parser.add_argument(
        "--setup", required=True, metavar="MODULE:FUNCTION",
        help="your function that takes the job's name, calls install() and "
        "returns the engine")


def _add_pace(parser: Any) -> None:
    parser.add_argument(
        "--batch-size", type=int, default=200, metavar="ROWS",
        help="the most rows in one batch (default 200)")
    parser.add_argument(
        "--rows-per-second", type=float, default=200.0, metavar="N",
        help="the rate limit; there is always one (default 200)")


def _add_limits(parser: Any) -> None:
    _add_pace(parser)
    parser.add_argument(
        "--batch-seconds", type=float, default=1.0, metavar="SECONDS",
        help="how long a batch should hold its locks; sizes each batch, up "
        "to --batch-size (default 1)")
    parser.add_argument(
        "--max-failures", type=int, default=100, metavar="N",
        help="stop, leaving the run to resume, once this process has "
        "recorded this many failed values (default 100)")
    parser.add_argument(
        "--sqlite-yield", type=float, default=0.25, metavar="SECONDS",
        help="on SQLite, the pause between batches in which a waiting write "
        "gets in; at least 0.1 (default 0.25)")


def _limits(args: argparse.Namespace) -> Limits:
    return Limits(batch_size=args.batch_size,
                  rows_per_second=args.rows_per_second,
                  max_failures=args.max_failures,
                  sqlite_yield=args.sqlite_yield,
                  batch_seconds=args.batch_seconds)


def load_setup(target: str) -> Callable[[str], Any]:
    module, colon, attribute = target.partition(":")
    if not (module and colon and attribute) or module.startswith("."):
        raise SetupUnusable(
            f"--setup {target!r} is not <module>:<function>, as in "
            "app.backfill:setup")
    # a console script does not look in the working directory by itself
    if os.getcwd() not in sys.path:
        sys.path.insert(0, os.getcwd())
    try:
        found: Any = importlib.import_module(module)
    except ModuleNotFoundError as e:
        if e.name is None or not f"{module}.".startswith(f"{e.name}."):
            raise  # the module's own import is what failed
        raise SetupUnusable(f"no module named {e.name!r}, looking from "
                            f"{os.getcwd()} and the installed packages"
                            ) from None
    for part in attribute.split("."):
        found = getattr(found, part, None)
    if not callable(found):
        raise SetupUnusable(f"{target} is not a function")
    function: Callable[[str], Any] = found
    return function


def open_site(target: str, job: str) -> Site:
    """Call the setup function for `job` and check what it returns."""
    engine = load_setup(target)(job)
    if getattr(engine, "sync_engine", engine) is not engine:
        raise SetupUnusable(
            f"{target} returned an async engine. A backfill does one thing "
            "at a time: build a synchronous engine on the same database in "
            "it, install that and return it (docs/31 §12.3)")
    if not isinstance(engine, Engine):
        raise SetupUnusable(
            f"{target} returned a {type(engine).__name__}, not the engine it "
            "installed")
    return site(engine)


def run(args: argparse.Namespace, say: Callable[[str], None]) -> int:
    """One `backfill` command. `say` prints a refusal."""
    try:
        at = open_site(args.setup, args.job)
        return _JOBS[args.job](at, args)
    except SetupUnusable as e:
        say(str(e))
        return 2
    except BackfillError as e:
        say(str(e))
        return 1
    except DBAPIError as e:
        # A driver's message can quote a stored value, so only the error's
        # type is printed (PROCEDURE §9 item 5).
        say(f"backfill {args.job} stopped on a database error, a "
            f"{error_name(e)}. Nothing more is printed of it, because a "
            "driver's message can quote a stored value.")
        return 1


def _out(line: str) -> None:
    try:
        print(line, flush=True)
    except UnicodeEncodeError:  # a terminal that cannot print a §
        print(line.encode("ascii", "backslashreplace").decode("ascii"),
              flush=True)


def _init(at: Site, args: argparse.Namespace) -> int:
    with at.db.transaction() as conn:
        created = state.init(conn)
    with at.db.reading() as conn:
        state.require_tables(conn)
    _out(f"Created {', '.join(created)}." if created
         else "All three state tables already exist.")
    return 0


def _encrypt(at: Site, args: argparse.Namespace) -> int:
    limits = _limits(args)
    p = encrypt_plan(at, args.table, _columns(args), _sources(args.source),
                     args.tenant)
    with at.db.reading() as conn:
        state.require_tables(conn)
    if table_has_rows(p):
        _acknowledged(p, args)
    for line in p.notes:
        _out(line)
    return _start(p, limits)


def _start(p: Plan, limits: Limits) -> int:
    with p.site.db.reading() as conn:
        state.require_tables(conn)
    started = new_run(p, warn=_out)
    return _run(Runner(p, started, limits), started)


def _rotate(at: Site, args: argparse.Namespace) -> int:
    limits = _limits(args)
    return _start(rotate_plan(at, args.table, _columns(args), args.tenant),
                  limits)


def _clear(at: Site, args: argparse.Namespace) -> int:
    limits = _limits(args)
    p = clear_plan(at, args.table, _columns(args), args.tenant, _scope(args),
                   check=args.check)
    if args.check:
        result = clear.check(p, limits)
        for line in report.check_lines(result):
            _out(line)
        if not result.at_gate:  # a script that gates the shred on it stops
            raise BackfillError(
                "the clear check found the scope not at the gate.")
        return 0
    if not args.acknowledge_lookups_end:
        _out(report.CLEAR_START)
        raise BackfillError(
            "refused: --acknowledge-lookups-end was not given. Nothing was "
            "written.")
    return _start(p, limits)


def _columns(args: argparse.Namespace) -> list[str] | None:
    return None if args.columns is None else _split([args.columns])


def _split(items: list[str]) -> list[str]:
    return [c for item in items for c in item.split(",") if c]


def _acknowledged(p: Plan, args: argparse.Namespace) -> None:
    """PROCEDURE §9 items 1 and 6: each text that is due, then a refusal
    naming every flag not given."""
    missing = []
    if not args.acknowledge_preexisting_backups:
        _out(report.PREEXISTING_BACKUPS)
        missing.append("--acknowledge-preexisting-backups")
    concerned = p.in_place_conversions
    if concerned and not args.acknowledge_in_place_conversion:
        _out(report.IN_PLACE_CONVERSION)
        for name in concerned:
            _out(f"  {p.table.fullname}.{name}")
        missing.append("--acknowledge-in-place-conversion")
    if missing:
        raise BackfillError(
            f"refused: the table holds rows and {' and '.join(missing)} "
            f"{'was' if len(missing) == 1 else 'were'} not given. Nothing "
            "was written.")


def _reindex(at: Site, args: argparse.Namespace) -> int:
    if args.sample is not None and not args.check:
        raise BackfillError(  # this would be a writing run
            "--sample is an option of the sample check: add --check to run "
            "it, or drop --sample to run reindex. Nothing was written.")
    limits = _limits(args)
    p = reindex_plan(at, args.table, _pairs(
        "--target", "COLUMN=INDEX_ID", args.target), args.tenant,
        check=args.check)
    if args.check:
        return _sample(p, args, limits)
    return _start(p, limits)


def _sample(p: Plan, args: argparse.Namespace, limits: Limits) -> int:
    """PROCEDURE §13.5. The exit status is not zero where a script that gates
    the switch on it has to stop."""
    result = sample.run(
        p, sample.DEFAULT_N if args.sample is None else args.sample, limits)
    for line in report.sample_lines(result):
        _out(line)
    mismatched = sum(t.mismatched for t in result.targets)
    failed = sum(sum(t.failed.values()) for t in result.targets)
    if mismatched or failed:
        raise BackfillError(
            f"the sample check found {mismatched} mismatch(es) and {failed} "
            "failure(s). Do not switch to the index.")
    if any(t.compared_nothing for t in result.targets):
        raise BackfillError(
            "the sample check found envelopes with no value in the target "
            "index, so it compared nothing for it and proves nothing. Run "
            "reindex first, and do not switch to the index on this check.")
    return 0


def _verify(at: Site, args: argparse.Namespace) -> int:
    v = verify.plan(at, args.table, _columns(args), _sources(args.source),
                    args.tenant, _split(args.in_place))
    result = verify.run(v, args.sample, Limits(
        batch_size=args.batch_size, rows_per_second=args.rows_per_second))
    for line in report.verify_lines(result):
        _out(line)
    if args.gate == "strict":
        if not result.strict_gate:
            raise BackfillError(
                "verify --gate strict: what the switch to `strict` needs, as "
                "far as verify can see it, does not hold (PROCEDURE §8).")
        return 0
    if not result.sample_clean:
        # The census never sets the exit status: which of its counts matter
        # depends on the decision (§8).
        raise BackfillError(
            "verify's sample found "
            f"{sum(c.mismatched for c in result.columns)} mismatch(es) and "
            f"{sum(sum(c.failed.values()) for c in result.columns)} "
            "failure(s).")
    return 0


def _pairs(option: str, shape: str, items: list[str]
           ) -> list[tuple[str, str]]:
    out = []
    for item in items:
        name, equals, value = item.partition("=")
        if not (name and equals and value):
            raise BackfillError(f"{option} takes {shape}, not {item!r}.")
        out.append((name, value))
    return out


def _sources(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for target, legacy in _pairs("--source", "COLUMN=LEGACY_COLUMN", items):
        if target in out:
            raise BackfillError(
                f"--source names {target} twice. A column has one legacy "
                "column.")
        out[target] = legacy
    return out


def _resume(at: Site, args: argparse.Namespace) -> int:
    limits = _limits(args)
    with at.db.reading() as conn:
        state.require_tables(conn)
        found = state.load_run(conn, args.run_id)
    if found is None:
        raise BackfillError(
            f"no run {args.run_id} in the engine's database.")
    if found.status != "running":
        raise BackfillError(
            f"run {found.run_id} is `{found.status}`, not `running`. Start a "
            "new run instead.")
    return _run(Runner(plan_for(at, found, _scope(args)), found, limits,
                       resumed=True), found)


def _abandon(at: Site, args: argparse.Namespace) -> int:
    with at.db.reading() as conn:
        state.require_tables(conn)
    with at.db.transaction() as conn:
        done = state.abandon(conn, args.run_id)
    if not done:
        raise BackfillError(
            f"no running run {args.run_id} in the engine's database.")
    _out(f"run {args.run_id} is abandoned. What it wrote stays written, and "
         "a new run skips it. A new encrypt or reindex run does not derive "
         "again the index values that one of those jobs wrote, so it is "
         "refused if its index declarations or tenant column differ from "
         "that run's (PROCEDURE §4).")
    return 0


def _run(runner: Runner, started: state.Run) -> int:
    for line in report.start_lines(started, runner.resumed, runner.limits,
                                   sqlite=bool(runner.sqlite_yield),
                                   prefilter=runner.plan.prefilter):
        _out(line)
    outcome = runner.run()
    for line in report.final_lines(outcome):
        _out(line)
    if outcome.stopped_by_max_failures:
        raise BackfillError(
            f"run {started.run_id} stopped at --max-failures and is still "
            "`running`.")
    return 0


_JOBS: dict[str, Callable[[Site, argparse.Namespace], int]] = {
    "init": _init, "encrypt": _encrypt, "rotate": _rotate,
    "reindex": _reindex, "clear": _clear, "verify": _verify,
    "resume": _resume, "abandon": _abandon}
