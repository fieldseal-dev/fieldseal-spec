"""`fieldseal-sqlalchemy lock <module>:<attribute> --lockfile <path>`
(`docs/31` §2.4): record what the stored values are written under. The
`backfill` command (§12) is in `backfill/command.py`.

`lock` is how a declaration enters the lockfile. It runs the startup
checks that need no engine and no client, compares the declarations with the
lock exactly as `install()` does, and only then rewrites it: entries added,
entries whose column or table is gone dropped (an index removed over a source
that is still encrypted is kept apart, #579), and the file left alone when
nothing changed. `--check` compares and writes nothing, for CI.

It imports the application's module, as Alembic does, so whatever that module
does on import happens. A module that calls `install()` on import cannot be
named here: `install()` would compare against the lock this command is about
to write, and nothing skips that check.

Exit status: 0 when the lock holds the declarations, 1 when they are refused or
`--check` finds the lock out of date, 2 when the MetaData cannot be loaded.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sqlalchemy import MetaData
from sqlalchemy.exc import SQLAlchemyError

from . import lock
from .backfill import command as backfill
from .errors import FieldsealConfigurationError
from .install import _Findings, check_declarations

PROG = "fieldseal-sqlalchemy"


class _Unusable(Exception):
    """The MetaData named on the command line cannot be loaded."""


def _say(message: str) -> None:
    # stderr escapes what the terminal's encoding cannot print; stdout raises
    print(f"{PROG}: {message}", file=sys.stderr)


def _load(target: str) -> MetaData:
    module, colon, attribute = target.partition(":")
    # a relative name has no package to be relative to
    if not (module and colon and attribute) or module.startswith("."):
        raise _Unusable(
            f"{target!r} is not <module>:<attribute>, as in app.models:Base")
    # a console script does not look in the working directory by itself
    if os.getcwd() not in sys.path:
        sys.path.insert(0, os.getcwd())
    try:
        found: Any = importlib.import_module(module)
    except ModuleNotFoundError as e:
        if e.name is None or not f"{module}.".startswith(f"{e.name}."):
            raise  # the module's own import is what failed
        raise _Unusable(f"no module named {e.name!r}, looking from "
                        f"{os.getcwd()} and the installed packages") from None
    except FieldsealConfigurationError as e:
        raise _Unusable(
            f"importing {module} failed: {lock.detail(e)}\n\nIf {module} calls "
            "install() when it is imported, install() compared the declarations with "
            "the lockfile this command has yet to write. Name a module that "
            "declares the tables and does not call install()") from None
    for part in attribute.split("."):
        try:
            found = getattr(found, part)
        except AttributeError:
            raise _Unusable(f"{module} has no attribute {attribute!r}"
                            ) from None
    metadata = found if isinstance(found, MetaData) \
        else getattr(found, "metadata", None)
    if not isinstance(metadata, MetaData):
        raise _Unusable(f"{target} is a {type(found).__name__}, not a "
                        "MetaData or a declarative base")
    return metadata


def _lock(target: str, path: Path, check: bool) -> int:
    metadata = _load(target)
    findings = _Findings()
    try:
        orm, plan = check_declarations(metadata, findings, bound=True)
    except SQLAlchemyError as e:
        # a relationship to a class nothing imported, most often
        raise _Unusable(
            f"the classes mapped by {target} cannot be configured: {e}"
        ) from None
    findings.raise_if_any(f"{PROG} lock", "the declarations")

    held = lock.read(path)
    if held is not None and held.metadata != target:
        raise FieldsealConfigurationError(
            f"the lockfile {path} belongs to {held.metadata}, and this "
            f"command is for {target}. Two MetaData objects sharing one "
            "lockfile would each erase the other's baseline. Give this one "
            "its own lockfile; if the module or the attribute was renamed, "
            f'change "metadata" in the lockfile to {lock.quote(target)}.')
    now = lock.declared(metadata, plan, orm)
    if held is not None:
        changes = lock.compare(held, now).changes
        if changes:
            raise FieldsealConfigurationError(
                f"{len(changes)} declaration change"
                f"{'s' if len(changes) > 1 else ''} refused. The lockfile "
                f"{path} records what the stored values were written under, "
                "and it was not written.\n\n"
                + "\n\n".join(c.text(path) for c in changes)
                + "\n\n" + lock.routes(changes, path))
        if held.tables and not now.tables:
            raise FieldsealConfigurationError(
                f"{target} declares no encrypted column, and the lockfile "
                f"{path} holds some. Most often the module that declares the "
                "tables was not imported, and rewriting the lock would erase "
                "the baseline. Name a module that imports every table; if "
                "they are really gone, delete the lockfile and run this "
                "again.")
    new = lock.Lock(metadata=target, tables=now.tables if held is None
                    else lock.with_retired(held, now))
    if held == new:
        _say(f"{path} is up to date")
        return 0
    lines = [] if held is None else [
        f"  {verb}: {entry}"
        for verb, entries in lock.differences(held, new).items()
        for entry in entries]
    if check:
        what = "does not exist" if held is None else "is out of date"
        _say("\n".join([f"{path} {what}. Run "
                        f"`{lock.command(path, target)}` and commit it",
                        *lines]))
        return 1
    try:
        lock.write(path, new)
    except (OSError, ValueError) as e:
        raise FieldsealConfigurationError(
            f"the lockfile {path} cannot be written: "
            f"{getattr(e, 'strerror', None) or e}") from None
    columns = sum(len(t.columns) for t in new.tables.values())
    done = "created" if held is None else "updated"
    _say("\n".join([
        f"{done} {path}: {columns} column{'' if columns == 1 else 's'} in "
        f"{len(new.tables)} table{'' if len(new.tables) == 1 else 's'}. "
        "Commit it: a column is guarded only once its entry is committed",
        *lines]))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=PROG)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser(
        "lock", help="write the lockfile install() compares declarations with")
    p.add_argument("metadata", metavar="MODULE:ATTRIBUTE",
                   help="the MetaData, or the declarative base that holds it")
    p.add_argument("--lockfile", type=Path, required=True, metavar="PATH",
                   help="the lockfile, committed beside the application")
    p.add_argument("--check", action="store_true",
                   help="write nothing; exit 1 if the lock is out of date")
    backfill.add_parser(commands)
    args = parser.parse_args(argv)
    try:
        if args.command == "backfill":
            return backfill.run(args, _say)
        return _lock(args.metadata, args.lockfile, args.check)
    except _Unusable as e:
        _say(str(e))
        return 2
    except FieldsealConfigurationError as e:
        _say(lock.detail(e))
        return 1
