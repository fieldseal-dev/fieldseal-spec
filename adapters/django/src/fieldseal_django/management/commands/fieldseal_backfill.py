"""`manage.py fieldseal_backfill` -- the backfill frontend (`docs/12` §7).

The procedure is `tools/backfill/PROCEDURE.md`, version 5, and this command
implements it unchanged: `init`, `encrypt`, `rotate`, `reindex` (with its
sample check, `reindex --check`), `clear` (with its check, `clear --check`),
`verify`, `resume` and `abandon`.

`rotate` re-encrypts every envelope that is not under the client's write
suite and the write key id of its context (PROCEDURE §7): the core's own
`rotate`, written back to that column alone, so the plaintext never passes
through a codec and no blind index changes. A value that is not an envelope
is counted and left alone. A run is not proof that an old key is unused;
the census that would be is `verify`'s, as the run says at its end.

`verify` reads and never writes, under a `readonly` client (PROCEDURE §8):
each column verified in the shape the operator states (`--source` for two
columns, `--in-place`), a census of every row from its stored bytes by
§6.2's classes (`current`, `null`, `pending`, `anomalous`) and of `current`
values by `(suite_id, key_id)`, and a decrypt of `N` sampled rows, compared
with the legacy column where `--source` names one. By default it exits
non-zero when the sample records a failure or a mismatch; with
`--gate strict`, unless every requirement of the strict switch it can see
holds, a stated shape included.

`reindex` fills an index declared in `building=[...]` (#327) over values that
are already envelopes (PROCEDURE §13): it writes that index column alone, and
never the envelope. It does not switch lookups to the new index; that is a
deployment, once the conditions PROCEDURE §13.4 lists hold, which the run
prints at its end.

`clear` sets a scope's blind-index values to NULL, for a crypto-shred
(PROCEDURE §14, PRD SP-18): one tenant's rows, named with `--tenant FIELD`
and `--scope VALUE` (`--scope-hex` for a binary tenant column), or every row
of a table with no tenant-bound column, with `--all-rows`. It never touches
an envelope. `clear --check` counts what the scope's rows still hold; the
shred is complete only on the conditions the run prints at its end.

**What it does not do for you.** Encrypting a table that already held
plaintext does nothing about the copies that already exist, which is why a
new run on a populated table prints PROCEDURE §9's text and refuses to
proceed without `--acknowledge-preexisting-backups`. The command runs inside
an application process that holds the keys, and protects nothing against
that process (spec §2.2).

A tenant-bound column is written under each row's own tenant, which the
procedure takes from a column of the row (§5.5): `encrypt` takes it with
`--tenant FIELD`, and `resume` reads it from the stored run. On PostgreSQL, an
in-place run over any column also needs
`--acknowledge-in-place-conversion` (PROCEDURE §6.1, §9 item 6), since a
Django `AlterField` into `bytea` can rewrite legacy text without an error and
the run cannot see the original.
"""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):  # type: ignore[misc]
    help = ("Encrypt a table's legacy plaintext, rotate its envelopes to the "
            "write key, fill a new blind index or clear a scope's indexes, "
            "through the adapter, resumably and rate-limited; or verify a "
            "table, reading only (tools/backfill/PROCEDURE.md).")

    def add_arguments(self, parser: Any) -> None:
        sub = parser.add_subparsers(dest="subcommand", required=True)

        init = sub.add_parser(
            "init",
            help="Create the state tables that are missing (PROCEDURE §3).")
        init.add_argument(
            "--database", default="default",
            help="The database to create them in: the table's own.")

        encrypt = sub.add_parser(
            "encrypt", help="Start a new encrypt run over one model.")
        encrypt.add_argument("model", metavar="APP_LABEL.MODEL")
        encrypt.add_argument(
            "--columns", metavar="FIELD[,FIELD...]",
            help="The Encrypted fields to cover. Default: all of them.")
        encrypt.add_argument(
            "--source", action="append", default=[],
            metavar="FIELD=LEGACY_FIELD",
            help="Read FIELD's plaintext from LEGACY_FIELD (the two-column "
                 "shape). Repeatable. Without it, FIELD is encrypted in "
                 "place.")
        encrypt.add_argument(
            "--acknowledge-preexisting-backups", action="store_true",
            help="Required to start a run on a table that holds rows.")
        encrypt.add_argument(
            "--acknowledge-in-place-conversion", action="store_true",
            help="Required to start an in-place run over a column whose "
                 "type was converted on PostgreSQL, on a table that holds "
                 "rows (PROCEDURE §6.1).")
        encrypt.add_argument(
            "--tenant", metavar="FIELD",
            help="The model field that holds each row's tenant, for the "
                 "tenant-bound columns of the run (PROCEDURE §5.5). Required "
                 "when one is tenant-bound, refused otherwise.")
        _add_limits(encrypt)

        rotate = sub.add_parser(
            "rotate",
            help="Start a new rotate run: re-encrypt every envelope not "
                 "under the write suite and write key (PROCEDURE §7).")
        rotate.add_argument("model", metavar="APP_LABEL.MODEL")
        rotate.add_argument(
            "--columns", metavar="FIELD[,FIELD...]",
            help="The Encrypted fields to cover. Default: all of them.")
        rotate.add_argument(
            "--tenant", metavar="FIELD",
            help="The model field that holds each row's tenant, for the "
                 "tenant-bound columns of the run (PROCEDURE §5.5). Required "
                 "when one is tenant-bound, refused otherwise.")
        _add_limits(rotate)

        reindex = sub.add_parser(
            "reindex",
            help="Start a new reindex run: fill a building index over "
                 "values that are already envelopes (PROCEDURE §13).")
        reindex.add_argument("model", metavar="APP_LABEL.MODEL")
        reindex.add_argument(
            "--target", action="append", default=[], required=True,
            metavar="FIELD=INDEX_ID",
            help="The building index to fill on FIELD, by its index_id. "
                 "Repeatable, once per column (PROCEDURE §13.1).")
        reindex.add_argument(
            "--tenant", metavar="FIELD",
            help="The model field that holds each row's tenant, for the "
                 "tenant-bound columns of the run (PROCEDURE §5.5).")
        reindex.add_argument(
            "--check", action="store_true",
            help="Run the sample check instead (PROCEDURE §13.5): read N "
                 "random rows that have the index, derive it again and "
                 "compare. Writes nothing, not even a run row.")
        reindex.add_argument(
            "--sample", type=int, metavar="N",
            help="With --check only, how many rows to sample per target "
                 "(default 1000, or every row if there are fewer).")
        _add_limits(reindex)

        clear = sub.add_parser(
            "clear",
            help="Start a new clear run: set a scope's blind-index values "
                 "to NULL, for a crypto-shred (PROCEDURE §14).")
        clear.add_argument("model", metavar="APP_LABEL.MODEL")
        clear.add_argument(
            "--columns", metavar="FIELD[,FIELD...]",
            help="The Encrypted fields to cover. Default: all of them.")
        clear.add_argument(
            "--tenant", metavar="FIELD",
            help="The model field that holds each row's tenant, for "
                 "tenant-bound columns (PROCEDURE §5.5).")
        _add_scope(clear)
        clear.add_argument(
            "--all-rows", action="store_true",
            help="Clear every row: for columns that are not tenant-bound, "
                 "whose one key scope is the whole column (PROCEDURE "
                 "§14.2).")
        clear.add_argument(
            "--acknowledge-lookups-end", action="store_true",
            help="Required to start a run (PROCEDURE §9 item 8).")
        clear.add_argument(
            "--check", action="store_true",
            help="Run the check instead (PROCEDURE §14.5): count what the "
                 "scope's rows still hold. Writes nothing, not even a run "
                 "row; exits non-zero unless the scope is at the gate.")
        _add_limits(clear)

        verify = sub.add_parser(
            "verify",
            help="Count every value by kind and by key, and decrypt a "
                 "sample (PROCEDURE §8). Reads only, under a readonly "
                 "client; writes nothing, not even a run row.")
        verify.add_argument("model", metavar="APP_LABEL.MODEL")
        verify.add_argument(
            "--columns", metavar="FIELD[,FIELD...]",
            help="The Encrypted fields to cover. Default: all of them.")
        verify.add_argument(
            "--source", action="append", default=[],
            metavar="FIELD=LEGACY_FIELD",
            help="Compare FIELD's sampled values with LEGACY_FIELD (the "
                 "two-column shape, while the legacy column exists). "
                 "Repeatable.")
        verify.add_argument(
            "--in-place", action="append", default=[],
            metavar="FIELD[,FIELD...]",
            help="Declare FIELD in place (PROCEDURE §6.1). With --source, "
                 "this states each column's shape; a column with neither is "
                 "verified in place and its strict switch is not "
                 "determinable (PROCEDURE §8). Repeatable.")
        verify.add_argument(
            "--tenant", metavar="FIELD",
            help="The model field that holds each row's tenant, for the "
                 "tenant-bound columns covered (PROCEDURE §5.5). Required "
                 "when one is tenant-bound, refused otherwise.")
        verify.add_argument(
            "--sample", type=int, metavar="N",
            help="How many rows to sample (default 1000, or every row if "
                 "there are fewer); at least 1.")
        verify.add_argument(
            "--gate", choices=["strict"],
            help="strict: exit non-zero unless every requirement of the "
                 "strict switch that verify can see holds in every covered "
                 "column: no pending or anomalous value, a clean sample, and "
                 "a shape stated with --source or --in-place and not "
                 "contradicted by a recorded run (PROCEDURE §8). Without "
                 "it, only a failure or mismatch in the sample sets the "
                 "exit status.")
        _add_limits(verify, run=False)

        resume = sub.add_parser(
            "resume", help="Continue a run from its stored cursor.")
        resume.add_argument("run_id")
        resume.add_argument("--database", default="default")
        _add_scope(resume, for_resume=True)
        _add_limits(resume)

        abandon = sub.add_parser(
            "abandon", help="Mark a running run abandoned, releasing its "
                            "table for a new run.")
        abandon.add_argument("run_id")
        abandon.add_argument("--database", default="default")

    def handle(self, *args: Any, **options: Any) -> None:
        from django.db import Error as DatabaseError

        from ...backfill import BackfillError

        try:
            getattr(self, f"_{options['subcommand']}")(options)
        except BackfillError as e:
            raise CommandError(str(e)) from None
        except DatabaseError as e:
            # A driver's message can quote a stored value (review of #446:
            # SQLite's "Could not decode to UTF-8 column … with text …"),
            # so only the error's type is printed, as `encrypt`'s own
            # handler does (PROCEDURE §9, BF-16). The chain is dropped too,
            # so that --traceback cannot print it either.
            raise CommandError(
                f"{options['subcommand']} stopped on a database error, a "
                f"{type(e).__name__}. Nothing more is printed of it, "
                "because a driver's message can quote a stored value."
            ) from None

    # -- subcommands --------------------------------------------------------

    def _init(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import state

        created = state.init(connections[options["database"]])
        state.require_tables(connections[options["database"]])
        if created:
            self.stdout.write(self.style.SUCCESS(
                f"Created {', '.join(created)}."))
        else:
            self.stdout.write("All three state tables already exist.")

    def _encrypt(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import BackfillError, encrypt, report, state

        model = _model(options["model"])
        sources = _sources(options["source"])
        columns = (None if options["columns"] is None
                   else [c for c in options["columns"].split(",") if c])
        limits = _limits(options)

        plan = encrypt.plan(model, columns, sources, options["tenant"])
        connection = connections[plan.alias]
        encrypt.check_connection(connection)
        state.require_tables(connection)
        if encrypt.table_has_rows(plan):
            missing = []
            if not options["acknowledge_preexisting_backups"]:
                self.stdout.write(report.PREEXISTING_BACKUPS)
                missing.append("--acknowledge-preexisting-backups")
            concerned = encrypt.in_place_conversion_columns(plan)
            if concerned and not options["acknowledge_in_place_conversion"]:
                self.stdout.write(report.IN_PLACE_CONVERSION)
                for name in concerned:
                    self.stdout.write(f"  {model._meta.label}.{name}")
                missing.append("--acknowledge-in-place-conversion")
            if missing:
                raise BackfillError(
                    f"refused: the table holds rows and {' and '.join(missing)}"
                    f" {'was' if len(missing) == 1 else 'were'} not given. "
                    "Nothing was written.")
        run = encrypt.new_run(plan, warn=self.stdout.write)
        self._run(encrypt.Runner(plan, run, limits), run, limits)

    def _rotate(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import encrypt, state

        model = _model(options["model"])
        columns = (None if options["columns"] is None
                   else [c for c in options["columns"].split(",") if c])
        limits = _limits(options)
        plan = encrypt.rotate_plan(model, columns, options["tenant"])
        connection = connections[plan.alias]
        encrypt.check_connection(connection)
        state.require_tables(connection)
        run = encrypt.new_run(plan, warn=self.stdout.write)
        self._run(encrypt.Runner(plan, run, limits), run, limits)

    def _reindex(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import BackfillError, encrypt, report, sample, state

        model = _model(options["model"])
        targets = []
        for item in options["target"]:
            column, sep, index_id = item.partition("=")
            if not sep or not column or not index_id:
                raise BackfillError(
                    f"--target takes FIELD=INDEX_ID, not {item!r}.")
            targets.append((column, index_id))
        if options["sample"] is not None and not options["check"]:
            # Without --check this is a writing run: refuse rather than
            # ignore the option and write.
            raise BackfillError(
                "--sample is an option of the sample check: add --check to "
                "run it, or drop --sample to run reindex. Nothing was "
                "written.")
        limits = _limits(options)
        plan = encrypt.reindex_plan(model, targets, options["tenant"],
                                    check=options["check"])
        if options["check"]:
            n = (sample.DEFAULT_N if options["sample"] is None
                 else options["sample"])
            result = sample.run(plan, n, limits)
            for line in report.sample_lines(result):
                self.stdout.write(line)
            mismatched = sum(t.mismatched for t in result.targets)
            failed = sum(sum(t.failed.values()) for t in result.targets)
            if mismatched or failed:
                # A non-zero exit, so a script gating the switch on this
                # check stops (PROCEDURE §13.4's SHOULD).
                raise CommandError(
                    f"the sample check found {mismatched} mismatch(es) and "
                    f"{failed} failure(s); do not switch to the index.")
            nothing = [t for t in result.targets if t.compared_nothing]
            if any(not t.eligible for t in nothing):
                # §13.5: envelopes, none with a value in the target index.
                raise CommandError(
                    "the sample check found envelopes with no value in the "
                    "target index, so it compared nothing and proves "
                    "nothing; run reindex first, and do not switch to the "
                    "index on it.")
            if nothing:
                # §13.5: every sampled row gone by its comparison.
                raise CommandError(
                    "the sample check compared no row of a target that has "
                    "eligible rows, every sampled row being gone, so it "
                    "proves nothing; run the check again, and do not switch "
                    "to the index on it.")
            return
        connection = connections[plan.alias]
        encrypt.check_connection(connection)
        state.require_tables(connection)
        run = encrypt.new_run(plan, warn=self.stdout.write)
        self._run(encrypt.Runner(plan, run, limits), run, limits)

    def _clear(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import BackfillError, clear, encrypt, report, state

        model = _model(options["model"])
        columns = (None if options["columns"] is None
                   else [c for c in options["columns"].split(",") if c])
        limits = _limits(options)
        plan = encrypt.clear_plan(
            model, columns, options["tenant"], scope=options["scope"],
            scope_hex=options["scope_hex"], all_rows=options["all_rows"],
            check=options["check"])
        if options["check"]:
            result = clear.check(plan, limits)
            for line in report.check_lines(result):
                self.stdout.write(line)
            if not result.at_gate:
                # A non-zero exit, so a script gating the shred on this
                # check stops (PROCEDURE §14.5).
                raise CommandError(
                    "the clear check found the scope not at the gate.")
            return
        if not options["acknowledge_lookups_end"]:
            self.stdout.write(report.CLEAR_START)
            raise BackfillError(
                "refused: --acknowledge-lookups-end was not given. Nothing "
                "was written.")
        connection = connections[plan.alias]
        encrypt.check_connection(connection)
        state.require_tables(connection)
        run = encrypt.new_run(plan, warn=self.stdout.write)
        self._run(encrypt.Runner(plan, run, limits), run, limits)

    def _verify(self, options: dict[str, Any]) -> None:
        from ...backfill import report, verify

        model = _model(options["model"])
        columns = (None if options["columns"] is None
                   else [c for c in options["columns"].split(",") if c])
        in_place = [c for item in options["in_place"]
                    for c in item.split(",") if c]
        plan = verify.plan(model, columns, _sources(options["source"]),
                           options["tenant"], in_place)
        # An explicit 0 reaches `verify.run`'s refusal: §8 refuses an N
        # below 1 rather than replacing it with the default.
        n = (verify.DEFAULT_N if options["sample"] is None
             else options["sample"])
        result = verify.run(plan, n, _limits(options))
        for line in report.verify_lines(result):
            self.stdout.write(line)
        if options["gate"] == "strict":
            # §8's strict-gate mode: non-zero unless every requirement of
            # the strict-switch row verify can see holds. The plaintext-read
            # count, the third input, is not among them, and the report
            # says so. There is no gate for retiring a key or a suite: that
            # needs every table the key covers, which one run cannot see.
            if not result.strict_gate:
                raise CommandError(
                    "verify --gate strict: the strict switch's requirements "
                    "that verify can see do not hold (PROCEDURE §8).")
            return
        if not result.sample_clean:
            # The default exit (§8): non-zero when the sample has a failure
            # or a mismatch. The census never sets it: which of its counts
            # matter depends on the decision (§8's table), and the report
            # prints them all. A script gating the strict switch uses
            # --gate strict.
            mismatched = sum(c.mismatched for c in result.columns)
            failed = sum(sum(c.failed.values()) for c in result.columns)
            raise CommandError(
                f"verify's sample found {mismatched} mismatch(es) and "
                f"{failed} failure(s).")

    def _resume(self, options: dict[str, Any]) -> None:
        from django.apps import apps as django_apps
        from django.db import connections

        from ...backfill import BackfillError, encrypt, state

        limits = _limits(options)
        connection = connections[options["database"]]
        encrypt.check_connection(connection)
        state.require_tables(connection)
        run = state.load_run(connection, options["run_id"])
        if run is None:
            raise BackfillError(
                f"no run {options['run_id']} in database "
                f"{options['database']!r}.")
        if run.status != "running":
            raise BackfillError(
                f"run {run.run_id} is `{run.status}`, not `running`. Start "
                "a new run instead.")
        plan = encrypt.plan_for(run, list(django_apps.get_models()),
                                scope=options["scope"],
                                scope_hex=options["scope_hex"])
        if plan.alias != options["database"]:
            raise BackfillError(
                f"run {run.run_id} is recorded in {options['database']!r}, "
                f"and its table is written through {plan.alias!r}. The state "
                "tables belong in the table's own database (PROCEDURE §3).")
        self._run(encrypt.Runner(plan, run, limits, resumed=True),
                  run, limits)

    def _abandon(self, options: dict[str, Any]) -> None:
        from django.db import connections

        from ...backfill import BackfillError, state

        connection = connections[options["database"]]
        state.require_tables(connection)
        if not state.abandon(connection, options["run_id"]):
            raise BackfillError(
                f"no running run {options['run_id']} in database "
                f"{options['database']!r}.")
        self.stdout.write(
            f"run {options['run_id']} is abandoned. The rows it converted "
            "stay converted, and the index values it wrote stay written; a "
            "new run skips them and does not re-derive them, so a new run "
            "is refused if its index declarations or tenant column differ "
            "from this run's (PROCEDURE §4).")

    def _run(self, runner: Any, run: Any, limits: Any) -> None:
        from ...backfill import report

        for line in report.start_lines(run, runner.resumed, limits,
                                       runner.plan.prefilter_line,
                                       sqlite=bool(runner.sqlite_yield)):
            self.stdout.write(line)
        outcome = runner.run()
        for line in report.final_lines(outcome):
            self.stdout.write(line)
        if outcome.stopped_by_max_failures:
            raise CommandError(
                f"run {run.run_id} stopped at --max-failures and is still "
                "`running`.")


def _model(label: str) -> Any:
    from django.apps import apps as django_apps

    from ...backfill import BackfillError

    try:
        return django_apps.get_model(label)
    except (LookupError, ValueError):
        raise BackfillError(
            f"{label!r} is not an installed model; name it as "
            "app_label.Model.") from None


def _sources(items: list[str]) -> dict[str, str]:
    from ...backfill import BackfillError

    sources = {}
    for item in items:
        target, sep, legacy = item.partition("=")
        if not sep or not target or not legacy:
            raise BackfillError(
                f"--source takes FIELD=LEGACY_FIELD, not {item!r}.")
        sources[target] = legacy
    return sources


def _add_scope(parser: Any, for_resume: bool = False) -> None:
    what = ("Again, the tenant of the clear run being resumed; it must be "
            "the run's own (PROCEDURE §14.2)." if for_resume else
            "The tenant whose rows are cleared, as the tenant column's "
            "value: text as written, an integer in decimal, a UUID in "
            "either form (PROCEDURE §5.5).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--scope", metavar="VALUE", help=what)
    group.add_argument(
        "--scope-hex", metavar="HEX",
        help="The same, for a binary tenant column, as hexadecimal.")


def _add_limits(parser: Any, run: bool = True) -> None:
    parser.add_argument(
        "--batch-size", type=int, default=200,
        help=("The cap on rows per batch. Each batch is sized to hold its "
              "locks about --batch-seconds, up to this many rows "
              "(PROCEDURE §5.3)." if run else
              "Rows per select. Nothing is locked."))
    if run:
        parser.add_argument(
            "--batch-seconds", type=float, default=1.0, metavar="SECONDS",
            help="The hold target: the time a batch should hold its locks. "
                 "Sizes each batch, from 1 row up to --batch-size, from the "
                 "time earlier batches took (PROCEDURE §5.3). Greater than "
                 "0.")
    parser.add_argument(
        "--rows-per-second", type=float, default=200.0,
        help="The rate limit. There is no unlimited setting.")
    if not run:
        return
    parser.add_argument(
        "--max-failures", type=int, default=100,
        help="Stop, leaving the run running, once this process has recorded "
             "this many value failures.")
    parser.add_argument(
        "--sqlite-yield", type=float, default=0.25, metavar="SECONDS",
        help="On SQLite, the pause between one batch's commit and the next "
             "batch's begin, in which a waiting application write takes "
             "the database lock. At least 0.1. Has no effect on other databases.")


def _limits(options: dict[str, Any]) -> Any:
    from ...backfill.encrypt import Limits

    # `verify` has neither --max-failures nor --sqlite-yield: it records
    # nothing, never stops on a value and holds no lock between its selects
    # (PROCEDURE §8), so the defaults stand in, unused.
    return Limits(batch_size=options["batch_size"],
                  rows_per_second=options["rows_per_second"],
                  max_failures=options.get("max_failures", 100),
                  sqlite_yield=options.get("sqlite_yield", 0.25),
                  batch_seconds=options.get("batch_seconds", 1.0))
