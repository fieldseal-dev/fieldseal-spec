"""Measure the Django `encrypt` job's rate over an Argon2id-indexed column.

The first measurement of the `tools/backfill/PROCEDURE.md` §5.3 rate
defaults (D-4, #247) covered an HMAC-indexed column only. This measures the
case the `batch_size` default matters for: a column whose blind index is
derived with Argon2id at the spec §7.3 minimum cost, where every value costs
one Argon2id call inside the batch's lock window (PROCEDURE §5.2 step 4).

What one measurement is: a fresh database, `N` rows of the two-column shape
(`benchapp/models.py`) seeded with plaintext in the legacy column, then
`manage.py fieldseal_backfill encrypt --source email=email_legacy` with the
rate limit set high enough not to bind, run once through `call_command`. The
rate is the command's own report (PROCEDURE §9 item 4, the `process` part).
Each measurement runs in its own child process, so each gets a fresh Django
and a fresh database.

Optionally (`--probe`), a second thread on its own connection updates one
plaintext column of one row in the middle of the table every 20 ms during
the run, and records how long each update waited. On Postgres that row is
blocked only while its own batch holds it; on SQLite every batch holds the
whole database. The longest wait is a direct reading of the lock hold an
application write sees. Probe runs are reported apart from the rate runs,
because the probe's writes are themselves load.

It also times the Argon2id primitive alone, at the same parameters, so the
part of a batch that is derivation can be told from the part that is the
frontend and the database.

Usage, from this directory, with the core and the adapter installed from
this checkout (see README.md):

    python run.py --dbs sqlite,postgres --out results.json

Postgres is reached at 127.0.0.1 with the usual PG* variables
(PGUSER/PGPASSWORD/PGPORT, default postgres/postgres/5432). The script drops
and recreates the database named by `--pg-database` (default
`fieldseal_bench`) for every measurement: do not point it at one you keep.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from io import StringIO
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))

# Spec §7.3 minimum, and what an index that declares no cost runs at.
ARGON2_T, ARGON2_M_KIB, ARGON2_P, ARGON2_LEN = 3, 32768, 1, 64

# High enough that the token bucket never binds (PROCEDURE §5.3 has no
# unlimited setting, by design).
UNBOUND_RATE = "1000000"


# -- child: one measurement ------------------------------------------------------

def _pg_params(database: str) -> dict[str, str]:
    return {
        "host": os.environ.get("PGHOST", "127.0.0.1"),
        "port": os.environ.get("PGPORT", "5432"),
        "user": os.environ.get("PGUSER", "postgres"),
        "password": os.environ.get("PGPASSWORD", "postgres"),
        "dbname": database,
    }


def _fresh_pg(database: str) -> None:
    import psycopg

    admin = _pg_params("postgres")
    with psycopg.connect(**admin, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{database}"')
        conn.execute(f'CREATE DATABASE "{database}"')


def _configure(db: str, pg_database: str,
               sqlite_timeout: float = 300.0) -> str | None:
    import warnings

    import django
    from django.conf import settings

    # Static keys are the point here (key acquisition is not measured); the
    # provider warns about them once per client, which is noise in a report.
    from fieldseal.errors import StaticKeyProviderWarning
    from fieldseal.keyprovider import StaticKeyProvider
    warnings.simplefilter("ignore", StaticKeyProviderWarning)

    sqlite_path = None
    if db == "postgres":
        _fresh_pg(pg_database)
        p = _pg_params(pg_database)
        databases = {"default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": p["dbname"], "USER": p["user"], "PASSWORD": p["password"],
            "HOST": p["host"], "PORT": p["port"],
        }}
    else:
        fd, sqlite_path = tempfile.mkstemp(prefix="fieldseal-bench-",
                                           suffix=".sqlite3")
        os.close(fd)
        databases = {"default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": sqlite_path,
            # PROCEDURE §5.2 step 2: the frontend refuses SQLite without it.
            # The timeout is the busy handler's (`--sqlite-timeout`), for
            # every connection, the probe's included. The default, 300 s,
            # lets a probe write wait out a whole batch; Django's own
            # default is 5 s, which is what an application gets unless it
            # sets one.
            "OPTIONS": {"transaction_mode": "IMMEDIATE",
                        "timeout": sqlite_timeout},
        }}

    settings.configure(
        SECRET_KEY="fieldseal-bench-not-a-real-secret",
        USE_TZ=True,
        INSTALLED_APPS=["fieldseal_django", "benchapp"],
        DATABASES=databases,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        FIELDSEAL={
            # The same static keys as the adapter's test settings: the
            # measurement is of derivation and writes, not key acquisition.
            "KEY_PROVIDER": lambda: StaticKeyProvider(
                key_id=bytes(range(16)), tenant_dek=bytes(range(32)),
                tenant_index_key=bytes(range(32, 64))),
            "ALLOWED_SUITES": {0xFF01},
            "WRITE_SUITE": 0xFF01,
            "READ_MODE": "strict",
            "ARM_PROVISIONAL_SUITES": True,
        },
    )
    django.setup()
    return sqlite_path


def _probe(model: Any, pk: int, stop: threading.Event,
           waits: list[float], errors: list[str]) -> None:
    from django.db import connection
    from django.db.models import F

    try:
        while not stop.is_set():
            t0 = time.perf_counter()
            model.objects.filter(pk=pk).update(touched=F("touched") + 1)
            waits.append(time.perf_counter() - t0)
            stop.wait(0.02)
    except Exception as e:  # noqa: BLE001 -- reported in the result, never swallowed
        errors.append(f"{type(e).__name__}: {e}")
    finally:
        connection.close()


def _probe_process(path: str, pk: int, timeout: float, stop_path: str,
                   out_path: str) -> subprocess.Popen[bytes]:
    """The probe as a separate process: a plain `sqlite3` connection with
    the same busy timeout, so the writer is not a thread of the process
    that runs the job (#370 listed that case as not tested)."""
    code = (
        "import json, os, sqlite3, sys, time\n"
        "path, pk, timeout, stop, out = sys.argv[1], int(sys.argv[2]), "
        "float(sys.argv[3]), sys.argv[4], sys.argv[5]\n"
        "c = sqlite3.connect(path, timeout=timeout, isolation_level=None)\n"
        "waits, errors = [], []\n"
        "try:\n"
        "    while not os.path.exists(stop):\n"
        "        t0 = time.perf_counter()\n"
        "        c.execute('UPDATE benchapp_argondoc SET touched = touched + 1 "
        "WHERE id = ?', (pk,))\n"
        "        waits.append(time.perf_counter() - t0)\n"
        "        time.sleep(0.02)\n"
        "except Exception as e:\n"
        "    errors.append(f'{type(e).__name__}: {e}')\n"
        "json.dump({'waits': waits, 'errors': errors}, open(out, 'w'))\n")
    return subprocess.Popen([sys.executable, "-c", code, path, str(pk),
                             str(timeout), stop_path, out_path])


def _db_version(connection: Any, db: str) -> str:
    with connection.cursor() as c:
        c.execute("SHOW server_version" if db == "postgres"
                  else "SELECT sqlite_version()")
        return str(c.fetchone()[0])


def one(args: argparse.Namespace) -> dict[str, Any]:
    sys.path.insert(0, HERE)
    sqlite_path = _configure(args.db, args.pg_database, args.sqlite_timeout)
    try:
        import importlib

        from django.core.management import call_command
        from django.db import connection

        # By name: `benchapp` is on the path only from this directory, so
        # linters see it as first-party here and third-party from the root.
        models = importlib.import_module("benchapp.models")
        model = models.ArgonDoc if args.idf == "argon2id" else models.HmacDoc
        call_command("migrate", run_syncdb=True, verbosity=0)
        call_command("fieldseal_backfill", "init", stdout=StringIO())

        values = [f"user{i:07d}@example.com" for i in range(args.rows)]
        model.objects.bulk_create(
            [model(email_legacy=v) for v in values], batch_size=1000)
        pks = list(model.objects.order_by("pk").values_list("pk", flat=True))

        stop, waits, errors = threading.Event(), [], []
        probe = proc_probe = None
        probe_pk = pks[len(pks) // 2]
        if args.probe and args.probe_process:
            if args.db != "sqlite" or args.idf != "argon2id":
                raise SystemExit("--probe-process: SQLite, argon2id only")
            stop_path = sqlite_path + ".stop"
            probe_out = sqlite_path + ".probe.json"
            proc_probe = _probe_process(sqlite_path, probe_pk,
                                        args.sqlite_timeout, stop_path,
                                        probe_out)
            time.sleep(0.5)  # let it connect and start writing
        elif args.probe:
            probe = threading.Thread(
                target=_probe, args=(model, probe_pk, stop, waits, errors))
            probe.start()

        extra = []
        if args.sqlite_yield is not None:
            extra = ["--sqlite-yield", str(args.sqlite_yield)]
        if args.batch_seconds is not None:
            extra += ["--batch-seconds", str(args.batch_seconds)]

        out, err = StringIO(), StringIO()
        t0 = time.perf_counter()
        call_command(
            "fieldseal_backfill", "encrypt", f"benchapp.{model.__name__}",
            "--source", "email=email_legacy",
            "--batch-size", str(args.batch_size),
            "--rows-per-second", UNBOUND_RATE,
            "--acknowledge-preexisting-backups", *extra,
            stdout=out, stderr=err)
        wall = time.perf_counter() - t0
        stop.set()
        if probe is not None:
            probe.join()
        if proc_probe is not None:
            open(stop_path, "w").close()
            proc_probe.wait(timeout=600)
            with open(probe_out) as f:
                got = json.load(f)
            waits, errors = got["waits"], got["errors"]
            for extra_file in (stop_path, probe_out):
                os.remove(extra_file)
        report = json.loads(out.getvalue().splitlines()[-1])

        # The run has to have done the work, or its rate means nothing.
        # Raw SQL: the adapter refuses lookups on the index column itself.
        table = model._meta.db_table
        column = model._meta.get_field("email_bidx").column
        with connection.cursor() as c:
            c.execute(f"SELECT COUNT(*) FROM {table} WHERE {column} IS NOT NULL")
            indexed = c.fetchone()[0]
        found = [o.pk for o in model.objects.filter(email=values[len(values) // 3])]
        ok = (report["status"] == "complete" and report["values_failed"] == 0
              and report["values_written"] == args.rows
              and indexed == args.rows and found == [pks[len(pks) // 3]])

        proc = report["process"]
        batches = report["batch_seq"]
        result: dict[str, Any] = {
            "db": args.db, "idf": args.idf, "rows": args.rows,
            "batch_size": args.batch_size, "probe": args.probe,
            "status": report["status"], "values_written": report["values_written"],
            "values_failed": report["values_failed"], "checked": ok,
            "batches": batches,
            "process_seconds": proc["seconds"],
            "rows_per_second": proc["rows_per_second"],
            # The frontend sizes each batch to `--batch-seconds`, with
            # `--batch-size` as the cap (PROCEDURE §5.3), and reports the
            # sizes it ran and its longest hold (§9 item 4). A mean over
            # the batches would mix the ramp from one row with the rest, and
            # on SQLite include the yields.
            "batch_rows_min": proc.get("batch_rows_min"),
            "batch_rows_max": proc.get("batch_rows_max"),
            "max_batch_seconds": proc.get("max_batch_seconds"),
            "wall_seconds": round(wall, 3),
            "db_version": _db_version(connection, args.db),
        }
        if args.db == "sqlite":
            result["sqlite_timeout"] = args.sqlite_timeout
            result["batch_seconds"] = (args.batch_seconds
                                       if args.batch_seconds is not None
                                       else "default")
            result["sqlite_yield"] = (args.sqlite_yield
                                      if args.sqlite_yield is not None
                                      else "default")
        if args.probe:
            result["probe_writes"] = len(waits)
            result["probe_max_wait_seconds"] = round(max(waits), 4) if waits else None
            result["probe_median_wait_seconds"] = (
                round(statistics.median(waits), 4) if waits else None)
            result["probe_errors"] = errors
            result["probe_process"] = bool(args.probe_process)
            result["probe_waits_over_1s"] = sum(1 for w in waits if w > 1)
            result["probe_p99_wait_seconds"] = (
                round(sorted(waits)[int(len(waits) * 0.99)], 4)
                if waits else None)
        return result
    finally:
        if sqlite_path:
            for suffix in ("", "-wal", "-shm", "-journal"):
                try:
                    os.remove(sqlite_path + suffix)
                except FileNotFoundError:
                    pass


# -- parent: the matrix ---------------------------------------------------------

def _primitive(samples: int) -> dict[str, Any]:
    from argon2.low_level import Type, hash_secret_raw

    times = []
    for i in range(samples):
        t0 = time.perf_counter()
        hash_secret_raw(f"user{i:07d}@example.com".encode(), bytes(16),
                        time_cost=ARGON2_T, memory_cost=ARGON2_M_KIB,
                        parallelism=ARGON2_P, hash_len=ARGON2_LEN, type=Type.ID)
        times.append(time.perf_counter() - t0)
    return {"samples": samples, "t": ARGON2_T, "m_kib": ARGON2_M_KIB,
            "p": ARGON2_P,
            "median_ms": round(statistics.median(times) * 1000, 2),
            "min_ms": round(min(times) * 1000, 2),
            "max_ms": round(max(times) * 1000, 2)}


def _run(cmd: list[str]) -> str | None:
    """A command's stripped stdout, or None if it is missing or fails."""
    try:
        done = subprocess.run(cmd, check=False, capture_output=True,
                              text=True, cwd=HERE, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def _machine() -> dict[str, Any]:
    import importlib.metadata as md

    cpu = platform.processor()
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        # macOS: platform.processor() says only "arm" or "i386".
        cpu = _run(["sysctl", "-n", "machdep.cpu.brand_string"]) or cpu

    ram_bytes: int | None = None
    try:
        ram_bytes = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        mem = _run(["sysctl", "-n", "hw.memsize"])
        ram_bytes = int(mem) if mem and mem.isdigit() else None

    def ver(dist: str) -> str | None:
        try:
            return md.version(dist)
        except md.PackageNotFoundError:
            return None

    return {
        "platform": platform.platform(), "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "ram_gib": round(ram_bytes / 2**30, 1) if ram_bytes else None,
        "git_commit": _run(["git", "rev-parse", "HEAD"]),
        "git_dirty": bool(_run(["git", "status", "--porcelain", "--", "."])),
        "pg_host": os.environ.get("PGHOST", "127.0.0.1"),
        "python": platform.python_version(),
        "django": ver("django"), "fieldseal": ver("fieldseal"),
        "fieldseal-django": ver("fieldseal-django"),
        "argon2-cffi": ver("argon2-cffi"), "psycopg": ver("psycopg"),
        "date_utc": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()),
    }


def _child(db: str, idf: str, rows: int, batch: int, probe: bool,
           pg_database: str, knobs: list[str]) -> dict[str, Any]:
    """Run one measurement. A failure is recorded, not raised: the runs
    already finished are worth keeping, and the matrix goes on."""
    cmd = [sys.executable, os.path.abspath(__file__), "--one", "--db", db,
           "--idf", idf, "--rows", str(rows), "--batch-size", str(batch),
           "--pg-database", pg_database, *knobs]
    if probe:
        cmd.append("--probe")
    done = subprocess.run(cmd, check=False, capture_output=True, text=True,
                          cwd=HERE)
    result: dict[str, Any] | None = None
    lines = done.stdout.splitlines()
    if lines:
        try:
            result = json.loads(lines[-1])
        except json.JSONDecodeError:
            result = None
    if result is None:
        result = {"db": db, "idf": idf, "rows": rows, "batch_size": batch,
                  "probe": probe, "checked": False}
    if done.returncode != 0:
        result["checked"] = False
        # The exception's own line: a traceback's last unindented line.
        top = [ln for ln in done.stderr.splitlines()
               if ln.strip() and not ln[0].isspace()]
        result["error"] = top[-1] if top else "(no stderr)"
        result["exit_code"] = done.returncode
    return result


def _table(results: list[dict[str, Any]]) -> str:
    head = ("| Database | Index | Rows | batch_size | Probe | Rate (rows/s) "
            "| Batch rows | Longest hold (s) | Probe max wait (s) | Checked |")
    lines = [head, "|" + "---|" * 10]
    for r in results:
        # An unchecked run's rate is not a measurement of the job, so it is
        # not printed beside the ones that are.
        ok = r["checked"]
        rate = r.get("rows_per_second") if ok else "FAILED"
        sizes = (f"{r.get('batch_rows_min')}–{r.get('batch_rows_max')}"
                 if ok else "")
        hold = r.get("max_batch_seconds") if ok else ""
        wait = r.get("probe_max_wait_seconds", "") if ok else ""
        lines.append(
            f"| {r['db']} | {r['idf']} | {r['rows']} | {r['batch_size']} "
            f"| {'yes' if r['probe'] else 'no'} | {rate} | {sizes} | {hold} "
            f"| {wait} | {ok} |")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--one", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--db", choices=["sqlite", "postgres"], default="sqlite")
    ap.add_argument("--idf", choices=["argon2id", "hmac-sha512"],
                    default="argon2id")
    ap.add_argument("--rows", type=int, default=1000)
    ap.add_argument("--batch-size", type=int, default=200)
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--dbs", default="sqlite,postgres",
                    help="Databases for the matrix (comma-separated).")
    ap.add_argument("--argon-rows", type=int, default=1000)
    ap.add_argument("--hmac-rows", type=int, default=4000,
                    help="Rows for the HMAC control, as in #247; 0 skips it.")
    ap.add_argument("--batch-sizes", default="200,50",
                    help="Batch sizes for the Argon2id runs (comma-separated).")
    ap.add_argument("--hmac-batch-sizes", default="200",
                    help="Batch sizes for the HMAC control (comma-separated).")
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--no-probe", action="store_true",
                    help="Skip the lock-probe runs.")
    ap.add_argument("--primitive-samples", type=int, default=50)
    ap.add_argument("--pg-database", default="fieldseal_bench")
    ap.add_argument("--out", help="Write the results as JSON to this file.")
    ap.add_argument("--sqlite-timeout", type=float, default=300.0,
                    help="SQLite busy timeout in seconds, every connection "
                    "(default 300; Django's own default is 5).")
    ap.add_argument("--sqlite-yield", type=float, default=None,
                    help="Passed to the command as --sqlite-yield "
                    "(default: the command's own).")
    ap.add_argument("--batch-seconds", type=float, default=None,
                    help="Passed to the command as --batch-seconds, the hold "
                    "target that sizes each batch (default: the command's "
                    "own). --batch-size(s) is then the cap.")
    ap.add_argument("--probe-process", action="store_true",
                    help="SQLite: run the probe as a separate process on a "
                    "plain sqlite3 connection instead of a thread.")
    args = ap.parse_args()
    if args.one and args.probe_process and not args.probe:
        ap.error("--probe-process changes how the probe runs; it needs --probe")
    if not args.one and args.probe_process and args.no_probe:
        ap.error("--probe-process changes how the probe runs; it cannot go "
                 "with --no-probe")

    if args.one:
        result = one(args)
        print(json.dumps(result))
        # A run that did not do the work exits non-zero, so the parent (and
        # a CI smoke run) cannot mistake it for a measurement.
        sys.exit(0 if result["checked"] else 1)

    dbs = [d for d in args.dbs.split(",") if d]
    sizes = [int(s) for s in args.batch_sizes.split(",") if s]
    hmac_sizes = [int(s) for s in args.hmac_batch_sizes.split(",") if s]
    plan: list[tuple[str, str, int, int, bool]] = []
    for db in dbs:
        if args.hmac_rows:
            for size in hmac_sizes:
                plan += [(db, "hmac-sha512", args.hmac_rows, size, False)] * args.repeat
        for size in sizes:
            plan += [(db, "argon2id", args.argon_rows, size, False)] * args.repeat
        if not args.no_probe:
            plan += [(db, "argon2id", args.argon_rows, size, True)
                     for size in sizes]

    doc: dict[str, Any] = {"machine": _machine(),
                           "argon2_primitive": _primitive(args.primitive_samples),
                           "runs": []}

    def save() -> None:
        # After every run, through a temporary file, so a failure later in
        # the matrix (or an interrupted session) keeps what finished.
        if args.out:
            tmp = args.out + ".tmp"
            with open(tmp, "w") as f:
                json.dump(doc, f, indent=2)
                f.write("\n")
            os.replace(tmp, args.out)

    print(json.dumps(doc["machine"]), file=sys.stderr)
    print(json.dumps(doc["argon2_primitive"]), file=sys.stderr)
    for i, (db, idf, rows, size, probe) in enumerate(plan, 1):
        print(f"[{i}/{len(plan)}] {db} {idf} rows={rows} batch_size={size}"
              f"{' probe' if probe else ''}", file=sys.stderr, flush=True)
        knobs = ["--sqlite-timeout", str(args.sqlite_timeout)]
        if args.sqlite_yield is not None:
            knobs += ["--sqlite-yield", str(args.sqlite_yield)]
        if args.batch_seconds is not None:
            knobs += ["--batch-seconds", str(args.batch_seconds)]
        if args.probe_process and probe:
            knobs.append("--probe-process")
        r = _child(db, idf, rows, size, probe, args.pg_database, knobs)
        print("  " + json.dumps(r), file=sys.stderr, flush=True)
        doc["runs"].append(r)
        save()
    doc["argon2_primitive_after"] = _primitive(args.primitive_samples)
    save()
    print(_table(doc["runs"]))
    failed = [r for r in doc["runs"] if not r["checked"]]
    if failed:
        print(f"{len(failed)} of {len(doc['runs'])} run(s) failed their check; "
              "their rates are not measurements.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
