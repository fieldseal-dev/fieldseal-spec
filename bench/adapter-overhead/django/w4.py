"""W4, the blind-index lookup, through the Django adapter (docs/30 §3.2).

What one run measures: an equality query on an encrypted email column,
`list(Model.objects.filter(email=term))`, through the adapter's public
queryset, so that the time holds the blind-index derivation, the B-tree
probe, the candidates' decryption and the spec §7.5 re-verification, as an
application pays them. The baseline is the same query on a plaintext column
with a B-tree. One closed-loop client, so what is measured is service time,
not latency under load (docs/30 §3.2 keeps the two apart).

Five configurations, one table each (`w4app/models.py`): `baseline`,
`hmac-b15`, `hmac-b9`, `argon2id-b15`, `argon2id-b9`. b = 15 is the best case
for lookup cost (about 3 rows share an index value at P = 10^5), b = 9 the
worst (about 195); neither is what the spec requires.

This script never loops over configurations: the orchestrator does
(`bench/tools/orchestrate.py`, docs/30 §5.1). Its subcommands:

    plan       print the session's plan for the orchestrator
    prepare    build each configuration's loaded template, or reuse one
               loaded from the same data, code and models (untimed)
    run        one run of one configuration, from a fresh copy of its template

A session, from the repository root, with the core and the adapter installed
from this checkout:

    python bench/adapter-overhead/django/w4.py plan --db postgres > /tmp/w4.json
    python bench/tools/orchestrate.py /tmp/w4.json --runs 5 \\
        --machine-class workstation --out results-YYYY-MM-DD-<machine>.json
    python bench/tools/summarise.py results-YYYY-MM-DD-<machine>.json

**Each run starts from the same loaded state** (docs/30 §3.2): a Postgres
database cloned from the loaded template (`CREATE DATABASE … TEMPLATE`), or a
copied SQLite file. The load is not timed. Loading the Argon2id tables costs
one Argon2id derivation a row, about 10^5 × 30–70 ms per table on one core,
so `prepare` spreads it over `--load-workers` processes and keeps the
templates: a later session reuses a template whose fingerprint (the data
set's generator, the row count, the model file, and the core's and the
adapter's source) still matches, and rebuilds it otherwise.

Postgres is reached with the usual PG* variables (PGHOST default 127.0.0.1,
PGUSER default postgres, PGPORT 5432; with no PGPASSWORD, libpq's own
lookup, `~/.pgpass` included, supplies one). The script drops and creates
databases whose names start with `--pg-prefix` (default `fsbench_w4`,
lowercase letters, digits and underscores): do not point it at a prefix you
use for anything else. A run's copy is made with `STRATEGY FILE_COPY` on
Postgres 15 and later, which checkpoints before copying, so no write of the
copy is still being flushed while the run is timed.

**The production key path** (docs/30 §3.1, applied here too): the adapter's
client is built over an `EnvelopeKeyProvider` with an in-process wrapper
whose `unwrap` returns the key it was given, no I/O, and the cache is warmed
before the first lookup, with a policy that evicts nothing during the run.
A run reads the eviction counters afterwards and fails if any moved.
`FIELDSEAL_TEST_MODE` must be unset (docs/30 principle 5); every subcommand
but `plan` refuses to start otherwise.

**The code measured is this checkout's** (docs/30 principle 1): the
`fieldseal` and `fieldseal_django` that a run imports must load from this
repository's `core/python/src` and `adapters/django/src` (an editable
install), or the run refuses, since the session's `git_dirty` speaks only
for the repository. Each run records the paths it imported.

**What a run checks** (docs/30 §5.3): before timing, one known row is found
through the query being timed; during the run, every lookup's answer is
compared, outside the timed region, with what the seeded data set says it
must be (terms and expected values are built before the loop, so the loop
holds the lookups and these comparisons only) (the row whose `seq` the term came from, holding the term, or no row
for an absent term). One wrong answer fails the run, which then carries no
number. After timing, the number of candidate rows each lookup decrypted is
counted (for a present term, the rows sharing its row's index value, read
with SQL; for an absent one, the adapter's unverified `.candidates()` count),
so that a reader with another P or b can rescale (docs/30 §3.2).
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from datetime import timedelta
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TOOLS = os.path.join(REPO, "bench", "tools")
sys.path.insert(0, TOOLS)

import corpus
from schema import PLAN_SCHEMA

CONFIGURATIONS = ("baseline", "hmac-b15", "hmac-b9", "argon2id-b15",
                  "argon2id-b9")
POPULATION = 100_000

#: docs/30 D-5: Argon2id at a sample count that reaches p99 (§6: 1,000
#: samples) and no higher, here in each run alone, so that p99 has a spread.
#: The baseline and HMAC are cheap enough to reach p99.9 (10,000).
DEFAULT_LOOKUPS = {"argon2id": 1000, "hmac-sha512": 10_000, None: 10_000}
DEFAULT_WARMUP = {"argon2id": 20, "hmac-sha512": 200, None: 200}

#: Where the timed terms start in the seeded term sequence, for every
#: configuration: the warm-up takes terms before it, so each configuration's
#: timed terms are the same sequence from the same place, and a shorter run's
#: terms are the start of a longer one's.
TIMED_START = 1000

#: A Postgres prefix goes into quoted identifiers; keep it plain.
PG_PREFIX = re.compile(r"[a-z_][a-z0-9_]{0,30}")

#: Rows a bulk insert writes per statement while loading a template.
LOAD_BATCH = 500


def _idf(config: str) -> str | None:
    return (None if config == "baseline"
            else "argon2id" if config.startswith("argon2id") else "hmac-sha512")


# -- the database ------------------------------------------------------------

def _pg_params(database: str) -> dict[str, str]:
    params = {
        "host": os.environ.get("PGHOST", "127.0.0.1"),
        "port": os.environ.get("PGPORT", "5432"),
        "user": os.environ.get("PGUSER", "postgres"),
        "dbname": database,
    }
    # No fallback password: without PGPASSWORD, libpq finds one itself
    # (~/.pgpass, a service file), which a default here would override.
    if os.environ.get("PGPASSWORD"):
        params["password"] = os.environ["PGPASSWORD"]
    return params


def _pg_admin(sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    import psycopg

    with psycopg.connect(**_pg_params("postgres"), autocommit=True) as conn:
        cur = conn.execute(sql, params)
        return cur.fetchall() if cur.description else []


def _names(args: argparse.Namespace, config: str) -> tuple[str, str]:
    """(template, run database): Postgres database names, or SQLite paths."""
    slug = config.replace("-", "_")
    if args.db == "postgres":
        return (f"{args.pg_prefix}_tpl_{slug}_{args.rows}",
                f"{args.pg_prefix}_run")
    return (os.path.join(args.state_dir, f"w4_{slug}_{args.rows}.sqlite3"),
            os.path.join(args.state_dir, "w4_run.sqlite3"))


def _source_digest() -> str:
    """SHA-256 over the core's and the adapter's source and this harness's
    models: what a loaded row's bytes depend on. Read from the working tree,
    so an uncommitted change is caught too."""
    h = hashlib.sha256()
    roots = [os.path.join(REPO, "core", "python", "src"),
             os.path.join(REPO, "adapters", "django", "src"),
             os.path.join(HERE, "w4app")]
    for root in roots:
        for dirpath, dirnames, files in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for name in sorted(files):
                if name.endswith(".pyc"):
                    continue
                path = os.path.join(dirpath, name)
                h.update(os.path.relpath(path, REPO).encode() + b"\0")
                with open(path, "rb") as f:
                    h.update(f.read())
    return h.hexdigest()


def _fingerprint(args: argparse.Namespace, config: str) -> dict[str, Any]:
    return {"config": config, "rows": args.rows,
            "generator_version": corpus.GENERATOR_VERSION,
            "seed": hex(corpus.SEED), "source_sha256": _source_digest()}


def _read_fingerprint(args: argparse.Namespace, template: str) -> Any:
    """The fingerprint a finished template recorded, or None."""
    query = "SELECT fingerprint FROM w4_meta"
    try:
        if args.db == "postgres":
            import psycopg

            if not _pg_admin("SELECT 1 FROM pg_database WHERE datname = %s",
                             (template,)):
                return None
            with psycopg.connect(**_pg_params(template)) as conn:
                row = conn.execute(query).fetchone()
        else:
            import sqlite3

            if not os.path.exists(template):
                return None
            conn = sqlite3.connect(template)
            try:
                row = conn.execute(query).fetchone()
            finally:
                conn.close()
    except Exception:  # noqa: BLE001 -- a template without the table is unfinished
        return None
    return json.loads(row[0]) if row else None


def _configure(args: argparse.Namespace, name: str) -> Any:
    """Set Django up on database `name`; return the key provider."""
    import django
    from django.conf import settings
    from fieldseal.cache import CachePolicy
    from fieldseal.keyprovider import (
        EnvelopeKeyProvider,
        InMemoryKeyDirectory,
        WrappedIndexKey,
        WrappedKeySet,
        WrappedKeyVersion,
    )

    class InProcessWrapper:
        """`unwrap` returns the key it was handed: no KMS, no I/O, so no
        network is in any number (docs/30 §3.1)."""

        async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
            return bytes(wrapped)

    directory = InMemoryKeyDirectory([WrappedKeySet(
        scope=b"",
        versions=(WrappedKeyVersion(version=1, key_id=bytes(range(16)),
                                    wrapped_dek=bytes(range(32))),),
        active_version=1,
        index_keys=(WrappedIndexKey(version=1,
                                    wrapped=bytes(range(32, 64))),))])
    # Nothing may be evicted during a run (docs/30 §3.1): an age longer than
    # any run and the spec §5.5 ceiling on uses. The cache holds two entries
    # (the DEK and the index key of the one scope).
    # `--cache-capacity` exists for the harness's own test, which sets it to
    # 1 so the two entries evict each other, to show that a run fails on an
    # eviction; the policy is recorded.
    policy = CachePolicy(max_age=timedelta(days=1), max_uses=2**32,
                         capacity=getattr(args, "cache_capacity", None) or 16)
    provider = EnvelopeKeyProvider(wrapper=InProcessWrapper(),
                                   directory=directory, cache=policy)

    if args.db == "postgres":
        p = _pg_params(name)
        databases = {"default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": p["dbname"], "USER": p["user"],
            "PASSWORD": p.get("password", ""), "HOST": p["host"],
            "PORT": p["port"],
        }}
    else:
        databases = {"default": {
            "ENGINE": "django.db.backends.sqlite3", "NAME": name,
            # Loading runs several writers; a run has one connection.
            "OPTIONS": {"timeout": 600},
        }}
    settings.configure(
        SECRET_KEY="fieldseal-bench-not-a-real-secret",
        USE_TZ=True,
        INSTALLED_APPS=["fieldseal_django", "w4app"],
        DATABASES=databases,
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
        FIELDSEAL={
            "KEY_PROVIDER": lambda: provider,
            "ALLOWED_SUITES": {0xFF01},
            "WRITE_SUITE": 0xFF01,
            "READ_MODE": "strict",
            "ARM_PROVISIONAL_SUITES": True,
        },
    )
    sys.path.insert(0, HERE)
    django.setup()

    from fieldseal_django.apps import get_client
    from fieldseal_django.warm import warm_contexts

    contexts, skipped = warm_contexts()
    if skipped:
        raise SystemExit(f"columns not warmed: {skipped}")
    get_client().warm_blocking(contexts)
    return provider, policy


def _model(config: str) -> Any:
    import importlib

    # By name: `w4app` is on the path only through this script.
    return importlib.import_module("w4app.models").CONFIGURATIONS[config][0]


# -- plan --------------------------------------------------------------------

def _common(args: argparse.Namespace) -> list[str]:
    out = ["--db", args.db, "--rows", str(args.rows),
           "--state-dir", args.state_dir, "--pg-prefix", args.pg_prefix]
    return out


def cmd_plan(args: argparse.Namespace) -> None:
    script = os.path.relpath(os.path.abspath(__file__), REPO)
    configs = [c for c in args.configs.split(",") if c]
    unknown = set(configs) - set(CONFIGURATIONS)
    if unknown:
        raise SystemExit(f"unknown configurations: {sorted(unknown)}")
    entries = []
    for config in configs:
        idf = _idf(config)
        lookups = (args.lookups if args.lookups is not None
                   else DEFAULT_LOOKUPS[idf])
        warmup = args.warmup if args.warmup is not None else DEFAULT_WARMUP[idf]
        params: dict[str, Any] = {
            "adapter": "django", "db": args.db, "idf": idf,
            "truncate_bits": (None if idf is None else int(config.split("-b")[1])),
            "projected_population": None if idf is None else POPULATION,
            "rows": args.rows, "lookups": lookups, "warmup": warmup,
            "baseline": None if config == "baseline" else "baseline",
        }
        entries.append({"name": config, "params": params, "argv": [
            "{python}", script, "run", "--config", config,
            "--lookups", str(lookups), "--warmup", str(warmup),
            *_common(args)]})
    plan = {
        "schema": PLAN_SCHEMA, "family": "adapter-overhead", "workload": "W4",
        "harness": script,
        "prepare": ["{python}", script, "prepare", "--configs", args.configs,
                    "--load-workers", str(args.load_workers), *_common(args)],
        "calibrate": None,
        "configurations": entries,
    }
    print(json.dumps(plan, indent=2))


# -- prepare -----------------------------------------------------------------

def cmd_prepare(args: argparse.Namespace) -> dict[str, Any]:
    _measured_code()
    os.makedirs(args.state_dir, exist_ok=True)
    script = os.path.abspath(__file__)
    out: dict[str, Any] = {"checked": True, "templates": {}}
    for config in [c for c in args.configs.split(",") if c]:
        template, _ = _names(args, config)
        want = _fingerprint(args, config)
        if _read_fingerprint(args, template) == want:
            out["templates"][config] = {"reused": True}
            continue
        t0 = time.time()
        print(f"loading {config}: {args.rows} rows", file=sys.stderr,
              flush=True)
        done = subprocess.run(
            [sys.executable, script, "build-template", "--config", config,
             "--load-workers", str(args.load_workers), *_common(args)],
            check=False, cwd=REPO)
        if done.returncode != 0 or _read_fingerprint(args, template) != want:
            raise SystemExit(f"building the {config} template failed")
        out["templates"][config] = {"reused": False,
                                    "load_seconds": round(time.time() - t0, 1)}
    return out


def cmd_build_template(args: argparse.Namespace) -> dict[str, Any]:
    """Create the template empty, load it in parallel slices, then record its
    fingerprint last, so an interrupted load is never mistaken for one."""
    template, _ = _names(args, args.config)
    if args.db == "postgres":
        _pg_admin(f'DROP DATABASE IF EXISTS "{template}"')
        _pg_admin(f'CREATE DATABASE "{template}"')
    else:
        for suffix in ("", "-wal", "-shm", "-journal"):
            if os.path.exists(template + suffix):
                os.remove(template + suffix)
    _configure(args, template)
    from django.core.management import call_command
    from django.db import connection

    call_command("migrate", run_syncdb=True, verbosity=0)
    with connection.cursor() as c:
        c.execute("CREATE TABLE w4_meta (fingerprint TEXT NOT NULL)")
    connection.close()

    # The baseline and HMAC load quickly in one process; Argon2id is spread
    # over the workers. SQLite serialises their inserts, but each worker
    # derives its batch before it asks for the write lock.
    workers = args.load_workers if _idf(args.config) == "argon2id" else 1
    workers = max(1, min(workers, args.rows))
    bounds = [args.rows * w // workers for w in range(workers + 1)]
    script = os.path.abspath(__file__)
    procs = [subprocess.Popen(
        [sys.executable, script, "load-slice", "--config", args.config,
         "--start", str(bounds[w]), "--stop", str(bounds[w + 1]),
         *_common(args)], cwd=REPO) for w in range(workers)]
    if any(p.wait() != 0 for p in procs):
        raise SystemExit("a load worker failed")

    model = _model(args.config)
    with connection.cursor() as c:
        c.execute(f"SELECT COUNT(*) FROM {model._meta.db_table}")
        count = c.fetchone()[0]
        if count != args.rows:
            raise SystemExit(f"loaded {count} rows, expected {args.rows}")
        c.execute("ANALYZE")
        c.execute("INSERT INTO w4_meta (fingerprint) VALUES (%s)",
                  [json.dumps(_fingerprint(args, args.config))])
    connection.close()
    return {"checked": True, "rows": count}


def cmd_load_slice(args: argparse.Namespace) -> dict[str, Any]:
    template, _ = _names(args, args.config)
    _configure(args, template)
    model = _model(args.config)
    for lo in range(args.start, args.stop, LOAD_BATCH):
        hi = min(lo + LOAD_BATCH, args.stop)
        model.objects.bulk_create(
            [model(seq=i, email=corpus.value(i)) for i in range(lo, hi)])
    return {"checked": True}


# -- run ---------------------------------------------------------------------

def _fresh_copy(args: argparse.Namespace) -> tuple[str, str]:
    """(the run's database, how it was copied)."""
    template, run_db = _names(args, args.config)
    if args.db == "postgres":
        _pg_admin(f'DROP DATABASE IF EXISTS "{run_db}"')
        version = int(_pg_admin("SHOW server_version_num")[0][0])
        if version >= 150000:
            # WAL_LOG, the default since 15, writes the copy through shared
            # buffers and WAL just before the run, and the flushes could
            # overlap the timed loop; FILE_COPY checkpoints first.
            _pg_admin(f'CREATE DATABASE "{run_db}" TEMPLATE "{template}" '
                      "STRATEGY FILE_COPY")
            return run_db, "CREATE DATABASE ... TEMPLATE, STRATEGY FILE_COPY"
        _pg_admin(f'CREATE DATABASE "{run_db}" TEMPLATE "{template}"')
        return run_db, "CREATE DATABASE ... TEMPLATE"
    for suffix in ("", "-wal", "-shm", "-journal"):
        if os.path.exists(run_db + suffix):
            os.remove(run_db + suffix)
    shutil.copyfile(template, run_db)
    return run_db, "file copy"


def _measured_code() -> dict[str, str]:
    """The files `fieldseal` and `fieldseal_django` were imported from,
    refusing any outside this checkout (docs/30 principle 1)."""
    import fieldseal
    import fieldseal_django

    roots = {"fieldseal": os.path.join(REPO, "core", "python", "src"),
             "fieldseal_django": os.path.join(REPO, "adapters", "django",
                                              "src")}
    out = {}
    for mod in (fieldseal, fieldseal_django):
        path = os.path.realpath(mod.__file__ or "")
        root = os.path.realpath(roots[mod.__name__])
        if os.path.commonpath([path, root]) != root:
            raise SystemExit(f"{mod.__name__} is imported from {path}, not "
                             f"from this checkout ({root}): install it "
                             "editable from here, or git_dirty speaks for "
                             "code that was not measured")
        out[mod.__name__] = os.path.relpath(path, REPO)
    return out


def _db_info(args: argparse.Namespace, connection: Any) -> dict[str, Any]:
    with connection.cursor() as c:
        if args.db == "postgres":
            c.execute("SHOW server_version")
            version = c.fetchone()[0]
            # Non-default settings (docs/30 §3.2), as the server reports
            # their source; `client` and `session` ones are the driver's.
            c.execute("SELECT name, setting FROM pg_settings WHERE source "
                      "NOT IN ('default', 'override', 'client', 'session') "
                      "ORDER BY name")
            settings_ = {k: v for k, v in c.fetchall()}
            return {"engine": "postgres", "version": version,
                    "host": _pg_params("")["host"],
                    "non_default_settings": settings_}
        c.execute("SELECT sqlite_version()")
        return {"engine": "sqlite", "version": c.fetchone()[0],
                "file": "copied template, local disk"}


def _versions() -> dict[str, Any]:
    from importlib.metadata import PackageNotFoundError, version

    def ver(dist: str) -> str | None:
        try:
            return version(dist)
        except PackageNotFoundError:
            return None

    return {"python": f"{platform.python_implementation()} "
                      f"{platform.python_version()}",
            **{d: ver(d) for d in ("django", "fieldseal", "fieldseal-django",
                                   "argon2-cffi", "cryptography", "psycopg")}}


def cmd_run(args: argparse.Namespace) -> dict[str, Any]:
    config = args.config
    code = _measured_code()
    run_db, copied = _fresh_copy(args)
    provider, policy = _configure(args, run_db)
    from django.db import connection

    model = _model(config)
    table = model._meta.db_table
    idf = _idf(config)
    result: dict[str, Any] = {
        "checked": False, "configuration": config, "idf": idf,
        "truncate_bits": (None if idf is None else int(config.split("-b")[1])),
        "projected_population": None if idf is None else POPULATION,
        "rows": args.rows, "unit": "ns", "warmup": args.warmup,
        "client": "closed loop, one client",
        "timed": "list(Model.objects.filter(email=term))",
        "data_set": corpus.describe(),
        "timed_terms": {"first": TIMED_START,
                        "last": TIMED_START + args.lookups - 1},
        "versions": _versions(), "code": code, "copied_by": copied,
        "cache_policy": {"max_age_seconds": policy.max_age.total_seconds(),
                         "max_uses": policy.max_uses,
                         "capacity": policy.capacity},
    }

    def lookup(term: str) -> list[Any]:
        return list(model.objects.filter(email=term))

    # Before timing (docs/30 §5.3): a known row, through the timed path.
    known = args.rows // 3
    got = [(r.seq, r.email) for r in lookup(corpus.value(known))]
    if got != [(known, corpus.value(known))]:
        result["error"] = f"pre-check: value({known}) found {got}"
        return result

    def check(expect: int | None, value: str, rows: list[Any]) -> bool:
        if expect is None:
            return rows == []
        return len(rows) == 1 and rows[0].seq == expect and rows[0].email == value

    def prepared(ks: range) -> list[tuple[bool, int, int | None, str]]:
        """(present, i, the seq expected or None, the term), built before
        any loop so the loop pays for none of it."""
        out = []
        for k in ks:
            present, i = corpus.term(k, args.rows)
            out.append((present, i, i if present else None, corpus.value(i)))
        return out

    wrong = 0
    for _, _, expect, value in prepared(range(args.warmup)):
        wrong += not check(expect, value, lookup(value))

    timed = prepared(range(TIMED_START, TIMED_START + args.lookups))
    gc_before = [s["collections"] for s in gc.get_stats()]
    samples: list[int] = []
    clock = time.perf_counter_ns
    t_start = clock()
    for _, _, expect, value in timed:
        t0 = clock()
        rows = lookup(value)
        samples.append(clock() - t0)
        # Outside the timed region, and it consumes the answer: no runtime
        # can elide a lookup whose rows are then read (docs/30 §5.1). Two
        # comparisons of values built before the loop.
        wrong += not check(expect, value, rows)
    elapsed = clock() - t_start
    gc_after = [s["collections"] for s in gc.get_stats()]

    evictions = dict(provider.cache.metrics.evictions)
    result.update({
        "samples": samples, "ops": len(samples), "elapsed_ns": elapsed,
        "lookups": len(samples),
        "terms_present": sum(1 for t in timed if t[0]),
        "terms_absent": sum(1 for t in timed if not t[0]),
        "gc": {"enabled": gc.isenabled(),
               "collections_during_timing": [b - a for a, b in
                                             zip(gc_before, gc_after)]},
        "cache_evictions": evictions,
        "database": _db_info(args, connection),
    })

    if idf is not None:
        # Candidates decrypted per lookup (docs/30 §3.2), counted after
        # timing so the count costs the timed path nothing.
        column = model._meta.get_field("email_bidx").column
        counts: list[int] = []
        memo: dict[int, int] = {}
        with connection.cursor() as c:
            for present, i, _, _ in timed:
                if i not in memo:
                    if present:
                        c.execute(f"SELECT COUNT(*) FROM {table} WHERE {column} "
                                  f"= (SELECT {column} FROM {table} WHERE seq "
                                  "= %s)", [i])
                        memo[i] = c.fetchone()[0]
                    else:
                        memo[i] = model.objects.filter(
                            email=corpus.value(i)).candidates().count()
                counts.append(memo[i])
        result["candidates"] = {"lookups": len(counts), "sum": sum(counts),
                                "mean": sum(counts) / len(counts),
                                "max": max(counts)}

    problems = []
    if wrong:
        problems.append(f"{wrong} lookup(s) returned a wrong answer")
    if any(evictions.values()):
        problems.append(f"the key cache evicted during the run: {evictions}")
    if problems:
        result["error"] = "; ".join(problems)
        # A run that failed its check carries no number (docs/30 §5.3).
        for key in ("samples", "candidates"):
            result.pop(key, None)
        return result
    result["checked"] = True
    return result


# -- entry -------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--db", choices=["postgres", "sqlite"],
                       default="postgres",
                       help="Postgres is the reference database (docs/30 "
                       "§3.2); SQLite is a secondary leg.")
        p.add_argument("--rows", type=int, default=POPULATION,
                       help="Rows loaded (default 10^5, docs/30 §3.2). A "
                       "smoke run loads fewer; the indexes still declare "
                       "P = 10^5.")
        p.add_argument("--state-dir", default=os.path.join(
            os.environ.get("XDG_CACHE_HOME",
                           os.path.expanduser("~/.cache")),
            "fieldseal-bench", "w4"),
            help="Where SQLite templates and run copies live.")
        p.add_argument("--pg-prefix", default="fsbench_w4")

    p = sub.add_parser("plan", help="Print the session plan.")
    common(p)
    p.add_argument("--configs", default=",".join(CONFIGURATIONS))
    p.add_argument("--lookups", type=int, default=None,
                   help="Timed lookups per run (default: 1,000 for "
                   "Argon2id, 10,000 otherwise).")
    p.add_argument("--warmup", type=int, default=None,
                   help="Discarded lookups before timing (default: 20 for "
                   "Argon2id, 200 otherwise).")
    p.add_argument("--load-workers", type=int, default=os.cpu_count() or 1)

    p = sub.add_parser("prepare")
    common(p)
    p.add_argument("--configs", default=",".join(CONFIGURATIONS))
    p.add_argument("--load-workers", type=int, default=os.cpu_count() or 1)

    p = sub.add_parser("build-template", help=argparse.SUPPRESS)
    common(p)
    p.add_argument("--config", choices=CONFIGURATIONS, required=True)
    p.add_argument("--load-workers", type=int, default=1)

    p = sub.add_parser("load-slice", help=argparse.SUPPRESS)
    common(p)
    p.add_argument("--config", choices=CONFIGURATIONS, required=True)
    p.add_argument("--start", type=int, required=True)
    p.add_argument("--stop", type=int, required=True)

    p = sub.add_parser("run")
    common(p)
    p.add_argument("--config", choices=CONFIGURATIONS, required=True)
    p.add_argument("--lookups", type=int, required=True)
    p.add_argument("--warmup", type=int, required=True)
    p.add_argument("--cache-capacity", type=int, default=None,
                   help=argparse.SUPPRESS)

    args = ap.parse_args()
    args.state_dir = os.path.abspath(args.state_dir)
    if args.rows < 3 or args.rows > POPULATION * 10:
        ap.error("--rows must be between 3 and 10^6")
    if not PG_PREFIX.fullmatch(args.pg_prefix):
        ap.error("--pg-prefix: a lowercase letter or '_', then up to 30 "
                 "lowercase letters, digits or '_'")
    if getattr(args, "lookups", None) is not None and args.lookups < 1:
        ap.error("--lookups must be at least 1")
    if getattr(args, "warmup", None) is not None and not (
            0 <= args.warmup <= TIMED_START):
        ap.error(f"--warmup must be between 0 and {TIMED_START}")
    if args.cmd != "plan" and os.environ.get("FIELDSEAL_TEST_MODE"):
        raise SystemExit("FIELDSEAL_TEST_MODE is set: a benchmark runs the "
                         "production path only (docs/30 §2 principle 5)")
    if args.cmd == "plan":
        cmd_plan(args)
        return
    handler = {"prepare": cmd_prepare, "build-template": cmd_build_template,
               "load-slice": cmd_load_slice, "run": cmd_run}[args.cmd]
    try:
        result = handler(args)
    except Exception as exc:
        if args.cmd != "run":
            raise
        # A run that raised (a key the cache no longer holds, say) carries
        # no number and says why, as a failed check does.
        result = {"checked": False, "configuration": args.config,
                  "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result))
    sys.exit(0 if result.get("checked") else 1)


if __name__ == "__main__":
    main()
