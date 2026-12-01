# Backfill rate over an Argon2id-indexed column

Decision evidence for `tools/backfill/PROCEDURE.md` §5.3 (D-4, §11):
[#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247) measured
the Django `encrypt` job over an HMAC-indexed column only, and said an
Argon2id measurement should come first. This is that measurement. It is one
machine, one session, and changes no default: whether `batch_size` or
`rows_per_second` change is a decision for an issue against `PROCEDURE.md`.

## Result, 2026-12-01

Argon2id at the spec §7.3 minimum cost (t=3, m=32768 KiB, p=1, what an index
that declares no cost runs at). Two runs per row of the table; the range is
the two runs. Every run was checked: status `complete`, no failure, every row
written, every row's index column non-NULL, and one value found again through
the adapter's lookup.

| Database | Index | Rows | `batch_size` | Rate (rows/s) | Time per batch (s) | Longest blocked write (s) |
|---|---|---|---|---|---|---|
| SQLite 3.45.1 (file, `BEGIN IMMEDIATE`) | argon2id | 1,000 | 200 | 14.8–15.4 | 13.0–13.5 | 68.5, the whole run |
| SQLite | argon2id | 1,000 | 50 | 14.6–15.0 | 3.3–3.4 | 68.6, the whole run |
| Postgres 16.15 (loopback) | argon2id | 1,000 | 200 | 13.5 | 14.8 | 13.8 |
| Postgres | argon2id | 1,000 | 50 | 13.3–14.0 | 3.6–3.8 | 3.4 |
| SQLite (control) | hmac-sha512 | 4,000 | 200 | 1,150–1,380 | 0.15–0.17 | not probed |
| Postgres (control) | hmac-sha512 | 4,000 | 200 | 514–524 | 0.38–0.39 | not probed |

The Argon2id primitive alone, at the same parameters, through `argon2-cffi`:
median 68.6 ms before the runs and 69.1 ms after (50 samples each, range
54–114 ms). That is a ceiling of about 14.5 derivations a second on one core.

"Time per batch" is the run's own process time (the command's report,
PROCEDURE §9 item 4) divided by the batches that held rows; it is the lock
hold, since a batch holds its rows from the select to the commit (§5.2
step 4). "Longest blocked write" is the direct reading: a second connection
updating a plaintext column of one row in the middle of the table every
20 ms during the run, timed. Those two probe runs per database are separate
from the rate runs (their rates were 14.4–14.6 rows/s, in line).

## What it says

1. **Derivation is the whole cost.** The rate is 13–15 rows/s whichever
   database and batch size: 65–68 ms a row on SQLite and 71–75 ms on
   Postgres, against about 69 ms for one Argon2id call. The HMAC control puts
   the frontend and the database at about 0.7–0.9 ms a row on SQLite and
   1.9 ms on Postgres, which is inside the primitive's own spread.
2. **`rows_per_second` = 200 does not bind** over an Argon2id column on this
   machine; the column's own cost is the limit, as §1 says. A run of
   1,000,000 rows at this rate takes about 19 hours.
3. **`batch_size` = 200 holds locks for about 13–15 s per batch**, inside
   the 2–20 s §1 and §5.2 predict. On Postgres the probe's write to a row in
   the batch waited 13.8 s, and 3.4 s at `batch_size` 50. Lowering
   `batch_size` shortens the hold in proportion and costs no measurable rate
   (50 against 200: within the run-to-run spread on both databases).
4. **On SQLite a waiting write was blocked for the whole run, not one
   batch.** In both probe runs the probe's second write waited 68.5 s, the
   length of the run, at `batch_size` 200 and at 50 alike, and completed
   only after the run ended. The probe runs with a 300 s busy timeout; with
   Django's default of 5 s it would have failed with `database is locked`.
   **[inferred, not verified: the frontend commits a batch and begins the
   next `BEGIN IMMEDIATE` within a few Python statements, and over an
   Argon2id column the token bucket never sleeps between them, so a writer
   in SQLite's busy handler, which retries on a back-off of up to 100 ms,
   never finds the database free.]** If that holds, `batch_size` does not
   bound what an application write on SQLite waits for during an Argon2id
   run; only a rate low enough to leave gaps between batches would. §1's
   "on SQLite the lock is the whole database" understates it.

## Caveats

- **A shared cloud machine.** 4 vCPU (Intel Xeon @ 2.10 GHz), 15 GB, Linux
  6.18, in a container on shared hardware; other workloads were running.
  The Argon2id primitive's spread (54–114 ms) shows the noise. Absolute rates
  will differ elsewhere; the ratios (derivation against the rest, 200 against
  50) are what this is good for.
- **Postgres 16 on the same machine, over 127.0.0.1**, not a remote
  database. #247's control ran Postgres 17 in Docker on Windows; Docker would
  not start here. A network round trip adds to the per-row frontend cost,
  which is small next to 69 ms.
- **The control does not reproduce #247's numbers** (about 2,160 and 700
  rows/s there; 1,150–1,380 and 514–524 here). Different machine, OS and
  Postgres; not investigated.
- **`StaticKeyProvider`**: key acquisition is not measured. A KMS-backed
  provider adds per-tenant cost the cache may or may not hide.
- **One process, serial batches**, as the procedure requires; the other
  three cores sat idle. Argon2id runs at p=1.
- **Not measured**: a raised Argon2id cost (§7.3 lets a deployment raise it;
  the time scales with it), a tenant-bound table, a table under real
  concurrent application load, `reindex` (the same derivation per value, so
  the same rate is expected but not measured), and versions of Python,
  Django or `argon2-cffi` other than these.

## Reproducing it

From the repository root, with Python ≥ 3.12, the core and the adapter from
this checkout, and a Postgres you can drop a database in:

```
python -m venv .venv && . .venv/bin/activate
pip install -e "./core/python[argon2]" -e "./adapters/django" "psycopg[binary]"
cd bench/backfill-rate
PGUSER=postgres PGPASSWORD=postgres python run.py --out results.json
```

`run.py --help` lists the knobs: databases, row counts, batch sizes,
repeats, `--no-probe`. It drops and recreates `--pg-database` (default
`fieldseal_bench`) for every run, so do not point it at one you keep. It
takes about 20 minutes at the defaults, almost all of it Argon2id.
`results-2026-12-01.json` is the raw output behind the table above: every
run, the machine and package versions, and the primitive timings.

Versions in this run: Python 3.13.18, Django 6.1.3, `fieldseal` and
`fieldseal-django` 0.2.0 from this checkout at `a0ca07d`, `argon2-cffi`
25.1.0, `psycopg` 3.3.9.
