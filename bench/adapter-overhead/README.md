# Adapter overhead

The cost an application pays for an encrypted field: the difference between
two models identical except for encryption, measured in one session against
one database (`docs/30` §3.2). The difference is the headline, not the
ratio; a ratio is never quoted without the database's location beside it.

**No result is published here yet.** A result follows `docs/30` §7: the
question, a dated table with ranges naming the machine and its class and
citing its raw `results-YYYY-MM-DD-<machine>.json`, what it says, caveats,
what was not measured, and how to reproduce it. Results go in this
directory, newest first.

## What exists

| Workload | Django | Prisma | Hibernate |
|---|---|---|---|
| W1 insert | not built | not built | not built |
| W2 update | not built | not built | not built |
| W3 read | not built | not built | not built |
| **W4 lookup** | [`django/w4.py`](django/w4.py) | not built | not built |
| W5 bulk insert | not built | not built | not built |

Latency under load (open-loop, `docs/30` §3.2) is not built for any
workload: every harness here is closed-loop, one client, and measures
service time only.

## W4, the blind-index lookup (Django)

An equality query on an encrypted email column through the adapter's public
queryset, `list(Model.objects.filter(email=term))`: the blind-index
derivation, the B-tree probe on the index column, every candidate's
decryption and the spec §7.5 re-verification, as an application pays them.
The baseline is the same query on a plaintext column with a B-tree.

- **Configurations**, one table each (`django/w4app/models.py`):
  `baseline`, `hmac-b15`, `hmac-b9`, `argon2id-b15`, `argon2id-b9`. Every
  index declares P = 10⁵; b = 15 is the best case for lookup cost (about 3
  rows share an index value), b = 9 the worst (about 195). Argon2id runs at
  the spec §7.3 minima (D-5).
- **Data**: 10⁵ rows of `bench/tools/corpus.py`'s seeded, 30-byte ASCII
  email addresses; terms from the same seed, 90% present and 10% absent in
  expectation, the counts recorded per run.
- **Samples**: 1,000 timed lookups a run for Argon2id, so each run reaches
  p99 alone (D-5); 10,000 for the baseline and HMAC, which reach p99.9.
  Warm-up 20 and 200 lookups, discarded.
- **Order**: the orchestrator runs each round in the order of one row of a
  balanced Latin square (Williams' design). With W4's five configurations,
  an odd number, the square has 10 rows, so the default 5 rounds cover half
  of it: within a round, each configuration is then followed only by the
  one 2 or 4 places after it, wrapping from the last configuration to the
  first. `--runs 10` covers the whole square, where within a round each
  configuration follows every other one equally often.
- **State**: each run starts from a fresh copy of a loaded template (a
  Postgres `CREATE DATABASE … TEMPLATE`, a copied SQLite file). Templates are
  built once by `prepare` and reused while their fingerprint matches.
- **Key path**: `EnvelopeKeyProvider` over an in-process wrapper, cache
  warmed before timing, eviction counters read after; any eviction fails the
  run. `FIELDSEAL_TEST_MODE` must be unset.
- **Checks**: one known row found before timing; every lookup's answer
  compared, outside the timed region, with the row the data set says it
  must be; candidates decrypted per lookup counted after timing.
- **Index column**: declared `Encrypted.index_column("email", db_index=True)`.
  The adapter's index column carries no database index by default
  (`docs/12` §1.2), and without one W4 would time a table scan rather than
  the lookup an application with an index pays.
- **Terms**: the timed terms are the seeded sequence from term 1,000 on, for
  every configuration, so a 1,000-lookup Argon2id run times the first 1,000
  of the terms a 10,000-lookup run times; the warm-up takes terms from the
  start of the sequence.
- **Throughput**: lookups divided by the timed loop's wall time. The terms
  and the answers expected are built before the loop, so the loop holds the
  lookups, the clock reads and each answer's comparison with two values it
  already has; on the SQLite smoke, the samples sum to 99% or more of the
  loop's time.
- **The code measured**: a run refuses unless `fieldseal` and
  `fieldseal_django` are imported from this checkout (an editable install),
  and records the paths, so the session's `git_dirty` speaks for the code
  that ran.

### Reproducing it

From the repository root, with the core and the adapter installed from this
checkout and Postgres at `127.0.0.1` (the `PG*` variables):

```
pip install -c core/python/constraints-ci.txt -e "./core/python[argon2]" \
    -e "./adapters/django" "psycopg[binary]"
python bench/adapter-overhead/django/w4.py plan --db postgres > /tmp/w4-plan.json
python bench/tools/orchestrate.py /tmp/w4-plan.json --runs 5 \
    --machine-class workstation --machine-name <machine> \
    --out bench/adapter-overhead/results-YYYY-MM-DD-<machine>.json
python bench/tools/summarise.py bench/adapter-overhead/results-YYYY-MM-DD-<machine>.json
```

The first session loads the templates: one Argon2id derivation a row, so
each Argon2id table costs about 10⁵ × 30–70 ms of CPU, spread over
`--load-workers` processes (default: every logical CPU). Later sessions
reuse them while the core, the adapter, the models and the data set are
unchanged. The timed runs then take about half an hour at the defaults,
most of it `hmac-b9` and the two Argon2id configurations. `--db sqlite` runs
the secondary leg; `--configs` narrows the set.

The script drops and creates Postgres databases whose names start with
`--pg-prefix` (default `fsbench_w4`; lowercase letters, digits and `_`),
and keeps SQLite files under `--state-dir` (default
`~/.cache/fieldseal-bench/w4`). A run's Postgres copy uses `STRATEGY
FILE_COPY` from Postgres 15 on, which checkpoints first, so no flush of the
copy overlaps the timed loop. The orchestrator waits `--settle` seconds
(default 30) after `prepare`, so a machine hot from loading cools before the
start control.

### Smoke run

CI runs the whole chain in the Django job, on SQLite and Postgres, with 200
rows, 20 lookups a configuration and one run each, so the scripts break
loudly when what they drive changes. Nothing is compared against a number
(`docs/14` §7). `test_w4.py`, in the same job, shows that a run fails with no
numbers on a wrong answer and on a key-cache eviction.
