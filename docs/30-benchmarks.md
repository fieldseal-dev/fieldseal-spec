# Benchmark Methodology

**Date:** 2026-12-05 · **Status:** Draft 2, revised after review of #397. Methodology only: no result is published under it yet. The five decisions in §11 were made by the maintainer on 2026-12-05 · **Purpose:** WS-Q's first deliverable ([`docs/26`](26-phase-2-plan.md) §2.1): what `bench/` measures for PRD DO-4, on what hardware, how the numbers are taken and summarised, and what every published result must disclose. `docs/26` asks for this before any number, so that the method is fixed before anyone has a result to defend.

PRD DO-4 asks for "latency and throughput deltas per operation, per ORM, per suite; storage overhead measured, not estimated", and adds: "The literature has none of this." (`docs/01` §6). `docs/26` §2.1 turns that into three things to measure (per-operation latency and throughput for each core, suite and IDF; per-ORM write- and read-path overhead; storage overhead on real tables) and one rule: "a benchmark that cannot be re-run from the repository is an estimate". Its risk register names the failure this document exists to prevent: **benchmarks become marketing** (`docs/26` §6).

What follows is written against what ships on `dev` at the date above: three cores (Python, TypeScript, Java), three adapters (Django, Prisma, Hibernate) and two backfill frontends: Django's, with all its jobs, and Prisma's, with its `encrypt` job (#394, `docs/13` §10). Nothing in it is a result. Where it states a number, the number is quoted from an earlier measurement and cited.

---

## 1. What this programme is, and what it is not

**It is** the set of measurements P2-M5 asks for: "`bench/` holding results for every shipped core and adapter, each re-runnable from the repository" (`docs/26` §3).

**It is not a CI gate.** `docs/14` §7 keeps benchmarks out of CI because "CI machines produce noise", and allows a *smoke run* (a few rows, nothing compared against a number) so that a script breaks loudly when what it drives changes. Every script this programme adds gets a smoke run in the CI job of the package it drives, as `bench/backfill-rate/` has in the Django job, and no other CI presence.

**It is not the migration cost model.** PRD DO-5 asks for person-hours "from real migrations", and `docs/26` §5 item 4 keeps it out of Phase 2. The backfill rates below are an input to that model, not the model.

**It is not decision evidence.** Two measurements predate it and were taken to settle one question each: the WS-C Argon2id event-loop benchmark (`docs/07` §7, 2026-08-31) and `bench/backfill-rate/` (#247, #370, `PROCEDURE.md` D-4). §10 says how each relates to this document. A future measurement taken to settle a question may still be taken that way, outside this programme; it says so, as those two do.

## 2. Principles

Every result published under `bench/` follows all of these. A result that breaks one is a draft, and is not cited from any other document.

1. **Re-runnable from the repository.** The script, the input corpus and the exact invocation are committed, and the result records the commit it ran at. The tree is clean: `git_dirty` is `false`, read as `git status --porcelain` over the whole repository, since a change to a core or an adapter changes what a script measures as surely as a change to the script. A run on a dirty tree is a draft, however careful.
2. **Raw data beside every summary.** The results file holds every sample, or a histogram from which every reported percentile can be recomputed, plus the machine and the invocation. A table in a README is a view of that file and cites it.
3. **Variance with every number.** No number is published without its spread (§6). "Within the run-to-run spread" is a result, and is written as one.
4. **Correct before fast.** A run checks its own outputs (§5.3) and a run that fails its check is recorded with its error and no rate. A fast path that returns the wrong bytes is not timed.
5. **The production path.** Benchmarks run outside test mode: `FIELDSEAL_TEST_MODE` is unset, so nonces and seeds come from the CSPRNG as spec §3.1 and §4.4 require. The vectors' fixed nonces are a testing affordance (`docs/08` §6), and a benchmark that uses them measures a path no deployment runs.
6. **Ratios before absolutes.** An absolute time is a property of one machine. What travels is a ratio taken in one session on one machine: Argon2id against HMAC, one size against another, one batch size against another. Absolute numbers are published, because the reader needs a scale, and are labelled with their machine. Adapter overhead is the one exception, and §3.2 says why its absolute difference travels better than its ratio.
7. **No cross-language ranking the method does not support** (`docs/26` §6). §8 says what it does support.
8. **A "not measured" list with every result.** The backfill-rate README's is the model: the reader learns where the result stops from the result, not from a later correction.

## 3. What is measured

Three families, plus the backfill rate that already exists. Each family is a directory under `bench/` (§9).

### 3.1 Core operations (`bench/core-ops/`)

Per-operation latency and single-thread throughput of each core's public API, through a constructed client, never through internal primitives. The operations are the five of spec §11.1 and `docs/09` §3, plus spec §11.2's `warm`, which is the only one that reaches a key provider's wrapper and so is timed apart from the value path:

| Operation | Variable dimensions | Notes |
|---|---|---|
| `encrypt` | plaintext size; context shape | the value path, key cache warm |
| `decrypt` | plaintext size; context shape | envelopes produced by the same core in the same run, then checked (§5.3) |
| `rotate` | plaintext size | a decrypt followed by an encrypt (spec §11.1); reported beside the sum of the two, so the difference is visible |
| `blind_index` | IDF and cost; normalizer; input script | Argon2id at the spec §7.3 minima (t = 3, m = 32 MiB, p = 1) and at one raised cost, t = 4, which the `blind-index/argon2id.json` vectors already pin; HMAC-SHA-512. `nfc-casefold-v1` with ASCII and with non-ASCII input, and `identity` |
| `is_ciphertext` | envelope or not | the cheapest operation; reported beside the no-op baseline (§5.1), not used as one, since it parses a header and is work |
| `warm` | cold or partly warm cache | cache miss to cache hit, through the `EnvelopeKeyProvider` (Java: `KeyProviders.envelope`) over the harness's in-process wrapper (below); no core ships one outside its tests, so the harness supplies it and no network is in the number |

**Plaintext sizes:** 9 bytes (spec §3.3's SSN example), 64 bytes, 1 KiB, 64 KiB and 1 MiB. The two large sizes are reported as throughput in bytes per second as well as latency.

**Context shapes:** table and column only; with a `tenant_id`; with a `tenant_id` and a `row_id`; and with both at spec §6.1's 4,096-byte bound. Spec §6.1 gives what that bound costs each path: the record key's `info` is then at most 8,282 bytes, which §6.2's AAD extends only by its fixed envelope prefix, and the index key's `info`, which drops `row_id` (§7.2), at most 4,209 bytes. The 8,313-byte maximum `canonical_context` pairs an index `purpose` with a `row_id`, so no derivation sees it, and it is not a shape any operation here runs. The largest shape is therefore measured at 8,282 bytes for `encrypt`, `decrypt` and `rotate`, and at 4,209 for `blind_index`, for which the harness declares an index with a 32-byte `index-id`, the longest spec §6.1 allows; a shorter one does not reach 4,209.

**Suites:** `0xFF01` only. `0xFF02` is registered and unbuilt in all three cores while G7 is open (`docs/27` §4's `unimplemented-registered-suite`; the Python and TypeScript cores refuse to configure it too), so "per suite" is one suite until one core builds a second. That is recorded in every core-ops result as a dimension not measured, not left out silently.

**Key provider: the production path.** `StaticKeyProvider` performs no caching ("no KMS call, no caching, no rotation", its own docstring in the Python core), so timing the value path through it would leave out the cache lookup, the use count and the expiry check every production request pays. Every value-path operation is therefore timed through the `EnvelopeKeyProvider` (Java: `KeyProviders.envelope(wrapper, store, policy)`) over a wrapper the harness supplies in-process, an `unwrap` that returns a fixed key with no I/O, and the cache is warmed with `warm` before timing starts. The cache policy is recorded with the result and set so that nothing is evicted during the run: `max_age` longer than the run, and `max_uses` at least the number of operations the run performs (spec §5.5 allows up to 2³²). After timing, the run reads the cache's eviction counters, which all three cores keep, and a non-zero count fails the run as §5.3 fails it, since a run that evicted timed something other than a warm cache. In Java the counters sit in `DekCache`, in the core's `internal` package, so how the Java harness reads them is **[VERIFY]** when that harness is written. Spec §11.1 makes the value path cache-only, so a cache hit is what a request pays; the cost of a miss is `warm`'s row. `StaticKeyProvider` may also be run, as a labelled lower bound that shows what the cache costs, never as the headline; its warning is filtered, as `bench/backfill-rate/run.py` does. KMS latency is not measured: it belongs to the deployment's KMS and network, and a number for it here would describe this machine's loopback.

**Concurrency, per runtime and never compared across runtimes.** Single-thread throughput is the comparable number. Scaling with 1, 2, 4 and *n* (logical cores) workers is measured per core and reported as that runtime's curve: threads in Java and Python, and in TypeScript the `blindIndexAsync` and `unindexableMarkerAsync` companions with `UV_THREADPOOL_SIZE` recorded, since WS-C found the threadpool to be where the cost goes (`docs/07` §7, 2026-08-31). Whether `argon2-cffi` releases the GIL during a derivation decides the Python curve's shape; it is **[VERIFY]**, measured in the first run rather than assumed.

### 3.2 Adapter overhead (`bench/adapter-overhead/`)

The cost an application pays for an encrypted field, as the difference between two models that are identical except for encryption, measured in one session against one database:

| Workload | What it does |
|---|---|
| W1 insert | one row with *k* encrypted fields, *k* = 1 and 5 |
| W2 update | one encrypted field of an existing row |
| W3 read | one row by primary key, decrypting *k* fields |
| W4 lookup | an equality query through a blind index, re-verification included (spec §7.5), over HMAC-SHA-512 and over Argon2id at the minima |
| W5 bulk insert | 1,000 rows in the adapter's bulk path, where the adapter supports one |

The baseline is the same model with the same columns in plaintext, and for W4 a plain equality query on an indexed plaintext column. The result is reported as the encrypted time, the baseline time, and their difference and ratio. **The difference is the headline here, not the ratio.** It is the number DO-4 asks for, and it is the more portable of the two: what it measures is CPU work in the core and the adapter, which the database round trip does not change, while the ratio's denominator is mostly that round trip, which loopback makes short. A ratio taken over loopback overstates the overhead anywhere the database is across a network, so it is published with the database's location beside it and never quoted without it.

**The data set is fixed, so the workloads can be compared and repeated.** Every adapter runs W1 to W5 against a table loaded with 10⁵ rows from the same seeded generator, committed with the script: distinct values only, ASCII email addresses of a fixed shape, about 30 bytes, so that each normalizer sees the same input. The blind index declares the projected population *P* = 10⁵. Spec §7.4's `2 ≤ P × 2^(−b) < √P` then allows a band of truncation lengths, *b* = 9 to 15 bits, and *b* is declared with the index (`truncate_bits`, `docs/09`), not derived from *P*. W4 is run at both ends of the band: *b* = 15, about 3 rows a value, the fewest candidates and so the best case for lookup cost, and *b* = 9, about 195 rows a value, the worst case. Neither is presented as what the spec requires, and a result that reports one names it as that end of the band. *P* and *b* are recorded with every result. W4's terms are drawn from the same seed: 90% are values present in the table, uniformly, and 10% are absent. Because re-verification decrypts every row that shares an index value (spec §7.5), W4 reports, beside its times, the mean and the maximum number of candidate rows decrypted per lookup, which is the cost the truncation sets and the one a reader with a different *P* or *b* needs to rescale. Each run starts from the same loaded state: a database cloned from a loaded template on Postgres (`CREATE DATABASE … TEMPLATE`), a copied file on SQLite, a fresh load in H2. The load itself is not timed.

**Two kinds of latency, kept apart.** A closed loop, one client issuing a request when the last returned, measures *service time* and is used for W1 to W5 at one client. Latency *under load* is measured open-loop, with requests issued on a fixed schedule whatever the system's state, at 50% and 90% of the closed-loop maximum throughput, and timed from the scheduled start. The closed-loop maximum is found by running closed-loop clients in doubling numbers (1, 2, 4, and so on) until throughput rises by less than 5% from one step to the next or the client count passes twice the logical cores; the highest median throughput seen is the maximum, and the result records the client count that reached it. The project has already been caught by the difference: WS-C's first threadpool probe awaited each read before issuing the next, and so under-sampled the loaded cases it set out to measure (coordinated omission); fixed open-loop, an unrelated file read's p50 under four concurrent derivations went from the reported 45.6 ms to 67 ms, and was 402 ms on a second machine (`docs/07` §7, 2026-08-31). Closed-loop numbers are never presented as latency under load.

**Databases.** Postgres is the reference database: all three adapters run on it in CI (`docs/12` §8, `docs/13`, `docs/29`), so it is the only one on which the three adapters' overheads sit in one table. SQLite (Django, Prisma) and H2 (Hibernate) are measured as secondary legs and reported per adapter only. An in-memory H2 measures an adapter with almost no database cost under it, which makes the overhead look larger than it is anywhere real; it is reported, and labelled so. Postgres runs over loopback on the measuring machine unless the result says otherwise, and its version and non-default settings are recorded.

### 3.3 Storage overhead (`bench/storage/`)

Measured on real tables, which is what DO-4 asks for and what spec §3.3's arithmetic is not. Spec §3.3 computes 120 bytes binary and 160 bytes base64 for a 9-byte SSN under `0xFF01`, a fixed overhead of 111 bytes a field, and about 220 GB of envelope overhead for 20 encrypted columns over 100 million rows "before index bloat and before WAL/replication amplification". This family measures what that arithmetic leaves out, on Postgres:

- **Tables:** each table has a `bigint` primary key and one value column, so a figure per row is a figure per field; a plaintext baseline; the same column encrypted in binary (`bytea`); in base64 text where the adapter offers it (Django's `storage="base64"`, Prisma's `storage: "base64"`; `docs/29` describes no base64 option for Hibernate, whose columns are `VARBINARY`); and each encrypted shape with an HMAC-SHA-512 index sibling and a B-tree on it. The index declares *P* equal to the table's row count and *b* at the top of spec §7.4's band (15 at 10⁵ rows, 18 at 10⁶), the widest sibling the band allows; the band's bottom (9 and 10) gives 2 bytes at both counts, so it would narrow the sibling only at 10⁶ rows, by one byte a row, and is not measured separately. *P* and *b* are recorded with each result.
- **Values:** 9-byte, about 30-byte (an email address) and 200-byte plaintexts, from a seeded generator committed with the script.
- **Row counts:** 10⁵ and 10⁶, adding 10⁷ only if the per-row figures differ between the two (§11, D-4).
- **Order of building:** the B-tree on the index sibling is built after the load, with `CREATE INDEX`: the freshly built, smallest case; a B-tree maintained through the load is a different, larger index, and if it is measured too it is reported as its own configuration. Each result says which.
- **Readings:** heap (`pg_relation_size`), indexes (`pg_indexes_size`) and total with TOAST (`pg_total_relation_size`) after `VACUUM (ANALYZE)`; bytes a row and bytes an encrypted field, against spec §3.3's figure; and WAL bytes generated per 1,000 inserts, read as the difference of `pg_current_wal_lsn()` around the insert, since §3.3 names WAL amplification and does not size it.
- **WAL made repeatable.** WAL volume depends on state a run does not otherwise control, above all the full-page image written on a page's first change after a checkpoint. So each WAL reading starts with a `CHECKPOINT`, the table has autovacuum off (`autovacuum_enabled = off`) for the duration, and the inserts go in transactions of a fixed size, 1,000 rows, the same for the baseline and every encrypted shape. `wal_level`, `full_page_writes` and `wal_compression` are recorded with the result.
- **One stated asymmetry, and when it arises.** Postgres compresses, and then moves out of line, values in a row wider than `TOAST_TUPLE_THRESHOLD`, normally about 2 kB ([PostgreSQL documentation, TOAST](https://www.postgresql.org/docs/current/storage-toast.html)), and an envelope, being random bytes, does not compress where a plaintext may. What decides is the row's width, not the value's: in the tables above the widest row is the 200-byte value as a base64 envelope, about 416 bytes (311 bytes of envelope, base64-encoded), with its 8-byte key and an index sibling of 2 or 3 bytes (⌈*b*/8⌉ for any *b* in the band), well under the threshold, so TOAST does not act on any of them. A table with more columns, or a larger value, can cross it; such a case is its own configuration, states its column count and row width, and reports what TOAST did, read per value with `pg_column_compression()`.

Storage is close to deterministic, so two runs a configuration suffice, and the result says how far they differ. The *R* ≥ 5 of §5.1 is a rule for timing and does not apply to the sizes and WAL volumes here.

### 3.4 Backfill rate (`bench/backfill-rate/`)

Exists, and becomes this programme's fourth family: the rate of a backfill frontend's `encrypt` job, in rows per second from the frontend's own report (`tools/backfill/PROCEDURE.md` §9 item 4), the lock hold a batch takes, and the longest wait an application write sees. Two frontends now have an `encrypt` job, Django's and Prisma's (#394), and the existing runs are Django's alone; Prisma's joins the family with its first run, and each later frontend (`docs/26` §5 item 4) gains a run in the same shape. §10 lists what its earlier runs lack against this document; nothing there is re-labelled.

### 3.5 Not measured, by design

- **Go and .NET.** Not built (WS-J, WS-K). Each joins core-ops when its core passes the pinned suite.
- **Suite `0xFF02`**, until a core builds it (G7).
- **L3-row through an adapter**, not built in any adapter (`docs/29` §4). The cores' `row_id` context shape is measured in §3.1.
- **KMS round trips** (§3.1).
- **Leakage.** Distribution skew is `tools/leakage-estimator`'s question (`docs/15` §2), not a performance one.
- **Person-hours** (PRD DO-5; §1).

## 4. Hardware and environment

`docs/14` §7 says benchmarks "run on dedicated hardware with pinned specs". The project has no such machine today; both earlier measurements ran on developers' machines and a shared cloud container, and said so. Every result therefore carries a **machine class**:

| Class | Meaning | What it can support |
|---|---|---|
| `dedicated` | No other workload; frequency scaling and turbo pinned or recorded; on mains power; its spec committed under `bench/machines/` | Published results; the standard `docs/14` §7 names and the target D-1 sets for P2-M5 |
| `workstation` | A developer's machine, quiet but not isolated, on mains power, its state recorded | Published results, with the class beside every number and absolute numbers labelled with the machine; on two machines of different architectures, they count toward P2-M5 until a dedicated machine exists (D-1) |
| `shared` | A cloud VM or container on shared hardware | Ratios only, and smoke runs. `bench/backfill-rate/`'s first run is this class: its Argon2id primitive ranged 54–114 ms within one session |

What P2-M5 needs: `dedicated`-class results are the target, and until a dedicated machine exists, `workstation`-class results on two machines of different architectures count, with the class printed beside every number (§11, D-1). `docs/14` §7 says the same since this document: dedicated hardware, or this table's `workstation` class until there is some. A `workstation` run on battery is a draft: `bench/backfill-rate/` found battery and mains runs not comparable on one laptop.

**At least two machines for any claim about a runtime's behaviour,** and of two architectures where the project has them. Both earlier measurements found the second machine changed a conclusion's wording: the async Argon2id path kept the event loop 97% alive on one machine and 50% on the other (`docs/07` §7, 2026-08-31), and per-call Argon2id cost was about 44 ms on a Zen 4 desktop and about 70 ms on Apple Silicon in that measurement, and 31–69 ms across the machines in `bench/backfill-rate/README.md`.

**Recorded with every result,** in the results file, as `bench/backfill-rate/run.py` already records most of it:

- CPU model, logical and physical cores, RAM, OS and kernel, architecture;
- power source (`bench/backfill-rate/` found battery and AC runs not comparable on one laptop), and frequency governor or turbo state where the OS exposes it;
- whether the machine is virtualised or containerised, and what else was running;
- the runtime and its version (CPython, Node, the JDK vendor and version, with JVM flags), and the crypto backend each core uses: the `environment.crypto_backend` the core's conformance report already records (`docs/14` §4), plus the Argon2id library and version (`argon2-cffi`, `node:crypto`, BouncyCastle `bcprov-jdk18on`; `docs/10`, `docs/27` §2);
- for adapter and storage runs, the ORM version, the database version and its non-default settings, and whether it is local or remote;
- the git commit, `git_dirty` over the whole repository (principle 1), the UTC date and the full invocation.

## 5. Harness rules

### 5.1 Common to every runtime

- **Each run is a fresh process.** A configuration is measured in *R* runs, each in its own process, so that one process's JIT, allocator or cache state is one sample of that state and not the whole result. *R* is at least 5 for every timing; §6 says why. Sizes and WAL volumes (§3.3) are not timings and keep their own rule.
- **Warm-up is discarded and its length is stated.** A fixed count or time per runtime, written into the results file.
- **Outputs are consumed.** Every operation's result is used (checked, or folded into a value the run prints), so that no runtime can elide the work.
- **Configurations are interleaved.** A session runs A, B, A, B rather than A, A, B, B, so that drift across the session falls on both. `bench/backfill-rate/` ran in a fixed order and lists that among its caveats. The interleaving is done by one orchestrator under `bench/tools/`, outside every harness: it starts each run as a separate invocation (one pyperf invocation, one JMH fork with `-f 1`, one Node process, one adapter script), alternating configurations, and collects each invocation's output into the session's results file. A harness never loops over configurations itself, because then its own order is the session's order.
- **A no-op baseline is timed in every core-ops session**: the harness calling an operation that takes the same argument and returns a constant, through the same timing path. It is the harness's own cost, and it is reported beside every result so that a reader can see how much of a sub-microsecond number is the harness. `is_ciphertext` is not that baseline: it parses a header, which is work.
- **A calibration control brackets every session:** the Argon2id primitive at the spec §7.3 minima and HMAC-SHA-512 over 64 bytes, through the runtime's own backend, timed at the start and at the end, as `bench/backfill-rate/run.py` already times the Argon2id primitive. A session whose end control median differs from its start median by more than 10% of the start is marked `drifted` and is a draft. The 10% is a starting value, and a weak one: it comes from the variance between two separate runs that `docs/07` §7 recorded for one machine (69.8 and 62.5 ms on the same Mac), not from drift within one session, and within one session `bench/backfill-rate/`'s 2026-12-02 invocations drifted by up to 26% on a workstation (§10). The first dedicated-class sessions and the first workstation-class sessions under this document revise it, each for its own class, from their own start and end controls.
- **One summariser.** Percentiles and ranges are computed by one script under `bench/tools/` from every family's results file, never by each language's harness. Three languages computing three percentile definitions would put a disagreement in the numbers that no machine caused.

### 5.2 Per runtime

- **Python.** `time.perf_counter_ns`. Garbage collection is left on, because the application has it on, and the collector's counts are recorded. [pyperf](https://pyperf.readthedocs.io/en/latest/run_benchmark.html) is the obvious harness: it "spawns 20 worker processes", calibrates the loop count, and suggests `python3 -m pyperf system tune` "to reduce the system jitter". Core-ops uses pyperf; adapter and storage runs, dominated by the database, keep the stdlib harness `run.py` already uses (§11, D-2). What pyperf reports shapes what can be published: each value it records is the mean time of one loop over a calibrated number of iterations, so its distribution is a distribution of means, not of operations. Operations at or above §6's per-operation threshold are therefore run with `--loops 1`, so that each value is one operation; operations below it are reported as §6's batched mean. One pyperf invocation is one run in §5.1's sense, its workers pooled within it, and the orchestrator starts *R* of them per configuration. pyperf's default, 20 processes of 3 values each, gives 60 values a run with `--loops 1`, so 300 over five runs, short of the 1,000 §6 asks for p99; `--processes` and `--values` are therefore set so that each run alone reaches §6's count for the highest percentile reported, and both are recorded. pyperf is pinned to an exact version in the core-ops Python harness's own requirements file, committed with the harness and recorded in every result; it is never a dependency of the core.
- **TypeScript.** `process.hrtime.bigint()`. For anything measured against the event loop, `setImmediate` chaining and never `perf_hooks.monitorEventLoopDelay`: on two platforms the latter reported `count = 0, max = 0.00 ms` across a full stall of 893 and 1219 ms, because a histogram of delays between samples cannot see a stall during which it took none (`core/typescript/tests/bench/argon2-eventloop.ts`, whose header records the finding). `UV_THREADPOOL_SIZE` is recorded on every run. There is no D-item harness for TypeScript and none is added: an operation at or above §6's threshold is timed one call at a time, and one below it in batches by a loop in the harness, timed around each batch with `process.hrtime.bigint()`, its call count calibrated in the warm-up so that a batch lasts at least 1 ms, and recorded.
- **Java.** JIT compilation, on-stack replacement and dead-code elimination make a hand-written timing loop unreliable on the JVM, and JMH exists for that reason. Its own README is plain that a harness is not enough: "Do not assume that a nice harness will magically free you from considering benchmarking pitfalls", and "Your benchmarks should be peer-reviewed" ([openjdk/jmh](https://github.com/openjdk/jmh)). The Java core and the Hibernate adapter use JMH (§11, D-3), as a build dependency in a separate source set, never in the core's runtime dependencies, which `docs/27` §2 holds to BouncyCastle alone. Operations at or above §6's per-operation threshold use `Mode.SampleTime`, which samples individual invocations' times rather than recording every one, so §6's sample count is counted in the samples JMH records, not in the invocations; those below it use `Mode.AverageTime` and are reported as §6's batched mean. Each run is one fork (`-f 1`), started by the orchestrator. JMH is a closed-loop harness and cannot issue requests on a schedule, so §3.2's open-loop runs on the JVM use a separate driver in the same source set, written for this programme: it computes the schedule of start times before the run, issues each request at its time from a pool large enough that no request waits for a free thread, and records each latency from the scheduled start into the results file's histogram format. The Python and TypeScript adapter harnesses' open-loop drivers follow the same design.
- **Adapters.** Each adapter's harness drives the ORM's public API, the way an application would, with its own database connection settings recorded. Django and Prisma reuse their CI fixtures' database set-up; Hibernate reuses its Postgres leg's.

### 5.3 Correctness checks

Before timing, each core-ops run checks its client against a handful of pinned vectors from `vectors/` (a decrypt of a pinned envelope, a pinned `blind-index/` value, at the cost being measured), so that a misconfigured client fails the run instead of being timed. After timing, a sample of the envelopes it produced is decrypted and compared. Adapter runs read back what they wrote and find one row through the index; storage runs count rows and check one value; backfill runs keep `bench/backfill-rate/run.py`'s checks unchanged. A failed check records `"checked": false` and the error, prints no number, and makes the script exit non-zero at the end, as `run.py` does.

## 6. Statistics

- **Latency is a distribution, where one operation can be timed.** An operation whose median is at least 10 µs on the machine (the per-operation threshold) is timed one invocation at a time, and its latency is reported as p50, p90, p99, p99.9 and max, with the sample count, never as a mean. In practice that always includes `blind_index` under Argon2id, the 64 KiB and 1 MiB sizes, `warm`, and every adapter workload; the small value-path operations can fall on either side, by runtime and by machine, so which side each operation falls on is decided by a pilot at the start of each session, 100 single-call timings of the operation after its warm-up, whose median is recorded with the result. A percentile *q* is reported only when the sample count is at least 10 / (1 − *q*): 1,000 for p99, 10,000 for p99.9. Below that, the result says the percentile was not reached. (The WS-C first write-up quoted a 16-concurrent figure from two samples, and `docs/07` §7 had to withdraw it.)
- **Below the threshold, a batched mean, and this is the one exception to "never as a mean".** An operation that takes less than about 10 µs cannot be timed one call at a time without the clock and the harness dominating what is read, so the harnesses time it in batches (pyperf's calibrated loops, JMH's `AverageTime`), and what they yield is a mean per batch. It is reported as that, labelled "batched mean", with the per-run spread below and the no-op baseline (§5.1) beside it, and no percentile is claimed for it. The 10 µs is a starting value, set from the timer and harness overheads the first sessions record and revised with them.
- **Throughput is a count over a time.** Operations completed divided by elapsed wall time, per run.
- **Spread is the range of per-run medians.** Each of the *R* runs gives a median (or a batched mean, below the threshold); the result reports their median and their minimum to maximum. A tail percentile has a spread only when each run reaches its sample count alone: then each run gives its own p99, and their range is reported. When only the runs pooled reach it, the pooled value is reported and labelled "pooled over *R* runs, no spread"; the range of per-run medians is never presented as the spread of a tail. *R* ≥ 5 is the floor because a range from two runs, as in `bench/backfill-rate/` ("Light sampling. Two runs per configuration"), says little about the next run.
- **A difference is claimed only when the ranges do not overlap.** Otherwise the result says "within the run-to-run spread", which is how `bench/backfill-rate/README.md` reports batch size 50 against 200.
- **No significance tests are run.** Five runs per configuration do not support one, and a *p*-value beside a benchmark invites the reading this document exists to prevent. Non-overlapping ranges on a quiet machine, replicated on a second machine, are the bar.

## 7. Disclosure: what every published result contains

Each family's `README.md` holds its results, newest first, in the shape `bench/backfill-rate/README.md` already uses:

1. **The question**, in one or two sentences.
2. **The result**, dated, as a table with ranges, naming the machine and its class, and citing the raw file.
3. **What it says**, numbered, each point traceable to the table.
4. **Caveats**: the machine, the sampling, what was held fixed and what was not.
5. **Not measured**, named.
6. **Reproducing it**: the invocation from the repository root, the packages installed from this checkout, and how long it takes.

And the results file, `results-YYYY-MM-DD-<machine>.json`, holds at least: a `schema` string; the family; the invocation; the machine block (§4); the calibration control at start and end (§5.1); the no-op baseline, for core-ops; per configuration, the parameters (for core-ops the cache policy and the eviction counts read after timing, for adapter and storage runs the index's *P* and *b*), every run's samples or histogram (or, below §6's threshold, its batched means), its check and its error if any; and a free-text `note` for anything a reader would otherwise have to ask, as `results-2026-12-02.json` uses its own. The schema is versioned from its first commit and the summariser refuses a version it does not know.

## 8. Comparing languages

Readers will compare the three cores; the question is what the result lets them conclude.

**Supported:** one table holding all three cores' core-ops results from **one session on one machine**, with interleaved runs, identical inputs from one committed corpus, identical parameters, and each core's crypto backend and Argon2id library named in the column header. The table's text says what each number is: *this operation, through this runtime's backend, on this machine*.

**Not supported, and not published:** a ranking, a headline "*X* is *n*× faster than *Y*", a ratio between cores taken from different sessions or machines, and any claim about the specification's cost derived from the fastest core. Two reasons. First, the work that dominates is a backend's, not the core's: `blind_index` under Argon2id is `argon2-cffi`'s native code in Python, `node:crypto` in TypeScript and BouncyCastle's pure-Java generator in Java (`docs/10`, `docs/27` §2), so a comparison measures three Argon2id implementations and says little about three cores. Second, a Fieldseal deployment chooses its language for its ORM and its team, never for this number, so a ranking answers a question nobody deploying it asks while inviting the misreading `docs/26` §6 warns of.

Within one core, comparisons are the point: Argon2id against HMAC, a raised cost against the minima, binary against base64, encrypted against plaintext.

## 9. Layout of `bench/`

```
bench/
  README.md               the index: each family, its newest result, and a link here
  machines/               one file per dedicated-class machine: its spec and pinned settings
  tools/                  the orchestrator, summariser and machine-info collector (§5.1)
  core-ops/               §3.1, one harness per core, one results file per session
  adapter-overhead/       §3.2, one harness per adapter
  storage/                §3.3
  backfill-rate/          §3.4 (exists)
```

A harness that must live inside its package to build (a JMH source set under `core/java`, a TypeScript harness under `core/typescript`) stays there, and its family's `README.md` under `bench/` points to it. The family directory still holds the results, so `bench/` is the one place they are found. Each directory arrives with its first script: `backfill-rate/` came first, then `tools/` and `adapter-overhead/` (W4 through the Django adapter); the rest do not exist yet.

## 10. The earlier measurements

**The WS-C Argon2id event-loop benchmark** (`core/typescript/tests/bench/argon2-eventloop.ts`, `adapters/prisma/tests/bench/argon2-request-path.ts`; result of record `docs/07` §7, 2026-08-31). Decision evidence; it decided that `blindIndexAsync` ships. It commits no results artifact, by its own design, so it cannot meet principle 2 and is not re-labelled as a programme result. Three of its findings are rules here: open-loop for latency under load (§3.2), `setImmediate` chaining over `monitorEventLoopDelay` (§5.2), and no percentile from too few samples (§6). If the threadpool sizing figure it withdrew is ever wanted, it is measured again under this document.

**`bench/backfill-rate/`.** The closest thing to a programme result that exists, and the template for §7's disclosure. Against this document its runs so far fall short in eight ways, items 1 to 4 and 7 stated in its own caveats or files, the rest found by reading the files against this document:

1. two runs per configuration, below §6's five;
2. a fixed order, not interleaved;
3. no warm-up run;
4. the 2026-12-02 results recorded `git_dirty: true` (its README says the script had "new knobs" at the time);
5. `results-2026-12-01.json` records no git commit;
6. the second-machine table in its README has no raw results file beside it;
7. "time per batch" is a mean, as its README says, where §6 asks for a distribution;
8. in `results-2026-12-02.json`, two of the nine invocations' Argon2id controls drift by more than §5.1's 10% between start and end (by 26% and 16% of the start median).

Its `run.py` also reads `git_dirty` over its own directory only (`git status --porcelain -- .`), where principle 1 asks for the whole repository; its next run changes that. Its results stand as what they say they are, decision evidence for `PROCEDURE.md` D-4 and #370. Its next run follows this document.

## 11. Decisions

Each was the maintainer's to make. The draft gave a recommendation and its reason for each; **the maintainer took all five as recommended on 2026-12-05**, before this document merged. The options set aside are kept, so a later change can see what was weighed. The method choices added after review of #397 (§3.2's data set, term mix and saturation rule, §3.3's WAL rules, §6's 10 µs threshold) are not among these decisions: they are this document's defaults, and changing one is a revision of this document.

1. **D-1: what P2-M5 requires of the machine.** (a) Only `dedicated`-class results count toward P2-M5, which needs a machine the project does not have; (b) `workstation`-class results on two machines of different architectures count, with the class printed beside every number; (c) both, with (b) standing until (a) exists. **Decided 2026-12-05: (c).** It keeps `docs/14` §7's standard as the target without letting the lack of a machine block the milestone, and the class label keeps the difference visible.
2. **D-2: Python harness.** pyperf (a new dependency, pinned in the core-ops harness's own requirements file, never the core's; calibration and worker processes done well) or the stdlib harness `bench/backfill-rate/run.py` uses (no new dependency, already reviewed). **Decided 2026-12-05: pyperf for core-ops only**, where calibration matters most; adapter and storage runs, dominated by the database, keep the stdlib harness.
3. **D-3: Java harness.** JMH in a separate source set of `core/java` and `adapters/hibernate`, or a hand-written harness. **Decided 2026-12-05: JMH**, for §5.2's reason. It changes no runtime dependency, and the module descriptor pin (`docs/27`) is unaffected by a separate source set; that last point is **[VERIFY]** when the source set is added.
4. **D-4: storage row counts.** 10⁵ and 10⁶, or also 10⁷. **Decided 2026-12-05: 10⁵ and 10⁶ first**, adding 10⁷ only if the per-row figures differ between the two, which would mean something scales that the arithmetic does not predict.
5. **D-5: an `argon2id` case in the adapter lookup workload (W4).** It is the path spec §7.3 requires for enumerable data and therefore the realistic one, and it costs a derivation per query term on every run: at about 30–70 ms a call (§4), a W4 run of 10,000 lookups is several minutes per configuration. **Decided 2026-12-05: yes**, at a sample count chosen to reach p99 (§6) and no higher.

## 12. Order of work after this merges

1. `bench/tools/`: the machine-info collector, the orchestrator (§5.1) and the summariser, with the results schema (§7), and `bench/README.md` rewritten as the index (§9).
2. `bench/core-ops/` for the three shipped cores, one family at a time, each with its smoke run in that core's CI job.
3. `bench/storage/` on Postgres, then `bench/adapter-overhead/` for Django, Prisma and Hibernate.
4. The next `bench/backfill-rate/` run under this document, and a run for each frontend as it ships.
5. Each new core and adapter joins its families as it passes its own gate (P2-M1 to P2-M4).

**Changed 2026-12-05 ([#412](https://github.com/fieldseal-dev/fieldseal-spec/pull/412)):** step 1 was built together with the first piece of step 3, W4 through the Django adapter, because the owner asked for W4 first. Steps 2 and 3's storage, and W4 through Prisma and Hibernate, keep this order.
