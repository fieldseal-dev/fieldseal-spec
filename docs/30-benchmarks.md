# Benchmark Methodology

**Date:** 2026-12-05 · **Status:** Draft 1. Methodology only: no result is published under it yet. The five decisions in §11 were made by the maintainer on 2026-12-05 · **Purpose:** WS-Q's first deliverable ([`docs/26`](26-phase-2-plan.md) §2.1): what `bench/` measures for PRD DO-4, on what hardware, how the numbers are taken and summarised, and what every published result must disclose. `docs/26` asks for this before any number, so that the method is fixed before anyone has a result to defend.

PRD DO-4 asks for "latency and throughput deltas per operation, per ORM, per suite; storage overhead measured, not estimated", and adds: "The literature has none of this." (`docs/01` §6). `docs/26` §2.1 turns that into three things to measure (per-operation latency and throughput for each core, suite and IDF; per-ORM write- and read-path overhead; storage overhead on real tables) and one rule: "a benchmark that cannot be re-run from the repository is an estimate". Its risk register names the failure this document exists to prevent: **benchmarks become marketing** (`docs/26` §6).

What follows is written against what ships on `dev` at the date above: three cores (Python, TypeScript, Java), three adapters (Django, Prisma, Hibernate) and one backfill frontend (Django's). Nothing in it is a result. Where it states a number, the number is quoted from an earlier measurement and cited.

---

## 1. What this programme is, and what it is not

**It is** the set of measurements P2-M5 asks for: "`bench/` holding results for every shipped core and adapter, each re-runnable from the repository" (`docs/26` §3).

**It is not a CI gate.** `docs/14` §7 keeps benchmarks out of CI because "CI machines produce noise", and allows a *smoke run* (a few rows, nothing compared against a number) so that a script breaks loudly when what it drives changes. Every script this programme adds gets a smoke run in the CI job of the package it drives, as `bench/backfill-rate/` has in the Django job, and no other CI presence.

**It is not the migration cost model.** PRD DO-5 asks for person-hours "from real migrations", and `docs/26` §5 item 4 keeps it out of Phase 2. The backfill rates below are an input to that model, not the model.

**It is not decision evidence.** Two measurements predate it and were taken to settle one question each: the WS-C Argon2id event-loop benchmark (`docs/07` §7, 2026-08-31) and `bench/backfill-rate/` (#247, #370, `PROCEDURE.md` D-4). §10 says how each relates to this document. A future measurement taken to settle a question may still be taken that way, outside this programme; it says so, as those two do.

## 2. Principles

Every result published under `bench/` follows all of these. A result that breaks one is a draft, and is not cited from any other document.

1. **Re-runnable from the repository.** The script, the input corpus and the exact invocation are committed, and the result records the commit it ran at. The tree is clean: `git_dirty` is `false`. A run on a dirty tree is a draft, however careful.
2. **Raw data beside every summary.** The results file holds every sample, or a histogram from which every reported percentile can be recomputed, plus the machine and the invocation. A table in a README is a view of that file and cites it.
3. **Variance with every number.** No number is published without its spread (§6). "Within the run-to-run spread" is a result, and is written as one.
4. **Correct before fast.** A run checks its own outputs (§5.3) and a run that fails its check is recorded with its error and no rate. A fast path that returns the wrong bytes is not timed.
5. **The production path.** Benchmarks run outside test mode: `FIELDSEAL_TEST_MODE` is unset, so nonces and seeds come from the CSPRNG as spec §3.1 and §4.4 require. The vectors' fixed nonces are a testing affordance (`docs/08` §6), and a benchmark that uses them measures a path no deployment runs.
6. **Ratios before absolutes.** An absolute time is a property of one machine. What travels is a ratio taken in one session on one machine: encrypted against plaintext, Argon2id against HMAC, one batch size against another. Absolute numbers are published, because the reader needs a scale, and are labelled with their machine.
7. **No cross-language ranking the method does not support** (`docs/26` §6). §8 says what it does support.
8. **A "not measured" list with every result.** The backfill-rate README's is the model: the reader learns where the result stops from the result, not from a later correction.

## 3. What is measured

Three families, plus the backfill rate that already exists. Each family is a directory under `bench/` (§9).

### 3.1 Core operations (`bench/core-ops/`)

Per-operation latency and single-thread throughput of each core's public API, through a constructed client, never through internal primitives. The operations are the five of spec §11.1 and `docs/09` §3, with the two key-handling paths separated:

| Operation | Variable dimensions | Notes |
|---|---|---|
| `encrypt` | plaintext size; context shape | the value path, key cache warm |
| `decrypt` | plaintext size; context shape | envelopes produced by the same core in the same run, then checked (§5.3) |
| `rotate` | plaintext size | a decrypt followed by an encrypt (spec §11.1); reported beside the sum of the two, so the difference is visible |
| `blind_index` | IDF and cost; normalizer; input script | Argon2id at the spec §7.3 minima (t = 3, m = 32 MiB, p = 1) and at one raised cost, t = 4, which the `blind-index/argon2id.json` vectors already pin; HMAC-SHA-512. `nfc-casefold-v1` with ASCII and with non-ASCII input, and `identity` |
| `is_ciphertext` | envelope or not | the cheapest operation; a floor for the harness's own overhead |
| `warm` | provider | cache miss to cache hit, with an `EnvelopeKeyProvider` and an in-process wrapper where the core ships one, so no network is in the number |

**Plaintext sizes:** 9 bytes (spec §3.3's SSN example), 64 bytes, 1 KiB, 64 KiB and 1 MiB. The two large sizes are reported as throughput in bytes per second as well as latency.

**Context shapes:** table and column only; with a `tenant_id`; with a `tenant_id` and a `row_id`; and with both at spec §6.1's 4,096-byte bound, the longest `canonical_context` there is (8,313 bytes), which every key derivation and AAD then carries.

**Suites:** `0xFF01` only. `0xFF02` is registered and unbuilt in all three cores while G7 is open (`docs/27` §4's `unimplemented-registered-suite`; the Python and TypeScript cores refuse to configure it too), so "per suite" is one suite until one core builds a second. That is recorded in every core-ops result as a dimension not measured, not left out silently.

**Key provider:** `StaticKeyProvider` for every value-path operation, with the cache warm. Spec §11.1 makes the value path cache-only, so a cache hit is what a request pays; the cost of a miss is `warm`'s row. Its warning is filtered, as `bench/backfill-rate/run.py` does. KMS latency is not measured: it belongs to the deployment's KMS and network, and a number for it here would describe this machine's loopback.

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

The baseline is the same model with the same columns in plaintext, and for W4 a plain equality query on an indexed plaintext column. The result is reported as the encrypted time, the baseline time, and their difference and ratio. The difference is the number DO-4 asks for; the ratio is the one that travels between machines.

**Two kinds of latency, kept apart.** A closed loop, one client issuing a request when the last returned, measures *service time* and is used for W1 to W5 at one client. Latency *under load* is measured open-loop, with requests issued on a fixed schedule whatever the system's state, at 50% and 90% of the closed-loop maximum throughput, and timed from the scheduled start. The project has already been caught by the difference: WS-C's first threadpool probe awaited each read before issuing the next, and so under-sampled the loaded cases it set out to measure (coordinated omission); fixed open-loop, an unrelated file read's p50 under four concurrent derivations went from the reported 45.6 ms to 67 ms, and was 402 ms on a second machine (`docs/07` §7, 2026-08-31). Closed-loop numbers are never presented as latency under load.

**Databases.** Postgres is the reference database: all three adapters run on it in CI (`docs/12` §8, `docs/13`, `docs/29`), so it is the only one on which the three adapters' overheads sit in one table. SQLite (Django, Prisma) and H2 (Hibernate) are measured as secondary legs and reported per adapter only. An in-memory H2 measures an adapter with almost no database cost under it, which makes the overhead look larger than it is anywhere real; it is reported, and labelled so. Postgres runs over loopback on the measuring machine unless the result says otherwise, and its version and non-default settings are recorded.

### 3.3 Storage overhead (`bench/storage/`)

Measured on real tables, which is what DO-4 asks for and what spec §3.3's arithmetic is not. Spec §3.3 computes 120 bytes binary and 160 bytes base64 for a 9-byte SSN under `0xFF01`, a fixed overhead of 111 bytes a field, and about 220 GB of envelope overhead for 20 encrypted columns over 100 million rows "before index bloat and before WAL/replication amplification". This family measures what that arithmetic leaves out, on Postgres:

- **Tables:** a plaintext baseline; the same columns encrypted in binary (`bytea`); in base64 text where the adapter offers it (Django's `storage="base64"`, Prisma's `storage: "base64"`; `docs/29` describes no base64 option for Hibernate, whose columns are `VARBINARY`); and each encrypted shape with an HMAC-SHA-512 index sibling and a B-tree on it.
- **Values:** 9-byte, about 30-byte (an email address) and 200-byte plaintexts, from a seeded generator committed with the script.
- **Row counts:** 10⁵ and 10⁶, adding 10⁷ only if the per-row figures differ between the two (§11, D-4).
- **Readings:** heap (`pg_relation_size`), indexes (`pg_indexes_size`) and total with TOAST (`pg_total_relation_size`) after `VACUUM (ANALYZE)`; bytes a row and bytes an encrypted field, against spec §3.3's figure; and WAL bytes generated per 1,000 inserts, read as the difference of `pg_current_wal_lsn()` around the insert, since §3.3 names WAL amplification and does not size it.
- **One stated asymmetry:** Postgres may compress a long plaintext value and cannot compress an envelope, which is random bytes. The 200-byte case is below the default TOAST threshold, so this does not arise in it; any larger case that is added reports the compression it saw.

Storage is close to deterministic, so two runs a configuration suffice, and the result says how far they differ.

### 3.4 Backfill rate (`bench/backfill-rate/`)

Exists, and becomes this programme's fourth family: the rate of a backfill frontend's `encrypt` job, in rows per second from the frontend's own report (`tools/backfill/PROCEDURE.md` §9 item 4), the lock hold a batch takes, and the longest wait an application write sees. Each frontend that ships (`docs/26` §5 item 4) gains a run in the same shape. §10 lists what its earlier runs lack against this document; nothing there is re-labelled.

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
| `dedicated` | No other workload; frequency scaling and turbo pinned or recorded; on mains power; its spec committed under `bench/machines/` | The programme's published results (`docs/14` §7) |
| `workstation` | A developer's machine, quiet but not isolated, its state recorded | Results with ratios and ranges; absolute numbers labelled with the machine |
| `shared` | A cloud VM or container on shared hardware | Ratios only, and smoke runs. `bench/backfill-rate/`'s first run is this class: its Argon2id primitive ranged 54–114 ms within one session |

What P2-M5 needs: `dedicated`-class results are the target, and until a dedicated machine exists, `workstation`-class results on two machines of different architectures count, with the class printed beside every number (§11, D-1).

**At least two machines for any claim about a runtime's behaviour,** and of two architectures where the project has them. Both earlier measurements found the second machine changed a conclusion's wording: the async Argon2id path kept the event loop 97% alive on one machine and 50% on the other (`docs/07` §7, 2026-08-31), and per-call Argon2id cost was about 44 ms on a Zen 4 desktop and about 70 ms on Apple Silicon in that measurement, and 31–69 ms across the machines in `bench/backfill-rate/README.md`.

**Recorded with every result,** in the results file, as `bench/backfill-rate/run.py` already records most of it:

- CPU model, logical and physical cores, RAM, OS and kernel, architecture;
- power source (`bench/backfill-rate/` found battery and AC runs not comparable on one laptop), and frequency governor or turbo state where the OS exposes it;
- whether the machine is virtualised or containerised, and what else was running;
- the runtime and its version (CPython, Node, the JDK vendor and version, with JVM flags), and the crypto backend each core uses: the `environment.crypto_backend` the core's conformance report already records (`docs/14` §4), plus the Argon2id library and version (`argon2-cffi`, `node:crypto`, BouncyCastle `bcprov-jdk18on`; `docs/10`, `docs/27` §2);
- for adapter and storage runs, the ORM version, the database version and its non-default settings, and whether it is local or remote;
- the git commit, `git_dirty`, the UTC date and the full invocation.

## 5. Harness rules

### 5.1 Common to every runtime

- **Each run is a fresh process.** A configuration is measured in *R* runs, each in its own process, so that one process's JIT, allocator or cache state is one sample of that state and not the whole result. *R* is at least 5; §6 says why.
- **Warm-up is discarded and its length is stated.** A fixed count or time per runtime, written into the results file.
- **Outputs are consumed.** Every operation's result is used (checked, or folded into a value the run prints), so that no runtime can elide the work.
- **Configurations are interleaved.** A session runs A, B, A, B rather than A, A, B, B, so that drift across the session falls on both. `bench/backfill-rate/` ran in a fixed order and lists that among its caveats.
- **A calibration control brackets every session:** the Argon2id primitive at the spec §7.3 minima and HMAC-SHA-512 over 64 bytes, through the runtime's own backend, timed at the start and at the end, as `bench/backfill-rate/run.py` already times the Argon2id primitive. A session whose two control medians differ by more than 10% is marked `drifted` and is a draft. The 10% is a starting value: it is the run-to-run variance `docs/07` §7 recorded for one machine (69.8 and 62.5 ms on the same Mac), and the first dedicated-class sessions should revise it.
- **One summariser.** Percentiles and ranges are computed by one script under `bench/tools/` from every family's results file, never by each language's harness. Three languages computing three percentile definitions would put a disagreement in the numbers that no machine caused.

### 5.2 Per runtime

- **Python.** `time.perf_counter_ns`. Garbage collection is left on, because the application has it on, and the collector's counts are recorded. [pyperf](https://pyperf.readthedocs.io/en/latest/run_benchmark.html) is the obvious harness: it "spawns 20 worker processes", calibrates the loop count, and suggests `python3 -m pyperf system tune` "to reduce the system jitter". Core-ops uses pyperf; adapter and storage runs, dominated by the database, keep the stdlib harness `run.py` already uses (§11, D-2).
- **TypeScript.** `process.hrtime.bigint()`. For anything measured against the event loop, `setImmediate` chaining and never `perf_hooks.monitorEventLoopDelay`: on two platforms the latter reported `count = 0, max = 0.00 ms` across a full stall of 893 and 1219 ms, because a histogram of delays between samples cannot see a stall during which it took none (`core/typescript/tests/bench/argon2-eventloop.ts`, whose header records the finding). `UV_THREADPOOL_SIZE` is recorded on every run.
- **Java.** JIT compilation, on-stack replacement and dead-code elimination make a hand-written timing loop unreliable on the JVM, and JMH exists for that reason. Its own README is plain that a harness is not enough: "Do not assume that a nice harness will magically free you from considering benchmarking pitfalls", and "Your benchmarks should be peer-reviewed" ([openjdk/jmh](https://github.com/openjdk/jmh)). The Java core and the Hibernate adapter use JMH (§11, D-3), as a build dependency in a separate source set, never in the core's runtime dependencies, which `docs/27` §2 holds to BouncyCastle alone.
- **Adapters.** Each adapter's harness drives the ORM's public API, the way an application would, with its own database connection settings recorded. Django and Prisma reuse their CI fixtures' database set-up; Hibernate reuses its Postgres leg's.

### 5.3 Correctness checks

Before timing, each core-ops run checks its client against a handful of pinned vectors from `vectors/` (a decrypt of a pinned envelope, a pinned `blind-index/` value, at the cost being measured), so that a misconfigured client fails the run instead of being timed. After timing, a sample of the envelopes it produced is decrypted and compared. Adapter runs read back what they wrote and find one row through the index; storage runs count rows and check one value; backfill runs keep `bench/backfill-rate/run.py`'s checks unchanged. A failed check records `"checked": false` and the error, prints no number, and makes the script exit non-zero at the end, as `run.py` does.

## 6. Statistics

- **Latency is a distribution.** Reported as p50, p90, p99, p99.9 and max, with the sample count, and never as a mean. A percentile *q* is reported only when the pooled sample count is at least 10 / (1 − *q*): 1,000 for p99, 10,000 for p99.9. Below that, the result says the percentile was not reached. (The WS-C first write-up quoted a 16-concurrent figure from two samples, and `docs/07` §7 had to withdraw it.)
- **Throughput is a count over a time.** Operations completed divided by elapsed wall time, per run.
- **Spread is the range of per-run medians.** Each of the *R* runs gives a median; the result reports their median and their minimum to maximum. *R* ≥ 5 is the floor because a range from two runs, as in `bench/backfill-rate/` ("Light sampling. Two runs per configuration"), says little about the next run.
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

And the results file, `results-YYYY-MM-DD-<machine>.json`, holds at least: a `schema` string; the family; the invocation; the machine block (§4); the calibration control at start and end (§5.1); per configuration, the parameters, every run's samples or histogram, its check and its error if any; and a free-text `note` for anything a reader would otherwise have to ask, as `results-2026-12-02.json` uses its own. The schema is versioned from its first commit and the summariser refuses a version it does not know.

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
  tools/                  the shared summariser and machine-info collector (§5.1)
  core-ops/               §3.1, one harness per core, one results file per session
  adapter-overhead/       §3.2, one harness per adapter
  storage/                §3.3
  backfill-rate/          §3.4 (exists)
```

A harness that must live inside its package to build (a JMH source set under `core/java`, a vitest bench under `core/typescript`) stays there, and its family's `README.md` under `bench/` points to it. The family directory still holds the results, so `bench/` is the one place they are found. None of these directories exists yet except `backfill-rate/`; each arrives with its first script.

## 10. The earlier measurements

**The WS-C Argon2id event-loop benchmark** (`core/typescript/tests/bench/argon2-eventloop.ts`, `adapters/prisma/tests/bench/argon2-request-path.ts`; result of record `docs/07` §7, 2026-08-31). Decision evidence; it decided that `blindIndexAsync` ships. It commits no results artifact, by its own design, so it cannot meet principle 2 and is not re-labelled as a programme result. Three of its findings are rules here: open-loop for latency under load (§3.2), `setImmediate` chaining over `monitorEventLoopDelay` (§5.2), and no percentile from too few samples (§6). If the threadpool sizing figure it withdrew is ever wanted, it is measured again under this document.

**`bench/backfill-rate/`.** The closest thing to a programme result that exists, and the template for §7's disclosure. Against this document its runs so far fall short in four ways, each already stated in its own caveats or files: two runs per configuration, below §6's five; a fixed order, not interleaved; no warm-up run; and the 2026-12-02 results recorded `git_dirty: true` (its README says the script had "new knobs" at the time). Its results stand as what they say they are, decision evidence for `PROCEDURE.md` D-4 and #370. Its next run follows this document.

## 11. Decisions

Each was the maintainer's to make. The draft gave a recommendation and its reason for each; **the maintainer took all five as recommended on 2026-12-05**, before this document merged. The options set aside are kept, so a later change can see what was weighed.

1. **D-1: what P2-M5 requires of the machine.** (a) Only `dedicated`-class results count toward P2-M5, which needs a machine the project does not have; (b) `workstation`-class results on two machines of different architectures count, with the class printed beside every number; (c) both, with (b) standing until (a) exists. **Decided 2026-12-05: (c).** It keeps `docs/14` §7's standard as the target without letting the lack of a machine block the milestone, and the class label keeps the difference visible.
2. **D-2: Python harness.** pyperf (a dev dependency, calibration and worker processes done well) or the stdlib harness `bench/backfill-rate/run.py` uses (no new dependency, already reviewed). **Decided 2026-12-05: pyperf for core-ops only**, where calibration matters most; adapter and storage runs, dominated by the database, keep the stdlib harness.
3. **D-3: Java harness.** JMH in a separate source set of `core/java` and `adapters/hibernate`, or a hand-written harness. **Decided 2026-12-05: JMH**, for §5.2's reason. It changes no runtime dependency, and the module descriptor pin (`docs/27`) is unaffected by a separate source set; that last point is **[VERIFY]** when the source set is added.
4. **D-4: storage row counts.** 10⁵ and 10⁶, or also 10⁷. **Decided 2026-12-05: 10⁵ and 10⁶ first**, adding 10⁷ only if the per-row figures differ between the two, which would mean something scales that the arithmetic does not predict.
5. **D-5: an `argon2id` case in the adapter lookup workload (W4).** It is the path spec §7.3 requires for enumerable data and therefore the realistic one, and it costs a derivation per query term on every run: at about 30–70 ms a call (§4), a W4 run of 10,000 lookups is several minutes per configuration. **Decided 2026-12-05: yes**, at a sample count chosen to reach p99 (§6) and no higher.

## 12. Order of work after this merges

1. `bench/tools/`: the machine-info collector and the summariser, with the results schema (§7), and `bench/README.md` rewritten as the index (§9).
2. `bench/core-ops/` for the three shipped cores, one family at a time, each with its smoke run in that core's CI job.
3. `bench/storage/` on Postgres, then `bench/adapter-overhead/` for Django, Prisma and Hibernate.
4. The next `bench/backfill-rate/` run under this document, and a run for each frontend as it ships.
5. Each new core and adapter joins its families as it passes its own gate (P2-M1 to P2-M4).
