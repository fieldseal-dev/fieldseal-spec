# bench

The benchmark programme (PRD DO-4: latency and throughput measured per
operation, per ORM and per suite, and storage overhead measured on real
tables) is **Phase 2**, WS-Q (`docs/26` §2.1). Its methodology is
[`docs/30-benchmarks.md`](../docs/30-benchmarks.md): what is measured, on
what hardware, how the numbers are summarised, and what every result here
must disclose. Read it before adding a script or a number to this directory.
No result has been published under it yet.

Built under it so far:

- **[`tools/`](tools/)**: the orchestrator, the summariser, the calibration
  control and the machine-info collector that every family shares
  (`docs/30` §5.1, §7, §9), and the seeded 30-byte email values W4 looks up
  (storage's 9- and 200-byte values, §3.3, are not built yet).
- **[`adapter-overhead/`](adapter-overhead/)**: `docs/30` §3.2. Workload W4,
  the blind-index lookup, through the Django adapter; no result yet.

One measurement exists ahead of that, deliberately outside this directory,
because it is decision evidence for a single open question rather than the
start of the programme:

- **The WS-C Argon2id event-loop benchmark** (`docs/07` §7), which decided
  that the TypeScript core ships `blindIndexAsync` — shipped 2026-09-04,
  together with `unindexableMarkerAsync`. Two legs —
  `core/typescript/tests/bench/argon2-eventloop.ts` (`npm run bench:argon2`)
  for the mechanism, and `adapters/prisma/tests/bench/argon2-request-path.ts`
  for the criterion `docs/11` §2 actually names, a real request path. Neither
  runs in CI: `docs/14` §7 keeps benchmarks off the gate because CI machines
  produce noise. The result of record is the `docs/07` §7 entry dated
  2026-08-31, not a committed artifact.

One more is decision evidence of the same kind, and sits here because it
belongs to no single package: it drives a frontend in `adapters/django`
against two databases. It was not the start of the programme either;
`docs/30` §3.4 now takes it in as the programme's backfill family, and §10
there lists where its runs so far fall short of the methodology.

- **`backfill-rate/`**, the rate of the Django `encrypt` backfill job over an
  Argon2id-indexed column (`tools/backfill/PROCEDURE.md` §5.3, D-4,
  [#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247)), with
  an HMAC-indexed control. `run.py` reproduces it; `README.md` there holds
  the numbers, the machine and the caveats. The measurement is not run in
  CI, for the reason above; a smoke run with a few rows is, in the Django
  job, so the script breaks loudly when the command it drives changes.
