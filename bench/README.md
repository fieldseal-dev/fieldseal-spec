# bench

Not yet implemented. See `docs/01-prd.md` for phasing — the benchmark
programme (PRD DO-4: latency, throughput and storage overhead measured per
operation, per ORM, per suite) is **Phase 2**, and `docs/07` §8 says so
explicitly.

One measurement exists ahead of that, deliberately outside this directory,
because it is decision evidence for a single open question rather than the
start of the programme:

- **The WS-C Argon2id event-loop benchmark** (`docs/07` §6), which decided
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
against two databases. It is not the start of the programme either.

- **`backfill-rate/`**, the rate of the Django `encrypt` backfill job over an
  Argon2id-indexed column (`tools/backfill/PROCEDURE.md` §5.3, D-4,
  [#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247)), with
  an HMAC-indexed control. `run.py` reproduces it; `README.md` there holds
  the numbers, the machine and the caveats. The measurement is not run in
  CI, for the reason above; a smoke run with a few rows is, in the Django
  job, so the script breaks loudly when the command it drives changes.
