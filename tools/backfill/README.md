# backfill

Resumable, rate-limited, idempotent migration tooling: the initial encryption of a table that holds plaintext, the re-encryption sweep that moves envelopes off an old key version or suite (spec §5.8, PRD AD-6), the rebuild of a blind index in a new index column (spec §7.8), and the clearing of one scope's blind-index values, so that a crypto-shred also ends the scope's lookups (`PROCEDURE.md` §14).

| | |
|---|---|
| [`PROCEDURE.md`](PROCEDURE.md) | The one procedure every frontend implements, version 5: state tables, configuration hash, cursor and batch, the `encrypt`, `rotate`, `reindex` and `clear` jobs, `verify`, required output, and the shared scenarios BF-01 to BF-64 |
| [`docs/15-tooling.md`](../../docs/15-tooling.md) §1 | The design the procedure makes concrete |

**One frontend exists, and it runs every job and `verify`:** the Django management command `manage.py fieldseal_backfill` (`init`, `encrypt`, `rotate`, `reindex` with its sample check `reindex --check`, `clear` with its check `clear --check`, `verify`, `resume`, `abandon`), in `adapters/django` and described in `docs/12` §7. It converts a tenant-bound column with the row's tenant read from a column of the row (`PROCEDURE.md` §5.5, [#244](https://github.com/fieldseal-dev/fieldseal-spec/issues/244)), and its `verify` follows §8 as [#386](https://github.com/fieldseal-dev/fieldseal-spec/issues/386) clarified it. It implements version 5 of the procedure ([#328](https://github.com/fieldseal-dev/fieldseal-spec/issues/328), a step of [#315](https://github.com/fieldseal-dev/fieldseal-spec/issues/315), and [#333](https://github.com/fieldseal-dev/fieldseal-spec/issues/333) for `clear`). The plan (`docs/26` §2.1, WS-R) continues with a Node CLI for Prisma, then one frontend per Phase 2 adapter, built in that adapter's workstream. The core accessor the `rotate` job and `verify`'s census by key needed (`PROCEDURE.md` §11, D-1) has shipped in every core since 2026-12-01.
