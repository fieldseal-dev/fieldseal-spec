# The backfill procedure

**Procedure version:** 5 · **Date:** 2026-11-30 (version 5, [#333](https://github.com/fieldseal-dev/fieldseal-spec/issues/333): the `clear` job, §14; version 4, 2026-11-29, [#315](https://github.com/fieldseal-dev/fieldseal-spec/issues/315): the `reindex` job, §13; version 3, 2026-11-19, [#291](https://github.com/fieldseal-dev/fieldseal-spec/issues/291): per-column counts, §3, §4; version 2, 2026-11-18, [#244](https://github.com/fieldseal-dev/fieldseal-spec/issues/244): the row's tenant, §5.5; §12 says what changed from each version, and version 1 was dated 2026-09-30 and corrected in place on 2026-11-17 by [#281](https://github.com/fieldseal-dev/fieldseal-spec/issues/281)) · **Status:** Draft 1, revised after review round 1 of [#239](https://github.com/fieldseal-dev/fieldseal-spec/pull/239). Frontends implement it: the Prisma adapter's `fieldseal-prisma-backfill` implements version 5's four jobs, `verify` and both checks (2026-12-11; `docs/13` §10.8 lists the scenarios it does not run), the Hibernate adapter's `FieldsealBackfill` its `encrypt` job so far (2026-12-05; `docs/29` §11), and the Django adapter's `fieldseal_backfill` implements version 5's `encrypt`, `rotate`, `reindex` and `clear` jobs, `verify`, §13.5's sample check and §14.5's check ([#328](https://github.com/fieldseal-dev/fieldseal-spec/issues/328), [#333](https://github.com/fieldseal-dev/fieldseal-spec/issues/333); `rotate` and `verify` 2026-12-01, `verify` as §12's clarification of 2026-12-01 states it); the scenarios it passes are listed in that adapter's `REFERENCE.md`. It is versioned, not frozen: nothing in this project is frozen before Gate 0b (`docs/01-prd.md` §8).

This is the one procedure every backfill frontend implements: the state tables, the cursor, the batch, the four jobs, `verify`, what the tool must print, and the scenarios a frontend's tests must pass. The design it makes concrete is [`docs/15-tooling.md`](../../docs/15-tooling.md) §1. A frontend is a thin program in one language over one adapter (`docs/26` §5 item 4). A frontend that needs this document changed files an issue and waits; it does not diverge locally (`docs/26` §6).

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Statements marked **[flag]** are not verified or not decided, and say which.

---

## 1. What the tool does, and what it does not

Four jobs, one mechanism:

| Job | Spec | What it moves |
|---|---|---|
| `encrypt` | `docs/04` §11 step 3 | Values that are still plaintext become envelopes, and their blind indexes are written |
| `rotate` | spec §5.8, *full background re-encryption* | Envelopes under a stale key version or a stale suite become envelopes under the current ones |
| `reindex` | spec §7.8, *a new index column and a full backfill* | Envelopes that lack a value in a new blind index, one the application writes and does not yet query, get it (§13) |
| `clear` | spec §5.2, PRD SP-18, *crypto-shredding a scope* | The blind-index values of one scope's rows, in every index the adapter declares, become NULL (§14) |

And `verify` (§8), which reads and never writes, beside two checks of their own jobs, which do not write either: §13.5's sample check and §14.5's check.

**Not in this version:**

- **Rotating the root of the index keys.** `reindex` builds a new index under a new declaration and its own `index_id` (§13), whose key differs from the old index's because the key-derivation context holds the `index_id` (spec §7.2). Rotating the index key the provider holds, from which every index of a scope is derived (spec §5.2, §5.8), changed the old index's key and the new one's at once until spec §5.6 gave the index key versions that a declaration names ([#332](https://github.com/fieldseal-dev/fieldseal-spec/issues/332), 2026-11-30). Rotating it is now a `reindex` whose target declaration names the new index-key version (spec §7.8). §4's `config` records each index's `index_key_version` since version 5, so a resume, or a new run after one that wrote the column, refuses a version that changed under the same `index_id`. **[flag: no adapter lets a declaration name a version other than 1 yet.]**
- **Re-rendering a column whose declared type changed** (spec §3.6).
- **Moving data between databases.**
- **Any DDL on the application's tables.** Adding the ciphertext and index columns (`docs/04` §11 step 1) and dropping the legacy column (step 5) are the deployment's migrations.
- **Parallel batches.** One batch is in flight at a time (`docs/15` §1.1).
- **Shredding a scope from end to end.** Crypto-shredding a tenant destroys both its keys (spec §5.2), and PRD SP-18 requires an inventory of every derived artifact, blind-index columns first, with a shred procedure for each. `clear` (§14) is that procedure for the index columns the adapter declares, and §14.5's check gates the part of the shred that is in the table (§8). Destroying the keys, an index column whose declaration was removed, and every artifact outside the table (caches, queues, replicas, exports, backups) are the deployment's.

**Limits the tool does not remove**, and which §9 requires it to print where they apply:

- Encrypting a table that already held plaintext does nothing about the copies that already exist. Crypto-shredding claims are void for every backup taken before the migration (`docs/04` §11).
- The tool runs inside an application process that holds the keys. It protects nothing against that process (spec §2.2).
- An `encrypt` or `reindex` run over an Argon2id-indexed column derives one index per value, at 10–100 ms each (spec §7.3). That cost sets the run's speed, and no setting here changes it.
- **A batch holds locks while it derives.** The rows a batch selects are locked until it commits (§5.2 step 4), and the derivations run inside that window, so a batch of 200 rows over an Argon2id-indexed column, at 10–100 ms a value, would block application writes to those rows for 2–20 seconds. A batch is therefore bounded by time, not by a row count: it stops processing rows once it has held its locks for `batch_seconds`, 1 s by default, and the frontend sizes each batch's select from what the batches before it cost, up to `batch_size` rows (§5.2 step 6, §5.3, [#370](https://github.com/fieldseal-dev/fieldseal-spec/issues/370) item 3). `batch_seconds` is the setting to lower first. **On SQLite the lock is the whole database, and `batch_size` alone does not bound what a write waits** ([#370](https://github.com/fieldseal-dev/fieldseal-spec/issues/370)): a writer waiting in SQLite's busy handler retries on a back-off, and if the next batch takes the lock again as soon as the last commits, the writer never finds it free and waits out the whole run, or fails with `database is locked` when its busy timeout runs out first. Measured with `bench/backfill-rate`'s probe on two machines, with `rows_per_second` not binding: a write waited 42–69 s, the whole run, at `batch_size` 200 and at 50 alike. What lets a write in is a gap between batches, which §5.2 step 9's yield guarantees; with it, a write waits about one batch, and the batch's hold bounds that (BF-58), for a writer in another process as for one in the frontend's (`bench/backfill-rate`, 2026-12-02). That one batch must also fit inside the writer's busy timeout, or the write fails with `database is locked` instead of waiting. Django's, Python `sqlite3`'s and `better-sqlite3`'s default timeouts are 5 s, and a 200-row batch over an Argon2id-indexed column held 6–15 s in every `bench/backfill-rate` measurement, and a fixed 200-row batch made the write fail (2026-12-02, Django's default timeout, yield in force). `batch_seconds`' default of 1 s leaves a margin of five under a 5 s timeout; an application with a shorter one lowers `batch_seconds` below it (BF-64).

## 2. Preconditions

The tool cannot check most of these. They are stated because each one, if false, produces a wrong result without an error.

1. **Every writer of the table already writes the target form.** For `encrypt`: every application process writes ciphertext (`docs/04` §11 step 2 is deployed everywhere). For `rotate`: every application process writes under the current key version and write suite. For `reindex`: every application process derives the target index on every write of its column, which is the deployed declaration of §13.1. The cursor visits each row once; a row written behind it by an old writer is never revisited. For `encrypt` and `rotate`, `verify`'s census (§8) is what detects a violation; for `reindex`, §13.4 items 3 and 4 do, within the limits §13.2's flag states.
2. **The frontend holds the adapter's encrypting client.** For Prisma that is the extended client; the base client bypasses encryption silently (`docs/13` §6).
3. **The key material the run needs is reachable.** For `rotate`, a suite being retired stays on the decrypt allow-list until the sweep and its census are done (`docs/09` §3.5). For `reindex`, the data key that decrypts each value and the index key of the target, for every row's context. For `clear`, none: it reads no envelope and derives nothing (§14.3), so it runs before or after the keys are destroyed.
4. **The read mode fits the job** (spec §10.3). The frontend reads it from the client (`docs/09` §2, configuration reflection) and MUST refuse to start otherwise:

| Job | Required read mode | Why |
|---|---|---|
| `encrypt`, in place (§6.1) | `permissive` | The legacy value is read through the adapter; in `strict` that read raises `NOT_CIPHERTEXT` |
| `encrypt`, two columns (§6.1) | `strict` or `permissive` | Must be able to write |
| `rotate` | `strict` or `permissive` | `rotate` raises `MODE_VIOLATION` in `readonly` |
| `reindex` | `strict` or `permissive` | Must decrypt and write. A value that is not an envelope is left as it is in either (§13.2) |
| `clear` | `strict` or `permissive` | It writes, and `readonly` is the mode that cannot. It reads stored bytes only, so either works |
| `verify` | `readonly` | The check cannot write, by construction (`docs/15` §3) |
| §13.5's sample check | any | It writes nothing, and decrypts and derives in every mode |
| §14.5's check | any | It writes nothing, and reads stored bytes only |

5. **Every write of a tenant-bound column binds, for each row, the §5.5 rendering of that row's tenant column.** The tool takes a row's tenant from a column of the row (§5.5), and the application takes it from wherever it binds it (a request, a session, a callback). Where the two disagree for a row, the tool writes that row under a tenant the application does not read it under, and the read fails at decryption, with no error at the write. The tool cannot check this.
6. **For `clear`: the application no longer reads or writes the scope.** Clearing a scope's index values makes every equality lookup in the scope miss its rows, with nothing raised (spec §10.2), which is the point only when the scope is being shredded. And while the scope's keys exist, an application write derives the index values again behind the cursor (§14.4). The tool cannot check either; §9 item 8 says so before a new run.

## 3. State tables

Three tables, in the **target** database, so that a batch's data writes and its progress record commit in one transaction (§5). A frontend creates them only on an explicit `init` subcommand, or the deployment creates them by its own migration. A frontend MUST refuse to run when any of the three is missing or lacks a column below, and its refusal names `init`. `init` creates a missing table and never alters one that exists, so a database that holds only the first two tables is upgraded to version 3 or later by re-running `init`, or by the deployment's own migration.

```sql
CREATE TABLE fieldseal_backfill_runs (
    run_id             VARCHAR(36)   NOT NULL PRIMARY KEY,  -- UUID, lowercase, hyphenated
    procedure_version  INTEGER       NOT NULL,              -- 5
    job                VARCHAR(16)   NOT NULL,              -- 'encrypt' | 'rotate' | 'reindex' | 'clear'
    table_uuid         CHAR(32)      NOT NULL,              -- the table's identity, lowercase hex; also in config
    running_table_uuid CHAR(32),                            -- = table_uuid while status = 'running', else NULL
    table_name         VARCHAR(255)  NOT NULL,              -- informational
    config_hash        CHAR(64)      NOT NULL,              -- §4, lowercase hex
    config             TEXT          NOT NULL,              -- §4, the hashed document itself
    status             VARCHAR(16)   NOT NULL,              -- 'running' | 'complete' | 'abandoned'
    batch_seq          BIGINT        NOT NULL,              -- batches committed; starts at 0
    cursor_value       TEXT,                                -- §5.1; NULL before the first batch
    rows_scanned       BIGINT        NOT NULL,
    values_written     BIGINT        NOT NULL,
    values_current     BIGINT        NOT NULL,
    values_null        BIGINT        NOT NULL,
    values_anomalous   BIGINT        NOT NULL,
    values_failed      BIGINT        NOT NULL,
    started_at         VARCHAR(20)   NOT NULL,              -- UTC, YYYY-MM-DDTHH:MM:SSZ
    updated_at         VARCHAR(20)   NOT NULL,
    completed_at       VARCHAR(20),
    frontend           VARCHAR(64)   NOT NULL,              -- e.g. 'django/0.1.0'; informational
    UNIQUE (running_table_uuid)                             -- one running run per table, enforced
);

CREATE TABLE fieldseal_backfill_failures (
    run_id       VARCHAR(36)   NOT NULL,
    row_key      TEXT          NOT NULL,   -- the row's cursor key, encoded as in §5.1
    column_uuid  CHAR(32)      NOT NULL,   -- lowercase hex
    error_code   VARCHAR(32)   NOT NULL,   -- §7
    batch_seq    BIGINT        NOT NULL,
    recorded_at  VARCHAR(20)   NOT NULL,
    PRIMARY KEY (run_id, row_key, column_uuid)
);

CREATE TABLE fieldseal_backfill_columns (
    run_id            VARCHAR(36)   NOT NULL,
    column_uuid       CHAR(32)      NOT NULL,   -- lowercase hex
    values_written    BIGINT        NOT NULL,
    values_current    BIGINT        NOT NULL,
    values_null       BIGINT        NOT NULL,
    values_anomalous  BIGINT        NOT NULL,
    values_failed     BIGINT        NOT NULL,
    PRIMARY KEY (run_id, column_uuid)
);
```

Types may be spelled as the database requires (`TEXT` for `VARCHAR` on SQLite, for instance); names, nullability, the unique constraint and meanings may not change. Timestamps are text so that every database and every frontend stores the same bytes.

**This version targets Postgres, SQLite and H2**, the databases the shipped adapters and the Hibernate adapter are tested on. MySQL is out of scope: InnoDB refuses a `TEXT` column in a key, and `row_key` is one. A frontend for it needs a sized `row_key` and an issue against this document.

**No table ever holds a plaintext value, an envelope, an index value, or key material.** `row_key` is the row's primary key. A deployment whose primary key is itself sensitive should know that it is copied here.

**The counts are per value**, not per row: a row with two encrypted columns in the run contributes two values. `rows_scanned` is per row. At every commit, `values_written + values_current + values_null + values_anomalous + values_failed` equals the number of values scanned.

**The per-column counts.** When a run row is inserted, one `fieldseal_backfill_columns` row is inserted for each column in the run, with zero counts, in the same transaction as the run row. A batch adds its per-column counts to those rows in the same commit as the run row's update (§5.2 step 7). So at every commit, for each of the five value counts, the sum over a run's column rows equals the run row's count. They exist so that §4 can tell a column a run wrote from one it only covered.

**One running run per table**, keyed on `table_uuid`, and enforced by the database rather than by a read before an insert: `running_table_uuid` holds the table's UUID while the run is `running` and NULL once it is `complete` or `abandoned`, and the unique constraint on it refuses a second running row. Every database this version targets (above: Postgres, SQLite, H2) allows any number of NULLs under a unique constraint. A start whose insert is refused reports the run that holds the table; the operator resumes that run or marks it `abandoned` with an explicit subcommand. The status change and the clearing of `running_table_uuid` are one statement. A run whose process died stays `running`; that is what makes it resumable.

**A frontend reading a row whose `procedure_version` it does not implement MUST refuse to resume it.**

## 4. The configuration hash

A resumed run must write what the run it resumes was writing. The case that matters most is a changed index declaration: a raised Argon2id cost is a new index under spec §7.8, and a run resumed across the change leaves two index values in one column, the older half unfindable (G18, `docs/issues/`). So a run records what it was started with and refuses to resume under anything else.

The inputs are what decides the bytes a run stores, and nothing operational. Batch size, the hold target, rate and the SQLite yield are not inputs; an operator may change them on resume.

`config` is a JSON object with exactly these members. The cursor columns are recorded by name as well as type: a resumed run seeks from the stored cursor into whatever key space the table has now, so a replaced primary key that the hash did not see would skip every row ordered below the cursor, silently.

| Member | Value |
|---|---|
| `procedure_version` | `5` |
| `job` | `"encrypt"`, `"rotate"`, `"reindex"` or `"clear"` |
| `table_uuid` | The table's UUID, 32 lowercase hex digits |
| `write_suite` | The client's write suite as an integer, read from the client (`docs/09` §2). It decides the envelopes a run writes and no index: each index records its own declared suite (below; spec §7.2). `null` for `reindex` and `clear`, which write no envelope |
| `scope` | For `clear`: the SHA-256 of the scope's `tenant_id` bytes (§5.5), 64 lowercase hex digits, for a run over one tenant's rows, or `null` for a run over every row (§14.2). `null` for every other job |
| `cursor` | Array, one object per cursor column in key order: `{"name": <the column's SQL name>, "type": <"int", "uuid" or "text">}` (§5.1). A primary key has no `column_uuid`, so its name is the identity recorded; a renamed or replaced key column refuses the resume, and a key replaced by another of the same name and type is not detected |
| `columns` | Array, one object per encrypted column in the run, sorted by `column_uuid` |

Each `columns` element:

| Member | Value |
|---|---|
| `column_uuid` | 32 lowercase hex digits |
| `logical_type` | The spec §3.6 type name the adapter maps the column to |
| `storage` | `"binary"` or `"base64"` (spec §3.3) |
| `source` | `null` for an in-place column; the legacy column's name for the two-column shape (§6.1). Always `null` for `rotate`, `reindex` and `clear` |
| `indexes` | For `encrypt` and `clear`: one object per blind index declared on the column, sorted by `index_id`, whether or not it serves lookups (for `clear`, §14.1). For `rotate`: `[]`, because rotation does not touch indexes (spec §5.8). For `reindex`: exactly one object, the run's target index on the column (§13.1) |
| `tenant` | `null` for a column the adapter binds without a tenant. For a tenant-bound column, where each row's tenant comes from (§5.5): `{"column": <the tenant column's SQL name>, "type": <"text", "binary", "int" or "uuid">}`. Every job |

**Names.** Every column name `config` records, a cursor column's, a `source` and a tenant column's, is the column's name as the database catalog stores it, byte for byte: not an ORM attribute's name, and not a spelling the database would fold to it. On Postgres an unquoted `emailLegacy` is stored as `emaillegacy`, and `emaillegacy` is what is recorded. Two frontends over one table then record the same bytes, so each can resume the other's run and compare with it (below); recorded otherwise, each refuses the other's runs as changed ([#418](https://github.com/fieldseal-dev/fieldseal-spec/issues/418)). **[flag: SQLite matches identifiers without regard to ASCII case, quoted or not, so a mapping whose name differs from the catalog's only in case still works there. A frontend that records its mapping's spelling rather than reading the catalog's, as Django's (`field.column`) and Prisma's (the `@map` name) do, then records a string the catalog does not hold. A table created or migrated from the same mapping always agrees; on Postgres a mapping that differs in case does not work at all, so the two always agree there.]**

`tenant` is recorded because it decides the key and the AAD of every envelope the run writes in the column (spec §6), and for an indexed column the index key too (spec §5.2). A run resumed under another tenant column, or another type for it, would write the rest of the table under other tenants' contexts and pass a comparison that did not include it ([#244](https://github.com/fieldseal-dev/fieldseal-spec/issues/244)). It is per column rather than per table so that a column declared tenant-bound since the run started, or no longer, is a changed member too: that also changes the context of every value written.

Each `indexes` element, taken from the client's **validated** registry (`docs/09` §2), never from the declaration as written:

| Member | Value |
|---|---|
| `index_id` | e.g. `"exact"` |
| `idf` | `"argon2id"` or `"hmac-sha512"` |
| `argon2` | `{"memory_kib": m, "time_cost": t}` as resolved, or `null` for `hmac-sha512` |
| `normalize` | The normalizer id |
| `truncate_bits` | `b` |
| `on_unindexable` | `"refuse"` or `"bucket"` |
| `storage` | `"binary"` or `"hex"` (spec §7.11) |
| `suite_id` | The index's declared suite as an integer (spec §7.2), as the validated registry reports it |
| `index_key_version` | The version of the scope's tenant index key the index derives under, as an integer (spec §5.6, §7.2), as the validated registry reports it: `1` where the declaration names none |

`suite_id` is recorded per index because, since [#213](https://github.com/fieldseal-dev/fieldseal-spec/issues/213), it no longer follows `write_suite`: an index is derived under the suite its declaration names, which keys every index value the run writes. Changing it makes a new index (spec §7.8), as a changed `truncate_bits` does, and a resume across the change would leave index values under two keys in one column with nothing raised. Before #213, `write_suite` covered it.

`index_key_version` is recorded per index, since version 5, for the same reason: it selects the key every index value the run writes is derived under (spec §5.6, [#332](https://github.com/fieldseal-dev/fieldseal-spec/issues/332)), and it is immutable once the index holds values (spec §7.8). Rotating the tenant index key is a `reindex` under a new `index_id` that names the new version (§13), not a changed version under the same `index_id`, which a resume, and §4's comparison with earlier runs, refuse as they refuse a changed `suite_id`. An index element of a run recorded before version 5 has no `index_key_version`: §4's comparison reads it as `1`, the only version a declaration could derive under before #332.

The projected population and the override records are left out: they decide whether a declaration is accepted, not what is stored.

**Serialization.** Members sorted by name in ascending byte order at every level; no whitespace; integers in decimal with no sign, fraction or exponent; `null` for null. Every string MUST consist of ASCII characters `0x20`–`0x7E` other than `"` and `\`, so no escape is ever written; a frontend MUST refuse a `source`, cursor or tenant column name outside that set. The result is encoded as ASCII. `config_hash` is the SHA-256 of those bytes, in lowercase hex. The hash is a change detector over public configuration. It is not a cryptographic control, and computing it is not cryptographic code in the sense of AD-1 (spec §11.3).

**Worked example.** A frontend's tests MUST reproduce this hash from these inputs:

```json
{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":{"memory_kib":19456,"time_cost":2},"idf":"argon2id","index_id":"exact","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"refuse","storage":"binary","suite_id":65282,"truncate_bits":24}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}},{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e10","indexes":[],"logical_type":"date","source":"birth_date_legacy","storage":"base64","tenant":null}],"cursor":[{"name":"id","type":"int"}],"job":"encrypt","procedure_version":5,"scope":null,"table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":65281}
```

```
8c4b8b1de44c78f683b4dde0889c7527d5e44ed9b4e6196c061348f097e72ae1
```

The numbers and names in the example are arbitrary inputs to the serialization. They are not recommended parameters. The index's `suite_id` (`0xFF02`) differs from `write_suite` (`0xFF01`) on purpose, so a frontend that records the write suite in its place does not reproduce the hash. The second column is there for its `"tenant":null` and its empty `indexes`, and the document for its `"scope":null`: a frontend that leaves out a null member, or an empty array, does not reproduce the hash either.

**A second worked example, for `reindex`.** A frontend that implements `reindex` MUST also reproduce this hash from these inputs. Its `write_suite` is `null` (above), and so is its index's `argon2`, which a frontend that leaves out a null member does not reproduce. Its index derives under index-key version `2`, as a `reindex` that rotates the tenant index key does, so a frontend that records `1` whatever the declaration names does not reproduce it either:

```json
{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":null,"idf":"hmac-sha512","index_id":"exact2","index_key_version":2,"normalize":"nfc-casefold-v1","on_unindexable":"bucket","storage":"binary","suite_id":65282,"truncate_bits":16}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}}],"cursor":[{"name":"id","type":"int"}],"job":"reindex","procedure_version":5,"scope":null,"table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":null}
```

```
0280141f8d4aebdd05af7a4376da081d6c47b51a504b900a6a999bc05f1c90ec
```

**A third worked example, for `clear`.** A frontend that implements `clear` MUST also reproduce this hash from these inputs. Its `indexes` hold both indexes declared on the column, the serving one and a building one (§14.1), and its `scope` is the digest of the tenant `4182` of an `int` tenant column, whose `tenant_id` is the four ASCII bytes `4182` (§5.5):

```json
{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":{"memory_kib":19456,"time_cost":2},"idf":"argon2id","index_id":"exact","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"refuse","storage":"binary","suite_id":65282,"truncate_bits":24},{"argon2":null,"idf":"hmac-sha512","index_id":"exact2","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"bucket","storage":"binary","suite_id":65282,"truncate_bits":16}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}}],"cursor":[{"name":"id","type":"int"}],"job":"clear","procedure_version":5,"scope":"ecdf40652aebdf50b736bd5f8e8c4c7b905583c9fae09404af66bf87da0237c4","table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":null}
```

```
e1db657cc66b6f8547dea57c808e66c1bf6323a4eb918c28bf2d015d2be317ad
```

Version 4's two examples, whose hashes were `7c44c153…47b9b` and `38562c18…76786`, are the first two without the `scope` member, without `index_key_version` in their index elements, and with `procedure_version` 4; `config` gained both in version 5. Version 3's example, whose hash was `2e58854b…e6408`, is version 4's first example with `procedure_version` 3; `config` gained no member in version 4, only that value and the values `job` and `write_suite` may take. Version 2's example, whose hash was `7f5e7f26…cb92b`, is the same document with `procedure_version` 2; `config` gained no member in version 3, only that value changed. Version 1's example, `960b6022…aa419`, is the same first column with no `tenant` member and `procedure_version` 1. A version-5 frontend does not need to reproduce any of these.

**On resume**, the frontend rebuilds `config` from the live client and declarations, and compares it to the stored one. If they differ it MUST refuse, and name each member that differs. What is present in only one of the two is named as such: a member the stored `config` was recorded without (§12) as not recorded, so it does not read as a changed value, and a column or index as added or removed. It prints names and parameters only; there is nothing secret in `config`.

**On a new `encrypt` or `reindex` run**, the comparison also runs against earlier runs, because abandoning a refused run and starting a new one would otherwise walk around it. A value an earlier `encrypt` run converted is `current` to every later one and is never rewritten (§6.2), and an index value an earlier `reindex` run wrote is `current` to every later one (§13.2). So a new run under a changed index declaration would leave index values derived under two declarations in one index column, and lookups would miss one half with nothing raised. The frontend MUST insert its run row first, and compare in the same transaction as that insert. The insert is where §3's unique constraint refuses a start when any run on the same `table_uuid` is `running`: the frontend then names the run that holds the table and compares nothing. Once the row is in, no other run can start on the table until the transaction ends. The frontend then compares its `config` with that of every earlier `encrypt` or `reindex` run on the same `table_uuid` whose run-level `values_written` is above zero, which are all `complete` or `abandoned`; its own run row has written nothing and is not among them. A `clear` run is not compared with, and its index declarations are not compared: it writes NULL, under no declaration and no tenant binding, so it fixes nothing for a later run. A new `clear` run compares its tenant column alone, since its scope is read through that column (§14.6). On a refusal it rolls the transaction back, so neither the run row nor its column rows remain. **The order is the point.** A per-column comparison skips a column its earlier run has written nothing in, so the runs it reads must be unable to write any more: a `complete` or `abandoned` run never becomes `running` again, so its counts are frozen when they are read. And no run may start and complete unseen. With the comparison before the insert, as this section had it until 2026-11-25, a run that started and completed between the two existed at neither read and no longer held the table at the insert, so the new run would write the rest of a column under another tenant column or index declaration ([#308](https://github.com/fieldseal-dev/fieldseal-spec/issues/308), BF-32). **Each statement of the comparison MUST see every run committed before that statement began.** Under a snapshot taken when the transaction began, a run that completed while the insert waited on the unique constraint would be read as it was, `running` and with counts that are not its last. On PostgreSQL the transaction is therefore READ COMMITTED whatever the connection's default; on SQLite it holds the write lock from its start (`BEGIN IMMEDIATE`, as §5.2 step 2), so nothing else commits during it. The comparison reads the state tables only, so it holds the table, and on SQLite the database, for as long as reading them takes. What the comparison uses depends on the earlier run's `procedure_version`:

| Earlier run | Compared |
|---|---|
| 3, 4 or 5 | `indexes` and `tenant`, for each column both contain **in which that run's per-column `values_written` (§3) is above zero**. A column the run covered and never wrote fixes nothing. If its per-column `values_written` do not sum to its run-level count, the state is damaged (a re-created columns table, a partial restore, a bug) and which columns it wrote cannot be told: it is compared per run, as a version-2 run is, with a warning that names the run and the mismatch and says it was compared per run. It is not refused, which would be the dead end version 3 removes |
| 2 | `indexes` and `tenant`, for every column both contain, per run. A version-2 run recorded no per-column count (§12) |
| 1 | `indexes` only, with the warning §12 describes |
| any other | The new run is refused: the run cannot be compared |

`indexes` are compared **per index**, matched by `index_id`. An index present in both whose members differ is a difference. An index present in only one of the two is not, since version 4 (§12): one added since the earlier run is an index that run did not write, whose values in the rows it converted are `reindex`'s to fill (§13); one removed is no longer written. **Except an added index that serves lookups**, which is refused like a difference: every row the earlier run converted has no value in it, and every lookup misses them (§13.1). The exception does not apply once a `reindex` run that targeted that index on that column, started after the earlier run ended, completed with that column's `values_failed` at zero: that run filled the rows the earlier one converted, and the switch to the index is §13.4's, so a later `encrypt` run starts. A new `encrypt` run that finds an index added since an earlier run that wrote values in that column, and that does not serve lookups, MUST print a note naming the column, the index and the earlier run, saying that the rows that run converted have no value in the index until a `reindex` run fills it. A new run whose index is present in an earlier run that wrote values in the column, and absent from a later one that wrote values in it, MUST print a warning naming the column, the index and both runs: the index was removed and declared again under the same `index_id`, and its column may hold values the writers of the removal window left stale (§13.2's invariant, item 3). It is a warning and not a refusal, because a refusal could never be lifted: the earlier runs do not change. For `tenant`, a member present in only one of the two is a difference, as before.

If any member compared differs, the frontend MUST refuse to start, name the earlier run and each such member, and insert nothing. An earlier run that wrote no value converted nothing, so it does not count. A changed declaration under the same `index_id` is never the way to change an index: the new one is a new index, under a new `index_id` (spec §7.2, §7.8), filled by a `reindex` run (§13). A changed `tenant` is the same problem for contexts: the values the earlier run wrote stay under the tenants it bound, and a new run would bind others in the same column. Whichever binding the application does not use leaves its values unreadable to it, and nothing is raised until a read. A column of a version-3 run that was covered and not written, such as one whose tenant column was NULL on every row, is therefore free to be run again under another tenant column or other index declarations, and abandoning the run is enough. This version has no subcommand that releases a column, and none is needed for a version-3 run. A version-2 run can still hold a column it never wrote (§12).

## 5. The cursor and the batch

### 5.1 Cursor

Keyset pagination over the table's **primary key**, ascending, all key columns in their declared order: the order of the table's primary key as the database catalog reports it, which is the order its index is sorted in. That is not always the order an ORM lists the key's attributes in: Hibernate lists a composite key's attributes alphabetically, whatever order the class declares them in. A frontend whose ORM lists them in another order walks the table in the catalog's order, and records that order (`config`'s `cursor`, `cursor_value`, `row_key`), so that every frontend over the table records the same. A frontend that compares its ORM's key with the catalog's refuses one that holds other columns, and not one that holds the same columns in another order ([#418](https://github.com/fieldseal-dev/fieldseal-spec/issues/418)). Never `OFFSET` (`docs/15` §1.1). This version supports key columns of three types:

| Type | Encoding in `cursor_value` and `row_key` |
|---|---|
| `int` | Decimal, as in §4 but with a leading `-` allowed |
| `uuid` | Lowercase, hyphenated, 36 characters |
| `text` | The value itself |

`cursor_value` and `row_key` are a JSON array of strings, one per key column, e.g. `["4182"]` or `["eu","4182"]`. Ordinary JSON string escaping applies here; these values are stored and read back, never hashed.

A table with no primary key, or a key column of another type, MUST be refused at start. `docs/15` §1.1 also allows "created-at + PK tiebreak"; this version does not, because a primary key is the one column set every database guarantees unique, indexed and present. **[flag: a primary key that the application updates breaks the cursor. The tool cannot detect it.]**

Ordering and comparison are the database's. The cursor is only ever compared by the database that produced it, so a collation or a UUID byte order that differs from the frontend language's does not matter.

### 5.2 Batch

One batch is one transaction. In order:

1. **Size and wait.** Take the batch's size `n` from §5.3's sizing, and wait for the rate limiter to grant `n` rows.
2. **Begin** a transaction. On SQLite it MUST take the write lock at the start (`BEGIN IMMEDIATE`). A frontend whose driver cannot issue `BEGIN IMMEDIATE` MAY begin deferred if the transaction's first statement is a write, which step 3's claim is: SQLite takes the write lock at that statement, and waits in its busy handler at that statement while another connection holds the lock, as `BEGIN IMMEDIATE` would; a deferred transaction that reads first fails at its first write, without waiting, once another writer has got in (`docs/13` §10.4). The same holds for the transaction that inserts a run row (§4), whose first statement is that insert.
3. **Claim the batch:** `UPDATE fieldseal_backfill_runs SET batch_seq = batch_seq + 1 WHERE run_id = ? AND batch_seq = ? AND status = 'running'`, with the `batch_seq` this process last read or wrote: the post-increment value after a batch it committed, the stored value after one it rolled back (§5.4). If it changes no row, another process owns the run or the run has ended: roll back and exit with an error. This statement also locks the run row until commit, so two processes cannot interleave.
4. **Select** up to `n` rows with key greater than `cursor_value`, in key order, **locked against concurrent writers until commit** (`SELECT … FOR UPDATE` where the database has it; on SQLite, step 2's lock). The select reads the stored bytes of each target column, not the adapter's decoded value, for `reindex` those of each target index column too (§13.2), for `clear` those of every declared index column of each target (§14.3), and the stored value of each tenant column (§5.5). A `clear` run MAY add a condition on the tenant column to this select (§14.2). It MUST NOT skip locked rows. The locks are held through steps 5 to 8, derivations included, so the hold grows with each value processed, and on SQLite the lock is the whole database (§1). Step 6's cutoff ends the hold at about `batch_seconds`, and §5.3's sizing chooses `n` so that a batch selects about as many rows as that time allows. On Postgres the hold also bounds what a waiting write waits, since the row lock queues the writer; on SQLite it does so only together with step 9.
5. **Classify** each value from its stored bytes (§6.2, §7.1, §13.2 or §14.3). A value its classification makes a failure (a row with no tenant, §5.5; `STALE_INDEX`, §13.2) is recorded as step 6's failures are.
6. **Act** on each `pending` value as the job says. An error raised by the core or the adapter for one value is a value failure (§7.4), and the batch continues. An error from the database aborts the batch (§5.4).
   Steps 5 and 6 take the selected rows **one at a time, in key order**, each row's values classified and acted on before the next row. **Cutoff:** after a row, if `batch_seconds` (§5.3) has passed since step 2's begin and selected rows remain, the batch processes no more of them. The clock starts at the begin, not at the claim, so it includes any wait for the lock at step 2 or step 4: a batch that waited that long processes one row. Those rows are not classified, counted or recorded as failures; the commit releases them, and the next batch selects them again. A batch always processes at least one row.
7. **Record:** insert the batch's failure rows; update the run row's counts, `cursor_value` (the key of the last row **processed**) and `updated_at`; add the batch's counts, per column, to that run's `fieldseal_backfill_columns` rows (§3). The counts, `rows_scanned` among them, and the failure rows cover the processed rows only. If the select returned fewer than `n` rows and the batch processed all of them, also set `status = 'complete'` and `completed_at`.
8. **Commit.**
9. **Yield, on SQLite.** Unless the run is complete, wait at least `sqlite_yield` (§5.3) with no transaction open before the next batch's step 2. Step 1's wait counts toward it: the gap is the longer of the two, not their sum. A frontend over another database MAY skip this step.

The lock in step 4 is what stops a lost update: without it, an application write that lands between the tool's read and the tool's write is overwritten with the value the tool read earlier.

Step 9 exists because SQLite does not queue a waiting writer. A writer that finds the database locked sleeps in its busy handler and tries again; SQLite's default handler, which `sqlite3_busy_timeout` installs, sleeps 1, 2, 5, 10, 15, 20, 25, 25, 25, 50 and 50 ms and then 100 ms per try (`sqliteDefaultBusyCallback`, `src/main.c`, read at 3.45.1). Without a gap, the frontend's next `BEGIN IMMEDIATE` takes the lock a few statements after the commit, inside the writer's sleep, and a writer can wait out every batch of the run (§1). A gap at least as long as the handler's longest sleep holds at least one of its tries. A `rows_per_second` below what the column's per-value cost allows also leaves a gap, but its length then depends on the machine's speed, and at the defaults it never binds over an Argon2id-indexed column; the yield does not depend on either. **[flag: the yield is sized for SQLite's default busy handler. A writer with a busy handler of its own, or one on a Unix build of SQLite with `HAVE_NANOSLEEP` set to 0, whose default handler sleeps whole seconds, needs a longer `sqlite_yield`; the tool cannot tell which handler the application's writers use.]** Once a writer holds the lock, the frontend's next `BEGIN IMMEDIATE` waits in its own busy handler, and if that runs out, the batch fails with a database error and is retried (§5.4).

The batch is atomic. A process killed at any point leaves either the whole batch, with its cursor, or none of it.

**`complete` means the cursor reached the end. It does not mean every value was converted.** A complete run can have failures and anomalies, and the final report says so (§9).

### 5.3 Rate limit

There is always a limit. A frontend has no "unlimited" setting.

| Setting | Default | Meaning |
|---|---|---|
| `batch_size` | 200 | The most rows in one batch: the cap on §5.2's `n` |
| `batch_seconds` | 1 s | The hold target: how long a batch should hold its locks, from §5.2 step 2's begin to step 8's commit. It sizes `n` (below). A frontend MUST refuse a value that is not finite and greater than 0 |
| `rows_per_second` | 200 | Token bucket, capacity `batch_size` rows, refilled continuously |
| `sqlite_yield` | 0.25 s | SQLite only: the least time between one batch's commit and the next batch's begin (§5.2 step 9). A frontend MUST refuse a value below 0.1 s, the default busy handler's longest sleep |

**Sizing a batch.** A batch holds its locks for about `batch_seconds` whatever a value costs, which ranges from about a millisecond for an HMAC-indexed value to 10–100 ms for an Argon2id-indexed one at spec §7.3's minimum, more at a raised cost, plus whatever a provider's key fetch adds. Step 6's cutoff bounds the hold: it ends at `batch_seconds` plus the cost of the row being processed when the time ran out. The sizing below chooses how many rows a batch selects, `n`, so that it selects about as many as it will process. Selecting fewer would leave the hold short and add batches; selecting more holds rows the batch then releases unprocessed, which on Postgres makes an application write to one of them wait for the batch too. In order:

1. A process's first batch has `n = 1`. A resumed run starts again at 1.
2. After each committed batch, let `h` be its hold, from step 2's begin to step 8's commit on a monotonic clock, and `r` the number of rows it processed (at least 1). The cost per row is `c = h / r`, over every processed row, whether it held a `pending` value or not. `h` includes any wait for the lock at step 2 or step 4, which only makes `c` larger and `n` smaller.
3. The next batch's `n` is `max(1, min(batch_size, 2n, ⌊batch_seconds / c⌋))`. Where `c` is 0, a hold the clock could not measure, the last term does not apply.
4. A batch rolled back on a database error (§5.4) is retried with `n` halved, `max(1, ⌊n / 2⌋)`, and its time is not used. A batch too long for a limit the database or the driver enforces, a statement or transaction timeout, then shrinks until it fits, where a retry at the same `n` would fail the same way every time.

`n` at most doubles from one batch to the next, so a cheap batch does not raise it to the cap at once, and over a table whose rows are mostly converted already it grows toward the cap, where the per-row cost is the scan's. Where the rows turn costly again, the cutoff ends that batch at about `batch_seconds`, and the next is sized from it. The rate limiter's bucket keeps a capacity of `batch_size` rows and grants `n` (step 1). Jobs that lock nothing, `verify`'s census and sample (§8) and `clear`'s check (§14.5), read in batches of `batch_size` and are neither sized nor cut off.

**[flag: the `batch_seconds` default is chosen against a measurement, the `batch_size` and `rows_per_second` defaults are not measured as defaults.** `batch_seconds` = 1 s is set against the busy timeout an SQLite application most likely has, 5 s by default in Django, Python's `sqlite3` and `better-sqlite3`, with a margin of five for the slowest batch and the machine; `bench/backfill-rate` (2026-12-02) measured a waiting write at about one batch's hold with the yield in force: the longest wait was within 0.35 s of the mean hold, at batches holding 0.4–3.3 s. An application with a shorter timeout, or one that cannot wait a second, lowers it. The cost is throughput on SQLite, where each batch also pays the yield: at a 1 s hold about a fifth (Argon2id, 26% at 25-row batches in that measurement). `batch_size` is now a cap, binding only where values are cheap. `rows_per_second` is chosen to be slow, and binds over an HMAC-indexed column (measured at 510–3,900 rows/s unbound, [#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247) and `bench/backfill-rate`) and not over an Argon2id-indexed one (13–31 rows/s). Neither is a measured optimum; changing either takes an issue against this document.] **[flag: `sqlite_yield`'s default is chosen, not measured:** 2.5 times the default busy handler's longest sleep, for scheduling noise. BF-58 checks that a write gets in with it. It costs throughput where batches are short: about a fifth of the time at the default `batch_seconds`, and more than the 0.05–0.17 s a 200-row batch over an HMAC-indexed column held on SQLite in `bench/backfill-rate`.]

The measured rate a run reports (§9) MUST NOT exceed `rows_per_second` over the run, beyond one batch of burst.

**Replication lag (OPTIONAL in this version).** On Postgres a frontend MAY pause while the largest `replay_lag` in `pg_stat_replication` exceeds a configured threshold. **[flag: not verified against a replicated deployment; the view shows other sessions' rows only to a role with `pg_monitor` or equivalent.]** A frontend that does not implement it, or cannot read the view, MUST say so at start. For every other database the operator throttles by `rows_per_second` (`docs/15` §1.1).

### 5.4 Database errors

On a database error inside a batch: roll back, wait, and retry the batch, from the same cursor, with `n` halved (§5.3). The wait is `min(60 s, 1 s × 2^k)` for the `k`-th consecutive failure, starting at `k = 0`. After 8 consecutive failures the process exits with an error and the run stays `running`. A rolled-back batch changed nothing, so the retry starts from the same cursor with the same `batch_seq`.

### 5.5 The row's tenant

A tenant-bound column, one the adapter encrypts under a tenant (spec §6; L3 in spec §10), is written under the tenant the application's write of that row would bind (§6.3). The shipped adapters take that tenant from the operation, not from the row: Django from a context variable (`docs/12` §4), Prisma from a callback or an `AsyncLocalStorage` (`docs/13` §5), Hibernate from the session's tenant identifier (`docs/29` §4). So a frontend has to be told where each row's tenant is. In this version it is a column of the same row, the **tenant column**, which the operator names for each tenant-bound column of the run, and which §4 records as that column's `tenant`.

- A frontend MUST refuse to start a run in which a tenant-bound column has no tenant column, or a column that is not tenant-bound has one.
- The tenant column MUST NOT be a target column of the run, or any column the adapter encrypts: what it stores there is an envelope, not the tenant.
- Its `type` is the frontend's mapping of the column's declared type, as the cursor's is (§5.1), and not the operator's statement. A column of a type outside the table below MUST be refused at start.
- It is read in §5.2 step 4's select, from its stored value, under the same lock as the target columns, so a row's tenant cannot change between the tool's read and its write.

The tenant, the `tenant_id` of the value's context (spec §6.2), is computed from the stored value alone:

| `type` | `tenant_id` |
|---|---|
| `text` | The value's UTF-8 bytes |
| `binary` | The stored bytes, unchanged |
| `int` | §5.1's `int` rendering, in ASCII: decimal, with a leading `-` for a negative value and no leading zeros |
| `uuid` | §5.1's `uuid` rendering, in ASCII: 36 characters, lowercase and hyphenated. A stored text value is a UUID only in that form or as 32 hex digits; anything else, such as a `urn:` prefix, braces, a `0x` or misplaced hyphens, is not of the type (below) |

The first two rows are what every shipped adapter does with a tenant it is given: a string becomes its UTF-8 bytes, and bytes are used as they are (Django: `set_tenant` in `adapters/django/src/fieldseal_django/context.py`; Prisma: `toBytes` in `adapters/prisma/src/context.ts`; Hibernate: `docs/29` §4). No shipped adapter takes an integer or a UUID object as a tenant, so an application whose tenant column holds one renders it before binding it, and `int` and `uuid` assume it renders it as §5.1 does. **That is the operator's statement, and the tool cannot check it** (§2 item 5). An application that binds a UUID's 16 raw bytes, or a zero-padded integer, binds a different tenant from the one this table computes. Its table cannot be backfilled under this version.

A row whose tenant column is NULL has no tenant, and its context cannot be established. Nor does a row whose stored value is not of the column's `type`, which SQLite allows after a column's type changes, because it keeps each value's storage class (`docs/12` §2, [#251](https://github.com/fieldseal-dev/fieldseal-spec/issues/251)): an INTEGER in a `binary` column is not rendered as bytes, and it is treated as NULL here. In `encrypt`, each of its tenant-bound `pending` values is a failure with `CONTEXT_UNAVAILABLE` (§7.4) and is left as it was; classification there reads stored bytes only (§6.2), so its `current` and `null` values are counted as usual. In `rotate`, telling `current` from `pending` needs the write key id for the row's context (§7.1, §7.2), so each of its tenant-bound envelopes is that failure instead, and its NULL and non-envelope values are classified as usual. In `reindex`, as in `encrypt`, each of its tenant-bound `pending` values is that failure, and its other values are classified as usual. An empty text or binary value has no tenant either, and is treated as NULL. Spec §6.2 does tell a present, empty `tenant_id` apart from an absent one, but a column that holds `''` most often means "no tenant", and a provider may map both to one key scope (the Python core's `StaticKeyProvider` does, `_scope_of` in `core/python/src/fieldseal/keyprovider.py`). Writing a value under `b""` would then store it under a tenant the application does not bind, with the plaintext gone, so the tool fails closed. An application that does bind the empty tenant cannot backfill those rows under this version.

**Not in this version:** a tenant that is not in the row, such as a database or a schema per tenant, or a tenant reached through a join. A tenant-bound column in such a deployment cannot be backfilled under this version, and a frontend MUST NOT stand in a constant for it. **[flag: decided for `clear`, open for the other jobs.** A `clear` run names one tenant, and records it in `config` as a digest, `scope` (§4, §14.2), not as the tenant itself, because `config` holds names and parameters only. That is the one argument for the digest: it protects nothing, since the tenant column sits in plaintext in the same table and a digest of a short identifier is guessed by trying them. Whether a later version records a per-run tenant for the other jobs, for a tenant that is not in the row, is still open.]**

## 6. The `encrypt` job

### 6.1 Two shapes

| Shape | Source | Target | When |
|---|---|---|---|
| **In place** | The target column itself | The encrypted column | The legacy column's type can already hold the envelope in the adapter's storage form, and the adapter's `permissive` read passes the legacy value through |
| **Two columns** | A legacy plaintext column (`source` in §4) | A separate encrypted column | Everything else. This is `docs/04` §11's shape |

Which shape an adapter supports for which column types is that adapter's statement, in its binding doc, not this document's.

**In place reads what the migration left.** The in-place shape encrypts each value as the column stores it when the run reaches it, so it depends on the migration that changed the column's type having kept the value. Some conversions do not: on PostgreSQL, Django's own `AlterField` into `bytea` decodes backslash escapes in the legacy text without an error ([#252](https://github.com/fieldseal-dev/fieldseal-spec/issues/252)). A run cannot detect that afterwards, because the original value is gone before it starts. So an adapter's binding doc names the columns, by storage form and database, where a conversion that rewrites values without an error exists and its documented route around it can be bypassed. Before a new in-place `encrypt` run over a column it names, on a table with at least one row, a frontend MUST print §9 item 6's text and the columns concerned, and refuse to proceed without `--acknowledge-in-place-conversion`. The flag is required on the run that starts, not on a resume. It is an acknowledgement and not a control: the adapter's migration guard is the control, and this covers what the guard cannot see. It is operational and not in `config` (§4).

### 6.2 Classification

From the target column's stored bytes `T` (decoded from base64 first where `storage` is `base64`; a value that does not decode is not an envelope):

| Condition | Class | Action |
|---|---|---|
| `is_ciphertext(T)` | `current` | None. The value MUST NOT be rewritten |
| In place: `T` is NULL. Two columns: the source is NULL and `T` is NULL | `null` | None |
| In place: `T` is not NULL and not an envelope | `pending` | Encrypt |
| Two columns: `T` is NULL and the source is not NULL | `pending` | Encrypt |
| Two columns: `T` is not NULL and not an envelope | `anomalous` | None. The target column holds something this tool did not put there |

The skip test is `is_ciphertext` alone: no decrypt and no key (`docs/15` §1.1). That is what makes a re-run cheap and a resumed run safe.

### 6.3 Encrypting a pending value

1. **Obtain the application value through the adapter's read path.** In place: the adapter's `permissive` read of that row and column. Two columns: the ORM's ordinary read of the source column. A frontend MUST NOT build the plaintext from the stored bytes itself.

   **A read that changes the value without an error.** On a database that keeps a value in another type than its column's (SQLite), the ordinary read of a legacy column can return a different value from the one stored and raise nothing: Django reads text that is not a date in a `DateTimeField` as NULL, and a REAL with a fraction in an `IntegerField` as that REAL, which the write path then truncates; Prisma reads the REAL in an `Int` as its integer part ([#435](https://github.com/fieldseal-dev/fieldseal-spec/issues/435), [#445](https://github.com/fieldseal-dev/fieldseal-spec/issues/445)). Sealed, such a value decrypts cleanly to the wrong thing, and §8's sample, which reads the legacy value the same way, compares it with that same wrong read. A frontend MUST NOT seal a value the read changed, and MUST NOT count it in the sample as compared. It finds one either after the read, by the type of what the read returned against the attribute's type, with a NULL checked against whether the column holds NULL, or before it, by the stored value's own type against the type the attribute reads. A value so found is a failure with `RENDERING_REFUSED` (§7.4), left as it was, in `encrypt` and in `verify`'s sample. A change that leaves the value of the attribute's type cannot be found after the read (on SQLite Django reads any integer but 1 in a `BooleanField` as false); the frontend's binding doc names each such case its check cannot find. Postgres enforces its column types, so there the check finds nothing.
2. **Write it through the adapter's encrypting write path**, in the batch's transaction (`docs/15` §1.1, *Safe writes*). Never SQL that copies a column. The paths verified so far are Django's `bulk_update` (`docs/12` §2) and, on Prisma, a per-row `update` on the extended client (`docs/13` §6). Prisma's `updateMany`/`updateManyAndReturn` is **not** a backfill path: it applies one payload to every row its `where` matches, so it would store one envelope on all of them, and since [#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250) the adapter refuses it unless the caller opens `sharedEnvelopeScope()` — which a backfill MUST NOT do, because it writes each row's own value, one `update` per row.

   **Where the ORM's write path cannot write the column alone**, because it rewrites the row's other encrypted columns with it or, in place, writes nothing, a frontend MAY write the column with a statement of its own, from the values that path makes ([#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398), D-8 in §11). Then:
   - **The values are the adapter's.** The envelope and every index value come from the adapter's own sealing, the function its write path calls for that column: the same rendering (spec §3.6), `encrypt` under the context that write would bind (the last paragraph of this section), and every index declared on the column, building ones included, derived from that rendering. A frontend MUST NOT encrypt, render or derive them any other way, and the value sealed is rule 1's.
   - **The statement writes the row's target column and that column's index columns, and nothing else of the row but a column the ORM's own update advances for concurrency control**, an optimistic-lock version, where the binding doc names it. One statement may carry every column of the run whose value in that row is pending, each under these same conditions. It writes them as bound parameters, keyed by the row's key, in the batch's transaction. No other encrypted or index column of the row is written, so a `current` value in another column is not rewritten (§6.2). Rule 3 holds: the same statement writes every index.
   - **The adapter's binding doc says why**, naming the ORM behaviour that rules its write path out, as measured, and states what else the ORM's own update of the row would write, and which of it this statement writes too. An optimistic-lock version is the case in point: without it, a session that loaded the row before the batch can flush its own state over the new envelope.

   The values are the write path's and only the statement is the frontend's, as the statements of `reindex` and `clear` are (D-6, D-7): one encryption and one derivation per value, not a copy. Hibernate's frontend is designed to write this way (`docs/29` §11.1, §11.4): every update writes every column, `@DynamicUpdate` is refused on an indexed entity, and in place a load and flush of an unchanged legacy value issues no `UPDATE`. **[flag: designed, not built. Hibernate's write joins the paths verified above once its tests pin it.]**
3. **The same statement writes the blind index** for every index declared on the column. An envelope whose index is missing is a row no equality lookup finds. **Django's `bulk_update` did not do this at `51ae712`** (measured 2026-09-30, Django 6.1.1, SQLite, the adapter's own test model; fixed in [#242](https://github.com/fieldseal-dev/fieldseal-spec/pull/242), which also found `update()` and `save(update_fields=…)` behind the same cause): it never calls `pre_save`, where the adapter derives the index, so after `bulk_update([p], ["email"])` the index sibling held the old value's index and an equality lookup for the new value returned no row; naming the sibling in the field list changed nothing. `docs/12` §2 verified `bulk_update` for the ciphertext only. The Django frontend can use that path since #242 merged into `dev` on 2026-09-30; it was an adapter defect with its own issue ([#240](https://github.com/fieldseal-dev/fieldseal-spec/issues/240)), not a procedure change. **Prisma does** (measured 2026-10-03, Prisma 7.10.0, SQLite 3.53.2 and Postgres 17.11, the adapter's own fixture): `update`, `updateMany`, `updateManyAndReturn`, `upsert` on either branch, `createMany` and `createManyAndReturn` on the extended client, and `update` and `updateMany` on the transaction client of an interactive `$transaction`, each left the index sibling holding the new value's index, on a raw-bytes column and on a base64 one; an equality lookup found the row by the new value and not by the old (`docs/13` §6; `adapters/prisma/tests/bulk-index.test.ts` pins each path, the `updateMany` cases inside `sharedEnvelopeScope()` as of [#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250)). The `updateMany` half of that measurement is not a path a backfill takes — see rule 2 — it establishes that when a caller does open the scope, the index is still derived. **[flag: the same question is open for every adapter other than Django and Prisma, and is each frontend's first thing to verify.]**

Rule 1 is what keeps the tool out of spec §3.4's double-encryption case. A reserved-version value (`fmt_ver` `0x02`, 111 bytes or more) is not an envelope to `is_ciphertext`, so it classifies `pending`; but the adapter's read of it raises `UNKNOWN_FORMAT_VERSION` in every mode, so it becomes a failure and is left as it was. A frontend that rendered the plaintext from raw bytes would encrypt it a second time.

Rule 1 also means a legacy value that is not the canonical spec §3.6 rendering of its type fails in place, because readers are as strict as writers. Those rows are failures the operator resolves, or the column is migrated in the two-column shape, where the ORM reads the legacy type and the adapter renders it.

The context of each write is the adapter's own, for that row: the tenant the application's write of that row would bind (spec §6). For a tenant-bound column that tenant is computed from the row's tenant column (§5.5), and the frontend binds it the way the adapter documents, for that value's write only. A row whose context cannot be established is a failure with code `CONTEXT_UNAVAILABLE`. A frontend MUST NOT write a row under a context it guessed, and a tenant carried over from another row, or from a binding the process already had, is a guess.

## 7. The `rotate` job

### 7.1 Classification

From the stored bytes `T`, decoded as in §6.2:

| Condition | Class | Action |
|---|---|---|
| `T` is NULL | `null` | None |
| Not `is_ciphertext(T)` | `anomalous` | None. `rotate` does not encrypt plaintext, in any mode (spec §11.1) |
| Envelope, header `suite_id` = the client's write suite **and** header `key_id` = the write key id for the row's context (§7.2) | `current` | None. The value MUST NOT be rewritten |
| Any other envelope | `pending` | Rotate |

The test reads the header only, through the core's header accessor (`docs/09` §4). It needs no key (`docs/15` §1.1).

**A newer-format envelope is `anomalous`.** Reserved-version input (`fmt_ver 0x02`, spec §3.4) is not an envelope to `is_ciphertext` or to the header accessor, so a `rotate` run classifies it `anomalous` and leaves it unchanged. This is spec §3.4's documented trade ("The asymmetry in the second row is deliberate"), not a new one.

**The header is not authenticated until a decrypt.** A damaged or forged envelope whose first 19 bytes look current is classified `current`. The tool is not an integrity check; `verify`'s sampled decrypt is the closest thing to one here (§8).

### 7.2 The write key id

The key id a write under context `c` would carry is the header `key_id` of `encrypt(empty plaintext, c)`. A frontend obtains it that way, at most once per batch for each distinct context with `row_id` removed, and MUST NOT carry it from one batch to the next. A key version activated during a run is therefore picked up at the next batch; rows the run had already passed are stale again, and only the census shows it (§8).

The probe uses public operations only and never touches the provider, which the client does not expose (`docs/09` §2). It costs one encryption per distinct context per batch, and one use of the DEK against the cache's use budget (spec §5.5). The probe's output is discarded and never stored.

**The probe assumes the key id does not depend on `row_id`.** Spec §5.2 makes the DEK scope the tenant, or a documented scope for deployments without one, and `key_id` is the provider's to define (spec §3.1). The probe is sound for every scope a provider can express from the context without its `row_id`; a provider whose key id depends on the row would make every envelope classify `pending` on every run, and every run rewrite the whole table. So §7.3 step 2 checks each rotated envelope against the probe, and a mismatch stops the run rather than letting it converge on nothing.

**Decided ([#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241), D-5 in §11).** No core exposes a `write_key_id(ctx)`: asking the provider which key it would use is the surface `docs/09` §2 withholds. The probe is the write path itself, so it cannot drift from `encrypt`, and its cost is one empty encrypt per distinct context per batch. **Revisit condition:** a provider whose key id lawfully depends on something the probe cannot carry. Until then, §7.3 step 2's process stop is the guard.

### 7.3 Rotating a pending value

1. `out = rotate(T, c)` on the core client, with the adapter's context for that row and column, its tenant taken from the row as §5.5 says.
2. Check `is_ciphertext(out)`. If false, that is a failure with code `INTERNAL`, and nothing is written. Check that `out`'s header `key_id` equals the write key id of §7.2 for this context: if it does not, the provider's key id depends on something the probe does not carry, this run can never classify a row `current`, and the process MUST stop with an error, leaving the run `running` and this value unwritten. This is a process stop, not a value failure: nothing is recorded for it (§7.4). `out`'s header is read with the core's header accessor (`docs/09` §4), like the rest of this job.
3. Write `out`, in the column's storage form, to that row and column only, as a bound parameter, in the batch's transaction.

`rotate` is used, rather than the adapter's read followed by the adapter's write, because spec §11.1 and `docs/09` §3.5 define the sweep that way and because it leaves the plaintext bytes exactly as they were: nothing passes through a codec. The write in step 3 stores an envelope the core just produced, and step 2 checks it. This is D-2 in §11, decided 2026-12-12, which also records what the direct write gives up. Until [#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398), `docs/26` §4 said a frontend works "through the adapter's encrypting write path", which describes `encrypt` and not this step; it now names this step's write.

**Blind-index columns MUST NOT change** during a rotate run (spec §5.8).

### 7.4 Value failures, every job

A failure is recorded in `fieldseal_backfill_failures` and counted; the value is left as it was; the run continues. The one exception is §7.3 step 2's key-id mismatch, which stops the process and records nothing, because it says the run cannot converge rather than that one value is bad. The cursor moves past a failed row, so a resumed run does not retry it and a new run does.

`error_code` is the core's code when the core raised: a spec §9 code (`KEY_UNAVAILABLE`, `SUITE_NOT_ALLOWED`, `AAD_MISMATCH`, `TAG_INVALID`, `COMMITMENT_INVALID`, `UNKNOWN_FORMAT_VERSION`, `NOT_CIPHERTEXT`, `LENGTH_EXCEEDED`, `SUITE_PROVISIONAL`, `MODE_VIOLATION`, `CONTEXT_LENGTH_EXCEEDED`), or `INVALID_ARGUMENT`, which the cores raise for a value a blind index refuses (`docs/09` §7.2). `CONTEXT_LENGTH_EXCEEDED` (spec §6.1, G14) is a row whose tenant or row identifier is over 4,096 bytes once encoded; it tells the operator to bind a surrogate, so a frontend MUST record it as itself and not as `INTERNAL`. Otherwise it is one of:

| Code | Meaning |
|---|---|
| `RENDERING_REFUSED` | The adapter refused the value under spec §3.6, on read or on write; or the adapter's read path could not convert a legacy value to the type of the attribute it reads it as, in a conversion made on the client after the database returned the value, which leaves the transaction usable (a driver's data exception raised while it reads a fetched result, a type coercion, an attribute converter's refusal of the value), or returned another value in its place without an error, which §6.3 step 1's check refuses (BF-68). BF-60's unconvertible value is this code whichever of the two refuses it first. An error the database raises for a statement is a database error, whatever its code, even a data exception: it aborts the batch (§5.2 step 6, §5.4) |
| `CONTEXT_UNAVAILABLE` | The row's context could not be established (§6.3), including a NULL tenant column (§5.5) |
| `STALE_INDEX` | `reindex` only: the target index column holds a value where the column's value is NULL (§13.2) |
| `INTERNAL` | Anything else, including §7.3 step 2 |

An error a frontend cannot tell is a refusal of the value, such as a fault in the frontend or in the application's mapping, is `INTERNAL`, never `RENDERING_REFUSED`, so that `failures_by_code` means the same in every frontend and an operator reading `RENDERING_REFUSED` looks at the data rather than at the tool ([#418](https://github.com/fieldseal-dev/fieldseal-spec/issues/418)).

No message text is stored, only the code. An error message can carry part of a value, and this table is not a place for one.

`max_failures` (default 100) stops the process, leaving the run `running`, when the number of failures **this process has recorded since it started** reaches it. **The threshold is tested once per batch, at step 7 of §5.2, before the commit**, never between values: a stop always leaves a committed batch, its failure rows recorded and its cursor past them, so the resume starts beyond the rows that failed. Tested per value it would unwind the open batch, and at the defaults (100 against a batch of 200) every resume would replay and unwind the same batch forever. A run that is failing on every row should not walk the whole table. The count is per process, not the run row's cumulative `values_failed`, so a resume makes progress: it starts at zero and stops again only if the failures continue. `max_failures` is an operator setting like `batch_size` and `rows_per_second` (§5.3): not stored, not in the hash, and changeable on resume.

## 8. `verify`

Reads only, under a `readonly` client (§2), and writes nothing, not even a run row. It has two parts and reports both, over the columns of one table the operator covers.

**Shape.** Each covered column is verified in one of §6.1's shapes, which the operator states: two columns, naming the legacy column, or in place, declaring it so. A frontend MUST let the operator state either shape for each column. The report states, per column, the shape it verified and whether the operator stated it. The shape decides what a NULL target means: in a two-column table the rows a run has not reached hold a NULL target, and verified in place they would count as `null`. Nothing `verify` reads tells such a table from an in-place one whose values are NULL, so a column whose shape the operator did not state is verified in place and its strict-switch row (the table below) is reported as not determinable, never as met.

Where the state tables exist (§3), `verify` also compares each column verified in place, stated or not, with the runs recorded for it. For each such column it reads the `encrypt` runs on the table whose `config` covers that column (§4), in any status, and takes those with the latest `started_at`. `started_at` has one-second resolution, so more than one run can have it, and the frontend takes every one of them rather than choosing among them by any other column. Where any of them names a non-null `source` for the column, the report prints a warning naming the column and the recorded source, and reports that column's strict-switch row as not determinable, never as met, whatever the operator stated. A run whose `config` does not cover the column says nothing about it. Where none of the three state tables exists, `verify` compares the shape with no earlier run, refuses nothing and creates no table, and says so on a line of its own and in a member of its machine-readable form, as §14.6's check does: tables it cannot see look the same. Where some exist and not all, it refuses as §3 refuses a run, naming `init`.

**Census.** A full pass in cursor order, rate-limited as a run is, reading stored bytes and classifying without decrypting. Each value is classified by §6.2's table, the one `encrypt` uses, in the shape the column is verified in: `current`, `null`, `pending` or `anomalous`. `verify` and `encrypt` MUST classify a row identically, because the census half of the strict-switch row is the statement that `encrypt` has nothing left to do. In the two-column shape a row whose target is NULL and whose legacy column is not is `pending`, a row no run has converted, and not `null`.

- For every column: the number of values in each class.
- For every column, the number of `current` values per `(suite_id, key_id)`, both in hex. This line uses the core's header accessor (`docs/09` §4; D-1 in §11), which every core has shipped since 2026-12-01; the line above needs only `is_ciphertext`.

A reserved-version value (`fmt_ver` `0x02`) may be an envelope of a newer format version (spec §3.4; §7.1), but it is not an envelope to `is_ciphertext`, so §6.2 classifies it `pending` in place and `anomalous` in two columns, never `current`. It is not counted under any `(suite_id, key_id)`.

**Sample.** `N` rows (default 1000, or every row if there are fewer), chosen uniformly at random among the rows scanned; the frontend states its method and `N` in the report. A frontend MUST refuse an `N` below 1, not replace it with the default. The sample is taken after the pass, in chunks of rows: for each chunk, the frontend reads the rows' stored target values and tenant again, by key, and then the legacy values, by the ORM's ordinary read (§6.3 step 1). The value decrypted and the legacy value it is compared with are those two reads, not the bytes the pass read hours earlier. A sampled row gone by then is counted as gone. Each sampled value that is `current` is decrypted through the adapter's read path, under the row's tenant for a tenant-bound column, taken from the tenant column the operator names as in §5.5. `verify` stores no `config`, so nothing compares that column with the one the runs used: a wrong one shows as failures in the sample. In the two-column shape, while the legacy column still exists and the operator names it, the plaintext is compared with the legacy value **as the adapter's encrypting write path converts it before encrypting**: the value an `encrypt` run would have sealed for that row (§6.3 step 2), so that `encrypt` followed by `verify`, with no write in between, finds no mismatch. The comparison is of bytes, not values: the spec §3.6 rendering of the legacy value so converted, byte for byte against the rendering of the decrypted plaintext, so that every frontend finds the same mismatches (`-0.0` and `0.0`, equal as values, render differently and are a mismatch). A legacy value the conversion refuses is a failure with the code §7.4 gives the refusal (`RENDERING_REFUSED` for spec §3.6's), not a mismatch. So is a legacy value the read changed without an error, which §6.3 step 1's check refuses (`RENDERING_REFUSED`): it is not compared. A sampled value that is not `current` is not decrypted and is not a mismatch: a row `pending` in two columns is counted by the census, and counting it in the sample as well would blur both counts. The report gives counts of decrypted, failed (by error code) and mismatched. It never prints a value, and no failure carries one.

The census goes further than `docs/15` §1.1, which asked for a sample only. A sample cannot show that no plaintext remains, and the plaintext-read metric (spec §10.3) counts only rows that something reads. The census is the direct measurement, and it costs one header-only pass over the table.

`verify` is not a snapshot. It runs while the application writes, so its census counts are exact only for rows no one wrote during the pass. Under §2's first precondition that error is one-sided: a concurrent writer can only add envelopes in the target form. The sample's two reads of a chunk may be separate statements, and then a write that lands between them, a window of one chunk's reads rather than of the pass, can still show as a mismatch; a second run does not repeat it. A frontend may instead read each sampled row in one read-only snapshot of its own, its stored values and tenant, its legacy values and, where its read path is a query, its decrypt; that closes the window for the row, though an application that writes the target and legacy columns in separate transactions can still leave them apart for a moment. It should not hold one read transaction across a chunk: on SQLite in rollback-journal mode a read transaction keeps every other connection from committing until it ends.

**Exit status.** By default `verify` ends with a non-zero exit status when the sample has a failure or a mismatch, and zero otherwise. The census never sets it, because which of its counts matter depends on the decision (the table below), and the report prints them all. A frontend MUST also offer a **strict-gate mode**, which ends with a non-zero exit status unless every requirement of the strict-switch row that `verify` can see holds in every covered column: zero `pending` and zero `anomalous`, a sample with no failure and no mismatch, and a shape the operator stated and the report does not call not determinable. The third input of that row, the plaintext-read count, is per process and not visible to `verify`, and the report says so. There is no gate mode for the other rows: retiring a key version or a suite needs every table and column it covers, which one run of `verify` over one table cannot see.

**The positive line.** When the strict-switch requirements `verify` can see hold, the report says so, naming the table and the columns it covered, and says that the switch also needs the same result for every encrypted column the client reads, in every table, and the plaintext-read count at zero: the read mode is the client's, not a table's or a column's. It never says to switch without those conditions.

**What an operator may conclude:**

| Decision | Requires |
|---|---|
| Switch to `strict` (`docs/04` §11 step 4) | Census: zero `pending` and zero `anomalous` in every column, each verified in its own shape, as the operator stated it. Sample: zero failures and zero mismatches. And the adapter's plaintext-read count at zero over a window the operator chooses |
| Drop the legacy column (step 5) | The above, with `strict` deployed |
| Retire an old DEK version after a `rotate` run (spec §5.8, §8.2) | Census: zero envelopes under that `key_id`, in **every** table and column that key's scope covers, not only the table just swept. This retires one data-key version and nothing else: index keys are siblings of the DEK (spec §5.2), a rotation leaves every index valid, and this row does not speak to them |
| Crypto-shred a scope, a tenant (spec §5.2, PRD SP-18) | The scope's keys destroyed, its data key and its index key, every version of each (spec §5.2(c)); §14.5's check at its gate in **every** table and column the scope covers, started after the keys were destroyed and after the last `clear` run on that table (§14.4); and the operator's own inventory for what neither sees: an index column whose declaration was removed, caches, queues, replicas, exports and backups. It does not need this section's census: the census shows that nothing is left under one key version, which is what retiring one version needs while the others live (the row above), and a shred destroys every version. After the keys are gone the scope's envelopes still stand; §14.4 says what that costs and what removes them |
| Remove a retired suite from the allow-list (spec §5.9) | Census: zero envelopes under that `suite_id`, in every table and column |

Destroying a key also makes every backup that holds envelopes under it undecryptable for those values. That is the purpose when the goal is erasure, and a loss when it is not. `verify` cannot see backups.

**[flag: the plaintext-read count exists in the Python core (a counter) and the TypeScript core (a hook), and per model and field in the Django adapter (the `plaintext_read` signal and `plaintext_read_counts()`, `docs/12` §4; built 2026-11-18, [#246](https://github.com/fieldseal-dev/fieldseal-spec/issues/246) — before that a Django deployment had the client-wide count only) and the Prisma adapter (the `onPlaintextRead` hook, `docs/13` §3; it agrees with the core's count since [#293](https://github.com/fieldseal-dev/fieldseal-spec/issues/293), 2026-11-19, and before that over-counted in `strict` and on reads the core refused; a read the adapter retries after a key miss counts again, in it and the core alike). The count is reads, not rows, and a backfill's in-place reads count, so the window should not overlap an `encrypt` run. The window is before the switch, in `permissive` or `readonly`: `strict` never counts. In the two-column shape the encrypted column holds only NULL or envelopes, and the legacy column is read outside the core, so the count stays at zero throughout and says nothing about that shape's progress; there the census is the measure. Every one of these counts is per process: the gate needs them summed over every process that reads the columns, through whatever metrics backend the deployment exports to. A count fed by a hook that failed during the window is short, and can read zero while values passed through: where a client contains a hook that throws and reports the failure as a warning, as the Java core does (once per method per client through `onWarning`, silently after that; `docs/27` §4), any such report from a process in the window means the count does not meet the first row, and the window starts again once the hook works ([#451](https://github.com/fieldseal-dev/fieldseal-spec/issues/451)). The Java core has the count as a hook since 2026-12-12 (`FieldsealMetrics.plaintextRead()`, passed to `Fieldseal.Builder.metrics`; `docs/27` §4), client-wide, at the same point as the other cores: a `decrypt` that passes a non-envelope through, never in `strict`. A Hibernate deployment passes it through `FieldsealConfigurer`, which receives the builder; the adapter adds no per-entity or per-field count, so the gate there reads the client-wide count. The hook supplies the third input the first row needs; the census and the sample wait for the Hibernate backfill's `verify` (`docs/29` §11.9 step 5), which is not built, so until it is a Hibernate deployment has no procedure-sanctioned path to `strict` or to dropping the legacy column.]**

## 9. What the tool prints

These are requirements on output, not on documentation (`docs/15` §1.3).

**1. Before a new `encrypt` run on a table that has at least one row**, this text, verbatim, and a refusal to proceed without `--acknowledge-preexisting-backups`:

```
This table already holds data. Encrypting it now does not encrypt the copies
that already exist: every backup, snapshot, replica and export made before this
run still holds these values in plaintext, and destroying a key later will not
erase them. Crypto-shredding claims are permanently void for every backup that
predates this migration. NIST SP 800-88r2 section 3.2.2 allows cryptographic
erase only where no sensitive data was previously stored in plaintext form.
Re-run with --acknowledge-preexisting-backups to proceed.
```

The flag is required on the run that starts, not on a resume.

**2. At the end of every `rotate` run**, verbatim:

```
This run is not proof that the old key is unused. Run verify: an old key version
may be destroyed only when the census shows no envelope under it in any table
and column it covers. Backups that hold envelopes under a destroyed key become
undecryptable.
```

A frontend for an adapter that offers lazy on-read re-encryption MUST also restate spec §5.8: lazy convergence never completes for cold data and never permits old-key destruction on its own. No shipped adapter offers it as of this date.

**3. At start:** the run id, the job, new or resumed, the `config` document, the limits in force (`batch_seconds` among them), and whether lag throttling is active.

**4. The final report**, human-readable and as JSON: every count in the run row, the failure count by error code, measured rows per second and wall-clock time for this process and for the run, for this process the fewest and most rows a batch of it processed and its longest batch hold (§5.3), and the run's status. When `values_failed` or `values_anomalous` is not zero, the first line says the table is **not** fully converted; for `reindex`, instead, when `values_failed` is not zero, that the index is **not** complete, and its anomalies, values `encrypt` has not converted, are reported as counts only; for `clear`, when `values_failed` is not zero, that the scope is **not** cleared. The measured rate is the input PRD DO-5's cost model asks for (`docs/15` §1.3); it is a measurement of one run on one machine.

**5. Never:** a plaintext value, an envelope, an index value, or key material, in any output, log line or error.

**6. Before a new in-place `encrypt` run over a column its adapter names (§6.1)**, on a table that has at least one row, this text, verbatim, then the columns concerned by name, and a refusal to proceed without `--acknowledge-in-place-conversion`:

```
This run encrypts the columns listed below in place, from the values they
store now. If the migration that changed a column's type converted its values,
the conversion may have rewritten some of them without an error, and this run
would encrypt and index the rewritten value. The original would not be
recoverable from this table. Confirm that each column was converted by a route
its adapter's documentation says keeps the value, then re-run with
--acknowledge-in-place-conversion to proceed.
```

The flag is required on the run that starts, not on a resume. Where text 1 is also due, both are printed before the refusal.

**7. At the end of every `reindex` run**, verbatim:

```
This run is not proof that every row has the new index. Switch lookups to it
only when this run recorded no failure in the column, every writer derived the
index before this run started, and a new reindex run of it writes no value and
records no failure. A sample check should find no mismatch first. Until the
switch the old index serves every lookup; remove it only after the switch.
```

**8. Before a new `clear` run**, this text, verbatim, and a refusal to proceed without `--acknowledge-lookups-end`:

```
This run clears the blind-index values of one scope's rows. Every equality
lookup in the scope stops finding its rows, with nothing raised. No tool here
fills a serving index again: undoing a mistaken clear needs the application to
write the rows again, while the scope's keys still exist. Start it only when
the application no longer reads or writes this scope. It clears the index
columns this adapter declares and nothing else: an index column whose
declaration was removed, and every backup, snapshot, replica and export, keep
the values they hold now. Re-run with --acknowledge-lookups-end to proceed.
```

The flag is required on the run that starts, not on a resume. Unlike text 1, it is due on an empty table too: what it warns of is the lookups, not the rows.

**9. At the end of every `clear` run**, verbatim:

```
This run is one line of a shred's inventory, not proof that the scope is
shredded. The shred is complete only when the scope's data key and index key
are destroyed, in every version, and a clear check started after that and
after this run's last batch finds no index value and no value that is not an
envelope, in every column the scope covers. Index columns no longer declared,
caches, queues, replicas, exports and backups are outside that check. The
envelopes stay: once the keys are destroyed, delete the scope's rows or set
their values to NULL before reindex, rotate or verify is run on this table
again.
```

## 10. Shared scenarios

`docs/26` §6 requires every frontend to run one shared set of scenarios against a live database, and P2-M5 names resumability, idempotence and rate limit. A frontend's test suite MUST contain a test for each id below and cite the id in the test's name, so a coverage report can score them as the adapters' matrices are scored. "Bytes unchanged" means the stored bytes of the column compare equal before and after.

| Id | Scenario | Passes when |
|---|---|---|
| BF-01 | `encrypt`, fresh table of plaintext rows | Run completes; census shows zero `pending` and zero `anomalous`; every value decrypts to its original; every declared index is present and finds its row |
| BF-02 | Kill the process between two batches, then resume | The run continues from the stored cursor; rows converted before the kill have bytes unchanged; the final state equals BF-01's |
| BF-03 | Kill inside a batch, after the data writes and before commit | Neither the rows nor the cursor nor `batch_seq` moved |
| BF-04 | A new run over a table a run already completed | `values_written` is 0; every envelope's bytes unchanged |
| BF-05 | Resume with a changed index parameter; again with a changed write suite | Refused, naming the member that differs; nothing written |
| BF-06 | A second process resumes a run while the first is mid-batch | Exactly one proceeds; the other exits with an error at §5.2 step 3 |
| BF-07 | The application updates a row the current batch has selected | The update is not lost: after both commit, the row holds the application's value, encrypted |
| BF-08 | NULL values, in both shapes | Counted `null`, left NULL, index left NULL |
| BF-09 | A reserved-version value in an in-place column | Recorded as a failure with `UNKNOWN_FORMAT_VERSION`; bytes unchanged |
| BF-10 | `encrypt` on a populated table without the acknowledgement flag | Text 1 printed; nothing written; no run row created |
| BF-11 ⏸ | `rotate` over current, stale-key, stale-suite, NULL, plaintext and reserved-version (`fmt_ver 0x02`, ≥ 111 bytes) values | Stale values become current and decrypt to the same plaintext bytes; current values have bytes unchanged; the plaintext and the reserved-version value are `anomalous` and unchanged; every index column has bytes unchanged |
| BF-12 ⏸ | `rotate`, killed and resumed; then a new run | As BF-02 and BF-04 |
| BF-13 ⏸ | `rotate` with one envelope that cannot be decrypted | A failure row with the spec §9 code; the run continues and completes; the report's first line says not fully converted |
| BF-14 | A run with `rows_per_second` set low enough to bind | Measured rate is at most the limit, beyond one batch of burst |
| BF-15 | `verify` with one planted plaintext; with one planted mismatch in the two-column shape | The census counts the plaintext `pending`; the sample, taken over every row, reports the mismatch |
| BF-15k ⏸ | `verify` over envelopes under two key versions and two suites, and a reserved-version (`fmt_ver 0x02`) value | The census by `(suite_id, key_id)` reports each count; the reserved-version value counts as `pending` (in place) and under no `(suite_id, key_id)` |
| BF-16 | Any scenario in this table that produced output | No plaintext value, envelope or index value appears in any output or in any state table |
| BF-17 | The §4 worked examples | The frontend's serializer and hash reproduce the first (`8c4b8b1d…2ae1`), in a frontend that implements `reindex`, the second (`0280141f…90ec`), and in one that implements `clear`, the third (`e1db657c…17ad`) |
| BF-18 | A run row with a `procedure_version` other than the frontend's: 4 and 6, for a version-5 frontend | Resuming either is refused |
| BF-19 | Two processes start a new run on one table at once | Exactly one run row exists; the other start is refused by the unique constraint and names the run that holds the table |
| BF-20 | A run stopped by `max_failures` mid-way through a batch's worth of failing rows, then resumed with the same setting | The stop leaves the run `running`, with the failing batch committed: its failure rows are recorded and `cursor_value` is past every row that failed. The resume starts beyond them, and completes when the failures do not continue |
| BF-21 | `encrypt`, killed, then resumed with one index's declared `suite_id` changed and `write_suite` unchanged | Refused, naming that index's `suite_id`; nothing written |
| BF-22 | `encrypt`, killed and abandoned after writing values, then a new run with one index's declared `suite_id` changed; again after an abandoned run that wrote nothing | The first new run is refused, naming the abandoned run and that index's `suite_id`; its transaction is rolled back, so no run row or column rows remain; nothing written. The second starts |
| BF-23 | `encrypt` over a tenant-bound column, indexed, on rows of two tenants, one row whose tenant column is NULL and one whose tenant column is empty | Each value of the two tenants' rows decrypts to its original under its own row's tenant, and fails under the other's; an equality lookup under a row's tenant finds it, and under the other tenant does not; the NULL-tenant and empty-tenant rows' values are failures with `CONTEXT_UNAVAILABLE`, bytes unchanged |
| BF-24 | `encrypt`, killed, then resumed with the tenant column's `type` changed; again with the column no longer tenant-bound | Refused, naming that column's `tenant`; nothing written |
| BF-25 | `encrypt` over a tenant-bound column, killed and abandoned after writing values, then a new run whose tenant column differs | Refused, naming the abandoned run and that column's `tenant`; the transaction is rolled back, so no run row or column rows remain; nothing written |
| BF-26 | A start with a tenant-bound column and no tenant column for it; with a tenant column named for a run that has no tenant-bound column; with a tenant column the adapter encrypts | Each refused at start; no run row created |
| BF-27 | A new in-place `encrypt` on a populated table, over a column the adapter names under §6.1, without `--acknowledge-in-place-conversion`; then with it | §9 item 6's text and the column printed; nothing written; no run row created. With the flag (and BF-10's), the run starts. **Not applicable** for an adapter that names no column |
| BF-28 | One run covers `a`, not tenant-bound, and `b`, tenant-bound, with tenant column `tenant` NULL on every row (#291), and is stopped before it ends and abandoned: every `a` value it reached is written, every `b` value it reached fails `CONTEXT_UNAVAILABLE`. Then, each from that state: (1) a new run covering both columns with tenant column `region` for `b`; (2) a new run covering `b` alone with `region` | Both start and run to `complete`. The abandoned run's per-column `values_written` is above zero for `a` and zero for `b`, though its run-level count is above zero. Each value of `b` reads back under its row's `region` |
| BF-29 | A version-3 run wrote values in `b` under tenant column X; a new run names tenant column Y for `b`. Then the same with a changed index declaration, under the same `index_id`, on a written column. Then a changed declaration on a column that run covered and wrote nothing in | The first two are refused, with the transaction rolled back so that no run row or column rows remain, naming the earlier run and `columns[b].tenant`, or the changed index member; nothing written. The third starts |
| BF-30 | A multi-batch `encrypt` run over two columns, in place, with written, null and failed values, killed between batches and resumed (BF-02's shape); then a second run over the finished table, in which every converted value is `current`. A batch killed before its commit | The sums over the run's column rows equal the run row's, for each of the five counts, inside every batch's transaction before the commit and after every commit, in both runs; the column rows exist from the run row's insertion with zero counts; a killed batch moves none of them. `anomalous` is not exercised: the columns are in place, where nothing classifies as such (§6.2) |
| BF-31 | An earlier version-2 run that converted values, its state rows planted directly: a version-2 `config`, no column rows. A new run changes the tenant column, or an index declaration under the same `index_id`, of a column that run covered | Compared per run, as before: refused, naming the run and the member, whichever column that run wrote in. Both the `tenant` and the `indexes` half |
| BF-32 | A new `encrypt` run R over `b` with tenant column `region`, on a table no run has converted; while R compares against earlier runs, a second run X over `b` with tenant column `tenant` is started and driven to completion (#308). Then, separately, a new run whose comparison refuses it | X's start is refused by §3's unique constraint, naming R; X inserts no row and writes nothing; R is `running` and has written nothing. The refused run leaves no run row and no column rows. On PostgreSQL, the comparison runs READ COMMITTED on a connection whose default is REPEATABLE READ |
| BF-33 | `reindex` of a target index B added, not serving, beside the serving index A, on a table an `encrypt` run converted | The run completes and prints §9 item 7 verbatim; every row holding an envelope has a value in B, and after the switch an equality lookup through B finds each row by its value; envelopes and A have bytes unchanged |
| BF-34 | `reindex`, killed between batches and resumed; then a new run over the finished table | The run continues from the stored cursor, rows reached before the kill have bytes unchanged, and the final state equals BF-33's; the new run's `values_written` is 0 and B has bytes unchanged |
| BF-35 | `reindex`, killed, then resumed with one of B's members changed; again after an abandoned `reindex` run that wrote values, with a new run under the changed declaration | Refused, naming the member (and the abandoned run); nothing written, and no run row or column rows remain from the refused start |
| BF-36 | `reindex` over a NULL value, a non-envelope in a `permissive` deployment, and a NULL value whose B is not NULL | `null`, `anomalous`, and a failure with `STALE_INDEX`; every value and index has bytes unchanged |
| BF-37 | `reindex` over a tenant-bound column, on rows of two tenants and one row whose tenant column is NULL | Each row's B equals its value's derivation under its own row's tenant: after the switch, a lookup under that tenant finds it and under the other does not; the NULL-tenant row is a failure with `CONTEXT_UNAVAILABLE`, B left NULL |
| BF-38 | The application updates a row the current `reindex` batch has selected | The update is not lost: after both commit, the row holds the application's value, and A and B are both that value's |
| BF-39 | A start naming as target an index that serves lookups; one not declared on the column; two targets on one column; a resume of a run whose target has since been made to serve lookups | Each refused; no run row created by a refused start, and nothing written by the refused resume |
| BF-40 | New `encrypt` runs after an earlier run converted values in a column: with an index added that does not serve lookups; with one added that serves them; with one added that serves them after a `reindex` run of it, started after the earlier run ended, completed with no failure in the column; with an index's declaration changed under the same `index_id`; with an index removed by one run and present again in the next | The first starts, prints §4's note naming the column, the index and the earlier run, and writes both indexes for the values it converts; the second is refused, naming the index; the third starts; the fourth is refused, naming the member; the fifth starts and prints §4's warning naming both runs |
| BF-41 | `reindex` of a B with `on_unindexable` `refuse`, over a value B cannot index | A failure with `INVALID_ARGUMENT`; B left NULL; the run continues |
| BF-42 | After a completed `reindex` run, a writer that does not derive B inserts a row with a value, and sets another row's value to NULL; then a new `reindex` run | The new run writes the inserted row's B (`values_written` 1) and records the NULL row as a failure with `STALE_INDEX`; its report says the index is not complete |
| BF-43 | A `reindex` run after an `encrypt` run that wrote B's `index_id` under other members; an `encrypt` run after a `reindex` run that wrote B under other members; a `reindex` run naming a tenant column other than the one an `encrypt` run that wrote the column used | Each refused, naming the earlier run and the member; no run row or column rows remain |
| BF-44 | A multi-batch `reindex` run over two columns, with written, current, null and failed values, killed between batches and resumed; a batch killed before its commit | As BF-30, for this job: the column rows' sums equal the run row's for each count, inside every batch's transaction and after every commit, and a killed batch moves none of them |
| BF-45 | §13.5's sample check over a column where every row is sampled and one row's B was planted with another value's index | One mismatch reported, the rest matched, and gone 0 (no row changed after the pass), with a non-zero exit status; nothing written, and no run row created; no value, envelope or index value in the report |
| BF-46 | `clear` of one tenant, over a tenant-bound column with a serving index A and a building index B, on rows of two tenants, a NULL value of the scope, and rows whose tenant column is NULL or empty | Without `--acknowledge-lookups-end`, §9 item 8 verbatim and a refusal, no run row; with it, the run completes and prints §9 item 9 verbatim. Every row of the scope has A and B NULL; the other tenant's rows, the NULL- and empty-tenant rows and every envelope have bytes unchanged; `values_written` counts the scope's values that had an index value, `values_null` its NULL value; after it, an equality lookup under the scope's tenant finds none of its rows, and under the other tenant finds each of its rows |
| BF-47 | `clear` with `--all-rows` over a table whose covered column is not tenant-bound | Every row has every declared index NULL; every envelope has bytes unchanged |
| BF-48 | `clear` of one tenant, killed between batches and resumed naming that tenant; a resume naming another tenant; a resume naming none; a resume of an all-rows run naming one | The run continues from the stored cursor and ends as BF-46's; the other tenant is refused, naming `scope`, and the last two are refused; nothing is written by a refused resume |
| BF-49 | Starts of `clear`: columns that mix tenant-bound and not; a tenant-bound column with `--all-rows` or with no tenant; a column that is not tenant-bound with a tenant, or without `--all-rows`; tenant-bound columns with two tenant columns, where the frontend can express it; a `readonly` client | Each refused, naming the columns or the option; no run row created and nothing written |
| BF-50 | A `clear` run whose prefilter (§14.2) also matches rows of another tenant, as a case-insensitive comparison of a text tenant column would | The other tenant's rows are selected and skipped: their index values have bytes unchanged, and no count includes them |
| BF-51 | A `clear` run whose prefilter misses some of the scope's rows; then §14.5's check | The run completes and leaves those rows' index values; the check counts them and reports the scope not at its gate |
| BF-52 | §14.5's check: after BF-46's run; after a value of the scope is set to plaintext with its index values NULL; after an application write to a row of the scope derives its index values again | At its gate, then not (one value that is not an envelope), then not (one index value in each declared index); nothing written and no run row created; no value, envelope, index value or tenant in the report |
| BF-53 | A new `encrypt` or `reindex` run after a `clear` run that wrote values, under index declarations or a tenant column that differ from that run's; a new `clear` run after `encrypt` or `reindex` runs under other index declarations | None is refused for the other; a `clear` run's index declarations are not compared (§4, §14.6) |
| BF-54 | A multi-batch `clear` run over two columns, with written, current and null values, killed between batches and resumed; a batch killed before its commit | As BF-30, for this job |
| BF-55 | A new `clear` run, and the check, naming a tenant column other than the one an earlier `encrypt` run recorded for a column it wrote, where every row's value in the named column equals the scope; the same after a version-1 `encrypt` run; the check in a database where none of the state tables exists, where they exist and the check cannot see them, and where one of them is missing | Refused with the column named, nothing written, no run row; after the version-1 run, not refused; with no state table visible, the scope counted, no table created, and the report saying on a line of its own and in its machine-readable form that the tenant column was compared with no earlier run; with one missing, refused naming `init` (§3, §14.6) |
| BF-56 | The check with a scope no row is in: a tenant that is not in the table, and a text tenant given in another Unicode normalization than its rows hold | The report names the scope's digest, says on a line of its own that no row is in the scope, and is at the gate with exit status zero; not a refusal (§14.5) |
| BF-57 | A new run after a run that wrote the column with one index's `index_key_version` recorded as another than the live one; the same after a version-5 run whose index element has no `index_key_version`, and after a version-4 one; a resume across a changed `index_key_version` | Refused, naming that index's `index_key_version`, nothing written; after the version-4 run, read as `1` and not refused (§4, §12) |
| BF-58 | An application write, on its own connection, to a plaintext column of a row in the middle of the table, repeated every 20 ms while an `encrypt` run over an Argon2id-indexed column, with `rows_per_second` not binding, goes through several batches | Each write completes within about the longest batch's hold, not the run; writes complete between batches. On SQLite this needs §5.2 step 9 |
| BF-59 | `verify` of a two-column table no run has reached: every legacy value set, every target NULL; again after an `encrypt` run that leaves one row unconverted | Every unconverted row counts `pending`, not `null`; the sample counts none of them as a mismatch; the strict-switch row is reported not met and the positive line is not printed |
| BF-60 | `encrypt` of a two-column column whose legacy column holds the value in another type than the target's (an integer as text), then `verify` with no write between; then a sampled row's legacy value set to one the write path's conversion refuses | Zero mismatches; the refused value is a failure counted under the code §7.4 gives it, not a mismatch, and appears in no output (BF-16) |
| BF-61 | An application write to both columns of a sampled two-column row after the pass has read the row and before the sample reads it | No mismatch for that row: the sample decrypts the target it reads with the legacy value, not the bytes the pass read |
| BF-62 | `verify`'s exit status: by default, over a clean table and over one with a planted mismatch; in strict-gate mode, over a clean table, and over one with a planted plaintext, one with a `pending` row, and one whose shape is not determinable | By default zero, then non-zero; in strict-gate mode zero for the clean table and non-zero for each of the other three. The census never sets the default status |
| BF-63 | `verify` of a two-column column with rows no run has reached, its shape not stated: with none of the state tables; with the state tables and no `encrypt` run; and after an `encrypt` run that recorded its legacy column, followed by a more recent run covering only another column. The third case again with the column declared in place, and with two `encrypt` runs covering the column at the same `started_at`, one recording a legacy column and one none. Then an in-place table declared in place, with none of the state tables | Not stated: in all three cases the column's strict-switch row is reported not determinable, the positive line is not printed, and the strict-gate mode exits non-zero; in the third, also a warning naming the column and the recorded source, which the more recent run does not hide. Declared in place, after the recorded run and in the tie: the same warning, and still not determinable. The in-place table declared in place meets the row; with no state tables, a line and a machine-readable member say so, nothing is refused, and no table is created |
| BF-64 | An `encrypt` run over an Argon2id-indexed column with `rows_per_second` not binding and the default `batch_size`, at a `batch_seconds` well under what `batch_size` rows would hold; again over a table whose rows are mostly converted already, with a few pending, then a stretch of pending rows; again with a batch rolled back on a database error | The first batch has one row, and no batch selects more than twice the rows of the one before. No batch holds longer than `batch_seconds` and one row's cost, the stretch of pending rows after the converted ones included, where the cutoff ends the batch and the rows it did not process are processed by the next. Over the mostly converted rows the batches grow toward the cap rather than staying small. The retried batch selects half the rows the rolled-back one did. Every row is converted exactly once, and the final report gives the smallest and largest batch and the longest hold (§9 item 4) |
| BF-65 | An `encrypt` run over one encrypted column of a row whose other encrypted column, outside the run, holds an envelope; again over two columns, on a row where one is `current` and the other `pending` | The pending value is written with every index declared on its column, and a lookup by it finds the row; every other envelope and index value of the row has its bytes unchanged (§6.2, §6.3 step 2) |
| BF-66 | §13.5's sample check over a column where every row is sampled, with one sampled row deleted and another rewritten so that it is no longer eligible (`I` set to NULL), between the pass and its comparison; then again with every sampled row made no longer eligible in between | Gone 2, neither of the two compared, no mismatch, and the rest matched; then nothing compared, gone equal to the rows drawn, and a non-zero exit status with the message that says to run the check again. Nothing written. **Not applicable** to a frontend that compares the pair its pass read (§13.5): it reads no row again, so no row is ever gone |
| BF-67 | An `encrypt` run in the two-column shape over a tenant-bound column, on a table whose composite primary key the database catalog lists in another order than the frontend's ORM lists the key's attributes, and whose legacy and tenant columns the catalog names in another spelling than the ORM's mapping writes them (on Postgres, unquoted camelCase names, which it folds to lowercase); killed between two batches and resumed | The run starts and completes; every row is converted exactly once; `config`'s `cursor` lists the key columns in the catalog's order, and its `source` and `tenant` hold the catalog's names (§4, §5.1); the stored `cursor_value` and every `row_key` follow the same order. **Not applicable**, with the reason, for the composite-key half to a frontend that refuses composite keys, and for the names half to one whose ORM cannot name a column in another spelling than the catalog's |
| BF-68 | In the two-column shape, on a database that keeps a value in another type than its column's, legacy values the ORM's ordinary read returns as different values without an error (on SQLite: text that is not a date in a date-time column; a REAL with a fraction in an integer column), through `encrypt`, then through `verify` with one such value planted in a sampled row after the run | Each such value is a failure with `RENDERING_REFUSED`, left as it was, and never counted as written or compared; every other value of its row and batch is converted; the sample counts the planted value as failed and finds no mismatch; no value appears in any output (BF-16). A case the binding doc names as one the frontend's check cannot find is reported as such, not as a pass. **Not applicable**, with the reason, over a database that enforces its column types |

A frontend reports each scenario in one of three states. **Passed.** **Not applicable**, with the reason, for a scenario its adapter cannot express (an adapter with one shape only, for BF-08's other half). **Blocked**, for a scenario that cannot be built yet for a reason outside the adapter: the rows marked ⏸ (BF-11, BF-12, BF-13 and BF-15k) need the core's header accessor (`docs/09` §4; D-1 in §11, decided by [#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241)) and are blocked in a frontend until that frontend's core ships it. Every core has shipped it since 2026-12-01, so the mark now blocks only a frontend over a core yet to be built. A blocked scenario is not a pass and not a gap in the frontend; a coverage report scores it separately so that `docs/26` §6's drift check can tell the two apart.

## 11. Open decisions and what the cores owe

Recorded here so that a frontend is not built on an assumption.

- **D-1. The header accessor: decided ([#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241), 2026-11-04), built in every core (2026-12-01).** §7.1 and the census need `suite_id` and `key_id` from stored bytes. Before #241, `docs/15` §3 said `docs/09` §4 "already provides `EnvelopeHeader`; keep it exported": the type was public in all three cores, and a function that produces one from bytes was public in none (Python's is `fieldseal.envelope.recognize`, outside the package root's `__all__`; TypeScript's `recognize` is not exported from the package entry; Java's codec is under `internal`). #241 decided the accessor (`docs/09` §4, §12): `read_header` / `readHeader`, returning `HeaderFields { suite_id, key_id }` exactly when `is_ciphertext` is true and not-an-envelope otherwise (including reserved-version input), never raising, needing no key, ignoring read mode, and unauthenticated until a decrypt. **Met as of 2026-12-01:** every core ships it (Python `fieldseal.read_header` ([#362](https://github.com/fieldseal-dev/fieldseal-spec/pull/362)), Java `Fieldseal.readHeader` ([#364](https://github.com/fieldseal-dev/fieldseal-spec/pull/364)) and TypeScript `readHeader` ([#365](https://github.com/fieldseal-dev/fieldseal-spec/pull/365))), so the `rotate` job and the census by key can be built in a frontend over any of the three; the Django frontend has built both (2026-12-01). The `encrypt` job and the census by §6.2's classes need only `is_ciphertext`. A frontend MUST NOT parse the header bytes itself.
- **D-2. `rotate` writes the core's output directly** (§7.3), not through the adapter's write path. **Decided (maintainer, 2026-12-12, [#443](https://github.com/fieldseal-dev/fieldseal-spec/pull/443)).** The alternative was the adapter's read followed by its write, which keeps one write path but passes every plaintext through the column's codec, so a stored value that is not in the codec's canonical form would fail where the core's `rotate` leaves its bytes as they were; on Hibernate it would also rewrite every column of the row, the problem D-8 was decided to avoid (`docs/29` §11.1). The direct write was already the practice: the Django frontend and the Prisma frontend call the core's `rotate` and write its output with one `UPDATE` of the envelope column, and `docs/29` §11.6 designs Hibernate's the same way. D-6, D-7 and D-8 are direct writes too, and `docs/26` §4 has named this write since [#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398). **The cost accepted:** the write bypasses what the ORM does on its own writes. An optimistic-lock version (Hibernate's `@Version`) is not advanced, and no ORM hook, signal or listener runs for it; a session that loaded the row before the write and flushes it afterwards re-encrypts the value under the current key (`docs/29` §11.6). Nothing a frontend does changes, so `procedure_version` stays 5.
- **D-3. The census** (§8) is an addition to `docs/15` §1.1's sampled verify.
- **D-4. The rate defaults** (§5.3). **Decided for the lock hold ([#370](https://github.com/fieldseal-dev/fieldseal-spec/issues/370) item 3, [#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247), maintainer, 2026-12-02):** a batch is bounded by time, to a hold target `batch_seconds` of 1 s, by a cutoff within the batch (§5.2 step 6) and a sizing of its select from the cost per row (§5.3), and `batch_size` (200) is its cap. The alternatives, one small `batch_size` for every column or a default per index function, were set aside: the first throttles an HMAC-indexed column on SQLite to a few dozen rows a second through the yield, and neither holds at a raised Argon2id cost or on a slower machine. `rows_per_second` stays 200, chosen to be slow, not measured as an optimum.
- **D-5. The write key id by probe: decided ([#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241)).** No core gets a `write_key_id(ctx)`; §7.2's probe stays. Reasons: such an accessor would ask the provider on a caller's behalf, which `docs/09` §2's reflection clause withholds; the probe is the write path itself and cannot drift from `encrypt`; and it costs one empty encrypt per distinct context per batch. §7.3 step 2's process stop for a row-dependent key id stays. **Revisit condition:** a provider whose key id lawfully depends on something the probe cannot carry.
- **D-6. `reindex` writes the index value directly** (§13.3), not through the adapter's write path for the column. **Decided (maintainer, 2026-11-29, [#315](https://github.com/fieldseal-dev/fieldseal-spec/issues/315)).** The write path would re-encrypt the value, rewriting every envelope with a fresh nonce, and derive every other index of the column again, at 10–100 ms each under Argon2id, for nothing. §13.3 step 2 requires the adapter's own derivation, the one its write path uses, and BF-33 checks the result through a lookup.
- **D-7. `clear` writes NULL to the index columns directly** (§14.3), and never an envelope. **Decided (maintainer, 2026-11-30, [#333](https://github.com/fieldseal-dev/fieldseal-spec/issues/333)).** A mistaken clear is undone while the keys exist by the application writing the rows again; a mistaken envelope set to NULL is not undone at all. What the envelopes left behind cost after the keys are destroyed is §14.4's.
- **D-8. `encrypt` may write the write path's values with the frontend's own statement** (§6.3 step 2), where the ORM's write path cannot write one column of a row alone. **Decided (maintainer, 2026-12-05, [#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398); `docs/29` §11.4).** On Hibernate every update writes every column, which rewrites a `current` value in another column against §6.2, and in place a flush of an unchanged legacy value writes nothing (`docs/29` §11.1). The envelope and the indexes are still made by the function the adapter's write path calls, so they are what the application's own write would store; only the statement is the frontend's, as in D-6 and D-7.
- **The Java core's metrics hook** (§8's flag) was owed by `docs/27` §4, not by this document; built 2026-12-12.

## 12. Changing this document

`procedure_version` increases when a change alters what is stored in any state table, what a run writes, or how `config` is built. A clarification that changes none of those does not. Every change is an issue first, and updates the shared scenarios with it.

**Version 5 ([#333](https://github.com/fieldseal-dev/fieldseal-spec/issues/333), 2026-11-30).** A fourth job, `clear` (§14), sets the blind-index values of one scope's rows to NULL, in every index the adapter declares, for a crypto-shred (spec §5.2, PRD SP-18), with a check that counts what the scope's rows still hold (§14.5). §8's row for a shred no longer says the procedure cannot gate one: it names the check, and no longer needs the census by key. `config` changed: it gained `scope`, the digest of a `clear` run's tenant and `null` for every other run, and each index element gained `index_key_version` (spec §5.6, [#332](https://github.com/fieldseal-dev/fieldseal-spec/issues/332)), `job` may be `"clear"`, and its `write_suite` is `null` and its `indexes` hold every declared index (§4), with a third worked example; the first two examples changed with it. That decides §5.5's flag for `clear`. A `clear` run is left out of the comparison with earlier runs (§4), except that a new one compares its tenant column with theirs and refuses one that differs (§14.6). No state table changed. What it means for runs recorded under version 4:

- **Resuming one is refused** (§3, BF-18). The operator abandons it and starts a new run, which skips every value the old run converted (§6.2) and every index value it wrote (§13.2).
- **In a new run's comparison with earlier runs** (§4), a version-4 run is compared as a version-5 run is. Its `config` has no `scope`, and the comparison does not read it. Its index elements have no `index_key_version`, and the comparison reads each as `1`: no declaration could name another before #332.
- **A version-4 `reindex` run lifts §4's refusal of an added serving index** as a version-5 one does: the job and its counts mean the same in both versions.
- **The upgrade** needs nothing: the state tables are those of version 4.
- **One version per database.** A version-4 frontend cannot compare a version-5 run, and refuses a new run on a table where one converted values (§4). Once a version-5 frontend has run against a database, every frontend that runs against it should be version 5.

Version 5 also added §2 item 6, §9 items 8 and 9, D-7 (§11), and the scenarios BF-46 to BF-57, and changed BF-17 and BF-18.

**A clarification, not a version ([#43](https://github.com/fieldseal-dev/fieldseal-spec/issues/43), 2026-12-01).** §7.4's list of core codes gains `CONTEXT_LENGTH_EXCEEDED`, the spec §9 code G14 added. The list always meant "a spec §9 code", the `error_code` column is unchanged, and no run before G14 could have recorded the code, so nothing stored or compared changes and resuming is unaffected. A frontend that recorded the refusal as `INTERNAL` was wrong under the list as it now reads.

**A clarification, not a version ([#390](https://github.com/fieldseal-dev/fieldseal-spec/issues/390), 2026-12-02).** §5.2 step 2 now says that a frontend whose driver cannot issue `BEGIN IMMEDIATE` may begin deferred, if the transaction's first statement is a write. Prisma's SQLite driver adapter begins every transaction with a plain `BEGIN` and offers no way to change it (`docs/13` §10.4, measured 2026-12-02); a write as the first statement takes the lock at once, as `BEGIN IMMEDIATE` would, and a waiting writer waits in its busy handler. No state table stores anything new, a run writes what it did, and `config` is built as before.

**Not a version ([#370](https://github.com/fieldseal-dev/fieldseal-spec/issues/370) item 3, [#247](https://github.com/fieldseal-dev/fieldseal-spec/issues/247), 2026-12-02).** A batch is bounded by time: §5.3 gained the setting `batch_seconds`, a hold target of 1 s; §5.2 step 6 a cutoff that stops a batch processing rows once it has held its locks that long, the rows it did not reach left to the next batch, with step 7's cursor at the last row processed; §5.3 the sizing that chooses each batch's `n` from the cost per processed row; and §5.4's retry halves `n`. `batch_size` became the cap. A fixed 200-row batch over an Argon2id-indexed column held 6–15 s, longer than the 5 s busy timeout an SQLite application has by default, and an application write failed with `database is locked` with the yield in force (`bench/backfill-rate`, 2026-12-02). §9 items 3 and 4 report the new setting and the batches a process ran. No state table stores anything new, a run writes what it did, and `config` is built as before (the hold target is not an input, §4), so `procedure_version` stays 5: the cursor is still a row's key, and a run one frontend left is resumed by another, with or without the cutoff. Scenario BF-64 is new; §1, §5.2 steps 1, 4, 6 and 7, §5.3's flags, §5.4 and D-4 were changed. The cutoff and the halving came from the review of [#389](https://github.com/fieldseal-dev/fieldseal-spec/pull/389): charging the hold to the pending rows alone kept batches small for good over a mostly converted table, and a retry at the same `n` could not recover from a batch too long for a timeout.

**Not a version ([#370](https://github.com/fieldseal-dev/fieldseal-spec/issues/370), 2026-12-01).** §1 and §5.2 step 4 said `batch_size` bounds what an application write waits for. On SQLite it does not unless a gap separates the batches: the measurement of [#366](https://github.com/fieldseal-dev/fieldseal-spec/pull/366) found a write waiting out the whole run. §5.2 gained step 9, a yield between batches on SQLite, and §5.3 the setting `sqlite_yield`, with a floor. No state table stores anything new, a run writes what it did, and `config` is built as before (batch size, rate and yield are not its inputs, §4), so `procedure_version` stays 5. Scenario BF-58 is new, and §1, §5.2 step 4, §5.3's flag and D-4 were corrected.

**A clarification, not a version ([#353](https://github.com/fieldseal-dev/fieldseal-spec/issues/353), 2026-12-01).** §14.6 now says what the check does where the state tables are missing. Before, it named no case: a frontend that compared the tenant column read a state table that might not exist. Where none of the three exists, the check compares the tenant column with no earlier run, refuses nothing, creates no table, and says so in its report, because tables it cannot see look the same; where some exist and not all, it refuses as §3 refuses a run, naming `init`. A run still needs all three (§3). No state table stores anything new, a run writes what it did, and `config` is built as before, so `procedure_version` stays 5. Scenario BF-55 is extended.

**A clarification, not a version ([#386](https://github.com/fieldseal-dev/fieldseal-spec/issues/386), 2026-12-01).** §8 now pins what a frontend could otherwise decide its own way. The census classifies by §6.2's table, as `encrypt` does, so a two-column row no run has reached is `pending` and not `null`, and the strict-switch row requires zero `pending` and zero `anomalous`; before, it counted envelopes against non-envelopes and NULLs, and in the two-column shape a table no run had touched met it. The sample reads each row's target and legacy value together after the pass, and compares the plaintext with the legacy value as the adapter's encrypting write path converts it, so a typed legacy column no longer shows a mismatch after a clean run, and a value the conversion refuses is a failure with its code. The operator states each column's shape, two columns or in place, and a column whose shape is not stated has its strict-switch row reported as not determinable: nothing `verify` reads tells a two-column table no run has reached from an in-place table of NULLs. The report states the shape per column, and where the state tables show that the most recent `encrypt` runs covering a column verified in place (all of them, where several share the latest `started_at`) named a legacy column, warns and reports that column's strict-switch row as not determinable. The sample's comparison is of the two values' spec §3.6 renderings, byte for byte. §8 now states the exit status, requires a strict-gate mode and an `N` of at least 1, and says what the positive line names. `verify` writes nothing, so no state table stores anything new, a run writes what it did, and `config` is built as before: `procedure_version` stays 5. Scenarios BF-59 to BF-63 are new, and BF-01, BF-15 and BF-15k now name §6.2's classes.

**A clarification, not a version ([#411](https://github.com/fieldseal-dev/fieldseal-spec/issues/411), 2026-12-05).** §13.5 now says where the pair it compares comes from, and what a check that compared nothing means. It named only the comparison, and the two frontends read it two ways: Django's derives from the `T` bytes its pass selected beside `I`, and Prisma's, whose read path is a query and cannot decrypt bytes it already holds, reads `T`, `I` and the tenant again by key in one read-only snapshot, and counted a row changed by then as gone, a count the section did not name. Both are now allowed and neither is required: the pair comes from one read, the pass's or one snapshot, and never a fresh `T` beside an old `I`. Each checks the rows as of its own read, so a second read also sees a non-deriving writer's rewrite made after the pass, which the pass's own pair does not; neither is more complete. Every frontend reports gone per target, 0 where it does not read again, and gone rows are not replaced, so the reports have the same counts. The report also counts the envelopes the pass saw. A check that compared nothing over a column that holds envelopes, because no envelope has a value in the target index or because every sampled row was gone, now says which, says that it proves nothing, and ends with a non-zero exit status, so a script gating §13.4's switch on it stops; §13.4 item 4 now says that such a check does not meet it. A column with no envelope at all still ends with zero: switching it loses no lookup. The check writes nothing, so no state table stores anything new, a run writes what it did, and `config` is built as before: `procedure_version` stays 5. Scenario BF-45 now names gone and the exit status, and BF-66 is new: sampled rows changed between the pass and a second read.

**A clarification, not a version ([#418](https://github.com/fieldseal-dev/fieldseal-spec/issues/418), 2026-12-05).** Three things a frontend decided its own way, which every frontend over one database must decide alike, now have one answer; the review of [#417](https://github.com/fieldseal-dev/fieldseal-spec/pull/417), the Hibernate frontend's machinery and `encrypt`, found them. **The key's order** (§5.1): "declared order" is the primary key's as the database catalog reports it, not an ORM's. Hibernate lists a composite key's attributes alphabetically whatever order the class declares them in (measured on Hibernate 7.4.11: a key declared `(zone, aId)` maps as `[aId, zone]`), so a table whose primary key a migration declared `(zone, a_id)` has one order in the database and another in the ORM. The order is recorded and hashed (`config`'s `cursor`) and stored (`cursor_value`, `row_key`), so two frontends ordering it differently refuse each other's resumes, or one reads the other's cursor with its columns swapped. A frontend that compares its ORM's key with the catalog's refuses one with other columns, not the same columns in another order; walking in the catalog's order also lets each batch's `ORDER BY` use the primary-key index. **The names `config` records** (§4): the catalog's, byte for byte. Django and Prisma record their mapping's names, which on Postgres must be the catalog's exactly (§4's flag names the SQLite exception); Hibernate under its default naming emits unquoted camelCase names, which Postgres folds to lowercase, and recorded `emailLegacy` for a column the catalog holds as `emaillegacy`, so each frontend would refuse the other's runs as changed. **`RENDERING_REFUSED`** (§7.4): it also covers a legacy value the adapter's read path cannot convert to the attribute's type. In Django and Prisma BF-60's unconvertible value reaches the codec, which refuses it under spec §3.6; in Hibernate the ORM's typed read fails first, and both are now the same code. The conversion is one made on the client, which leaves the transaction usable; an error the database raises for a statement stays a database error (§5.2 step 6, §5.4). An error a frontend cannot tell is a refusal of the value is `INTERNAL`, as Django and Prisma already record it. Prisma's frontend ends the run, instead of failing the row, on a legacy value its client cannot read on SQLite, which §5.2 step 6 already made a value failure: [#420](https://github.com/fieldseal-dev/fieldseal-spec/issues/420) (fixed in [#431](https://github.com/fieldseal-dev/fieldseal-spec/pull/431): the value fails as `RENDERING_REFUSED` and the run goes on). No frontend has recorded a run over a composite key (Django and Prisma refuse them, and Hibernate's frontend was not merged), Django and Prisma already record the catalog's names (but for §4's SQLite flag) and `INTERNAL`, and `error_code` is neither hashed nor compared: no state table stores anything new, a run writes what it did, and `config` is built as before, so `procedure_version` stays 5. Scenario BF-67 is new.

**A clarification, not a version ([#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398), 2026-12-05).** §6.3 step 2 named the adapter's encrypting write path and nothing else, and on Hibernate that path cannot write one column of a row: every update writes every column, so a `current` value in another column of the row would be rewritten against §6.2, and in place a flush of an unchanged legacy value writes nothing (`docs/29` §11.1, measured on H2). The step now lets a frontend whose ORM cannot write the column alone write that column and its index columns with its own statement, and nothing else of the row but the optimistic-lock version its binding doc names, from the values the adapter's own sealing makes (D-8, §11). The envelope and the indexes are those the write path would store. `docs/26` §4's definition of done for an adapter, which said a frontend writes "through the adapter's encrypting write path", now reads the same way, and names the writes of `rotate`, `reindex` and `clear`. No state table stores anything new, a run writes the same values, and `config` is built as before, so `procedure_version` stays 5, and a run one frontend left is resumed by another. Scenario BF-65 is new: it pins §6.2's rule that a run leaves every value it does not write as it was, which a frontend writing through either path must show.

**A clarification, not a version ([#423](https://github.com/fieldseal-dev/fieldseal-spec/issues/423), 2026-12-06; made by [#416](https://github.com/fieldseal-dev/fieldseal-spec/pull/416)).** §8 said the sample's two reads of a chunk are separate statements, as Django's are. A frontend may now read each sampled row in one read-only snapshot of its own: its stored values and tenant, its legacy values and its decrypt, which a frontend whose read path is a query must read again by key (as §13.5 allows since #411). The comparison is per row, so a snapshot need cover no more, and §8 now says not to hold one across a chunk: on SQLite in rollback-journal mode a read transaction holds a SHARED lock, and no other connection can commit a write until it ends (measured with `better-sqlite3`: a second connection's `UPDATE` failed with `SQLITE_BUSY` in `delete` journal mode and committed under WAL). `verify` writes nothing, so no state table stores anything new, a run writes what it did, and `config` is built as before: `procedure_version` stays 5.

**A clarification, not a version ([#437](https://github.com/fieldseal-dev/fieldseal-spec/issues/437), 2026-12-11).** §13.5 said the sample check "is rate-limited as a run is", and the frontends read it two ways: Django's and Prisma's grant one row before each comparison as well as `batch_size` rows before each read of the pass, and Hibernate's, in its first build ([#433](https://github.com/fieldseal-dev/fieldseal-spec/pull/433)), paced only the reads, because a comparison runs no query. §13.5 now says the comparisons are counted. §5.3 sizes the limit by what a value costs, its decrypt, its derivation and its provider's key fetch, and not by queries alone, and a comparison does that work: over a table of many tenants, unpaced comparisons send up to `N` key fetches to the provider as fast as it answers. The check writes nothing, so no state table stores anything new, a run writes what it did, and `config` is built as before: `procedure_version` stays 5. No scenario changes: BF-14 measures a run's rate, and the pacing of the comparisons is each frontend's own test.

**A clarification, not a version ([#451](https://github.com/fieldseal-dev/fieldseal-spec/issues/451), 2026-12-12; made by [#444](https://github.com/fieldseal-dev/fieldseal-spec/pull/444)).** §8's flag now says what a failing metrics hook does to the plaintext-read count. The strict-switch row needs that count at zero over a window, and a hook that throws is contained, so the read succeeds and goes uncounted: the count reads low, and can read zero while values passed through, which is the reading that lets a deployment switch. In the Java core, built in #444, the first failure of each hook method is reported once through `onWarning` and later ones are silent, and a `LinkageError` (a metrics library missing or mismatched at run time) is contained too and usually lasts for the life of the process (`docs/27` §4). So a reported hook failure from any process in the window means the count does not meet the first row, and the window starts again once the hook works. The flag names the Java core's behaviour only; the other cores' and adapters' handling of a failing hook is left open in #451. Nothing a frontend stores or writes changes, and `config` is built as before: `procedure_version` stays 5. No scenario changes: the count is read by the operator, not by `verify`.

**A clarification, not a version ([#445](https://github.com/fieldseal-dev/fieldseal-spec/issues/445), 2026-12-12).** §6.3 step 1 said the legacy value is the ORM's ordinary read, and said nothing of a read that returns another value than the one stored without an error. On SQLite both Django and Prisma do that for some values (measured on Django 6.1.4 and Prisma 7.10.1; [#435](https://github.com/fieldseal-dev/fieldseal-spec/issues/435), #445), so `encrypt` sealed the wrong value and `verify`'s sample, which reads the legacy value the same way, did not see it. Step 1 now says a frontend MUST NOT seal or compare such a value, and lets it find one after the read, by type, or before it, by the stored type, because the two frontends found it each way (Django by the type of what its read returned, Prisma by SQLite's storage class in its select). Either way it is `RENDERING_REFUSED`, as a refusal by the read is. A change that keeps the attribute's type is beyond a check after the read, so the binding doc names it. No state table stores anything new, a run writes what it did, and `config` is built as before, so `procedure_version` stays 5. Scenario BF-68 is new, and §7.4's `RENDERING_REFUSED` and §8's sample were extended.

**Version 4 ([#315](https://github.com/fieldseal-dev/fieldseal-spec/issues/315), 2026-11-29).** A third job, `reindex` (§13), fills a new blind index, one the application writes on every write and does not yet query, for the rows that already hold envelopes: spec §7.8's new index column and full backfill. `config` changed: `job` may be `"reindex"`, `write_suite` is `null` for it, and its `indexes` hold the one target index (§4), with a second worked example. The comparison with earlier runs (§4) now covers earlier `reindex` runs, and compares `indexes` per index: an index added or removed since an earlier run is no longer a difference, and a new `encrypt` run prints a note for an added one. Until version 4 an added index was refused, which left a table an `encrypt` run had converted no way to gain an index. No state table changed. What it means for runs recorded under version 3:

- **Resuming one is refused** (§3, BF-18). The operator abandons it and starts a new run, which skips every value the old run converted (§6.2).
- **In a new run's comparison with earlier runs** (§4), a version-3 run is compared as a version-4 run is: per column it wrote, per index. It was an `encrypt` run, the only job a version-3 frontend implemented.
- **The upgrade** needs nothing: the state tables are those of version 3.
- **One version per database.** A version-3 frontend compares a new `encrypt` run with earlier `encrypt` runs only, so a `reindex` run's declaration is invisible to it, and it refuses an added index that a version-4 frontend allows. Once a version-4 frontend has run against a database, every frontend that runs against it should be version 4.

Version 4 also added the failure code `STALE_INDEX` (§7.4), §13.5's sample check, the refusal of an added index that serves lookups and the warning for one declared again (§4), and the scenarios BF-33 to BF-45, and changed BF-16, BF-17, BF-18, BF-29 and BF-31.

**A clarification, not a version ([#308](https://github.com/fieldseal-dev/fieldseal-spec/issues/308), 2026-11-25).** §4's start now inserts the run row and then compares, in one transaction that reads committed data, instead of checking for a `running` run, comparing, then inserting. That order let a run that started and completed between the comparison and the insert go uncompared. No state table stores anything new, a run writes what it did, and `config` is built as before, so `procedure_version` stays 3. Scenario BF-32 is new.

**Version 3 ([#291](https://github.com/fieldseal-dev/fieldseal-spec/issues/291), 2026-11-19).** A third state table, `fieldseal_backfill_columns`, holds each run's counts per column (§3), so a new `encrypt` run's comparison with earlier runs (§4) is per column for a version-3 run, not per run. The version-2 comparison was per run: a run whose tenant column was NULL on every row wrote only its other columns, yet its run-level `values_written` was above zero, so it fixed the tenant column of a column it never wrote, and abandoning it did not release that column. `config` gained no member, so only its `procedure_version` value changed, and with it the §4 worked example's hash (version 2's was `7f5e7f26…cb92b`). What the state tables store changed, so the version increased, and there is no exception to the rule here (below). What it means for runs recorded under version 2:

- **Resuming one is refused** (§3, BF-18). The operator abandons it and starts a new run, which skips every value the old run converted (§6.2).
- **In a new run's comparison with earlier runs** (§4), a version-2 run is still compared per run, every shared column's `indexes` and `tenant`, because its state cannot say which columns it wrote: it has no column rows. **That is a stated limit, not a fix.** A multi-column version-2 run that wrote only some of its columns can still hold a column it never wrote, and a new run is refused for it as before. A single-column version-2 run has no such trap: it covered the one column it wrote. This version has no subcommand that releases a column, and the comparison does not guess which columns a version-2 run wrote (BF-31).
- **No release has carried a frontend.** Tags `v0.1.0` to `v0.1.3` contain no `adapters/django/src/fieldseal_django/backfill/` (checked 2026-11-19 with `git ls-tree -r --name-only <tag>` for each of the four). So version-2 runs exist only in builds from `main`, and no released program recorded one.
- **The upgrade** of a database that holds the first two tables is `init`, which creates the third and alters none (§3), or the deployment's own migration. A frontend refuses to run until the third exists (§3).

**Version 2 ([#244](https://github.com/fieldseal-dev/fieldseal-spec/issues/244), 2026-11-18).** Each `columns` element gained `tenant`, and a new `encrypt` run's comparison with earlier runs compares it (§4, §5.5). That changes how `config` is built, so the version increased; the exception below was not taken again. It also added §2 item 5, §6.1's acknowledgement with §9 item 6, and the scenarios BF-23 to BF-27, and changed BF-17's worked example and BF-18. What it means for runs recorded under version 1:

- **Resuming one is refused** (§3, BF-18). The operator abandons it and starts a new run, which skips every value the old run converted (§6.2).
- **In a new run's comparison with earlier runs** (§4), a version-1 run has no `tenant` member, and its `tenant` is not compared; its `indexes` are, as before. The one frontend that implemented version 1, the Django frontend, recorded every tenant-bound value as `CONTEXT_UNAVAILABLE` and wrote none (in every revision of `backfill/encrypt.py` from `c61410e`, its first, to version 2), so no value a version-1 run wrote was bound under a tenant column that a new run could disagree with. Comparing would refuse anyway: the member is absent from every column of a version-1 `config`, tenant-bound or not, so every table such a run converted would be refused, with nothing for the operator to change. What the version-1 `config` cannot say is whether a column was tenant-bound when the run wrote it. A column that is tenant-bound now, over values a version-1 run wrote without a tenant, holds values the application cannot read under its binding, and this comparison does not detect it. So when a version-1 run that converted values exists and its `columns` include a column that is tenant-bound in the new run, the frontend MUST print a warning naming that run and those columns (only those it covered: a column it did not cover, it did not write), saying it cannot tell whether the run wrote them without a tenant. It is a warning and not a refusal: a refusal would block every such column for good, including one the version-1 run wrote nothing in.
- **An earlier run that converted values, recorded under a version the frontend does not implement**, other than versions 1 and 2 for a version-3 frontend, cannot be compared, and a new run on its table is refused. One that converted nothing does not count, as in §4.

**One exception, taken once, in version 1.** [#281](https://github.com/fieldseal-dev/fieldseal-spec/issues/281) changed how `config` is built (§4 gained each index's `suite_id`, and a new `encrypt` run's comparison with earlier runs) and kept version 1. Version 1 therefore names two constructions of `config`: the one before #281, whose index elements have no `suite_id`, and the one after. The version exists so that a frontend can tell runs recorded under another procedure, and refuse them (§3, BF-18). When #281 was made, no release had carried a frontend: the Django frontend reached `main` on 2026-10-16 ([#255](https://github.com/fieldseal-dev/fieldseal-spec/pull/255)), and no tag contains it; the last release is `v0.1.3`. So no released program could have recorded a version-1 run under the old `config`, though a build from `main` could have. Such a run is told apart by the comparison rather than the version, and only where it matters:

- **A run over a table with an indexed column** has index elements without `suite_id`. Resuming it is refused, naming that member as absent from the stored `config` (§4). If it wrote values, a new `encrypt` run on the table is refused the same way. The tool cannot tell which suite those values' indexes were derived under, and this version has no subcommand that settles it.
- **A run with no indexed column** records no index element, so its `config` is the same under both constructions and it resumes. That is correct: nothing it writes depends on the member.

Once a release carries a frontend, this rule applies with no exception. Versions 3, 4 and 5 took none: each changed what the state tables store or how `config` is built, and the version increased with it.

## 13. The `reindex` job

Spec §7.8: once a row has been written with a blind index, the index's declaration MUST NOT change, and changing it "requires creating a new index column and performing a full backfill". This job is that backfill. The new index is a new declaration beside the old one, under its own `index_id`, stored in its own index column: an `index_id` names one declaration, which §7.8 makes immutable, and two indexes MUST NOT share a key (spec §7.2). The application derives it on every write and does not query it, while the old index keeps serving every lookup; this job derives it for the rows written before; then the operator switches the lookups to it (§13.4). It is numbered after §12 so that the sections other documents cite keep their numbers.

The same job serves every case that needs an index column filled over values that are already envelopes:

- a changed index parameter: a new `index_id` with the new declaration, beside the old (spec §7.8);
- an index moved to another suite (spec §5.9), which is a changed declaration and so a new `index_id` too;
- a first index on a column that already holds envelopes, which no `encrypt` run fills: a value it converted is `current` to every later one (§6.2).

### 13.1 The target

- A run names, for each column in it, exactly one blind index declared on that column: the **target index**. Its `config` records that index and no other (§4). A resumed run takes its targets from the stored `config`, and §4's comparison checks them against the live declarations.
- **The target index MUST NOT serve lookups.** The adapter derives it on every write of the column and queries another index of the column, or none. Until the rows that hold envelopes all have it, a lookup through it misses every row the run has not reached, with nothing raised, the silent wrong result spec §10.2 forbids. Spec §7.5's one equality per column is the serving index's; an index that is written and not queried offers none. How an adapter declares such an index, and switches lookups from one index to another, is its binding doc's statement, not this document's.
- A frontend reads from the adapter which index of the column serves lookups, and MUST refuse, at start and on resume, a target that serves them; and at start, one that is not declared on the column, or a second target on one column.
- The run writes the target index column only. Envelopes and every other index column MUST NOT change.

### 13.2 Classification

From the target column's stored bytes `T`, decoded as in §6.2, and the target index column's stored value `I`:

| Condition | Class | Action |
|---|---|---|
| `T` is NULL and `I` is NULL | `null` | None |
| `T` is NULL and `I` is not NULL | failure, `STALE_INDEX` (§7.4) | None. An index value for no value: some writer set the column without deriving the target index |
| `T` is not NULL and not `is_ciphertext(T)` | `anomalous` | None. `reindex` does not encrypt; the value is `encrypt`'s, which writes every declared index when it converts it, the target included (§6.3 rule 3) |
| `is_ciphertext(T)` and `I` is not NULL | `current` | None. `I` MUST NOT be rewritten |
| `is_ciphertext(T)` and `I` is NULL | `pending` | Derive (§13.3) |

The test reads stored bytes only, and needs no key. **`current` is decided by presence, not by comparing `I` with a derivation**, which would cost one decryption and one derivation per value, 10–100 ms under Argon2id. Presence is right only while this invariant holds:

1. the target index column holds no value when the declaration that adds the index is first deployed;
2. that declaration never changes (spec §7.8);
3. its `index_id` was never declared on the column before, while the column still holds values derived under that earlier declaration;
4. from that deployment on, every writer of the column derives the target index on every write of it (§2 item 1).

**[flag: the tool cannot check the invariant.** §4's comparison sees runs, not the application's writes, and catches a break of items 2 and 3 only where a run recorded both declarations. A value made stale by a writer that updated the column without deriving the target, during a rolling deploy for example, is classified `current` here, and so is a damaged or hand-written one. §13.5's sample is the check on it, and it is a sample.]

### 13.3 Deriving a pending value

1. **Obtain the application value through the adapter's read path**, for that row and column, under the row's context, its tenant taken from the row as §5.5 says. A frontend MUST NOT build the plaintext from the stored bytes itself (as §6.3 rule 1).
2. **Derive the target index's value from it with the adapter's own derivation** for that index, the one its write path uses: the same operand rendering, the same context, and the same handling of a value the index cannot index (`docs/09` §7.2). A frontend MUST NOT derive it any other way. A value the index refuses is a failure with `INVALID_ARGUMENT` (§7.4).
3. **Write the value to that row's target index column only**, in the column's stored representation (spec §7.11), as a bound parameter, in the batch's transaction. Not through the adapter's write path for the column, which would rewrite the envelope (D-6, §11).

Value failures are §7.4's.

### 13.4 The switch, and after

The tool does not switch. The operator moves the column's lookups to the target index, by the adapter's declaration and a deployment, once all four hold, each for that column and that index (a run's per-column counts are in `fieldseal_backfill_columns`, §3):

1. A `reindex` run whose `config` targets that index on that column completed with that column's `values_failed` at zero. `anomalous` values need not be zero: a non-envelope gets every declared index when `encrypt` converts it, and no index finds it before that.
2. Every application process derived the target index before that run started (§2 item 1, and §13.2's invariant).
3. A new such run, started after the first completed, completed with that column's `values_written` and `values_failed` both at zero. It finds a row inserted or written behind the first run's cursor without the target index, and a failure it records, such as a row that no longer decrypts, is one more row the switch would lose. It does not find a stale value (§13.2's flag).
4. §13.5's sample over the column reports no mismatch and no failure. A check that compared nothing, over a column that holds envelopes, does not meet this item, whatever it reports (§13.5). This one is a SHOULD: it is a sample, and it costs `N` derivations.

§9 item 7 says so at the end of every run. A `STALE_INDEX` failure fails on every run too, and blocks items 1 and 3 although it misses no lookup (re-verification drops a row whose value is NULL, spec §7.5): it is evidence of a writer that does not derive the target. Once that writer is found, the operator sets those index values to NULL outside the tool, by the deployment's own means (`clear`, §14, clears every declared index of a scope's rows, and is not for this), and runs again. A value the target refuses (`on_unindexable` `refuse`, a failure with `INVALID_ARGUMENT`) fails on every run, so item 1 cannot hold while it is there: the operator changes the value, or declares the new index with `bucket` instead (`docs/09` §7.2), under another `index_id`. A target whose `normalize` differs from the serving index's changes the column's equality at the switch (spec §7.5), which is the application's decision to make, not the tool's.

Until the switch, both indexes are derived on every write and the old one serves every lookup. After it, the old index is no longer queried: its declaration and its column are removed by the deployment's own changes (§1, *Any DDL*).

### 13.5 The sample check

Reads only, under any read mode, and writes nothing, not even a run row. It is rate-limited as a run is (§5.3): the bucket grants `batch_size` rows before each of the pass's reads, as for any job that reads in batches of `batch_size`, and one row before each comparison. A comparison runs no query, but it decrypts, derives the target index and may fetch the tenant's key from the provider, which is the cost §5.3's limit bounds in a run ([#437](https://github.com/fieldseal-dev/fieldseal-spec/issues/437)).

`N` rows (default 1000, or every row if there are fewer), chosen uniformly at random among the table's rows whose `T` is an envelope and whose target index value `I` is not NULL; the frontend states its method and `N` in the report. For a tenant-bound column, the operator names the tenant column, as for `verify` (§8): nothing records the one the runs used, and a wrong one shows as failures. For each row, the frontend obtains the value as §13.3 step 1 does, derives the target index's value as step 2 does, and compares it with `I`. It never prints a value, an envelope or an index value (§9 item 5).

**`T`, `I` and the tenant come from one read.** Either the pass's own, where the frontend can derive from the `T` bytes it selected beside `I`, or a second read of the row by key after the pass, in one read-only snapshot, as §8's sample reads its rows again. A frontend MUST NOT compare a `T` read after the pass with an `I` the pass read. Each way compares a pair read together, as of its own read: the pass's read checks the rows as the pass found them, and a second read checks them as they are when compared, writes made in between included, so a writer that does not derive the target index and rewrote a sampled row in between shows as a mismatch to the second read and not to the pass's. Neither is more complete, so neither is required. A sampled row that the second read finds deleted, or no longer eligible, is **gone**, and is not compared. Gone rows are not replaced by new draws.

The report gives, for each target, the counts of rows seen in the pass whose `T` is an envelope, whatever their `I`, of eligible rows seen in the pass, rows compared (`sampled`, which excludes gone rows), matched, mismatched, failed by error code, and gone. A frontend that does not read again reports gone as 0, so every frontend's report has the same counts.

**A check that compared nothing proves nothing.** Where a target's column holds envelopes and the check compared none of its rows, the report says that nothing was compared and that this proves nothing about the index, and says which of two cases it is, each with its own message: no envelope has a value in the target index, so `reindex` is to run first; or every row sampled for it was gone by its comparison, so the check is to run again. The frontend ends with a non-zero exit status when a target has a mismatch or a failure, or compared nothing over a column that holds envelopes, since §13.4's gate is scripted on the exit status; and zero otherwise. A target whose column holds no envelope at all is the one that compared nothing and exits zero, and the report says so: switching that column to the index loses no lookup.

A mismatch is a value §13.2's invariant did not hold for. It does not say how many more there are: the operator finds the cause (a writer that does not derive the index, most often) before the switch, then clears the target index column outside the tool, by the deployment's own means (§1), and runs `reindex` again, or declares the new index again under another `index_id`.

## 14. The `clear` job

Spec §5.2(c): crypto-shredding a scope destroys its data key and its index key. Two things survive that in the live table. Envelopes are randomized, but index values are deterministic per declaration and value, so with every key gone the scope's index columns still show which of its rows share a value, and how often each value occurs. And anyone who holds a surviving copy of the index key, in a key backup or an old export, confirms a guessed plaintext against an index value directly. PRD SP-18 therefore puts blind-index columns first in a shred's inventory. This job removes the scope's index values from the live table; it does nothing for backups, replicas or exports, and §9 items 8 and 9 say so. It is numbered after §13 for the reason §13 is.

### 14.1 What it clears

For each row of the scope (§14.2), and each column in the run, every blind index **declared** on the column, serving or not: the indexes §4 records for the run. The run writes those index columns only, and only NULL. Envelopes, every other column, and the rows outside the scope MUST NOT change.

**Declared indexes only.** A frontend reads the indexes from the adapter's declarations, so an index whose declaration was removed and whose column still exists, such as the old index after a §13.4 switch whose column the deployment has not dropped yet, is not cleared and not counted. Its values are under the same index key, and they are the operator's: §9 items 8 and 9 and §14.5's report say so. A frontend MUST refuse, at start, a covered column on which a declared index has no index column, or more than one.

### 14.2 The scope

**One run, one kind of scope:**

- **One tenant's rows.** Every column in the run is tenant-bound, and all of them name the same tenant column with the same `type` (§4's `tenant`). The operator names the tenant at start, as the value the tenant column stores: text as written, an `int` in §5.1's rendering, a `uuid` in either form §5.5 takes, and a `binary` tenant in hex. A value whose §5.5 rendering is empty is refused: a row whose tenant is empty has no tenant (§5.5), so no scope is that tenant.
- **Every row.** No column in the run is tenant-bound, so the whole column is one key scope (spec §5.2). The start needs an explicit statement of it (`--all-rows`), and names no tenant.

A frontend MUST refuse anything else at start, naming the columns: a run whose columns mix tenant-bound and not, or whose tenant-bound columns name different tenant columns or types. The operator runs one `clear` per tenant column. A tenant that is not in the row is outside this version, as in §5.5.

**`config` records the scope as a digest** (§4's `scope`): the SHA-256 of the tenant's `tenant_id` bytes, or `null` for every row. On resume the operator names the tenant again, and the frontend MUST refuse unless its digest is the stored one; §4's comparison names `scope`. A resume of a run over every row names no tenant. Why a digest and not the tenant is §5.5's flag.

**Membership is decided in the frontend, byte for byte.** A row is in the scope when its tenant column, rendered as §5.5 says, equals the tenant's `tenant_id` bytes. A row whose tenant column is NULL, empty or not of its `type` is in no scope (§5.5).

**The run MAY prefilter.** It may add to §5.2 step 4's select a condition on the tenant column that the scope's rows meet, so that it does not read and lock the whole table; a frontend that does MUST say so at start, and how (§9 item 3). The condition is the database's comparison, under its collation and type rules, so it can match rows of another tenant (a case-insensitive or nondeterministic collation) or miss rows of the scope (a UUID stored as 32 hex digits, under a condition on the 36-character form). So the frontend MUST compare each row the select returns, byte for byte, and skip one outside the scope, and a row the condition missed is the check's to find (§14.5). With a prefilter, the cursor advances over the rows the select returns, `rows_scanned` counts them, and the value counts are over the scope's values only: §3's identity holds over the values the run classified.

### 14.3 Classification

For each column in the run, from the row's declared index columns' stored values:

| State | Class | Action |
|---|---|---|
| Every declared index value is NULL, and `T` is NULL | `null` | None |
| Every declared index value is NULL, and `T` is not NULL | `current` | None |
| Any declared index value is not NULL | `pending` | In the batch's transaction, set each of that row's declared index columns that is not NULL to NULL, by a statement that writes those columns alone; never through the column's write path, which would write the envelope again. Counted as `written` |

`T` is read only to tell `null` from `current`; it is not decoded, and the job reads no envelope and uses no key. So there is no `anomalous` and no value failure of the job's own: a value fails only where the write itself does not happen, as `INTERNAL` (§7.4). A column with no declared index has every value `null` or `current`.

### 14.4 Order, and what the envelopes cost

`clear` needs no key, so it MAY run before the scope's keys are destroyed or after.

- **After** is the order that needs no further run. Nothing can derive the scope's index values again without the index key.
- **Before**, while the keys exist, an application write derives the index values of the row it writes again (§2 item 6), and so does a `reindex` run of an index that does not serve lookups yet, for a row it finds `pending` (§13.2). An `encrypt` run does not: a value it converted is `current` to it (§6.2). So a `clear` before the destruction is only as good as the check run after the last such write.

Either way, **the shred is complete** when the scope's keys are destroyed and §14.5's check, started after the destruction and after the last `clear` run, reports its gate in every table and column the scope covers. That is §8's row, with the operator's inventory for what the check does not see.

**The envelopes stay.** A mistaken clear is undone, while the keys exist, by the application writing the rows again; a mistaken envelope set to NULL is not undone at all (D-7). Once the keys are destroyed, though, the scope's rows hold envelopes no key opens, and on a table shared with other scopes:

- `reindex` finds each of them `pending` and fails it on every run, so §13.4 item 1 can never hold for that column again;
- `verify`'s sample fails on them, which blocks §8's first row;
- `rotate` fails each of them on every run.

So once the keys are destroyed, the deployment deletes the scope's rows, or sets their values to NULL, by its own means (§1: no job here writes an envelope), before `reindex`, `rotate` or `verify` is run on that table again. §14.5's envelope count is the measure of it.

### 14.5 The check

Reads only, under any read mode, and writes nothing, not even a run row. It is rate-limited as a run is (§5.3), and since it takes no lock the operator may run it with a higher `rows_per_second`.

It takes the scope as a run does (§14.2), and **MUST NOT prefilter**: it reads every row of the table in cursor order and decides membership byte for byte, so that it finds the rows a run's condition missed. For the scope's rows, per column in it, it reports:

- for each declared index, the number of rows whose index value is not NULL;
- the number of envelopes, and of values that are not envelopes (stored, not NULL, and not `is_ciphertext`, as §8's census classifies them);
- the number of NULL values.

**The gate:** zero index values in every declared index, and zero values that are not envelopes, in every column.

The report **MUST** name the scope by the digest a run's `config.scope` holds (§4), the SHA-256 of the tenant's rendering, and never by the tenant, so that the operator can tie it to the tenant meant. When no row of the table is in the scope, it **MUST** say so on a line of its own, apart from the gate's line: zero rows is the gate once the scope's rows are deleted, and is also what a mistyped tenant gives, or a text tenant in another Unicode normalization than its rows hold, since membership is byte for byte. It is not a refusal. A run's final report says the same when it found no value of the scope. A value of the scope that is not an envelope is plaintext or damage, and a destroyed key does not erase it; `verify`'s census counts those over the whole table, not per scope. The report says that it counts the declared index columns only (§14.1). It never prints a value, an envelope, an index value or the tenant (§9 item 5). A frontend SHOULD end with a non-zero exit status when the gate does not hold, so that a script that gates the destruction on it stops.

The check is not a snapshot, as `verify` is not (§8): a write to the scope during the pass can add an index value it does not count. Under §2 item 6 there is none.

### 14.6 Earlier runs

A `clear` run writes NULL, which is under no declaration and binds no tenant, so it fixes no `indexes` and no `tenant` for a later run: an earlier `clear` run is not compared with a new `encrypt` or `reindex` run, and a new `clear` run's `indexes` are not compared with earlier runs'.

**Its tenant column is.** The scope is read through the tenant column, so a wrong one names other rows: a run that named a region column, with a scope equal to every row's region, would clear every tenant's index values and leave none of the tenant's own. So a new `clear` run, and the check (§14.5), MUST compare the `tenant` member of each column it covers with the one each earlier `encrypt` or `reindex` run recorded for that column, where that run wrote values in it, as §4 reads which columns a run wrote; and MUST refuse a difference, naming the column, before writing anything. A version-1 run recorded no `tenant` and is skipped. The check is not a run, so it does not need the state tables where none of the three exists (§3): no run was recorded there, and it compares nothing, refuses nothing and creates no table, so it can gate a shred in a database where no backfill ever ran. Tables that exist where the check cannot see them, in another database or a schema off the search path, look the same, and a comparison that would refuse is then skipped. So the check's report **MUST** say on a line of its own, and in a member of its machine-readable form, that no state table was found and the tenant column was compared with no earlier run. Where some of the tables exist and not all, it refuses as §3 refuses a run, naming `init`. The refusal is not lifted by a flag: a tenant column that differs from the earlier runs' is refused to `encrypt` and `reindex` too (BF-43), so the table has one tenant column or none that a run can name. Its own resume compares its `config` as every run's does, `scope` included.
