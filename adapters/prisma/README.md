# @fieldseal/prisma

Encrypt Prisma model fields at rest, and keep looking rows up by them.

> **Experimental release: not independently reviewed, not for production data.**
> The cryptographic design this package implements has not been reviewed by
> anyone outside the project. It is pre-1.0: the stored format may change
> before 1.0, and data written with it now may have to be re-encrypted if
> review changes a construction. Writing refuses until you explicitly arm
> provisional use (spec §4.8). This release is for evaluation and feedback;
> the terms it is published under are in [PRD §8](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/01-prd.md#8-scope-and-phasing).

`@fieldseal/prisma` is a Prisma Client extension. It encrypts the fields you
mark in your schema before they reach the database, and decrypts them when you
read them back. The database, its backups and its replicas hold only
ciphertext. A blind index keeps `findMany({ where: { email } })` working on an
encrypted column.

It is the Prisma adapter for [Fieldseal](https://fieldseal.dev), an open
specification for field-level encryption. What this package writes, any
conformant implementation can read, including the
[Python core](https://pypi.org/project/fieldseal/) and the
[Django adapter](https://pypi.org/project/fieldseal-django/).

## Features

- **Declared in the schema.** Mark fields with `/// @fieldseal(...)` comments;
  a Prisma generator turns them into a field map at `prisma generate`, and a
  malformed declaration fails the generate, not the first request.
- **Transparent.** `create`, `createMany`, `update` and nested relation writes
  encrypt; reads decrypt, including `include` and `select`. A multi-row statement
  (`updateMany`, `updateManyAndReturn`) is refused by default and written
  deliberately through `sharedEnvelopeScope()` — see *Multi-row writes* below.
- **Equality search on encrypted columns.** `findMany` with equality or `in`
  goes through a blind index. The index is deliberately lossy, so every
  candidate row is decrypted and re-checked before you get it: you never see a
  false match.
- **Refuses what it cannot answer.** Ordering, ranges, `contains`, aggregates,
  negation and `count` over an encrypted column throw an error naming what to
  run instead, rather than returning a plausible wrong answer.
- **Eight value types**: text, bytes, integers, decimals, floats, booleans,
  dates and datetimes, stored exactly as the Django adapter stores them.
- **Keys fetched when needed.** With a KMS-backed key provider, a query that
  needs a key not yet in the cache waits for it instead of failing.
- **Tenant binding.** A row encrypted for one tenant cannot be decrypted as
  another tenant's, even by the same application.
- **No cryptography of its own.** Every cipher, key derivation and random draw
  lives in [`@fieldseal/core`](https://www.npmjs.com/package/@fieldseal/core).

## Requirements

- **Node 24.7 or later**, and **Prisma 7.10 or later, below 8**
  (`@prisma/client` and the `prisma` CLI). Pin both: the `prisma` CLI's
  `latest` tag currently points at an 8.0 release candidate.
  The extension reads one undocumented value Prisma passes to every query
  (`__internalParams.dataPath`, which marks a fluent relation read such as
  `findUnique(…).posts()`). If a Prisma version stops passing it, every model
  query is refused with `FieldsealConfigurationError` naming that version,
  rather than reading fluent relations wrong
  ([#518](https://github.com/fieldseal-dev/fieldseal-spec/issues/518)).
- CI runs the test suite on **PostgreSQL and SQLite**.
- **`prisma generate` does not run this generator on Windows.** With Prisma
  7.10 and Node 24, Prisma fails to start it (`spawn … ENOENT`). Run
  `prisma generate` under WSL, Linux or macOS; the generated field map is an
  ordinary file you commit, so the application itself runs anywhere.

## Install

```sh
npm install @fieldseal/prisma @fieldseal/core @prisma/client@7.10
npm install --save-dev prisma@7.10
```

The quickstart also uses SQLite's driver adapter,
`@prisma/adapter-better-sqlite3@7.10`; use your own database's instead.

## Quickstart

**1. Declare the encrypted fields** in `schema.prisma`. Each encrypted table
and column needs a UUID that never changes; generate them once
(`node -e "console.log(crypto.randomUUID())"`) and paste them in:

```prisma
generator client {
  provider = "prisma-client"
  output   = "../src/generated/prisma"
}

generator fieldseal {
  provider = "fieldseal-prisma-generator"
  output   = "../src/generated"
}

datasource db {
  provider = "sqlite"   // the url goes in prisma.config.ts, as usual in Prisma 7
}

/// @fieldseal(table_uuid: "a3e1f7c2-5b94-4d08-b6e3-9f2a7c1d4e85")
model Patient {
  id        Int     @id @default(autoincrement())
  /// @fieldseal(encrypted, column_uuid: "6f1d8a52-3b7e-4c0a-9e21-5d4c7b8a9f10")
  name      Bytes
  /// @fieldseal(encrypted, column_uuid: "0c9e4b7a-2d15-4f6e-8a3b-1e7d5c9f2a64")
  email     Bytes
  /// @fieldseal(index: "email", suite_id: "0xFF01", idf: "argon2id",
  ///            normalize: "nfc-casefold-v1", truncate_bits: 15,
  ///            projected_population: 100000)
  emailBidx Bytes?

  @@index([emailBidx])
}
```

An encrypted column is `Bytes`, because it holds an envelope. `emailBidx` is
the blind index for `email`: optional, indexed, never `@unique`.

**2. Generate and create the tables:**

```sh
npx prisma generate      # also writes src/generated/fieldseal-map.ts and fieldseal.lock.json; commit both
npx prisma db push
```

`fieldseal.lock.json`, written next to `schema.prisma` (the generator block's
`lockfile = "<path relative to the schema>"` moves it), records what your stored
values were written under: each column's `column_uuid`, value type, storage and
`tenant_bound`, each blind index's declaration, each table's `table_uuid`. A
later `prisma generate` that would change one of them fails, naming it, because
editing a `///` annotation produces no migration and would otherwise make stored
values undecryptable or an index silently empty. **Commit the lock.** The error
explains the escape hatch (delete the column's entry from the lock, then
generate again, once its values have been rebuilt or re-encrypted by other
means). An index you remove is remembered under `retired`: writes stop filling it,
so declaring it again as it was would miss every row written in between, and is
refused with the steps to rebuild it. A hand-supplied `fieldMap` bypasses this
guard. See `docs/13` §1.

**3. Extend the client.** Register the extension **last**, so every other
extension sees plaintext:

```ts
import { randomBytes } from "node:crypto";
import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { DerivedKeyProvider } from "@fieldseal/core";
import { fieldsealExtension } from "@fieldseal/prisma";
import { PrismaClient } from "./generated/prisma/client.ts";
import { fieldsealFieldMap } from "./generated/fieldseal-map.ts";

const prisma = new PrismaClient({
  adapter: new PrismaBetterSqlite3({ url: "file:./dev.db" }),
}).$extends(
  fieldsealExtension({
    fieldMap: fieldsealFieldMap,
    // Evaluation only: keep a real root secret in a secret manager. See "Keys" below.
    keyProvider: new DerivedKeyProvider({ rootSecret: randomBytes(32) }),
    allowedSuites: [0xff01],
    writeSuite: 0xff01,
    armProvisionalSuites: true,   // writing refuses without it; see the warning above
  }),
);
```

**4. Use it** like any other model:

```ts
await prisma.patient.create({
  data: { name: "Ada Lovelace" as never, email: "ada@example.com" as never },
});

await prisma.patient.findMany({ where: { email: "ADA@example.com" as never } });
await prisma.patient.findMany({
  where: { email: { in: ["ada@example.com", "grace@example.com"] as never } },
});

await prisma.patient.count({ where: { email: "ada@example.com" as never } });
// throws FieldsealNotSupported: the database would count the index bucket
```

The `as never` casts are there because Prisma types an encrypted column as
`Uint8Array` (its storage type), while you write the value itself. See
*Declaring columns* below for the alternative.

## Declaring columns

Declarations are `///` comments, read by the generator at `prisma generate`.

**On the model:** `@fieldseal(table_uuid: "...")`, required on any model with
an encrypted column.

**On an encrypted field:** `@fieldseal(encrypted, column_uuid: "...", ...)`:

| Key | Default | Accepted values |
|---|---|---|
| `column_uuid` | **required** | The column's UUID. |
| `as` | `"string"` | The value's type: `"string"`, `"bytes"`, `"int"`, `"decimal"`, `"float"`, `"boolean"`, `"date"`, `"datetime"`. |
| `storage` | `"binary"` | `"binary"` on a `Bytes` column; `"base64"` on a `String` column, which costs a third more space but types as `string`, so text values need no cast. |
| `tenant_bound` | off | A flag, written bare: `@fieldseal(encrypted, tenant_bound, ...)`. See *Tenant binding* below. |
| `noun` | the field name | The word used for the value in error messages. |

**The UUIDs are part of the key derivation.** Never change one once a row has
been written, and never derive one from a model or field name: either makes
every existing row in that column unreadable.

**Types.** Each type is stored in one canonical form, byte-for-byte what the
Django adapter writes. JavaScript has no decimal or calendar-date type, so:

- **`decimal`** is written as a string (`"1.50"`) or a `Prisma.Decimal`, and
  read back as its canonical string (`"1.5"`). A `number` is refused.
- **`date`** is written and read as a `Date` at exactly UTC midnight. Any
  other time of day is refused rather than truncated.
- A stored `datetime` with microseconds a `Date` cannot hold is refused on
  read, and so is any stored value not in canonical form.

Changing `as` on a column that has rows needs a backfill.

## Blind indexes

A blind index is what makes an encrypted column searchable. The index field
stores a short keyed hash of the encrypted field's value. `findMany({ where:
{ email: v } })` is rewritten to look for `v`'s hash instead. The hash is
deliberately truncated, so unrelated values share hashes: the database returns
a few extra rows, and the extension decrypts every candidate and drops the
ones that do not match before you see them. On a `tenant_bound` field, a lookup
also needs your own tenant filter: see
[*Filter every lookup by tenant*](#filter-every-lookup-by-tenant).

The index field must be `Bytes?` (optional), should have an `@@index`, and
must not be `@unique` or `@id`: the generator refuses those. Its value is
derived on every write; you never set it, and it is left out of results unless
`exposeIndexColumns: true`. The one exception is `groupBy` by the index field:
its value is each group's key, so it stays in the groups. A `groupBy` by an index
that is still building is refused until the reindex job has filled it.

The options decide what counts as a match, how hard the hashes are to attack,
and how much the index reveals. Choose them before the first write: changing
`suite_id`, `idf`, `normalize`, `truncate_bits`, `index_id` or the Argon2id
cost later changes every stored hash, so the index has to be rebuilt.

**On the index field:** `@fieldseal(index: "<encrypted field>", ...)`:

| Key | Default | Accepted values |
|---|---|---|
| `index` | **required** | The name of the encrypted field this indexes. |
| `suite_id` | **required, no default** | The suite the index is declared under, as a hex string such as `"0xFF01"`. It is the `suite_id` inside the index's key context (spec §7.2), so it is part of what every stored hash is, and it is fixed for the life of the index (spec §7.8). It is never taken from `writeSuite`: the write suite chooses how envelopes are encrypted and no longer affects blind indexes. Leaving it out fails `prisma generate`, naming the model and field. Whether it names a registered suite is checked by the core when the extension is constructed. |
| `projected_population` | **required** | How many *distinct* values the column will hold, at least 16. |
| `idf` | **required** | `"argon2id"`: slow on purpose, for anything guessable (emails, phone numbers, IDs, birth dates). `"hmac-sha512"`: fast, only for high-entropy values nobody could enumerate, such as random tokens. |
| `normalize` | **required** | `"nfc-casefold-v1"`: Unicode-normalized and case-folded, so `Ada@Example.com` matches `ada@example.com`. `"identity"`: exact, case-sensitive. `"digits-only-v1"`: digits only, so `+1 (555) 010-0199` matches `15550100199`. |
| `truncate_bits` | **required** | Bits of each hash kept. Must satisfy 2 ≤ P / 2<sup>b</sup> < √P, where P is `projected_population`: 7–11 for 5,000 distinct values, 9–15 for 100,000, 10–18 for 1,000,000. |
| `argon2_time_cost`, `argon2_memory_kib` | the minimum | Both together, to raise the Argon2id cost above 3 passes and 32 MiB (`32768`). They cannot lower it. |
| `index_id` | `"exact"` | 1–32 lowercase letters, digits and hyphens. Another implementation searching this column must use the same value. |
| `skewed` | `false` | `true` if a few values dominate the column. A skewed column is gated like a small one (below). |
| `on_unindexable` | `"refuse"` | For a value containing a character `"nfc-casefold-v1"` cannot index: `"refuse"` it with `FieldsealUnindexable`, or `"bucket"` it under the column's reserved hash. |
| `building` | serving | `building: true`, or the bare flag `building`: the index is being rebuilt. Every write fills it; no lookup reads it. See *Rebuilding an index*. |

Any other key on an index field fails `prisma generate`, so a misspelled
`building` cannot leave an index serving.

**Upgrading (#213).** Every index declaration must add `suite_id`, and then re-run
`prisma generate` to refresh the committed `fieldseal-map.ts`; a map generated
before this change is refused at construction, naming the column. Stored index
bytes do not change when the declared suite equals the write suite you were
using: put `suite_id: "0xFF01"` on an index you wrote under `writeSuite:
0xFF01` and nothing needs rebuilding. Changing it afterwards is a new index
(spec §7.8) and needs a full backfill. Changing `writeSuite` no longer touches
any index.

**Overrides, in code.** A column with fewer than 1,024 distinct values, or a
skewed one, is refused unless you record who accepted the risk, because an
index over so few values reveals too much. `"bucket"` needs the same record.
Both are extension options, not schema comments, so they sit in reviewed code:

```ts
fieldsealExtension({
  // ...
  cardinalityOverride: [
    { model: "Patient", field: "email", reason: "...", approvedBy: "...", date: "2026-09-18" },
  ],
  unindexableOverride: [ /* the same shape */ ],
});
```

On a column with more than one index (a rebuild, below), an override also
names the index it is for, with `indexId: "exact-v2"`; one that names none is
refused there rather than applied to every index.

### Rebuilding an index

A changed declaration is a new index, under a new `index_id` and in a new
column (spec §7.8). The old one keeps serving lookups while the new one fills:

```prisma
/// @fieldseal(index: "email", index_id: "exact", suite_id: "0xFF01", ...)
emailBidx   Bytes?
/// @fieldseal(index: "email", index_id: "exact-v2", suite_id: "0xFF01", ..., building)
emailBidxV2 Bytes?
```

A column has one serving index and any number of building ones; two serving
ones fail `prisma generate`. Every write derives every index, each under its
own declaration, and keeps each NULL when the value is. Lookups use the serving
index only. A column whose only index is building refuses equality, saying the
index is still building, rather than return no rows.

Rows written before the building index existed have NULL in it until a reindex
run fills them (`tools/backfill/PROCEDURE.md` §13). This package's backfill
frontend runs it (see *Backfill*, below):
`fieldseal-prisma-backfill reindex MODEL --target email=exact-v2`. Another
frontend's run over the same database, such as Django's
`manage.py fieldseal_backfill reindex`, fills it the same way. `prisma generate`
names this route when it refuses a changed index declaration. Switch only once all four conditions of §13.4 hold for
the column and the new index:

1. A reindex run targeting it completed with no failures on the column.
2. Every application process derived the new index before that run started.
3. A second such run, started after the first completed, wrote nothing and
   failed nothing on the column. It finds rows written behind the first run's
   cursor without the new index.
4. The sample check (§13.5) reports no mismatch and no failure (a SHOULD).

Then remove `building` from the new index and either delete the old one or
mark it `building`. The switch changes no stored value,
so `prisma generate` and the lockfile accept it. If the two indexes normalize
differently, the switch changes what counts as a match.

**Argon2id and the event loop.** Each Argon2id derivation takes tens of
milliseconds, and this adapter still derives synchronously, so it blocks the
Node event loop, and every other request in the process, for that time. See
*Limitations*.

## Backfill

`fieldseal-prisma-backfill` encrypts the rows a column held before it was
declared, in batches, in a state you can stop and resume
(`tools/backfill/PROCEDURE.md`, version 5). It is the second implementation of
that procedure, after Django's, and it ships inside this package: the bin
`fieldseal-prisma-backfill` and the library entry `@fieldseal/prisma/backfill`.

You give it a module, `fieldseal.backfill.ts` (or name another with
`--config`), whose default export builds your **base** `PrismaClient`, with its
driver adapter, and the options you pass to `fieldsealExtension`. It builds its
own extended client from them; it never touches the application's.

```ts
// fieldseal.backfill.ts
import { PrismaPg } from "@prisma/adapter-pg";
import { defineBackfill } from "@fieldseal/prisma/backfill";
import { PrismaClient } from "./generated/prisma-backfill/client.ts";
import { fieldsealFieldMap } from "./generated/fieldseal-map.ts";
import { keyProvider } from "./keys.ts"; // the same key provider the application uses

export default defineBackfill(({ job }) => ({
  prisma: new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }) }),
  extension: {
    fieldMap: fieldsealFieldMap,
    keyProvider,
    allowedSuites: [0xff01],
    writeSuite: 0xff01,
    armProvisionalSuites: true,
    // `encrypt` in place reads the plaintext the column holds, so `permissive`;
    // `verify` runs under `readonly`, which cannot write, and refuses any other.
    readMode: job === "verify" ? "readonly" : "permissive",
  },
}));
```

```console
$ fieldseal-prisma-backfill init
$ fieldseal-prisma-backfill encrypt Patient --source email=legacyEmail --acknowledge-preexisting-backups
$ fieldseal-prisma-backfill encrypt Account --in-place note,body --tenant orgId
$ fieldseal-prisma-backfill reindex Patient --target email=exact-v2 --tenant orgId
$ fieldseal-prisma-backfill reindex Patient --target email=exact-v2 --tenant orgId --check --sample 500
$ fieldseal-prisma-backfill verify Patient --source email=legacyEmail --tenant orgId --gate strict
$ fieldseal-prisma-backfill rotate Patient --tenant orgId
$ fieldseal-prisma-backfill clear Patient --tenant orgId --scope 42 --check
$ fieldseal-prisma-backfill clear Patient --tenant orgId --scope 42 --acknowledge-lookups-end
$ fieldseal-prisma-backfill resume <run-id>
$ fieldseal-prisma-backfill abandon <run-id>
```

Built so far: `init`, `encrypt` (two columns with `--source FIELD=LEGACY_FIELD`,
or in place with `--in-place`), `reindex` (fills a `building` index over the
envelopes a column holds, `--target FIELD=INDEX_ID` once per column, and with
`--check` the §13.5 sample check, which writes nothing), `verify` (a census of
every row and a sampled decrypt, under a `readonly` client, with `--sample N`
and `--gate strict`), `rotate` (re-encrypts every envelope that is not under
the write suite and the write key, and leaves the indexes alone), `clear` (sets
one tenant's index values to NULL, `--scope VALUE` or `--scope-hex HEX`, or
every row's with `--all-rows` where no column is tenant-bound, and with
`--check` counts what is left without writing), `resume` and `abandon`. A
resume of a tenant `clear` names its tenant again. The limits are
`--batch-size`, `--batch-seconds`, `--rows-per-second`, `--max-failures` and,
on SQLite, `--sqlite-yield`; `verify` takes `--batch-size` and
`--rows-per-second` only. `rotate` re-encrypts under the data key only and
never touches an index column. Rotating the tenant index key is a `reindex` to
a new index id, which no Prisma declaration can name: every index derives
under index-key version 1 (*Limits*). A tenant-bound column needs `--tenant FIELD`, the
model field that holds each row's tenant.

**Changing a `String` field to `Bytes` for `--in-place`: edit the migration.**
The migration Prisma generates does not keep the values in a form the backfill
can convert:

- **SQLite.** Prisma rebuilds the table and copies the rows without a cast, and
  SQLite keeps each copied value as TEXT inside the new BLOB column. Prisma
  cannot read a TEXT value in a `Bytes` field, so `encrypt --in-place` records
  every row as `RENDERING_REFUSED`, leaves it untouched and converts nothing.
  In the generated `INSERT INTO "new_…" … SELECT …`, change the column to
  `CAST("email" AS BLOB)`, which stores the text's UTF-8 bytes.
- **Postgres.** Prisma drops the column and adds it back, which deletes the
  values. Replace that with
  `ALTER TABLE "…" ALTER COLUMN "email" TYPE bytea USING convert_to("email", 'UTF8')`.

Either edit gives an `as: "string"` field UTF-8 bytes it can read. For any
other value type, or if you would rather not edit migrations, keep the old
column and use the two-column shape (`--source`).

**Map a legacy field with its column's own type.** In the two-column shape the
backfill reads the legacy field through Prisma, which reads a column by the
field's Prisma type, whatever the column holds. On Postgres, a field over a
column of another type can read as another value with no error: an `Int` over a
`text` column reads `'12.5'` as 12, `''` as 0 and `'0x10'` as 16. So at start
`encrypt`, `resume` and `verify` compare each legacy column's type in the
database with its field's type, and for a pair they do not list they print a
warning naming both, and refuse every value of that column with
`RENDERING_REFUSED`, leaving it as it is; the run's other columns convert. If
your legacy values are text, map the legacy field as `String`, the column's own
type: for an `as: "int"`, `"decimal"`, `"date"` or `"datetime"` field the
backfill then takes one strict spelling of each value (`21`, `21.9`,
`2024-02-29`, `2024-02-29T08:30:00Z` with an offset) and refuses the rest, so
`'12.5'` is refused rather than sealed as 12. A `DateTime` over a `timestamp`
column finer than the millisecond refuses each value with a digit past the
millisecond, which Prisma would drop. `docs/13` §10.8 lists the pairs.

**Loading the module.** The bin `import()`s it, and a `.ts` module loads through
Node's type stripping (Node 24.7 or later), which works only if every relative
import it reaches names its `.ts` file, the generated client's included. The
`prisma-client` generator takes its import extension from your `tsconfig.json`,
and under `moduleResolution: "bundler"` it writes none, which fails with
`ERR_MODULE_NOT_FOUND`; the bin prints this recipe then. Setting
`importFileExtension = "ts"` on your application's own client would break the
`tsc` build of an application that does not allow `.ts` imports, so generate a
**second client, for the backfill only**, beside it:

```prisma
generator backfillClient {
  provider            = "prisma-client"
  output              = "./generated/prisma-backfill"
  importFileExtension = "ts"
  moduleFormat        = "esm"
}
```

Run `prisma generate` and import `PrismaClient` from there in
`fieldseal.backfill.ts`. The module itself uses erasable TypeScript only (no
`enum`), and nothing it loads may sit under `node_modules`. Or compile the
module to `.js`.

The frontend removes a `tenant` callback from your options and sets
`strictRaw: false` for its own client, and says so at start. It supports
SQLite and Postgres, and a table with a single-column primary key (`int`,
`uuid` or text). On SQLite the batch's write lock is the whole database: set
the busy timeout of your driver adapter (`timeout`, 5 s by default) above one
batch. The design, and what differs from it, is `docs/13` §10 in the
specification repository.

## Extension options

| Option | Default | Meaning |
|---|---|---|
| `fieldMap` | **required** | The generated `fieldsealFieldMap`. |
| `keyProvider` | **required** | A key provider from `@fieldseal/core`. |
| `allowedSuites` | **required** | The cipher suites this deployment accepts. `[0xff01]` is the only one implemented. |
| `writeSuite` | **required** | The suite new values are written under: `0xff01`. |
| `armProvisionalSuites` | `false` | `true` to allow writing under a provisional suite. Setting `FIELDSEAL_ARM_PROVISIONAL_SUITES=1` in the environment does the same. Reading never needs it. |
| `readMode` | `"strict"` | `"permissive"` or `"readonly"` pass non-envelope values through, for migrating a column that still holds plaintext; `onPlaintextRead` is called for each. |
| `onPlaintextRead` | none | Called with the model and field name (never the value) for each value the core passed through. It agrees with the core's plaintext-read count read for read: never in `strict`, and not for a read the core refused, such as a reserved format version in a `Bytes` column, or one refused before the core, such as a tenant-bound read with no tenant. The extension does not expose the core's `metrics`; the core's own count reaches you as the `"plaintext-read"` kind of `onWarning`. A read retried after a key miss (`warmOnKeyMiss`) counts again, in both. A hook that throws, or an `async` hook whose promise rejects, does not fail the query (since [#298](https://github.com/fieldseal-dev/fieldseal-spec/issues/298)). The first failure per `fieldsealExtension()` call (one core client each) is passed to `onWarning` as `{ kind: "plaintext-read-hook-failed", message, error }`: the `message` names the model and field and says later failures are counted, not reported, `error` is what the hook threw, and neither carries the value. With no `onWarning` it goes to `console.error` instead. Later failures are counted: `plaintextReadHookFailures(extension)`, given the object `fieldsealExtension()` returned, returns the number, the reported first one included; an async hook's rejection is counted when it settles, and an L4 retry counts each failed call. |
| `tenant` | none | A function `(args, model, operation) => tenant` resolving the tenant from the query, as an alternative to `tenantScope`. |
| `warmOnKeyMiss` | `true` | Fetch a missing key and retry, instead of failing; see *Keys* below. |
| `strictRaw` | `false` | `true` makes `$queryRaw` and `$executeRaw` throw; see *Raw SQL* below. |
| `onRawOperation` | none | Called with the operation name for every raw query. |
| `exposeIndexColumns` | `false` | Leave index fields in returned objects. An index field named in a `groupBy`'s `by` is kept either way, as each group's key. |
| `cardinalityOverride`, `unindexableOverride` | none | See *Blind indexes* above. |
| `onWarning` | none | A callback for warnings, such as a static key provider outside tests. Its parameter is `ExtensionWarning`: the core's `Warning` plus the adapter's own `"plaintext-read-hook-failed"` kind (see `onPlaintextRead`). **That widens the parameter type** from the core's `Warning` (#298; the package is pre-1.0): a callback annotated `(w: Warning) => void` no longer typechecks, and one that switches on `w.kind` sees a kind the core never emits. |

## Keys

The key provider comes from `@fieldseal/core`:

- **`StaticKeyProvider`**: one data key and one index key, for tests.
- **`DerivedKeyProvider`**: keys derived from one root secret, with several
  versions valid at once.
- **`EnvelopeKeyProvider`**: data keys stored wrapped by your KMS, unwrapped
  into a cache.

With `EnvelopeKeyProvider`, a key that is not in the cache would normally mean
`KEY_UNAVAILABLE`. Because Prisma queries are asynchronous, this extension
instead fetches the keys the query needs and runs it again. It retries only
while each attempt needs keys no earlier fetch covered, so it never loops, and
if fetching fails, that error is thrown. `warmOnKeyMiss: false` turns this
off, so no query ever waits on the KMS.

`DerivedKeyProvider` relies on the same retry after a restart: a new process
cannot read a tenant's data until it has seen that tenant, and the retry warms
it. Data with no tenant reads either way. With `warmOnKeyMiss: false`, call
`warm` for every tenant before serving reads (see the core README, *Keys*).

## Tenant binding

Mark a field `tenant_bound`, and keep the tenant in a plaintext field of your
own, which lookups filter on (`tenantId String` here). Then write and read
inside a tenant scope, or pass a `tenant` resolver:

```ts
import { tenantScope } from "@fieldseal/prisma";

const tenant = "tenant-a";
await tenantScope(tenant, async () => {
  await prisma.patient.create({
    data: { tenantId: tenant, name: "Ada Lovelace" as never, email: "ada@example.com" as never },
  });
});
```

A write to a tenant-bound field with no tenant is refused. A row written for
one tenant fails to decrypt under another: the binding is cryptographic, not a
filter.

### Filter every lookup by tenant

**When you look up a tenant-bound field, filter on your own tenant field in the
same `where`.** Here it is the `tenantId` above:

```ts
await tenantScope(tenant, () =>
  prisma.patient.findMany({ where: { email: "ada@example.com" as never, tenantId: tenant } }),
);
```

Index values are short on purpose, so another tenant's row can have the same
one by chance. The database returns that row too, it cannot be decrypted under
the tenant in scope, and the whole query throws, even when the tenant's own row
is there. It happens more often as the other tenants' rows grow: with 20,000 of
them at `truncate_bits: 15`, 143 of 300 lookups failed without the filter and
none with it. A lookup for a value nobody has fails as often. The same goes for
a relation `where` under `include` or in a fluent read, and a related row loaded
with the matched one fails the same way when it is another tenant's: give that
`include` a `where` on its own tenant field too.

The error's code is `COMMITMENT_INVALID`, or `KEY_UNAVAILABLE` when the key
provider has not loaded the other tenant's keys. Its message says to check for
the filter first, and what else it can be when the filter is there: a damaged
row, or a key of your own tenant that is not available. With `warmOnKeyMiss`,
each such `KEY_UNAVAILABLE` also unwraps the current tenant's keys again before
it is thrown.

The extension cannot add the filter, because it does not know which field holds
your tenant. It does not skip the row either, because a damaged row can fail the
same way, and would then read as "not found".

A query the callback returns without awaiting, `tenantScope("tenant-b", () =>
prisma.patient.create(…))`, runs under that scope's tenant, also inside another
scope. Before 0.3.0 it ran under the outer tenant, with nothing raised
([#470](https://github.com/fieldseal-dev/fieldseal-spec/issues/470)). Such a
result is not one of Prisma's own promises, so `$transaction([…])` refuses it:
put the scope around the transaction instead. Nor does it carry Prisma's fluent
relation calls: `tenantScope("tenant-b", () => prisma.patient.findUnique(…)).visits()`
compiles, because the type is still the query's, and throws `TypeError: visits
is not a function` at run time. Read the relation with `include` or `select`
instead.

**An empty tenant is refused when it is bound** (#484): `tenantScope("")`,
`tenantScope(new Uint8Array(0))` and a `tenant` callback that returns either
throw `FieldsealConfigurationError`, before the query runs and even when it
touches no tenant-bound field. So call `tenantScope` only when you have a
tenant: a fallback such as `tenantScope(req.header ?? "", next)` now fails every
request that has no header. Rows an earlier version wrote under an empty tenant
are still read through the core, with `tenantId: new Uint8Array(0)`
([`docs/13`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/13-adapter-prisma.md) §5).

**Tenant identifiers are at most 4,096 bytes** once encoded (spec §6.1). The core refuses a
longer one with `CONTEXT_LENGTH_EXCEEDED` on every write, lookup and read of an
encrypted value, before any key is fetched (a stored value that is not
encrypted yet, read in `permissive` or `readonly`, is still returned as stored). UUIDs, integers, slugs and tenant paths are far below that. If
your natural tenant identifier can be longer, bind a stable, collision-resistant
surrogate instead, such as its SHA-256 digest (32 bytes), and use the same
surrogate everywhere the tenant is set, because a value written under one
identifier only decrypts under the same one.

## Querying encrypted columns

The extension can only re-check rows that come back to it. In Prisma that is
the top-level `where` of `findMany`, and a relation `where` under `include` or
`select`, or in a fluent relation read such as
`prisma.patient.findUnique({ where: { id } }).visits({ where: { reason } })`.
Anywhere the database computes the answer itself, it is refused:

| Works | Refused |
|---|---|
| `findMany` with `equals` or `in` on an indexed field | `findFirst`, `findUnique` |
| A relation `where` under `include` / `select`, or in a fluent relation read (`findUnique(…).visits({ where })`) | `count`, `aggregate`, `groupBy` with such a filter |
| `where: { field: null }` and `{ not: null }` | `update`, `updateMany`, `delete`, `deleteMany`, `upsert` with such a filter |
| Reading the field after filtering on another one | `take`, `skip`, `cursor`, `distinct` beside such a filter |
| `_count` over an encrypted field (it reads no bytes) | `OR` including the field; `not`, `notIn`, `NOT`, `none`, `isNot` |
| | `contains`, `startsWith`, `endsWith`, `lt`/`gte`, `search`, `mode: "insensitive"` |
| | `orderBy`, `distinct`, `groupBy`, `_min`/`_max`/`_sum`/`_avg` on the field |
| | Relation filters (`some`, `every`, `none`, `is`) naming the field |
| | Equality on an encrypted field with no index |
| | A field reference to or from an encrypted field (`{ plainName: { equals: prisma.patient.fields.nickname } }`) |

Each refusal throws `FieldsealNotSupported`, naming what to run instead. To
paginate, fetch the verified rows with `findMany` and slice them in your code.

**`candidateScope`** turns the re-check off for one callback, and hands you the
raw candidates:

```ts
import { candidateScope } from "@fieldseal/prisma";

const bucketSize = await candidateScope(() =>
  prisma.patient.count({ where: { email: "ada@example.com" as never } }),
);
```

Inside it, `count` returns the bucket size and a `take`-limited page can hold
rows that do not match. It does not lift the refusals on negation, ordering,
grouping or aggregates. Construct the operation inside the callback.

**It does not lift writes either**, since 0.5.0. `updateMany`,
`updateManyAndReturn`, `deleteMany`, `update`, `delete`, `upsert` and nested
writes throw `FieldsealNotSupported` when a filter on an encrypted field picks
or guards the rows, in the scope as outside it. Up to 0.4.1 the scope ran them,
and they changed or deleted rows that only share the index value. Read the rows
that match with `findMany`, outside the scope, and write by `id`:

```ts
const rows = await prisma.patient.findMany({
  where: { email: "ada@example.com" as never, tenantId: tenant },
});
await prisma.patient.deleteMany({
  where: { id: { in: rows.map((row) => row.id) } },
});
```

A write whose filter names no encrypted field runs in the scope as it does
outside it. So does one by `id`, whatever the `id` came from: rows you read
inside `candidateScope` are not checked, so do not write by theirs.

On a `tenant_bound` field the bucket can hold **other tenants' rows**. `count`
and a `select` without the field decrypt nothing, so inside `candidateScope`
they include another tenant's rows with no error unless you filter on your own
tenant field. Put it in the `where`, inside your `tenantScope`:

```ts
const bucketSize = await candidateScope(() =>
  prisma.patient.count({
    where: { email: "ada@example.com" as never, tenantId: tenant },
  }),
);
```

### Raw SQL

`$queryRaw` and `$executeRaw` are not intercepted: their parameters are written
as given, which means plaintext in an encrypted column. By default they pass
through and call `onRawOperation`; `strictRaw: true` makes them throw.

## Multi-row writes

`updateMany` and `updateManyAndReturn` apply one `data` payload to every row
their `where` matches. The extension sees that payload before the statement
runs, so the value would be encrypted once and the same envelope — byte for
byte — stored on every matched row. The bytes are not a nonce reuse, but on a
column with no blind index the matched rows become visibly equal, which is what
randomized encryption is for. So the shape is refused by default with
`FieldsealNotSupported`. A `where` that pins a unique key, such as
`updateMany({ where: { id } })`, matches at most one row and is served as
usual. Otherwise write the rows one at a time (`update` with a unique `where`),
or say that the shared value is what you mean:

```ts
import { sharedEnvelopeScope } from "@fieldseal/prisma";

await sharedEnvelopeScope(() =>
  prisma.patient.updateMany({
    where: { id: { in: [1, 2] } },
    data: { email: "moved@example.com" as never },
  }),
);
```

The scope lifts the refusal and nothing else: the payload is still encrypted
once, with a fresh nonce, and blind indexes are still derived. It stores the
equality the refusal exists to prevent — opening it is the acknowledgement,
and no later read undoes it. A `null` payload, a payload that touches no
encrypted column, and `createMany` (one payload per row) need no scope.
Construct and await the operation inside the callback: a Prisma promise is
lazy, and one awaited after the callback returns runs outside the scope.

## Limitations

The specification requires every implementation to state these.

- **No protection against a compromised application process.** The keys are
  in that process, so anything the application can read, an attacker inside
  it can read.
- **Logs and caches can hold sensitive data.** An equality lookup sends the
  blind-index value as a query parameter, so database query logs, slow-query
  logs and replication logs record it. Any cache outside the extension holds
  decrypted values.
- **Storage overhead.** Each encrypted value carries 111 bytes of overhead: a
  9-byte value becomes about 120 bytes, or 160 as base64. Across a 20-column,
  100-million-row table the overhead alone is about 220 GB.
- **Argon2id stalls the whole process.** Each derivation takes 44–70 ms, and
  this adapter runs it synchronously, so it blocks the event loop for every
  request in the process, not only the one that asked. Measured: under eight
  concurrent Argon2id lookups, an unrelated query's p99 went from 0.8 ms to
  352 ms. Prefer `"hmac-sha512"` wherever the value is high-entropy. The core
  has asynchronous derivation; this adapter does not use it yet.
- **The KMS is a hard dependency in the read path.** With
  `EnvelopeKeyProvider`, a KMS outage fails every query that needs a key not
  already in the cache.
- **The key cache holds plaintext keys in memory**, exposed to memory dumps,
  core files and swap. Evicted keys are zeroed, but V8 may hold copies and
  garbage-collected memory cannot be locked, so this narrows the exposure
  rather than closing it. The cache's lifetime and use limits are security
  settings. In a server that forks workers, create the client after the fork.
- **Equality is the normalizer's.** A lookup matches values that are equal
  after the index's normalization, such as a different case, not only
  identical strings.
- **A multi-row write cannot randomize per row.** `updateMany` and
  `updateManyAndReturn` encrypt their one payload once, so inside
  `sharedEnvelopeScope()` every matched row stores the identical envelope.
  That is refused by default; opening the scope accepts the equality it
  stores, and no later read recovers per-row randomization.
- **A nested to-one `update` that reads two ways is refused.** On a related
  model with a field named `data` or `where`, a payload such as
  `{ data: { data: value } }` is both Prisma's `{ where, data }` wrapper and a
  bare update of the `data` field, and the extension cannot tell which Prisma
  will take ([#463](https://github.com/fieldseal-dev/fieldseal-spec/issues/463)).
  Write the wrapper as `{ where: {}, data: { … } }`, or give the field an update
  operation, `{ data: { set: value } }`.
- **Writes to `Bytes` columns need a cast**, because Prisma types them by
  storage. For text, `String` with `storage: "base64"` avoids it, at a third
  more space.
- **Every index derives under index-key version 1.** The core lets an index
  declaration name the version of the tenant index key it derives under
  (spec §5.6). The schema annotation has no option for it yet, so the index
  key cannot be rotated through this adapter.
- **No row binding.** A value is bound to its table, column and tenant, but
  not to its row, so someone with database write access can swap encrypted
  values between rows of the same column.

## Learn more

- [`REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/adapters/prisma/REFERENCE.md):
  every query path and its test, the reasoning behind each refusal, how key
  fetching retries, why declarations come from a generator, and development
  setup.
- [Adapter design](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/13-adapter-prisma.md)
  and the [specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md).
- [Reviewer brief](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/16-reviewer-brief.md):
  if you can review the cryptographic design, this is where to start.
- Bugs and interoperability problems:
  [issues](https://github.com/fieldseal-dev/fieldseal-spec/issues).
  Suspected vulnerabilities:
  [`SECURITY.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/SECURITY.md),
  not a public issue.
