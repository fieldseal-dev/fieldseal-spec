# Prisma Adapter Technical Specification

**Date:** 2026-08-08 · **Status:** Draft 1 · **Purpose:** the engineering design for `adapters/prisma` (package `@fieldseal/prisma`), targeting Prisma 7.x. Built on the analysis in `docs/04-orm-adapter-notes.md` §3; the single most important behavioral difference from the existing `prisma-field-encryption` library is the **mandatory throw list** (§4 below) — spec §10.2 requires throwing where that library silently mis-encrypts or drops.

**Conformance target (spec §10.1):** L0 ✅ · L1 ✅ · L2 (b) ⚠️ with mandatory throws · L3 partial (tenant via args/ALS) ⚠️ · L3-row ❌ · L4 ✅ (`$allOperations` is async — best-in-class KMS integration).

**Built as of 2026-08-27:** L0, L1 and L2(b). L2 is served at the two `where` sites §2.0 identifies and refused everywhere the database answers first, which is narrower than the Django adapter's L2 — §2.0 states why, and §6 does not claim parity. L4 and the cross-language producer are the next increment.

**Hard rule (spec §11.3, AD-1):** zero cryptography in this package. It constructs the core's `Fieldseal` client and calls `encrypt`, `decrypt`, `blindIndex`, `isCiphertext` and the async `warm` on it; the client's configuration reflection, `readMode` (`docs/09` §2), on the read path (§3); `validateIndexDeclaration` (`docs/09` §7), so that a declaration the core refuses when the client is built is reported with its model and field; `normalize` for spec §7.5's comparison and §9's message, and the normalizer ids, `NORMALIZER_IDS`, to check a declaration's `normalize` annotation; and `UNICODE_VERSION` for §9's message. The backfill frontend (§10), and only it, also calls `rotate` and, from the core package, `readHeader` (§10.3 item 4). The adapter does not call `unindexableMarker`, which this line used to list: under `bucket` the core's `blindIndex` returns the marker itself (§9). Each is a call spec §11.3 permits; a new one is added here when the package starts making it.

---

## 1. Declaration surface

Prisma has no schema extension point, so declaration is `///` doc comments, read by a **build-time generator** (see the DMMF bullet below — the runtime route this document originally specified does not exist in Prisma 7):

```prisma
generator fieldseal {
  provider = "fieldseal-prisma-generator"
  output   = "../src/generated"
}

/// @fieldseal(table_uuid: "018f3c2e-…")
model Patient {
  id        String @id @default(uuid())
  /// @fieldseal(encrypted, column_uuid: "018f3c2e-…")
  email     Bytes
  /// @fieldseal(index: "email", index_id: "exact", suite_id: "0xFF01", idf: "argon2id",
  ///            normalize: "nfc-casefold-v1", truncate_bits: 15, projected_population: 100000)
  emailBidx Bytes?

  @@index([emailBidx])
}
```

The sibling is `Bytes?` and the model-level annotation sits *above* `model`, which is
where Prisma's parser attaches model documentation.

- **Column type:** `Bytes` (→ `bytea`) is the default and recommendation (spec §3.3). `String` columns with base64 are supported for migration compatibility with `prisma-field-encryption` deployments, gated behind an explicit `storage: "base64"` annotation and the documented 33% overhead warning. This choice covers the *envelope* column only: the blind-index sibling is governed by spec §7.11, where `Bytes` of length exactly `⌈b/8⌉` is a MUST and base64 is not among the alternatives — an index column may be raw bytes or lowercase hex, nothing else, because its bytes are compared rather than round-tripped.
- **Declarations reach the adapter through a build-time generator, not at runtime.** This paragraph previously described reading the `///` comments "from the DMMF at runtime", with a `dmmf` constructor option as the fallback. **That is not possible in Prisma 7** — measured against 7.10.0 on 2026-08-27, and the flag is resolved as *corrected*, not confirmed:
  - `Prisma.dmmf` no longer exists. The generated namespace exports `DMMF` as a **type** only, so the previous design would have read `undefined` without failing.
  - The client's private `_runtimeDataModel` carries the model and relation graph — `{name, kind, type, relationName}` — and **no `documentation` field** on any model or field. The annotations are simply not in it.
  - They survive at runtime only inside `_engineConfig.inlineSchema`, the raw schema text, which is equally private.

  So the two things this adapter needs live in two different places, and neither has a public route. The declarations are therefore read where they *are* available and the route is supported: the package ships a **Prisma generator** (`fieldseal-prisma-generator`), which Prisma spawns at `prisma generate` and hands the full DMMF — documentation *and* relation graph, from Prisma's own parser. It emits one frozen field map that the extension imports.

  Two consequences, both improvements on the original design. A malformed declaration fails **`prisma generate`** rather than the first request, which is the Prisma analogue of Django's startup system checks and is what "never a runtime skip" was reaching for. And the declarations arrive together with the relation graph §2.1's visitor walks, from one source rather than two. An explicit `fieldMap` option remains the escape hatch the `dmmf` option used to be.

- **Prisma 7 removed `url` from the schema's `datasource` block.** Connection configuration moves to `prisma.config.ts`, and the client takes a **driver adapter** in its constructor. Every schema example in this document and in `docs/04` §3 predates that change.

- **A multi-line `///` declaration arrives as one string with embedded newlines**, the `/// ` prefix stripped, so the annotation grammar must handle continuation lines — the example above already spans three.

- **Logical type (`as:`).** The Prisma column type is the **storage** type — `Bytes` because it holds an envelope — so it cannot also declare what the value *is*. Django never needed this: `Encrypted(models.EmailField())` composes an inner field carrying the logical type, and Prisma has no equivalent. Each encrypted column therefore declares one of spec §3.6's eight logical types — `as: "string" | "bytes" | "int" | "decimal" | "float" | "boolean" | "date" | "datetime"` — defaulting to `string`, and the codec renders it exactly as §3.6 pins. `decimal` and `date` were added by G25 (#123). Before them a decimal could only be declared `float`, where it lost precision, and a date could only be declared `datetime`, where Django could not read it back. JavaScript has neither type, so both use a stated convention. A `decimal` is written as a string or a `Prisma.Decimal` and read back as its canonical string; a `number` is refused because it is a binary64 already. A `date` is a `Date` at exactly UTC midnight, and any other instant is refused rather than truncated. A `datetime` whose stored microseconds a `Date` cannot hold is refused on read rather than truncated. The `codec/` vectors (`docs/08` §4.8) pin all of it, and `tests/codec-vectors.test.ts` runs them.

- **The index sibling MUST be declared optional** (`emailBidx Bytes?`). Prisma's generated `create` input requires every non-optional column, so a required sibling would force callers to supply the one value the adapter refuses to accept from them — index bytes are derived. A NULL value also has no index, so the column must accept NULL regardless. The generator refuses a required sibling.
- **The index declares its own suite: `suite_id` is REQUIRED, with no default (spec §7.2, #213).** The index-key context's `suite_id` is the suite the declaration names, never the extension's `writeSuite`; a default taken from the write suite would recreate the coupling the spec removed, so a declaration without one fails `prisma generate` (and a field map without one fails extension construction) with an error naming the model and field and telling the author to state the suite explicitly. The generator reads the literal (`"0xFF01"` or an integer) and the extension passes it to the core's `IndexDeclaration.suiteId` untouched; whether it is registered, 16-bit, and performable is the core's gate (AD-1). It is fixed for the life of the index (spec §7.8), and changing `writeSuite` no longer affects any blind index. **What breaks for existing users:** every index declaration must add `suite_id` and the field map must be regenerated; stored index bytes do not change when the declared suite equals the write suite that was in use. The `client` option does not exist (below), so there is no supplied-registry comparison to extend; `Fieldseal.indexes` reports each index's declared `suiteId`.
- The index sibling is a plain (non-unique) `@@index` column: `truncate_bits` must sit inside the §7.4 band (9–15 bits for P = 100,000), which **mandates collisions** — a `@unique` sibling would reject legitimate distinct emails, which spec §7.10 now forbids outright (G12 resolved 2026-08-09), and the index is a filter, never an answer (spec §7.5).
- Annotation parsing happens once at **`prisma generate`**, producing a frozen per-model **field map**: `{ model → { encrypted, indexes, relations, uniqueKeys, tableUuid } }`, emitted as a committed module the extension imports. **Every model in the schema is emitted, declared or not** — an undeclared model still carries the relation edges the visitor walks (a write can reach an encrypted column *through* it), and a model absent from the map is refused at runtime as staleness rather than passed through, because an unmapped model is a bypass around the pipeline for every declared model it relates to. A malformed annotation fails the generate, never a runtime skip — strictly better than the construction-time error this originally specified, because a schema that cannot be declared correctly never produces a client. The parsed declarations feed core-client construction (§2), where the §7.6 cardinality gate applies: a declared index whose `projected_population` is below 2¹⁰ fails construction unless the extension options carry the explicit, logged `cardinalityOverride` declaration spec §7.6 requires — the override lives in code reviewed by humans, never in a schema comment.

- **A changed declaration is refused at `prisma generate`, against a committed lockfile ([#317](https://github.com/fieldseal-dev/fieldseal-spec/issues/317)).** Changing a `///` annotation produces no migration, and the generator would otherwise rewrite the field map under the new declaration without a word. A changed `column_uuid`, `table_uuid` or `tenant_bound` leaves every stored value undecryptable (spec §6.1, §6); a changed value type or `storage` leaves envelopes in the old type's rendering (§3.6) or the old storage form (§3.3), which reads fail on or misread. A changed blind-index declaration makes equality lookups silently return no rows: spec §7.8 says the IDF, the normalize function, the truncation length and the key-derivation context (which holds `index_id`, the declared `suite_id` and the source's table, column and tenant, §7.2) MUST NOT change once an index is written, and §10.2 forbids an adapter to return such a silent empty result. The Django adapter refuses both at `migrate` (#288, #303). The previously generated field map cannot be the baseline, because it lands in Prisma's `output` folder, which most projects gitignore. So the generator keeps its own baseline: `fieldseal.lock.json`, **committed**, in the schema file's directory, or inside the folder of a multi-file schema (Prisma passes the folder itself as the schema path). The generator block's `lockfile = "<path relative to that directory>"` moves it.

  ```json
  {
    "version": 1,
    "schema": "schema.prisma",
    "tables": {
      "patients": {
        "tableUuid": "018f3c2e-…",
        "columns": {
          "email_bidx": { "kind": "index", "source": "email_enc",
                          "sourceColumnUuid": "6f1d8a52-…", "sourceTenantBound": false,
                          "indexId": "exact", "suiteId": 65281, "idf": "argon2id",
                          "normalize": "nfc-casefold-v1", "truncateBits": 15,
                          "argon2": { "timeCost": 3, "memoryKib": 32768 } },
          "email_enc":  { "kind": "encrypted", "columnUuid": "6f1d8a52-…", "valueType": "string",
                          "storage": "binary", "tenantBound": false }
        }
      }
    }
  }
  ```

  The file holds only what is compared, with stable key order and a trailing newline, so an unchanged schema regenerates it byte-identical and editing `projected_population`, `on_unindexable`, `skewed` or `noun` never touches it. It is compared as parsed, so a lock that differs only in formatting (a CRLF checkout) is neither rewritten nor reported. It carries no generator version, to avoid churn. `schema` names the schema the lock belongs to, relative to the lock: two schemas in one folder would otherwise share one lockfile and each erase the other's baseline, so a generate for a schema the lock does not name is refused, and the message says to give it its own `lockfile` (or, for a moved or renamed schema, to change `schema`).

  *Keyed by physical names.* Tables are keyed by the model's `@@map` name (else the model name), prefixed by its `@@schema` under multiSchema (`auth.users`), and columns by the field's `@map` name (else the field name). So renaming a model or field in Prisma while keeping its `@map` is not a change, and the entry follows it. Keying by `column_uuid` would be wrong for the case that matters: changing a `column_uuid` would read as one column removed and another added, and pass. Two models on one physical table are refused, since the lock could not tell them apart.

  *An index records its source's identity, not its name.* The index key is derived under the source column's context (`indexContext` in `src/context.ts` copies the value context: table, column and tenant), so an index entry records the source's `column_uuid` and `tenant_bound` and compares those. `source`, the source's physical name, is there to be read and is not compared: a renamed source changes no stored index value, and an index repointed at another column shows as a changed `column_uuid`. A change to the source's identity is therefore refused twice, on the column and on each index over it, and accepting it means deleting both entries (PR #318 review: with the source's name alone, deleting the column's entry as told left its index unguarded and silently empty).

  *Compared* (an entry present in both the lock and the schema): a model's `table_uuid` (from one value to a different one); an encrypted column's `column_uuid`, `as`, `storage` and `tenant_bound`; an index's source `column_uuid` and `tenant_bound`, `index_id`, `suite_id`, `idf`, `normalize`, `truncate_bits` and, when both sides are `argon2id`, the Argon2id cost it is derived under; and a column that changes kind between encrypted and index. The cost is recorded as derived: an index that states none is derived under the spec §7.3 minima (3 passes, 32768 KiB; the core's `argon2ParamsOrMinima`), so stating them is no change, and raising either is. *Refused as well:* an encrypted declaration removed from a column that is still in the schema, model gone undeclared included. The column still holds envelopes, and without its declaration reads return them as the value and writes store plaintext beside them. *Let through:* a column or model removed from the schema, an index declaration removed (as in Django, the column is no longer queried), anything added, `table_uuid` going between absent and a value, and every attribute not listed.

  *On a refusal* `prisma generate` fails and writes neither the field map nor the lock. Every refused change is reported at once, each naming the model, field and `table.column`, the attribute with its old and new value, and why, citing §7.2 for what is in the index's context and §7.8 for the rest. The supported route for a changed index is a new index beside the old one, under a new `index_id` and declared `building` until a reindex run has filled it, then the switch once `tools/backfill/PROCEDURE.md` §13.4's four conditions hold (§1.1, [#315](https://github.com/fieldseal-dev/fieldseal-spec/issues/315)); a declaration changed under the same `index_id` is never it. The message says to fill the new index with a reindex run, this package's `fieldseal-prisma-backfill reindex` (§10.6 step 4) or another frontend's over the same database, such as the Django adapter's `manage.py fieldseal_backfill reindex` ([#329](https://github.com/fieldseal-dev/fieldseal-spec/issues/329)); for an identity change the values must be re-encrypted by other means, or the data moved to a new column, and an index over it rebuilt. An index refused because its source kept its name and changed its `column_uuid` or `tenant_bound` gets that note and not the route, even when its own declaration changed in the same edit: its stored values are stale with the source's, a reindex run never rewrites a present value (`PROCEDURE.md` §13.2) and reads each source value under the new identity (§13.3). An index moved to another source is a repoint, and keeps the route, only when the old lock already held that source as an encrypted column under the `column_uuid` and `tenant_bound` the index now records, so its values were written under the identity a reindex run reads them with. Its old index is not a sibling to delete or mark `building`: it belongs to the old source, which keeps it for as long as it needs equality, and the message says so, as Django's does for a repointed `EncryptedIndex` (`docs/12` §6, the #303 row). An index moved to a source the old lock did not hold under that identity is refused with the note and not the route, since the lock cannot tell a column renamed or added in the edit from one whose identity changed: a source renamed physically in the same edit as its identity change reads that way, and so does a repoint at a column whose identity changed, or that was renamed or added, in the same edit. A sentence after the note says so, and says that when the column's identity did not change its values are not stale: the route is then a new building index over it, filled by a reindex run and switched once §13.4 holds. Taken that way, the index keeps its old source and `index_id` and the new index is a new column, so no recorded entry changes and none is deleted; deleting the repointed entry under its old `index_id` instead would record a declaration its stored values were not derived under, and equality would silently return no rows ([#342](https://github.com/fieldseal-dev/fieldseal-spec/issues/342), PR #344 review). The escape hatch is to delete the entry (the message names the path, e.g. `tables["patients"].columns["email_bidx"]`) from the lockfile and run `prisma generate` again. That is the operator's reviewable statement, in a diff, that the stored values were rebuilt or re-encrypted by other means; the new declaration is then recorded. A changed `table_uuid` is accepted by deleting the table's entry, since it changes every column and index in the table.

  *Writes.* The lock is written before the field map, so if the schema folder is read-only the field map is left as it was too. A generate that creates or updates the lock needs write access to that folder; one that leaves it unchanged writes nothing there.

  *First adoption.* With no lockfile, the generator creates one; commit it. It also says so on stderr, but Prisma 7.10.0 relays a generator's stderr only inside a failure or under `DEBUG` (measured), so on a successful generate the new file shows up in `git status`, not in the output. The same holds for the note that the lock was updated, which counts the entries added, removed and rewritten. A lockfile that is unparseable, has an unknown `version`, has the wrong shape or an unknown key fails the generate with an error and is never treated as missing.

  *What this does not cover.* A `fieldMap` supplied by hand to the extension bypasses the guard entirely. The guard runs only at `prisma generate`: a field map that is edited, or generated by an older build, is not checked. A build that generates without the lockfile (a Dockerfile that copies `schema.prisma` but not `fieldseal.lock.json`) is a first adoption and checks nothing: copy the lock with the schema. A column added without committing the updated lock is unprotected until the lock is committed. A column renamed physically (a field without `@map` renamed, or its `@map` changed) in the same edit as a change to its identity reads as one column removed and another added: nothing in the lock can tell it from a new column. With no index over it, it passes. An index over it is refused, since the index records the source's identity, and gets the note for an index stale with its source rather than the route ([#342](https://github.com/fieldseal-dev/fieldseal-spec/issues/342)); the column's own change is still not reported. Removing a column and later adding it back differently passes both steps, as in Django (`docs/12`, cost 4). Deleting the whole lockfile resets the baseline, and shows in review as a deleted file.

### 1.1 Building indexes (`building`; spec §7.8, [#330](https://github.com/fieldseal-dev/fieldseal-spec/issues/330))

Spec §7.8 says a change to an index's IDF, normalize function, truncation length or key-derivation context is a new index, and that rebuilding one keeps the old index serving until the new one is complete and verified. `tools/backfill/PROCEDURE.md` §13 ([#326](https://github.com/fieldseal-dev/fieldseal-spec/pull/326)) names the two roles, the **serving** index, which equality lookups use, and the **building** index, which every write derives and stores and nothing queries, and leaves how an adapter declares them to its binding doc. This is Prisma's. The Django adapter's is `docs/12` §1.3.

```prisma
/// @fieldseal(encrypted, column_uuid: "018f3c2e-…")
email       Bytes
/// @fieldseal(index: "email", index_id: "exact", suite_id: "0xFF01", idf: "argon2id",
///            normalize: "nfc-casefold-v1", truncate_bits: 15, projected_population: 100000)
emailBidx   Bytes?
/// @fieldseal(index: "email", index_id: "exact-v2", suite_id: "0xFF01", idf: "argon2id",
///            normalize: "identity", truncate_bits: 15, projected_population: 100000,
///            building: true)
emailBidxV2 Bytes?
```

- **The declaration.** `building: true` or the bare flag `building` on an index sibling makes it building; absent, or `building: false`, it serves. A column has at most one serving sibling and any number of building ones, each under its own `index_id`. A column whose only siblings are building is allowed: that is a first index over a column that already holds envelopes, which has to be filled before it can serve. The generator refuses the rest (§4.1's table).
- **Every write derives every index** under its own declaration, through the same write pass as the serving one, so every path §6 lists (`create`, `update`, the many-row writes, `upsert`, nested writes) fills it (`tests/bulk-index.test.ts` runs each top-level path over a building index), and each sibling is NULL exactly when its source is (spec §10.2). A building sibling written by hand is refused like a serving one, and reads strip it unless `exposeIndexColumns`.
- **Lookups use the serving index only.** The equality rewrite reads the serving sibling and no other. A column whose only index is building refuses equality and `in` with a message that says the index is still building and names it, rather than answer through a column the reindex has not filled; a filter that names a building sibling directly is refused as for any sibling. The test suite measures why: after a switch made before the fill, an equality lookup for a row the reindex had not reached returned no rows and raised nothing.
- **Overrides.** The §7.6 and §7.2 overrides are per index. On a column with more than one index an override names its index with `indexId`, and one that names none, or names an `index_id` the field does not declare, is refused at construction rather than applied to every index. Every index, building ones included, is registered with the core and passes its construction-time gates.
- **The switch** is a declaration change: drop `building` from the new sibling, and delete the old one or mark it `building`. It changes no stored value. For an index repointed at another source, the new index is declared over the new source and the old one is not its sibling: it stays the old source's own for as long as that source needs equality, and its declaration and column go once it does not, which is what the refusal says for a repoint (§1, [#342](https://github.com/fieldseal-dev/fieldseal-spec/issues/342)). The lockfile (§1, #317) records each index column's declaration and not its role, so it accepts the switch, and refuses a building declaration changed under its column as it refuses any other. When the two indexes normalize differently, the switch changes what an equality lookup matches. The switch waits for all four conditions of `tools/backfill/PROCEDURE.md` §13.4, each for that column and that index: (1) a `reindex` run targeting the index completed with the column's `values_failed` at zero; (2) every application process derived the index before that run started; (3) a second such run, started after the first completed, completed with the column's `values_written` and `values_failed` both zero, which finds a row written behind the first run's cursor without the index; and (4), a SHOULD, §13.5's sample check reports no mismatch and no failure. An operator who switches after one clean run misses, with nothing raised, every row a process still on the old field map wrote without the index; conditions 2 and 3 are what catch it. The refusal for a building-only column names §13.4 the same way.
- **The field map is version 3**, which adds `building` to an index. The extension still reads a version-2 map, which holds no building index, and refuses any other version at construction.

**Filling the building index.** Rows written before the building sibling was declared hold NULL there, and only a `reindex` run (`tools/backfill/PROCEDURE.md` §13) fills them. This package's backfill frontend runs it since step 4 of §10.6 (2026-12-05, [#390](https://github.com/fieldseal-dev/fieldseal-spec/issues/390)): `fieldseal-prisma-backfill reindex MODEL --target FIELD=INDEX_ID`, and `--check` for §13.5's sample check. Another frontend's run against the same database, such as the Django adapter's `manage.py fieldseal_backfill reindex` ([#328](https://github.com/fieldseal-dev/fieldseal-spec/issues/328), `docs/12` §7), fills it the same way. Either way the switch waits for §13.4. A frontend reading this adapter's declarations learns which index serves from the field map: `building` marks the ones that do not.

## 2. Extension architecture

One Prisma Client Extension with a single **top-level** `query.$allOperations` component (the only component that can touch writes and filters — `docs/04` §3).

**Top-level, not under `$allModels`** — measured against Prisma 7.10.0 on 2026-08-27, and it is the difference between seeing raw operations and not. `query.$allModels.$allOperations` wraps model operations only; `$queryRaw` and `$executeRaw` are client-level and never reach it, so pipeline step 1 below is unreachable from there and `strictRaw` would silently do nothing:

```ts
export function fieldsealExtension(opts: {
  keyProvider: KeyProvider;        // the extension CONSTRUCTS the core client itself (mirrors the
  readMode?: ReadMode;             // Django adapter, docs/12 §7): only the extension sees the parsed
  allowedSuites: number[];         // schema annotations, so only it can hand the core the complete
  writeSuite: number;              // IndexDeclaration registry that construction-time validation
  cardinalityOverride?: { table: string; field: string; reason: string;
                          approvedBy: string; date: string }[];   // spec §7.6 logged override
  fieldMap: FieldMap;              // the generator's output; replaces the `dmmf` option,
                                   // which had nothing to read in Prisma 7
  tenant?: (args, model, operation) => Uint8Array | null;   // or AsyncLocalStorage accessor
  strictRaw?: boolean;             // default false: raw ops pass through with a warning hook
}): PrismaExtension
```

There is no `client` option: a pre-built core client cannot contain declarations parsed from the schema, and a split registry (some indexes in the client, some in the extension) is a configuration drift with no way to notice it. **This decision is unchanged by G18 but its justification is narrower than it was.** It previously read as though verifying a supplied client were impossible; it is not, as of `docs/09` §2's *Configuration reflection* clause — `Fieldseal.indexes` reports the validated registry and the Django adapter's E006 now checks exactly that. Removing the option here remains the right call for a different reason: this extension always parses the schema, so a supplied client would be a second source for declarations that already have one, and no deployment need is served by it. That is a design choice, not a constraint. Worth recording that until 2026-08-26 it *was* a constraint in this language and not merely in this adapter: the TypeScript core's configuration lives behind a `#`-private field on a frozen instance, so an extension had no way to read a supplied client's registry well or badly, while the Python adapter could at least have reached into `_indexes`.

There is no `cache` option either. The §5.5 cache policy belongs to the key provider (`docs/09` §2, §8.3): the deployment hands its `CachePolicy` to its own `EnvelopeKeyProvider` and passes that provider in as `keyProvider`. So one provider means one cache, one `max_uses` budget per DEK and one `capacity` across every client the extension builds from it.

Pipeline per operation:

```
1. model === undefined (raw ops)  → passthrough (+ warning hook) or throw if strictRaw
2. look up field map; nothing encrypted on this model → passthrough
3. ANALYSE pass: walk args once — refuse the forbidden shapes (§4) and plan the
   rewrites. One walk, so a refusal and a rewrite can never disagree about what
   a `where` site is. Then the step-4 walk in check mode, for the payload
   refusals (§2.1's multi-row shape among them): no key, no mutation.
4. WRITE pass: walk data/create/update/upsert trees, encrypt declared fields,
   derive + set sibling index fields
5. WHERE pass: rewrite equality/in predicates on encrypted fields onto sibling
   index fields (blind_index of the plaintext parameter), recording one §7.5
   obligation per rewrite
6. await query(args)              // async — KMS warm-up can await here (L4)
7. READ pass: decrypt declared fields in the result tree (recursively, since
   include nests relations)
8. RE-VERIFY pass: discharge the obligations — decrypt-and-compare and drop
   collision rows (spec §7.5 — the index is a filter, never an answer)
```

### 2.0 Which `where` sites step 8 can reach (measured, 2026-08-27)

Steps 5 and 8 are one feature, and the question that decides its scope is the
Django LIMIT audit's (`docs/07` §7) asked of Prisma: **who answers this query
before §7.5 runs?** Measured against 7.10.0 (local audit
`internal/prisma-l2-audit-2026-08-27.md`, **not in the repo** — `internal/` is
gitignored; the durable evidence is the test suite, which pins every number
cited here in `tests/prisma-private-api.test.ts`, `tests/l2.test.ts` and
`tests/l2-refusals.test.ts`): exactly **two** `where` sites in
Prisma's surface select rows that come back to the extension:

1. the top-level `where` of **`findMany`**, and
2. a relation `where` under **`include`/`select`**, whose matched rows arrive
   nested inside their parents (at any depth; a to-one hop may sit in the path
   even though a to-one's own `where` is not a filter).

Everywhere else the database computes the answer and only the answer comes back:
`count` → a number, `aggregate` → an object, `groupBy` → groups, `updateMany` /
`deleteMany` → a count, `update` / `delete` / `upsert` → the row they chose,
relation filters → the *parent* rows, `_count` → a number. Spec §10.2 settles
all of them in one clause: an adapter that cannot guarantee the rewrite, *"or a
filter path its interception surface does not reach"*, MUST reject.

**The `findFirst` LIMIT hazard (pinned, 2026-08-27; resolved as *refuse*).**
`findFirst` reaches the extension carrying **only `where`** — Prisma applies the
`LIMIT 1` *below* the extension, invisibly in `args`. So an index-rewritten
`findFirst` has the database return **one candidate** before the §7.5 re-verify
pass can run: a §7.4 collision comes back as a wrong row, and a true match that
sorted behind it comes back as `null`. This paragraph previously said the
adapter MUST rewrite it "as an over-fetch (`findMany` + verify + first) or
refuse". **The over-fetch is not available**, measured the same day:

```
prisma.patient.findFirst({ where: …, take: 3 })
→ Input error. The 'findFirst' operation cannot be used with a 'take'
  argument that isn't 1 or -1
```

and an extension cannot turn one operation into another — `query` is bound to
the operation it was invoked for, and a `query` component has no client handle.
So `findFirst`/`findFirstOrThrow` over a rewritten predicate is **refused**, and
the refusal names `findMany` as the shape to run instead. Both halves are pinned
in `tests/prisma-private-api.test.ts`.

**Consequence for the coverage claim, stated plainly:** this adapter's L2 is
narrower than the Django adapter's. Django serves `count()`, `exists()`, `get()`
and `first()` by materializing the bucket inside its own `QuerySet`; a Prisma
extension cannot, so those are refusals here. The matrix in §6 says so rather
than implying parity.

**The hazards that travel with a rewritten filter.** `take`, `skip`, `cursor`
and `distinct` are applied by the database to the candidate set *before* §7.5
shrinks it, so each is refused at the level carrying the obligation — and only
at that level: a `take` on the parent of a *nested* obligation is served,
because dropping child rows cannot change which parents matched. `distinct` is
measured rather than assumed: `findMany({ distinct: ["plainName"] })` over four
rows returned three, so the dedup had already run and the row it discarded
cannot be recovered by dropping the one it kept.

**An encrypted term under `OR` or `NOT`** is refused for the Django reason: a
returned row may be present because the *other* branch matched, so a failed
check is not a sound reason to drop it, and deciding correctly would mean
evaluating the whole predicate in application code. `AND` is fine — every
returned row satisfies every term.

**§7.5 needs the column it verifies against**, and three things take it away: a
`select` that does not name it, a query-level `omit`, and a **client-level**
`omit` passed to `new PrismaClient({ omit: … })`. The third is invisible in
`args` (measured: the operation arrives as a bare `{ where }` and the row simply
comes back without the key), so the check runs on the **returned row** rather
than on the arguments — that catches all three and fails closed on the one that
cannot be predicted.

### 2.2 The §7.5 opt-out: `candidateScope(fn)`

Django's escape hatch is a queryset method (`docs/12` §3.2, decision C). Prisma
has nothing to chain — an operation is one call with a plain arguments object —
so the scope is a callback, in the same shape and for the same reason as
`tenantScope`: an `AsyncLocalStorage` survives `await`.

```ts
const approximate = await candidateScope(() =>
  prisma.patient.count({ where: { email: v } }),
);
```

Inside it nothing is recorded, step 8 does not run, and every shape §2.0 refuses
is served over the §7.4 bucket. Django's rule on what an escape hatch lifts
holds here: it hands over the *verification* family, **not** the G20 family,
because bucket semantics are a meaningful thing for a caller to accept and
ciphertext order has no semantics to accept.

Three decisions worth recording:

- **It lifts mutations too** — `deleteMany` inside the scope deletes the whole
  bucket. That is parity with Django, whose `.candidates().delete()` does the
  same today; refusing here would be a silent divergence between two shipped
  adapters, which is the failure G23 was filed about. The consequence is
  measured in the test suite and stated in the README, not softened.
- **It does not lift negation, in any position** — `not`, `notIn`, a term under
  `NOT`, or the relation filters `none` and `isNot`. **G24 ([#100](https://github.com/fieldseal-dev/fieldseal-spec/issues/100)) decided
  this on 2026-09-06**, in this adapter's direction, and spec §10.2 now carries
  it as a MUST NOT scoped by *position* rather than by operator: an
  encrypted-column predicate is refused wherever a *wider* index match set
  yields a *narrower* result. The scope hands the caller §7.5, and §7.5 is a
  filter obligation — dischargeable from a superset, not from an exclusion,
  because the rows the database removed are not among the ones handed over.
  **The decision cost this adapter two shapes it had been lifting**, which the
  issue did not know about: `NOT` was gated on `verify` alongside `OR`, and the
  negating relation wrappers rode in on the relation-filter family. `OR`,
  `some`, `every` and `is` all widen when the bucket widens, and stay lifted.
- **It must await inside the scope.** A Prisma client method returns a lazy
  promise that dispatches nothing until something calls `.then`, so a
  synchronous `storage.run(true, fn)` would exit the scope before the query ran
  and re-verify anyway — an opt-out that silently does nothing, which is worse
  than not having one. Found by the first draft doing exactly that; the
  "measures why" tests fail if it regresses.

**Refusal honesty on a column with no bucket (G24 review round, item 5, 2026-09-08).** The refusals in this section justify themselves with §7.4 bucket mechanics — an exclusion drops the whole bucket, a database-answered operation computes over one, an `OR` branch leaves a candidate §7.5 cannot decide — and each is checked *before* the column is checked for having an index at all. On a column with no declared index, that justification described a bucket that is not there, and the remedy it prescribed (run the positive form instead) is refused on its own account. **The check order is deliberate and unchanged**: reversing it sends a caller to run a schema migration for a shape that is refused *with* the index too. So the fact travels in the message — the refusal names the real reason first, keeps the position rule as an explicitly counterfactual second half, and points at the fallback that works either way (fetch, then filter after decryption). Spec §10.2 states this principle as two instances rather than one clause — the G23 bytes-computation sentence and the G24 escape-hatch sentence — and this is a third instance implemented without one. The `contains`-class operators are already refused ahead of everything else in `scalarFilter`, so §7.1 needed no second correction here.

### 2.1 The args-tree visitor — typed, not string-surgery

`docs/04` §3 calls the existing library's JSON-path approach "the correctness cliff." This adapter's visitor is **schema-driven**: it walks the args tree *guided by the DMMF model graph* (which relation fields exist, which scalars are encrypted), so nested `create`/`connectOrCreate`/`upsert`/nested `update` under relation keys are visited by construction rather than by path-pattern luck. Every leaf it cannot classify against the schema is a **hard error**, not a passthrough — unknown arg shapes fail closed.

Write-tree coverage (each an explicit visitor case + test): `create.data`, `createMany.data[]`, `update.data`, `updateMany.data`, `upsert.create/update`, nested relation writes (`data.<rel>.create|createMany|update|updateMany|upsert|connectOrCreate.create`), and `set`/`unset` forms on supported field types.

**A multi-row payload is refused, not approximated ([#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250), 2026-11-03).** `updateMany` and `updateManyAndReturn` carry one `data` payload for every row their `where` matches, and the extension sees the payload before the engine sees the statement, so the value would be encrypted once and the same envelope stored byte for byte on all matched rows. Spec §3.1 and §4.4 draw a fresh nonce and `msg_seed` per write; the statement is one write, so the bytes are not a nonce reuse (key, nonce, plaintext and context are identical) — but on a column with no blind index the matched rows become visibly equal, which is what randomized encryption was bought to prevent. Prisma offers no per-row payload for the shape, so §10.2's throw-rather-than-degrade applies: `src/visitor/write.ts` refuses at the encryption point (where the same `unwrapSet`/`undefined`/`null` rules already live), naming the column, the statement, the clause and the alternative (`update` with a unique `where`, or the scope). The refusal is carried down the relation graph, so a nested `updateMany` names itself rather than the operation above it; it fires before the statement is dispatched, and the journaled args tree means nothing is written. **It fires before any key work, too (2026-11-04):** the extension runs the same write walk once in a check-only mode at its refusal step (§2, step 3), so a refused payload is refused before any of its columns is encrypted — measured with a cold `EnvelopeKeyProvider`, a nested `updateMany` under an `update` that also writes `Patient.email` was refused after two KMS unwraps (the scope's data key and index key) until then, and after none since. One walk in two modes, not a second walker, so the refusal and the encryption cannot disagree about which nodes are payloads. **A `where` that pins a unique key is not the shape (2026-11-04):** when it holds a non-null scalar equality on every column of one `@id`, `@unique`, `@@id` or `@@unique` — in the `where` itself or under `AND`, never under `OR` or `NOT`, and not with `mode: "insensitive"` — the statement matches at most one row, so its one draw is that row's own and it is served. That is Prisma's usual "update if it exists" (`updateMany({ where: { id } })`, which does not raise P2025), and refusing it pushed callers into the scope for a statement that shares nothing. The generator emits each model's `uniqueKeys` for the check; the field is optional, so a map emitted before it loads without a version bump, carries no keys, and keeps every `updateMany` refused. A `where` the check does not recognise answers "might match many", so its mistakes cost a refusal, never a shared envelope.

The opt-in is **`sharedEnvelopeScope(fn)`** (`src/multiwrite.ts`), an `AsyncLocalStorage` scope in the same shape as `candidateScope` — an extension sees `(model, operation, args)` and has no caller object to hang a flag on, so a callback is the only handle. It lifts the refusal and **nothing else**: the payload is still encrypted once with a fresh `msg_seed` and nonce, index siblings are still derived, and there is no second code path. That is the cost and the reason it is a separate scope: `candidateScope` hands back a superset the caller can narrow, whereas the loss here is in the stored bytes and no later read recovers per-row randomization. `null`, a payload touching no encrypted column, and `createMany` (one payload per row, so each draw is its own) are served without the scope.

Where-tree coverage: `where.<field>` shorthand equality, `where.<field>.equals`, `.not` (scalar form), `AND`/`OR`/`NOT` arrays recursively, relation filters (`some`/`every`/`none`/`is`/`isNot` — **and the unwrapped to-one form**, where the target's where sits directly under the relation key) recursively, **the filters nested relation writes carry** (`update`/`updateMany`/`upsert`/`connectOrCreate` `where`, `deleteMany`'s payload, and the `connect`/`disconnect`/`delete`/`set` unique inputs — walked exactly as the top-level where is, because the write pass encrypts their payloads and must never touch their filters), `cursor.<field>` (rejected — cursor on randomized ciphertext is meaningless; see §4), and `findUnique.where` naming an encrypted or index field (rejected — Prisma requires a unique column there, and neither randomized ciphertext nor a collision-mandated truncated index can be unique, which §7.10 now states normatively per G12; the shape to run instead is `findMany` with equality + re-verify, and take the first row).

**Walked is not the same as rewritten, and this list previously conflated them.** Every shape above is *visited*; §2.0 decides which of them can be *served*. The two the earlier draft got wrong:

- **Relation filters are not rewritten** (`some`/`every`/`none`/`is`/`isNot` and the unwrapped to-one form). The rewrite would land in a join or subquery the database resolves, and only the *parent* rows come back — §7.5 re-verification needs the encrypted column's decrypted value, which lives on the other model. They are refused, with the join to run instead named in the message: query the owning model directly (keeping the column in the projection, or there is nothing to verify against) and filter by the resulting ids. Django refused the same analogue for the same reason (`docs/12`, `_refuse_traversal`), and spec §10.2 requires it rather than permitting it — *"a filter path its interception surface does not reach"* MUST be rejected. This closes the open item the plan carried as "the relation-filter case still needs deciding": it is settled by §10.2's existing text, not by a new spec decision, so no gap issue was filed.
- **`.not` is not rewritten either**, and neither is `notIn` — see the §4 table and **G21 ([#87](https://github.com/fieldseal-dev/fieldseal-spec/issues/87))**, now closed in favour of the refusal this adapter already shipped, with spec §7.10 and §10.2 stating the rule generally. **G24 ([#100](https://github.com/fieldseal-dev/fieldseal-spec/issues/100)) closed that question on 2026-09-06 in this adapter's direction**, and generalised it: no hatch lifts negation, in either adapter, in any position — the Django adapter's `.candidates()` lifted `exclude()` and was changed to match. The exclusion drops rows §7.5 never sees, and a filter's false positives are recoverable where an exclusion's false negatives are not.

## 3. Read path

Decryption happens on the awaited result (step 7), not via `result.compute` — computed fields cannot be used in `where`/`orderBy` and cannot replace stored values (`docs/04` §3). The visitor mirrors `include` nesting using the DMMF relation graph. Because `select`/`include` cannot be mutated by extensions (`docs/04` §3, Prisma docs verbatim), there is no hidden-column problem for values (ciphertext lives in the field's own column), but **sibling index columns appear in results**: the read pass strips `*Bidx` fields from returned objects unless `exposeIndexColumns: true`, so application code never accidentally depends on index bytes.

**Re-verification compares under spec §7.5's rule (G19 [#78](https://github.com/fieldseal-dev/fieldseal-spec/issues/78), resolved 2026-08-26):** `normalize(stored)` against `normalize(queried)` under the index's declared normalizer, on the normalizer's output bytes — using the core's public `normalize`, never a reimplementation. The extension MUST document the consequence §7.5 states: on a non-`identity` column an equality filter is equality under that normalizer (a query for `ada@example.com` can return `Ada@Example.com`), and no second, differently-folded equality may be offered — which is the reason `mode: "insensitive"` is on the §4 rejection list rather than being mapped onto the index.

Read modes: core modes apply as-is; `permissive` and `readonly` fire the extension's `onPlaintextRead` hook with model/field (never the value) per spec §10.3. The hook is the per-field form of the core's plaintext-read count, which `tools/backfill/PROCEDURE.md` §8's cut-over gate relies on, so it fires at the core's own point: after `decrypt` returned and only when its operand was not an envelope, before the codec renders the value. A `strict` read, a reserved format version in a binary column (`UNKNOWN_FORMAT_VERSION`) and a read refused before the core (a tenant-bound read with no tenant) are not counted; a passed-through value the codec then refuses is. In a `base64` column a stored text whose decode is a reserved version is handed to the core as the text's own bytes, so it is ordinary legacy text: passed through and counted, as in the Django adapter. One consequence the hook shares with the core's count: a read retried after a key miss (§5, L4) runs the pass again and counts its legacy values again, so the count can exceed the reads, never fall short of them. **A hook that fails does not fail the query,** which the core has already counted Until 2026-11-19 a throwing hook rejected the read ([#298](https://github.com/fieldseal-dev/fieldseal-spec/issues/298)). This covers a throw and the rejection of an `async` hook. A thenable the hook returns is now subscribed to with `.then`, so a lazy thenable, such as a `PrismaPromise`, now runs. The first failure per `fieldsealExtension()` call (one core client each) is reported through `onWarning` as an adapter-side `{ kind: "plaintext-read-hook-failed", message, error }` (the message names the model and field, never the value), or through `console.error` when no `onWarning` was given, because the core's default `onWarning` is a silent no-op; later failures are counted, not reported, and `plaintextReadHookFailures(extension)` returns the count, the first included, each failed call of an L4 retry counting and an async rejection counted when it settles. The guard covers the adapter's own warning only, whether `onWarning` throws or is `async` and rejects: an `onWarning` that throws on a core warning (such as `"plaintext-read"`) still rejects the query, as it did before. This is the Django adapter's rule for a failing `plaintext_read` receiver (`docs/12` §4, [#295](https://github.com/fieldseal-dev/fieldseal-spec/issues/295)). It widens the extension's `onWarning` parameter type to `ExtensionWarning`; the core client is still handed only core warnings. The extension does not pass the core's `metrics` through, so the core's count is observable only as `onWarning`'s `"plaintext-read"` kind. Until [#293](https://github.com/fieldseal-dev/fieldseal-spec/issues/293) (2026-11-19) it fired before `buildContext` and `decrypt`, with no check of the mode, and counted all of those; `tests/plaintext-read-hook.test.ts` holds it to the core's count case by case.

## 4. The mandatory throw list (spec §10.2 — normative for this adapter)

Rationale per case is the verified failure mode in `docs/04` §3: un-rewritten filter shapes get the *value encrypted instead*, silently returning zero rows. The rule: **nothing on this list may silently degrade, and nothing may be downgraded to a warning.** Two rows have an explicitly specified alternative to throwing — `in:` upgrades to an index rewrite when an index is declared, which spec §10.2 explicitly permits as of G13 (see the note below the table; the permission is `in:` only, never `notIn:` — G21), and raw ops (whose SQL the extension cannot inspect) default to passthrough + warning hook with `strictRaw` opting into the throw. Every other row throws `FieldsealNotSupported` unconditionally, with the field name, the shape, and the honest fallback from spec §7.10.

| Shape on an encrypted field | Why |
|---|---|
| `in:` with **no declared index** | Not rewritable — throw. With a declared index this upgrades to a rewrite (below) |
| `notIn:`, and the scalar `.not`, **with or without a declared index** | Unconditional throw. This row read `in:`/`notIn:` together until G21 [#87](https://github.com/fieldseal-dev/fieldseal-spec/issues/87) closed: spec §7.10 has no row for negated membership and §10.2's permission is scoped to `in:`, so this document was extending a permission the specification never granted, on a citation that did not cover it. The adapter shipped the refusal from the start — the table was the thing that was wrong |
| `contains:`, `startsWith:`, `endsWith:`, `search:` | No substring/prefix over ciphertext (spec §7.1; prefix only via a declared §7.9 index, out of v0 scope) |
| `lt/lte/gt/gte:` | No order over ciphertext (spec §4.7) |
| `mode: "insensitive"` | Case folding is the normalizer's job, not the query's |
| `orderBy` naming an encrypted field | The existing library deletes it with a `console.error` — this adapter throws (spec §10.2 named this case for Prisma from the start; G20 ([#80](https://github.com/fieldseal-dev/fieldseal-spec/issues/80)) generalized it to every ORM, alongside grouping, `DISTINCT` and aggregates over ciphertext — the extension's visitor must refuse those shapes too) |
| `distinct`, `groupBy.by`, `having` on an encrypted field | Grouping by randomized ciphertext is meaningless (index-column grouping with the §7.10 collision caveat is the documented alternative) |
| `aggregate` (`_min`/`_max`/`_sum`/`_avg`) on an encrypted field | Spec §7.10 — the shapes that read envelope bytes. Plain `_count: { field: true }` is deliberately **not** here: it reads null-ness alone and is served, exact under §10.2's NULL-preservation invariant (G23, [#89](https://github.com/fieldseal-dev/fieldseal-spec/issues/89)) |
| `cursor` on an encrypted field | Pagination on ciphertext is incorrect (spec §7.5) |
| Raw ops (`$queryRaw`, `$executeRaw`) when `strictRaw: true` | Parameters are never encrypted by any ORM (spec §10.2); default is passthrough + warning hook, strict deployments opt into throwing |
| `findUnique` naming an encrypted or index field | Neither can be unique (spec §7.10, G12); the shape to run is `findMany` + equality + re-verify, and take the first row. Structural, so `candidateScope` does not lift it |
| `where.<encrypted>` with **no declared index** | Equality without an index cannot be served (randomized suite) — throw with "declare a blind index or filter after fetch". Not lifted by `candidateScope`: there is nothing to rewrite onto |

**The L2 rows — refused because the answer is computed before §7.5 can run** (§2.0 has the measurements; `candidateScope` lifts these, which is what it is for — *except* the two rows marked below, where the position is a negation and G24 ([#100](https://github.com/fieldseal-dev/fieldseal-spec/issues/100)) forbids lifting it):

| Shape carrying a rewritten equality | Why |
|---|---|
| `findFirst` / `findFirstOrThrow` | The `LIMIT 1` is applied below the extension and cannot be widened (`take` must be 1 or -1) — the database returns one candidate |
| `count`, `aggregate`, `groupBy` | Answered over the §7.4 bucket; an extension cannot turn them into a row fetch. Measured: 2 where the verified answer is 1 |
| `updateMany`, `deleteMany`, `update`, `delete`, `upsert` | The statement acts on rows that never come back. Measured: `deleteMany` removed 2 of 2, one of them holding a different value |
| `take` / `skip` / `cursor` / `distinct` **at the level carrying the obligation** | Applied to the candidate set before §7.5 shrinks it. A `take` on the *parent* of a nested obligation is served |
| An encrypted term under `OR` | A returned row may be there because the other branch matched; §7.5 cannot attribute it |
| An encrypted term under `NOT` — **not lifted by `candidateScope`** | The same, plus the negation asymmetry: a widened bucket *removes* rows from the answer. Tracked in its own slot rather than read off the combinator, because under `OR: [{ NOT: … }]` the `OR` claims that slot first and the negation would otherwise never be seen (G24) |
| Relation filters (`some`/`every`/`is`, unwrapped to-one) | Resolved as a join or subquery; only the parent rows come back (§2.1) |
| Relation filters `none` / `isNot` — **not lifted by `candidateScope`** | The same, plus: both are negations. A parent whose child merely collides is removed from the answer, and no operation on the returned parents puts it back (G24) |
| `_count` whose relation filter names an encrypted field | Computed in the database |
| A projection that drops the column being verified (`select`, query `omit`, client-level `omit`) | §7.5 has nothing to compare. Checked on the **result**, because the client-level form never appears in `args` |

`in:` with a declared index is rewritten to `emailBidx: { in: [bidx(v1), bidx(v2), …] }` — membership is exactly what spec §7.10 supports ("N indexes OR'd"), and it is the one shape the existing library breaks on that this adapter upgrades rather than merely rejects. **Conflict resolved (G13, issue #13, 2026-08-09):** §10.2's Prisma bullet now scopes its MUST — reject `in:` *unless* the adapter rewrites it to the declared blind index with §7.5 re-verification, and reject whenever the rewrite cannot be guaranteed (no declared index, or a filter path the interception surface does not reach). This adapter's rewrite is conformant to §10.2's letter as of that change, so the coverage matrix no longer carries it as a deviation. `contains:`/`startsWith:` stay unconditional rejections, and §10.2 now says explicitly that a §7.9 prefix index is queried through its own declared predicate rather than by rewriting `startsWith:` — do not add that rewrite here.

## 4.1 Declaration checks (the Django §5 analogue)

`docs/12` §5 gives Django a table of `Exxx`/`Wxxx` system checks that run at startup.
Prisma has no check framework, and this adapter answers the same need **one step
earlier**, at `prisma generate`, where a schema that cannot be declared correctly never
produces a client at all. Every problem in a schema is reported in one run, not the first
one found.

Deliberately **no `Exxx` identifiers.** Those are `django.core.checks` message ids, not
exception codes, and Django's own *runtime* refusals carry none either. Identity here is
the message, which must name the site (`Model.field`), the rule, and the fix.

| Refused at `prisma generate` | Why |
|---|---|
| No `table_uuid` on a model with an encrypted column | Spec §6.1 binds key derivation to the surrogate; it MUST NOT be derived from a name, because a rename would make every existing row undecryptable |
| Missing or malformed `column_uuid` | Same |
| An index naming a column that is not encrypted on the same model | An index sibling with no source indexes nothing |
| **An index with no `suite_id`**, or one that is not a suite literal | Spec §7.2 (#213): the declaration names its suite, with no default and never the write suite. Whether it is a registered suite is the core's gate, run at construction |
| **Two serving index siblings over one column** | Spec §7.5 (G19): a column has exactly one equality, under its declared normalizer, and an adapter MUST NOT offer a second beside it. Since [#330](https://github.com/fieldseal-dev/fieldseal-spec/issues/330) any number of **building** siblings may stand beside the one serving sibling (§1.1); they are written and never queried, so they offer no equality |
| **Two index siblings of one column under one `index_id`**, building or not | Spec §7.2: the `index_id` is in the index key's context, so two siblings under one id can only hold the same bytes, and the backfill procedure names an index by it (`tools/backfill/PROCEDURE.md` §4) |
| A `building` value other than `true` or `false`, the flag and the value both, or **any key or flag an index annotation does not take** (#336 review) | The set of index keys is closed. A key that was ignored left the index declared otherwise than written: a misspelled `building` (`bulding`, `Building`) declared it serving, and lookups read a column nothing had filled, missing every row with nothing raised |
| A **required** index sibling | Prisma's generated `create` input would force callers to supply a derived value the adapter refuses to accept from them |
| An index sibling that is not `Bytes` | Spec §7.11 — index bytes are compared, not round-tripped; base64 is not among the permitted representations |
| A `String` value column without `storage: "base64"`, or `base64` on a `Bytes` column | Raw envelope bytes are not text; base64 on `Bytes` pays the 33% overhead for nothing |
| An unknown `normalize`, `idf`, `as` or `on_unindexable` | The identifier **is** the definition: an implementation that does not know it cannot derive the same value |
| A half-specified Argon2 cost | A cost given in one dimension is not a cost |
| An unterminated or malformed `@fieldseal(...)` | Ignoring it would leave the column unencrypted with nothing raised |
| `@unique`/`@id` on an encrypted column or sibling, or membership in `@@unique`/`@@id` | Spec §7.10: a randomized envelope makes the constraint never fire; a §7.4-collision-mandated sibling makes it fire on legitimate distinct values — delayed data loss |

The gates that are **not** here are the ones that belong to the core and run at client
construction against the assembled registry: the §7.4 truncation band, the §7.6
cardinality gate, the Argon2id minima, and the §7.2 bucket ceremony. A second copy of a
gate is a copy that can disagree with the one that matters, and `docs/07` §7 records what
that costs — the Python core had drifted to enforcing *none* of its declaration-time
gates while `docs/10` §4 specified all of them, unnoticed because the adapter looked like
it was checking.

## 5. Tenant context and L4

- Tenant bytes come from either the `tenant` callback (inspecting args — e.g., a `tenantId` scalar present in the write) or an `AsyncLocalStorage` accessor set by request middleware. Both are documented side channels (spec §10 L3 ⚠️ for Prisma). Fail-closed rule as in the Django adapter: tenant-bound columns with no resolvable tenant throw, never silently encrypt tenantless.
- **L4 — built, 2026-08-31.** Because `$allOperations` is async and runs before a connection is acquired (`docs/04` §3), the adapter catches `KEY_UNAVAILABLE`, `await`s `client.warm(...)` for the contexts the operation named, and runs the pass again — the one adapter in Phase 1 that can do KMS acquisition in-path without holding a pooled connection. This is the flagship demonstration of why the core separates `warm` from the sync value path, and three details of the build are worth recording because none of them was in this design:
  - **No pre-flight check, and no cache-membership probe.** The design said "on cache miss", which reads as though the adapter can ask. It cannot, and should not: a §5.5 cache can evict between a probe and the use, and `KeyProvider.encryptionKey` used as a probe would advance the §5.5 use counter for a key nobody used (`docs/09` §8.3) — a probe that corrupts the accounting it probes. The miss *is* the signal, so the shape is catch-warm-retry rather than check-then-act.
  - **Which contexts to warm is answered by the passes, not by a second walk.** `context.ts` is the only place a `FieldContext` is constructed, so it reports every one it builds into a per-operation ledger, and the ledger is the warm set. That is what makes the index-key sibling arrive too: spec §5.2 makes it a sibling of the tenant DEK rather than a child, so a warm derived from value contexts alone would leave every indexed lookup stalled.
  - **Retrying a pass requires the failed attempt to have left nothing behind**, and the visitors mutate in place. Every mutation is journalled and rolled back before a retry (`src/journal.ts`); without it the retry reads the envelope the first attempt wrote as if it were the caller's value and encrypts it twice. Measured while building it (Prisma 7.10.0, 2026-08-31): **Prisma hands the extension a copy of the caller's arguments**, so this atomicity is an internal invariant of the pipeline and *not* a caller-facing promise that a refused write leaves the caller's own object alone.
  - **Termination is by strict progress, accounted per pass:** a further warm cycle runs only if the next attempt needs a context no previous cycle warmed. A miss on a context that was just warmed is raised rather than retried — blocking a query on repeated KMS round trips is the availability failure spec §8.1 warns about. The write pass and the read pass each keep their own ledger, because a §5.5 cache can evict between them (the write pass's own derivations advance the use counter) and a warm that saved the write pass says nothing about the read side's misses; a ledger shared across the passes made the read-pass retry depend on where the write-pass miss happened to land, and raised `KEY_UNAVAILABLE` for a row the database had already committed.

## 6. Coverage matrix (AD-2 deliverable, README + generated from tests)

| Path | Behavior |
|---|---|
| `create`, `createMany`, `update`, `upsert`, nested writes | ✅ encrypts + index siblings. **The index half was first measured 2026-10-03** (Prisma 7.10.0; SQLite 3.53.2 and Postgres 17.11); until then the test behind this row wrote an unindexed column through `createMany` and `updateMany`, which is how Django's `bulk_update` came to be marked supported with a stale index ([#240](https://github.com/fieldseal-dev/fieldseal-spec/issues/240)). For the top-level `update` (bare value and `{ set }`), `updateMany` (one row and three), `updateManyAndReturn`, `upsert` (each branch), `createMany` and `createManyAndReturn`, on `Patient.email` (raw bytes) and `Patient.nickname` (base64 text): the sibling column, read through the unextended client, held the new value's index and not the old one's, and `findMany` found the row by the new value and not by the old. No path left it stale. Pinned per path by `tests/bulk-index.test.ts`; the `updateMany` cases run inside `sharedEnvelopeScope()` since [#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250). **Not measured:** the nested forms of these writes against the stored sibling, a tenant-bound index, and an Argon2id index (the fixture declares HMAC only) |
| `updateMany`, `updateManyAndReturn`, and a nested `updateMany` beneath any operation, writing a declared encrypted column | 🛑 refused by default ([#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250)) — one payload is one envelope, byte for byte, on every matched row, which makes them visibly equal on a column with no blind index. `sharedEnvelopeScope(fn)` is the opt-in and lifts only the refusal (§2.1). `null`, a payload touching no encrypted column, `createMany`, and a `where` pinning every column of one unique key (at most one row) need no scope. Pinned by `tests/multiwrite.test.ts` |
| `sharedEnvelopeScope(fn)` | ⚠️ lifts the row above and nothing else (§2.1): the payload is encrypted once with a fresh nonce and index siblings are still derived, so every matched row stores the identical envelope. No later read recovers per-row randomization |
| **`findMany`** with rewritable equality/`in` on indexed fields | ✅ rewritten + re-verified (the `in:` rewrite is conformant to §10.2 as of G13; no deviation remains) |
| A relation `where` under `include`/`select` | ✅ rewritten + re-verified in the nested rows, at any depth |
| `findFirst` / `count` with the same predicate | 🛑 refused — the database answers before §7.5 runs, and an extension cannot turn one operation into another. This row said `findMany/findFirst/count` until the L2 build measured it (§2.0); the correction is a narrowing of the claim, not of the requirement |
| `candidateScope(fn)` | ⚠️ serves all of the above at §7.4 bucket semantics, §7.5 handed to the caller (§2.2) — **except a negated position** (`not`, `notIn`, `NOT`, `none`, `isNot`), which no scope lifts, because §7.5 is not dischargeable from an exclusion (G24, [#100](https://github.com/fieldseal-dev/fieldseal-spec/issues/100)) |
| Backfill (`tools/backfill`, docs/15) | ✅ **per-row `update`** through the extension — traverses the §2 pipeline. **Confirmed 2026-08-27 for the pipeline:** `create` and `updateMany` issued on the extended client both traverse `$allOperations` in full; the `updateMany` half is no longer a usable write path, per the decision at the end of this row. The obligation to state is that the backfill must hold the **extended** client — the base client bypasses the pipeline silently, which is the failure this row exists to prevent. **The 2026-08-27 confirmation was of the ciphertext only.** The index was measured on 2026-10-03 (the first row of this table), including the shape a batch has: `update` and `updateMany` issued on the transaction client that the extended client's interactive `$transaction` hands its callback wrote the sibling too. **Also measured that day, and not an index matter:** an `updateMany` that matches several rows stores **one** envelope on all of them, byte for byte (three rows, `Patient.email`, SQLite), because the payload is encrypted once, before the engine sees the statement. **Decided 2026-11-03 ([#250](https://github.com/fieldseal-dev/fieldseal-spec/issues/250)):** that shape is refused unless `sharedEnvelopeScope()` is open, which a backfill has no reason to open — it writes each row's own value, so it issues one `update` per row and the batched `updateMany` this row used to permit is no longer a blessed write path |
| **L4**: `KEY_UNAVAILABLE` → `await warm()` → retry the pass | ✅ on by default where the provider implements `warm`; `warmOnKeyMiss: false` keeps the stricter "no query ever blocks on the key service" property. The core's value path still performs no I/O, asserted by instrumenting the provider rather than by review |
| All §4 shapes | 🛑 throw |
| `delete`/`deleteMany` by encrypted field | 🛑 refused — the rows the statement removes never come back for §7.5 to check, and an over-deletion is not recoverable. Measured: the bucket held 2, one of them a different value. This row read "✅ via index rewrite where declared" before the L2 build; `candidateScope` is the way to take those semantics deliberately |
| **Cross-language**: a row written here, decrypted by another implementation | ✅ `tests/cross/produce.ts` → `cross-prisma.json`, consumed by the Python and TypeScript cores in the N×N job. Covers the six `as:` types the fixture declares (not yet `decimal` or `date`, which the `codec/` vectors cover instead), both storage forms, the tenant-bound context and the empty string |
| Raw SQL | ⚠️ passthrough + warning (default) / 🛑 throw (`strictRaw`) |
| Result decryption incl. `include` nesting | ✅ |
| `groupBy` on non-encrypted fields of a model containing encrypted fields | ✅ untouched |
| Middleware-order hazard: other extensions registered *after* fieldseal see ciphertext | ⚠️ documented — fieldseal must be the **last** `$extends` so it runs closest to the engine. **Confirmed 2026-08-27**, and the mechanism is worth stating because "last" reading like "runs last" is exactly backwards: the extension registered **first** is **outermost**, so the one registered last sits innermost, closest to the engine. Pinned by `tests/prisma-private-api.test.ts` so a Prisma change cannot invert it quietly |

## 7. Test plan

- **Visitor conformance:** a test sweep — for every operation × every arg shape in §2.1 and §4, assert encrypt/rewrite/throw exactly as specified, against SQLite (fast matrix) and Postgres (Bytes/`bytea` fidelity) in CI. **Both legs built, 2026-08-31**, and measured on both before the CI wiring was written rather than after. Two notes worth keeping: a datasource `provider` must be a string literal, so the Postgres leg needs its own schema file — derived from `schema.prisma` by `tests/fixture/build.ts` and gitignored, because a second *committed* schema drifts apart exactly where the second backend was supposed to catch something — and the four raw-SQL sites the tests use to plant state the adapter could not have produced (a forged index value, a legacy plaintext row, a flipped tag byte) needed one `setColumn` helper, since SQLite binds `?` and Postgres binds `$n`.
- **Zero-silent-failure regression:** the three failure shapes documented from `prisma-field-encryption` (`in:`, `contains:`, `orderBy`) each get a test asserting a **throw**, guarding the single most important behavioral difference (`docs/04` §3).
- **Unknown-shape fail-closed:** feed the visitor an arg tree with a fabricated operator; assert hard error.
- **Re-verification:** constructed truncation collision must be filtered from results.
- **Cross-language sharing test — built, 2026-08-31.** `tests/cross/produce.ts` writes rows through the real extension, reads the raw columns back, and emits `fieldseal-vectors/cross/v1`; the N×N CI job has both cores decrypt it. **The index half followed on 2026-08-31** (`cross/v2`, `cross/v3` since #213, where each case's `declaration.suite_id` is read from the core client's validated declaration and one case, `Patient.alias`, is declared under `0xFF02` while the write suite stays `0xFF01`): six cases whose *index sibling column* is read raw and re-derived by a core in another language, because a mismatched index is a silent lookup miss and the envelope half cannot see it. Two of them only an adapter can produce — an index whose source column is base64 text while the sibling stays raw bytes (§7.11), and the §7.2 reserved marker the extension stored for a refused value with no caller asking for it. One thing the plan did not anticipate: Prisma is the adapter where the **codec** decision is largest, because its schema type is the *storage* type and the logical type is therefore an `as:` declaration that exists nowhere else. The producer exercises all six `as:` renderings and both storage forms rather than text plus an integer, and the test asserts each expected plaintext instead of round-tripping it — a consumer that decoded an integer differently would decrypt successfully and read the wrong value.
- **L4 test:** cold cache + fake KMS wrapper — operation succeeds with an awaited warm, and the sync core path is never observed doing I/O (assert via wrapper instrumentation).

## 8. Deliberate non-goals

No `row_id` binding (extension runs before the query; DB-generated IDs don't exist yet — `docs/04` PK table), no MongoDB connector support, no `middleware` (`$use`) compatibility (deprecated), no transparent support for `select`ing decrypted values into raw SQL, no Prisma < 7 support commitment until tested.

## 9. Unindexable values (docs/09 §7.2 — normative for this adapter)

**The message's character and position come from the core, not from its error text** (G22, [#88](https://github.com/fieldseal-dev/fieldseal-spec/issues/88), closed 2026-08-31). The extension throws rather than renders, but the thrown `FieldsealUnindexable` carries what `docs/12` §10.2 needs, and until G22 closed it carried only half: the offset was recovered by a regex over the core's message that matched only the `identity`/bytes path, so on `nfc-casefold-v1` — the normalizer every indexed column here declares — `detail.offset` was always `null` and the rendered message named the character without saying where it was. Measured before the fix rather than reasoned about: `{"codePoint":"U+0378","offset":null}`. The offset is counted in **code points**, so an astral character ahead of the fault counts as one position, not two.

The character is found by offering each code point to the column's **own** declared normalizer until one is refused — the same shape as Django's `locate_unindexable`, and for the same reason. A review round caught the first attempt using the newly exported `firstUnassigned` directly: that accessor answers `nfc-casefold-v1`'s refusal rule, while `identity` refuses only unpaired surrogates and indexes unassigned code points perfectly well. On an `identity` column it therefore named a character the column handles fine, at the wrong position, offering a remedy that did not apply. The exported accessor's purpose is a caller that holds the text *before* a write and wants to know whether an `nfc-casefold-v1` column will take it; it is not a substitute for asking the column's own normalizer. A lone surrogate also gets its own wording: no Unicode version will ever assign one, so "a character we have not added support for yet" would be false.

`encrypt` does not normalize and `blindIndex` does, so a value containing a code point the pinned Unicode version does not define **stores but cannot be fingerprinted**. Each indexed field declares `on_unindexable` in its `///` annotation (§1); the extension's behaviour follows from it. This is the obligation `docs/09` §7.1 refers to.

| `on_unindexable` | Write path | Query path |
|---|---|---|
| `refuse` (default) | `blindIndex` throws `INVALID_ARGUMENT`; the extension lets it propagate out of the operation, so the caller sees a rejected write | A `where` on such a value throws the same error — it MUST NOT be rewritten into a query that returns zero rows |
| `bucket` | The index column receives the field's reserved marker; the write succeeds | The same marker is derived for the operand, the bucket matches, and §7.5 re-verification narrows — the visitor needs no special case |

The query-path row is the one that matters here, and it is the §10.2 rule this adapter already lives under. This adapter's whole reason for existing is that `prisma-field-encryption` encrypts filter operands and silently returns nothing; swallowing an unindexable-value error and returning `[]` would be the same failure with a different cause. Under `refuse` the operation throws. Under `bucket` it returns the right rows.

**The message.** The extension throws; it does not render. But the thrown error MUST carry what a UI needs to build the message in `docs/12` §10.2 — the offending code point and its offset — because an error that says only "invalid input" forces the application to either show that to a person or guess. The three rules are the same: name the character and its position, put the fault on the system, and offer a route that ends with the real value stored.

**`bucket` requires the ceremony and carries the cost.** `unindexableOverride: { reason, approvedBy, date }` is required at extension construction, refused otherwise — the same shape spec §7.6 requires for a cardinality override. The bucket is an equivalence class distinguishable by frequency and growable by any writer; both are documented in the adapter README, not only here. See `docs/12` §10.4, which states the cost in full and applies verbatim.

## 10. Backfill frontend (`tools/backfill/PROCEDURE.md` version 5): the machinery, `encrypt`, `reindex` and `verify` built

**Status, 2026-12-05 ([#390](https://github.com/fieldseal-dev/fieldseal-spec/issues/390)): steps 3 to 5 of §10.6, the machinery, `encrypt`, `reindex` with its sample check, and `verify`, are built; `rotate` and `clear` are not (step 6).** What is built is `init`, the state tables, `config` and its hash, the cursor, sized and cut-off batches, the rate limit, the SQLite yield, the §5.4 retry, `--max-failures`, tenant binding, the report, `resume` and `abandon`, `encrypt` in both shapes, `reindex` and `reindex --check`, `verify` with its census, sample and strict gate, the catalog check of §10.3 item 1, the startup comparison with earlier runs (§4) and the bin; the two jobs not built are refused by name. The rest of this section is the design, written before code as §1–§9 were, and where the code departs from it the departure is recorded in §10.8.

**The design, 2026-12-02 ([#390](https://github.com/fieldseal-dev/fieldseal-spec/issues/390)), written before code:** It assumes `PROCEDURE.md` as [#389](https://github.com/fieldseal-dev/fieldseal-spec/pull/389) leaves it: the setting `batch_seconds`, a batch cut off once it has held its locks that long (§5.2 step 6), its select sized from the cost per processed row (§5.3), and a retry that halves the batch (§5.4). The four choices below are the maintainer's (2026-12-02). The facts they rest on were measured that day against this repository: Prisma 7.10.0 from the adapter's local install, whose transaction code, raw-query decoding and timeout defaults are identical in the pinned 7.10.1 (read, not run), with `@prisma/adapter-better-sqlite3` and `@prisma/adapter-pg`, on SQLite and on Postgres 17. Node 26 locally; CI runs Node 24. Nothing here changes what the adapter does for an application.

The frontend is the second implementation of `PROCEDURE.md`, after Django's (`docs/12` §7, `adapters/django/src/fieldseal_django/backfill/`), and the procedure is its specification: this section states only what Prisma makes particular. Where it is silent, `PROCEDURE.md` and Django's spelling of it apply.

### 10.1 Where it lives

**Inside `@fieldseal/prisma`, not a separate package** (maintainer, 2026-12-02). Source under `src/backfill/`, a subpath export `@fieldseal/prisma/backfill`, and a bin, `fieldseal-prisma-backfill`. The frontend needs two things the adapter keeps private, the core client its extension builds and the adapter's own index derivation (§10.3), and inside the package it reaches them as internal modules of the same version, so neither becomes a public API. Django's frontend is inside its adapter for the same reason. A separate package would need a stable accessor across versions and a fifth package in the release pipeline.

The subcommands are Django's: `init`, `encrypt`, `rotate`, `reindex`, `clear`, `verify`, `resume`, `abandon`. Flags keep Django's spelling where the meaning is the same (`--batch-size`, `--batch-seconds`, `--rows-per-second`, `--sqlite-yield`, `--max-failures`, `--source FIELD=LEGACY_FIELD`, `--in-place FIELD`, `--tenant FIELD`, `--acknowledge-preexisting-backups`, `--acknowledge-in-place-conversion`, `--acknowledge-lookups-end`, `--gate strict`). Fields are named by their Prisma names; the frontend maps them to SQL names (§10.3 item 1). The `frontend` column holds `prisma/<version>`.

**AD-1.** `config_hash` is a SHA-256 (`PROCEDURE.md` §4) and a run id a random UUID, both from `node:crypto`, and **both are made in one file**, `src/backfill/confighash.ts`. `PROCEDURE.md` §4 says computing the hash is not cryptographic code in AD-1's sense. The CI step "No cryptographic code in the adapter" gains an exclusion for that one file, as Django's has for `confighash.py`; every other file stays under the grep, so a run id minted anywhere else fails it.

### 10.2 What the user gives it

**A module that builds the configuration, not a client** (maintainer, 2026-12-02). The user writes `fieldseal.backfill.ts` (or names another with `--config`), whose default export is `defineBackfill(({ job }) => ({ prisma, extension }))`: their base `PrismaClient`, with its driver adapter, and the options they pass to `fieldsealExtension`, `fieldMap` among them. It is a function of the job so that `verify` can be given `readMode: "readonly"` (`PROCEDURE.md` §2 item 4) without a second file. The frontend builds its own extension from those options and its own extended client from that base client. It never holds the application's client.

It overrides two options, and prints both at start with the limits (§9 item 3):

- **`tenant` is removed.** The adapter consults a `tenant` callback before `tenantScope` (§5): measured, a callback returning a constant made a write under `tenantScope("t-row")` store under the callback's tenant, and the read under `t-row` failed with `COMMITMENT_INVALID`. Nothing was raised at the write. That is the guessed context `PROCEDURE.md` §6.3 forbids. The frontend binds each row's tenant from its tenant column (§5.5) with `tenantScope`, around the awaited operation: `await tenantScope(t, async () => { await tx.m.update(…) })`. Measured, `await tenantScope(t, () => tx.m.update(…))` runs the lazy Prisma promise outside the scope and fails.
- **`strictRaw` is set to `false`**, for the frontend's own client only. With `strictRaw: true`, `$queryRaw` and `$executeRaw` throw on the extended client and on the transaction client alike (measured), and the procedure's reads of stored bytes and its state tables are raw SQL. The guard is there for application code; the frontend's raw statements are its own.

**Loading the module.** The bin `import()`s it, and a `.ts` module loads through Node's type stripping, with no flag from Node 24.7, the adapter's `engines` floor. **That works only if every relative import the module reaches names its `.ts` file, the generated client's included**, measured 2026-12-02 on Prisma 7.10.1 under Node 24.7.0, 24.22.2, 24.23.0 and 26.13.1:

- The `prisma-client` generator takes its import extension from the nearest `tsconfig.json`. It writes `.ts` only where there is none, or where it sets `allowImportingTsExtensions` or `rewriteRelativeImportExtensions`, which is why this package's own fixture loads. Under `moduleResolution: "bundler"` it writes extensionless imports, under `module: "commonjs"` too, and under `NodeNext` `.js` ones, and each fails to load with `ERR_MODULE_NOT_FOUND`.
- Setting `importFileExtension = "ts"` on the application's own client fixes the load and breaks an application tsc compiles without `rewriteRelativeImportExtensions`: the emitted `.js` still imports `.ts` files, and tsc reports `TS5097` (measured).
- So the documented route is **a second client, for the backfill only**, beside the application's, which stays as it is:

  ```prisma
  generator backfillClient {
    provider            = "prisma-client"
    output              = "./generated/prisma-backfill"
    importFileExtension = "ts"
    moduleFormat        = "esm"
  }
  ```

  `fieldseal.backfill.ts` imports its `PrismaClient` from there (measured to load and run while the application's client kept `.js` imports). A project whose client already writes `.ts` imports needs no second one.
- The module itself uses erasable syntax only: an `enum` fails with `ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX`. Nothing it loads may sit under `node_modules`, where Node refuses to strip types.

Otherwise the user compiles the module to `.js`. The subpath also exports the library entry the bin calls, so a user who cannot load a module either way runs the frontend from a script of their own. When the import fails with `ERR_MODULE_NOT_FOUND` inside a generated client's directory, the bin prints the second-client recipe.

### 10.3 Adapter groundwork, before any job

1. **The field map gains SQL names and the primary key** (maintainer, 2026-12-02). Today it records Prisma names only: no `@map`/`@@map` name, and `uniqueKeys` lists `@id`, `@unique`, `@@id` and `@@unique` together, without types. The lockfile has physical names, but for encrypted columns only, not for a key, a tenant or a legacy column. The generator already reads Prisma's DMMF, so the map records, for each model (with no `FIELD_MAP_VERSION` bump, as `uniqueKeys` came: a runtime that predates the fields reads the map as before, and the frontend refuses a map without them, which `physicalModel` detects), its table's SQL name (with its schema, if any), the SQL name and scalar type of every scalar field, and the primary key's fields in key order, apart from the unique keys. At start the frontend checks the key against the database catalog (`PRAGMA table_info` on SQLite, `information_schema` on Postgres) and refuses a mismatch, naming both; a table with no primary key is refused (`PROCEDURE.md` §5.1). **Built, 2026-12-02, except the catalog check, which moves to step 3 (§10.6): it runs when the frontend starts and needs a database, so it is built with the frontend.** `FIELD_MAP_VERSION` stays 3, and the map still reads 2 and 3. Every model in the map, declared or not, gains `table: { name, schema }` (`@@map` or the model name; the DMMF model's `schema` under multiSchema, else `null`), `columns` (one `{ field, column, type, kind }` per scalar or enum field in DMMF order: `column` is `@map` or the field name, `type` the DMMF type as given or the enum's name, `kind` `"scalar"` or `"enum"`) and `primaryKey` (the `@id` field, or `@@id`'s fields in the order it lists them; `null` with neither). `uniqueKeys` is unchanged. A map generated before them has none of the three, and `physicalModel(model)` returns `null` for it, which is how the frontend refuses one.
2. **An internal handle on the extension.** `fieldsealExtension` records, in a module-private `WeakMap` keyed on the extension object it returns (the shape `plaintextReadHookFailures` already uses), the core `Fieldseal` it built, the validated field map, the adapter's context builder and the derivation in item 3. Only `src/backfill/` imports the accessor; the package entry does not export it. Through the core client the frontend reads `readMode`, `writeSuite` and the validated registry (`indexes`, keyed by `indexRegistryKey`), as Django's frontend reads them through `get_client()`, and calls `rotate`, `encrypt` (§7.2's empty-plaintext probe) and, from the core package, `readHeader`. **Built, 2026-12-02** as `src/internals.ts` (`recordInternals`, `extensionInternals`), holding the client, the resolved map, `buildContext` with the write path's `ContextOptions` (the tenant resolver, no ledger) and `deriveIndex`. `src/index.ts` does not export it, and a test fails if a file other than `extension.ts` and `src/backfill/` imports it.
3. **One derivation, shared.** `PROCEDURE.md` §13.3 step 2 requires the adapter's own derivation for a `reindex` value: the write path's operand rendering (a `string` as itself, any other type through its `as:` codec), its context (`indexContext(buildContext(…), indexId)`) and its handling of an unindexable value. Today that is `deriveIndex` in `visitor/write.ts`, unexported. It moves to a function the write path and the frontend both call, so there is one derivation, not a copy. **Built, 2026-12-02** as `deriveIndex` in `src/derive.ts`, moved without change; `visitor/write.ts` imports it.
4. **The core-call list** in this document's preamble gains `rotate` and `readHeader`, called by the frontend only. **Built, 2026-12-02**, with the AD-1 exclusion of §10.2: `src/backfill/confighash.ts` is the one file excluded from the CI grep, and the step asserts it holds one import line and two exported functions, `sha256Hex` and `newRunId`.

### 10.4 The procedure on Prisma

**Transactions.** One batch is one interactive `$transaction` on the frontend's extended client, every statement on the transaction client the callback receives. On Postgres it is opened with `isolationLevel: "ReadCommitted"`: measured, the adapter then sends `BEGIN` and `SET TRANSACTION ISOLATION LEVEL READ COMMITTED`. **Prisma's defaults, `maxWait` 2 s and `timeout` 5 s, are passed explicitly.** Past `timeout` the transaction is rolled back and the next statement or the commit fails with `P2028`, measured even with the event loop blocked: the derivations run synchronously in the write path, so a batch blocks the event loop for its whole hold. `timeout` is the larger of 30 s and ten times `batch_seconds`, which a batch stays well under, since `PROCEDURE.md` §5.2 step 6 cuts it off at `batch_seconds` and one row's cost. A `P2028` is a database error (§5.4): the batch rolled back, and is retried with `n` halved, so a batch too long for the timeout shrinks until it fits.

**The SQLite write lock.** `PROCEDURE.md` §5.2 step 2 requires the write lock at the start of a batch, `BEGIN IMMEDIATE`. The better-sqlite3 adapter begins every transaction with a plain `BEGIN`, which is deferred, and nothing a caller passes changes it: `isolationLevel` accepts only `Serializable`, which still sends `BEGIN`, and the adapter's options reach `new Database()`, which has no begin mode. Measured in two processes, in both rollback-journal and WAL modes:

- a transaction whose first statement is an `UPDATE` holds the write lock from that statement on, and a writer in another process waits in its busy handler and then succeeds;
- one whose first statement is a `SELECT` fails at its first write, at once and without waiting, with `SQLITE_BUSY` (`SQLITE_BUSY_SNAPSHOT` under WAL), Prisma `P2010`, once another writer got in between;
- the reverse: a transaction whose first statement is a write (`UPDATE` or `INSERT`, raw or through the model API, on the base or the extended client), begun while another process holds the write lock, waits in its busy handler and proceeds within about 0.1 s of that process's commit (24 runs, all committed). Past its busy timeout it fails at that first statement, having written nothing, with `SQLITE_BUSY`: Prisma `P2010` for a raw statement and `P1008` ("Operation has timed out") for a model operation, both carrying `meta.driverAdapterError.cause.originalCode` `SQLITE_BUSY`. The client works afterwards.

So **every transaction the frontend opens that writes begins with a write**: a batch with step 3's claim, a start with the run row's insert (§4 already orders it first). The sample check's and `verify`'s transactions, one per sampled row, are the ones that write nothing, and they are read-only for that reason (§10.8). That gives what `BEGIN IMMEDIATE` gives, and `PROCEDURE.md` §5.2 step 2 is to say so: a clarification that a frontend whose driver cannot issue `BEGIN IMMEDIATE` may begin deferred if its first statement is a write. Not a version: nothing stored, written or hashed changes. The busy timeout the frontend's own statements wait in is better-sqlite3's `timeout` option, which the user sets on their driver adapter (5 s by default). A failed wait is a database error (§5.4), recognized by `originalCode` starting `SQLITE_BUSY`, not by the Prisma code, which differs by statement. The wait runs inside better-sqlite3's synchronous call and blocks the event loop (measured), and it runs inside the transaction, so the busy timeout must stay well under the transaction's `timeout`. It also counts toward the cutoff, whose clock starts when the transaction begins, not at the claim (`PROCEDURE.md` §5.2 step 6): a batch that waited `batch_seconds` for the lock processes one row.

**One SQLite connection.** The better-sqlite3 adapter holds one connection; a query issued outside an open interactive transaction, on any client of it, runs on that connection, inside the transaction (measured: such a write was rolled back with it). The frontend issues nothing outside the batch's transaction while one is open.

**Raw SQL, with SQL names, quoted.** The select of §5.2 step 4, the census, the state tables and the direct writes of `rotate`, `reindex` and `clear` are `$queryRawUnsafe`/`$executeRawUnsafe` on the transaction client, with SQL names from the field map, quoted for the database, and every value a bound parameter. On Postgres the select ends `FOR UPDATE`; measured, a second connection's `UPDATE` of a selected row waited until the commit.

**Reading stored bytes on SQLite: never through the driver's typing.** The adapter types a raw result by the column's declared type, not by the value's storage class, and measured that day:

| Stored | Read back | |
|---|---|---|
| A TEXT value in a BLOB column | A `Uint8Array` of its base64 *decoding* | Silently wrong bytes |
| An INTEGER or REAL in a BLOB column | The whole query fails | |
| A BLOB in a TEXT column | A `Buffer` | |
| An INTEGER key above 2^53 | Rounded (9007199254740993 read as 9007199254740992) | Silently the wrong row |

So on SQLite the select reads `typeof(col)` and `hex(col)` for every target, index and tenant column, and `CAST(col AS TEXT)` for an integer key column. A key goes back into SQL, in the cursor's `key > ?` and in a write's `WHERE key = ?`, as a string or a `BigInt`, never a `number`. A value whose storage class is not its column's is handled as `PROCEDURE.md` says for it ([#251](https://github.com/fieldseal-dev/fieldseal-spec/issues/251): not an envelope; as a tenant, NULL). On Postgres a `bytea` reads as a `Uint8Array` and a `text` as a string, both exact, and an integer key is read as text.

**`encrypt` (§6.3).** Step 1, two columns: the batch's legacy values are read with one `findMany` on the transaction client, filtered by the batch's keys and selecting the key and the legacy fields only, which are plain columns, so no tenant is needed. Prisma types them, and the adapter's write path converts them as an application's write would. In place: the adapter's `permissive` read of that row and column, a per-row `findUnique` under the row's tenant. Step 2: a per-row `update` on the transaction client, under the row's tenant, with `select` naming the key only. Measured: an `update` whose result read fails throws after its `UPDATE` ran (strict mode, another encrypted column of the row holding legacy text), and the envelope and its index were committed. Without the narrow `select`, the frontend would count a written value as failed. The same `update` writes every declared index sibling, building ones included (`tests/bulk-index.test.ts`, measured again on both databases).

**`reindex` (§13.3), `rotate` (§7), `clear` (§14).** The extension refuses a write to an index sibling through the model API (`src/visitor/write.ts`), and these three write without it, as their sections require: `reindex` reads the value through the adapter under the row's tenant, derives it with §10.3 item 3's derivation and writes the target index column alone; `rotate` calls the core's `rotate` under the adapter's context and writes the envelope in the column's storage form; `clear` sets the index columns to NULL. Each is one raw `UPDATE` of that row and column, keyed by the primary key.

**`config` (§4).** `write_suite`, the read mode and every index element come from the core client through §10.3 item 2, from the **validated** registry. `logical_type`, `storage` and whether a column is tenant-bound come from the field map. An index's `storage` is always `"binary"`: §4.1 refuses a sibling that is not `Bytes`. Its `index_key_version` is always `1`, because a Prisma declaration cannot name one (§1). **[flag: rotating the tenant index key (`PROCEDURE.md` §13, `reindex` under a new `index_id` naming a new version) is therefore not reachable from a Prisma declaration until §1 can name a version.]**

**Rate, sizing, cutoff, yield.** As `PROCEDURE.md` §5.2 and §5.3: the token bucket, the cutoff at `batch_seconds`, the select sized from the cost per processed row, and, on SQLite, the yield between batches with no transaction open.

### 10.5 Tests

Vitest, on the adapter's two legs, SQLite and Postgres, in the `prisma-adapter` CI job. Each shared scenario a job brings is a test that cites its id (`PROCEDURE.md` §10), BF-17's three worked examples included. BF-58 and BF-64 run with the probe writer in a separate process on SQLite, the case `bench/backfill-rate` measured on 2026-12-02. The SQLite traps of §10.4 each get a test that plants the value (a TEXT value in a BLOB column, a key above 2^53) and checks the frontend's reading of it. The deferred begin gets one in each direction, in both journal modes: a batch claimed while another process holds the write lock waits and commits, and a writer in another process waits for a batch. A test loads a configuration module that imports a `prisma-client` client generated with `importFileExtension = "ts"`, the route §10.2 documents, through the bin.

### 10.6 Order of work

Each step is one PR into `dev` (maintainer, 2026-12-02, for the order of the jobs):

1. This design, and the `PROCEDURE.md` §5.2 step 2 clarification, from an issue.
2. The groundwork of §10.3: the field map's physical names, the internal handle, the shared derivation, the AD-1 exclusion.
3. The machinery and `encrypt`: `init`, the state tables, `config` and its hash, the cursor, sized batches, the yield, the report, `resume` and `abandon`, both shapes, and `encrypt`'s scenarios. **Built, 2026-12-02** (`src/backfill/`, `tests/backfill-*.test.ts`; §10.8).
4. `reindex` and its sample check (§13.5). The building-index gap of §1.1 closes here: a Prisma deployment can then fill a building index itself. **Built, 2026-12-05** (`src/backfill/reindex.ts`, `src/backfill/sample.ts`, `tests/backfill-reindex.test.ts`; §10.8).
5. `verify`: census, sample and the strict gate. **Built, 2026-12-05** (`src/backfill/verify.ts`, `tests/backfill-verify.test.ts`; §10.8).
6. `rotate` and `clear`. **Not built.**

### 10.7 Not in this design

- **MySQL**: out of scope for `PROCEDURE.md` version 5 (§3).
- **Replication-lag throttling** (§5.3, optional): not implemented, as in Django's frontend; the start text says so.
- **A tenant outside the row** (§5.5): not in this version of the procedure.
- **Prisma 8**: the adapter's peer range is `>=7.10.0 <8`, and §10.4's facts are 7.10's.

### 10.8 What was built, and where it departs from the design

Step 3 of §10.6, 2026-12-02, and steps 4 and 5, 2026-12-05. Their scenarios are `tools/backfill/PROCEDURE.md` §10's: every one an `encrypt` or `reindex` run or a `verify` meets has a test whose name starts with its id, on both legs, and `adapters/prisma/REFERENCE.md` names them. Out of scope until step 6: BF-11 to BF-13 (`rotate`), BF-46 to BF-52, BF-54 to BF-56 (`clear`), and the `clear` halves of BF-17, BF-40, BF-43, BF-53 and BF-57, where the earlier run is planted as state instead. BF-17's second worked example (`0280141f…90ec`, a `reindex` config with `index_key_version` 2) is reproduced through the serializer, as the first is; a Prisma declaration cannot reach it (§10.4), so no `reindex` run records it.

The departures, each a choice the design left open or did not foresee:

- **Exit codes.** 0 for a run that finished, even with value failures (§9 item 4's report says so); 1 for a refusal, a `--max-failures` stop (the run stays `running`), a lost claim (§5.2 step 3), eight consecutive database errors (§5.4), and any error nobody anticipated, which the bin prints with its stack; 2 for a usage error (an unknown subcommand or flag, a missing argument). Django's command raises `CommandError`, which Django turns into 1.
- **An injectable environment.** `runBackfill(argv, env)` takes a `RunEnv`: where lines go, a definition to use instead of importing `--config`, the working directory, a clock, a sleep and the test `Hooks`. The bin passes none. The clock and sleep are what let the sizing, cutoff, back-off and rate-limit tests run on a fake clock, as Django's do.
- **Hooks, for tests only.** `beforeBatch(n)` (each attempt's size, so a retry's halving is seen), `afterSelect`, `afterRow` (the cost of a row, on a fake clock or as real time inside the batch's transaction), `beforeCommit(batchSeq, db)` (with the batch's own transaction, so a test can read what the batch has recorded before the commit), `betweenBatches` and `afterRunInsert` (inside a start's transaction, after the run row's insert). A throw from `beforeCommit` or `betweenBatches` is a kill. Nothing sets them in production.
- **The dialect is probed, not configured.** The first statement is `SELECT version()`, which only Postgres answers, and then `SELECT sqlite_version()`; a client that answers neither is refused, naming PROCEDURE §3 (MySQL is out of scope). The user states nothing, so a configuration cannot disagree with its database.
- **The recipe heuristic.** The bin prints §10.2's second-client recipe when `import()` raises `ERR_MODULE_NOT_FOUND` and the importing file sits in, or one or two directories below, a directory holding both `client.*` and `enums.*`, the two files every `prisma-client` output has. Checked against real output: a client generated under `moduleResolution: "bundler"` (extensionless imports) is recognised, and one generated with `importFileExtension = "ts"` loads (`tests/backfill-real-client.test.ts`).
- **Composite primary keys are refused**, with the key named, although §5.1 allows them: the cursor, the `row_key` and the update's `where` of this frontend take one column. Django's refuses them too (no single-column primary key). A table whose key is a composite one is not reachable until the frontend takes `where: { a_b: { a, b } }` and a tuple comparison.
- **§6.1's conversion text is never printed.** §9 item 6 names the in-place columns whose type conversion can rewrite a value, and this adapter names none (a Prisma migration changes a type through SQL the user wrote), so `--acknowledge-in-place-conversion` is accepted and nothing asks for it; BF-27 is not applicable, as it says it may be.
- **`index_key_version` is always 1** (§10.4), so BF-57's refusals are reached from planted or rewritten state only.
- **The transaction `timeout` is capped at 2^31 - 1 ms.** Node sets a timer longer than that to 1 ms, so a `--batch-seconds` of 1e9 rolled every batch back at once. Found by the BF-58 probe test.
- **A value of another storage class than its column's is a value failure, not a stuck batch** (SQLite only: Postgres cannot hold one). A TEXT, INTEGER or REAL in a `Bytes` column, or a BLOB in a text one, is `pending` (§6.2), and Prisma cannot read it (`P2023`). It is recorded with `RENDERING_REFUSED`, its bytes untouched, before the read is made (BF-09). Django records the same code where its inner field cannot read the value, and converts it where the inner field can (a `CharField` changed to `Encrypted(CharField)` keeps its text); Prisma has no inner field to read it with, so every such value is refused. **The consequence for a `String` field changed to `Bytes` on SQLite** (#394 review): Prisma's migration redefines the table and copies the rows with `INSERT INTO "new_T" (…) SELECT "col", … FROM "T"`, no cast (checked against `prisma migrate diff`, 7.10.0), and a BLOB column keeps the TEXT storage class of what is copied into it, so every value the column held is TEXT and an in-place `encrypt` converts none of them: the run completes with every value failed. The way out is the migration's or the shape's: edit the generated `SELECT` to `CAST("col" AS BLOB)`, which stores the text's UTF-8 bytes, what an `as: "string"` field reads (BF-01 plants exactly that); or keep the old column and run the two-column shape (`--source`). On Postgres the same schema change generates `DROP COLUMN` and `ADD COLUMN`, which loses the values before any backfill runs; the migration must become `ALTER COLUMN "col" TYPE bytea USING convert_to("col", 'UTF8')`. The adapter README says both. `isDatabaseError` is accordingly precise: an error is the database's, and aborts and retries the batch, unless it is a client-side conversion error (`P2005`, `P2006`, `P2007`, `P2009`, `P2012`, `P2013`, `P2019`, `P2023`, `P2033`) with no driver code. On Postgres a statement the server refused aborts the whole transaction, so anything the driver or the database raised (`originalCode` set, `P1xxx`, `P2010`, `P2024`, `P2028`, `P2034`, constraint codes) stays batch-aborting.
- **State rows are byte-identical to Django's.** `row_key` and `cursor_value` are written as Python's `json.dumps([...])` writes them, `ensure_ascii` included (`caf\u00e9`, an astral character as a surrogate pair). `config` is ASCII by §4 and needs no care. A resume refusal appends Django's note for a member the run never recorded, and a start whose run-row insert fails for a reason other than a constraint raises that error rather than "table held" (a constraint with no running run to name is `(unknown)`, as in Django).
- **Two limits on sharing a run with Django on SQLite, which are refusals and not corruption.** A uuid key or tenant column is `text` to Prisma (SQLite has no uuid type) and `uuid` to Django; and a `Bytes` field with no `as` is `string` to Prisma and `bytes` to Django. The configuration records both, so a run started by one frontend is not resumable by the other there, and the resume is refused naming the member (`cursor`, `tenant`, `logical_type`). On Postgres the types agree. The state tables are found through the connection's search path, as Django's are, not through a schema this frontend names.
- **`?` in a quoted name.** Raw statements are written with `?` and numbered `$n` on Postgres; the rewrite skips quoted identifiers and string literals, so a `?` in a table or column name is part of the name.
- **`reindex` reads each value through the model API and writes the index with one raw `UPDATE`** (§10.4, PROCEDURE §13.3). Inside the batch's transaction, under the row's tenant, `findUnique` selects the key and the encrypted field, the shared derivation (§10.3 item 3) derives the target, and `UPDATE table SET "index_column" = ? WHERE "key" = ?` writes it, binding the key as the select does. The extension refuses a model-API write to an index sibling, and a model-API write of the field would re-encrypt the envelope, so neither is used. An `UPDATE` that changes no row, or a `findUnique` that finds none, is `INTERNAL`: the batch holds the row, so neither should happen. PROCEDURE issue [#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398), about §6.3's write path, does not bear on this: §13.3 already prescribes a direct write of the index column.
- **A `reindex` config records only the target index, and `write_suite` null** (§4), so a resume and a new run compare that index's members and nothing else of the column's. A start refuses a target that serves lookups, one the column does not declare, two on one column, and none; a resume refuses a run whose target is no longer declared, or now serves lookups (BF-39), naming it.
- **A resume builds the client of the run's own job.** The configuration module's default export is called with `{ job }` (§10.2), and a resume learns the job only from the run row, after the first client is built for `encrypt`. For any other job the resume calls the export again with that job and plans and drives the run with that client, closing it after. A user whose export ignores `job` sees no difference.
- **The sample check re-reads each sampled row before comparing it**, the second of the two reads `PROCEDURE.md` §13.5 allows since [#411](https://github.com/fieldseal-dev/fieldseal-spec/issues/411). The pass selects the eligible rows (`T` an envelope and `I` not NULL), keeps a reservoir of N per target (Algorithm R, `Math.random`, the method stated in the report), and then, for each sampled row, opens a read-only transaction (Postgres `REPEATABLE READ`; SQLite's deferred transaction reads one snapshot), selects that row's `T`, `I` and tenant again by key, reads the value through the adapter under the row's tenant and compares the derivation with that `I`. Django needs no second read: it derives from the `T` bytes its pass selected beside `I`. This adapter's read path is a query, so it cannot decrypt bytes it already holds. A row deleted, or no longer eligible, by then is counted as `gone`, not compared and not replaced; Django reports gone as 0. The pass also counts the envelopes, whatever their `I`. A check that compared nothing over a column that holds envelopes says it proves nothing and exits non-zero, with one message where no envelope has a value in the target index (run `reindex` first) and another where every sampled row was gone (run the check again); a column with no envelope exits zero (§13.5). Scenario BF-66 changes rows between the pass and the second read through a test hook, `afterSamplePass`. These transactions, and `verify`'s, are the exceptions to every transaction beginning with a write (§10.4): they write nothing, so the SQLite lock is never taken.
- **`verify` reads each sampled row in a read-only transaction of its own, and decrypts through `findUnique`** (PROCEDURE §8). The pass is one keyset walk of the table under the rate limit, classifying every value of every covered column with `encrypt`'s own `classify` (§6.2), counting each `current` value under its `(suite_id, key_id)` from the core's `readHeader`, and keeping a reservoir of N row keys (Algorithm R, default 1000). Then each sampled row is one transaction (Postgres `REPEATABLE READ`; SQLite deferred; Prisma's `maxWait` 2 s and a 30 s `timeout`, as the §13.5 check takes): its stored target and tenant values are selected again by key, its legacy values read by key with `findUnique`, the ordinary read §6.3 step 1 names, and each `current` value decrypted with `findUnique` under its tenant, one query per column so that a bad envelope's failure stays with its column. The legacy value goes through the write path's conversion (`toBytes`) and the plaintext through the same, and the two are compared byte for byte; a NULL legacy value beside an envelope is a mismatch, and a value the conversion refuses is a failure under its code (`RENDERING_REFUSED`). Django reads the stored value, the legacy value and the decrypt in separate statements; here the three are one snapshot per row, which PROCEDURE §8 allows since #416, and the report's mismatch caveat says so. A row gone by then is counted, not compared. This adapter's read path is a query, so it cannot decrypt the bytes the pass held, the same reason as the sample check's second read. **Per row, not per chunk** (maintainer, 2026-12-06, review of #416): the comparison is per row, so the snapshot need cover no more, and on SQLite in rollback-journal mode a read transaction holds a SHARED lock that fails every other connection's commit until it ends, which a chunk of `--batch-size` rows, each with its decrypts and key fetches, held for long enough to fail application writes. One row's reads also stay far under the transaction timeout.
- **`verify` takes no `--max-failures`, `--sqlite-yield` or `--batch-seconds`**, as Django's `verify` takes none of them: it writes nothing and never takes the write lock, a failure is a finding to report rather than a reason to stop, and `--batch-seconds` would set nothing but the sample's transaction timeout (maintainer, 2026-12-06). Its limits are `--batch-size`, the pass's select, and `--rows-per-second`. It requires a `readonly` client and refuses any other, naming §2 item 4 and the `defineBackfill` return to change. It needs no state table: with none it compares the shape with nothing, creates nothing and says so (`state_tables: false`); with some but not all it is refused as every other subcommand is.
- **BF-15k is built, not deferred.** It needs the census by suite and key, which the TypeScript core's `readHeader` gives. Its second-suite envelope is planted by patching a header's suite field to `0xFF02`, as Django's test does, since no core in the repository seals under a second suite yet; the census reads the header, and the sample's decrypt of it fails with `SUITE_NOT_ALLOWED`.
- **A value a blind index refuses is `INVALID_ARGUMENT`, not `RENDERING_REFUSED`.** `FieldsealUnindexable` is a subclass of `FieldsealNotSupported`, and the error-code mapping tested the parent first, so an unindexable value was recorded as `RENDERING_REFUSED`. BF-41 found it; the mapping now tests the subclass first, which corrects `encrypt`'s code for the same value too (§7.4), as Django records it; a test of `encrypt` asserts it. Nothing hashes or compares `error_code`, so a resume is unaffected and no procedure version is needed, but a run started before the change and resumed after it lists both codes in `failures_by_code` for such values. The `encrypt` job reached `main` with #403 and is in no release tag.
- **The tests run a second process on SQLite**, a small script over `better-sqlite3` (`tests/peers/sqlite-peer.mjs`), because that driver waits for a lock synchronously and a second connection in the test's own process would stop the event loop the batch needs. `better-sqlite3` is the adapter-better-sqlite3's own dependency, not a new one. The bin tests that load a real generated client need `npm run build` first, as `tests/generator.test.ts` does.
