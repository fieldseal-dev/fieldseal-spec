# fieldseal-hibernate

Transparent field-level encryption for Hibernate ORM 7.4, over the Fieldseal Java core.

> **Experimental release: not independently reviewed, not for production data.**
> The cryptographic design this adapter relies on has not been reviewed by
> anyone outside the project. It is pre-1.0: the stored format may change
> before 1.0, and data written with it now may have to be re-encrypted if
> review changes a construction. Writing refuses until you explicitly arm
> provisional use (spec §4.8). This release is for evaluation and feedback;
> the terms it is published under are in [PRD §8](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/01-prd.md#8-scope-and-phasing).

From Maven Central: `implementation("dev.fieldseal:fieldseal-hibernate:VERSION")` with Gradle, or the same coordinates in a Maven `<dependency>`. It brings `dev.fieldseal:fieldseal-core` of the same version, the release's own, and Hibernate ORM 7.4. JDK 21 or later. The design, and the reasons behind every rule below, are in [`docs/29-adapter-hibernate.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/29-adapter-hibernate.md).

**Conformance (spec §10):** L1 ✅ · L2 (a) ✅, re-verified · L3 ✅ (the session's tenant identifier) · L3-row ❌ not built · L4 ❌ (Hibernate cannot await in the value path). The adapter contains no cryptographic code (spec §11.3); every cryptographic operation is the core's. One file is excluded from CI's check by name, `BackfillConfigHash.java`: it takes the SHA-256 of the backfill's public configuration and mints its run id, which `tools/backfill/PROCEDURE.md` §4 puts outside AD-1 ([docs/29](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/29-adapter-hibernate.md) §11.2).

## Declaring columns

```java
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000001")
public class Patient {
    @Id UUID id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000002")
    String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
                truncateBits = 15, projectedPopulation = 100_000)
    byte[] emailIndex;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000003", tenantBound = true)
    String note;
}
```

- **The UUIDs are literals, and they never change.** They identify the table and the column inside every envelope, so renaming the entity or the column changes nothing. Generate them once (`uuidgen`) and paste them in.
- **The Java type decides the plaintext encoding** (spec §3.6): `String`, `byte[]`, `long`/`int`/`short` and their boxes, `BigInteger`, `BigDecimal`, `double`, `boolean`, `LocalDate`, `Instant` and `OffsetDateTime`. Anything else is refused when the session factory starts. A `BigDecimal` is stored canonically (`1.50` reads back as `1.5`); an `OffsetDateTime` reads back at UTC; an `Instant` with a digit below the microsecond is refused, never truncated.
- **Columns are `VARBINARY`** (`bytea` on Postgres), 32,600 bytes by default. An envelope adds about a hundred bytes to the value; `@Column(length = …)` sets another size.
- **A blind index is its own `byte[]` attribute**, which the adapter writes. Do not assign it: the adapter restores it on the next flush.
- **Every `@BlindIndex` names its suite**: `suiteId` is required (spec §7.2, #213), has no default, and is the suite the index is derived under. It is never taken from the client's `writeSuite` or allow-list, so changing the write suite no longer affects a blind index. It is fixed for the life of the index (spec §7.8): changing it re-keys every stored value, so it is a re-index. The core refuses a suite it does not register when the session factory starts (FS-H003, naming `Entity.attribute`).
- **`building = true`** marks an index that is being rebuilt: every write fills it, and no lookup reads it. See *Rebuilding an index*.
- **Upgrading:** add `suiteId` to every `@BlindIndex` (the code does not compile without it). Stored index bytes do not change when the declared suite equals the write suite that was in use, so `suiteId = 0xFF01` with a `0xFF01` write suite needs no re-index.
- **Upgrading past 0.5.0:** the session factory warns until it is given a lockfile (*The lockfile*). It refuses two entities over one table whose encrypted or index columns differ (FS-H013), and an index whose `insertable` or `updatable` is not its source's (FS-H003). Both used to start, and lookups missed rows.
- **Upgrading past #331:** an entity with two `@BlindIndex` attributes over one source now fails when the session factory starts (FS-H003), where it used to start. Leave the one lookups should use as it is and mark the others `building = true` (see *Rebuilding an index*), or delete them. Each keeps its `id`, so no stored value changes.

## Configuring the session factory

```java
Map<String, Object> settings = new HashMap<>();
FieldsealSettings.apply(settings, (FieldsealConfigurer) b -> b
        .keyProvider(keys)                     // from dev.fieldseal.core.KeyProviders
        .allowedSuites(Set.of(0xFF01))
        .writeSuite(0xFF01)
        .readMode(ReadMode.STRICT)
        .armProvisionalSuites(true));          // spec §4.8: 0xFF01 is provisional
```

`FieldsealSettings.apply` sets two things: the client configuration (`dev.fieldseal.hibernate.client`), and this adapter's query translator (`hibernate.query.sqm.translator`), which the adapter's query refusals need. The adapter builds the client itself, with every index your entities declare, so that the core checks each declaration's truncation and cardinality when the session factory starts. A prebuilt `Fieldseal` is accepted instead, if its indexes match the declared ones exactly, including each index's declared suite.

**Warm the key cache before the first request** under an envelope key provider: nothing in a flush may call the KMS (spec §11.2). `FieldsealHibernate.warm(sessionFactory, tenants)` warms every declared column and index, and lists the tenant-bound ones it skipped because you named no tenants.

## The lockfile: noticing a changed declaration

A change to `@Encrypted` or `@BlindIndex` produces no migration. After an edit to an index, lookups miss every row written before it, with nothing raised; after an edit to the column's or the table's UUID, or to `tenantBound`, stored values no longer decrypt. The lockfile records what the stored values were written under, and the session factory compares the entities with it when it starts.

**1. Write it.** The command takes a `BackfillSetup`, the class the backfill uses too (*Migrating a plaintext column*). For this it has to list every entity with an encrypted attribute, and return the application's own naming strategies.

```
java -cp "<the application's class path>" dev.fieldseal.hibernate.FieldsealLock \
    --setup com.acme.AcmeBackfill --lockfile src/main/resources/fieldseal.lock.json
```

It reads the mapping only. It needs no key, and no database where the settings name `hibernate.dialect` or an H2 or Postgres JDBC URL. `FieldsealLock.run(args, setup)` is the same as a library call.

**2. Commit it,** and ship it with the application. Your first lock records the declarations as they are that day, so check first that lookups find old rows.

**3. Name it in the settings:**

```java
settings.put(FieldsealSettings.LOCKFILE, "classpath:fieldseal.lock.json");
```

The setting is `fieldseal.lockfile` (`spring.jpa.properties.fieldseal.lockfile` in Spring Boot), and also takes an absolute path. **Without it nothing is compared,** and the session factory logs a warning when it starts.

**4. Run it again with `--check` in CI.** It writes nothing, and exits 1 when a declaration is refused or the lock is out of date.

From then on the session factory refuses to start (FS-H012), naming the column, the old and new value, and what to do, when:

- **a declaration changed:** an index's `id`, `suiteId`, `idf`, `normalize`, `truncateBits` or Argon2id cost, or a column's UUID, logical type or `tenantBound`, or the table's UUID, also when the same edit renames the table or the column;
- **`@Encrypted` is gone** from a column that is still mapped;
- **an index was removed and is declared again** (see *Rebuilding an index*);
- **the lock is behind:** a column or index was added, renamed or removed. Run the command again and commit the result.

`projectedPopulation`, `onUnindexable` and `building` are not recorded, so changing them passes, and so does the switch. If the stored values really were re-encrypted or rebuilt by other means, delete the entry the message names and run the command again.

**What it does not notice:** which rows an index was filled for, so a first index declared without `building` over existing rows, or a switch made before the fill, starts normally. Nor a column renamed in the same edit as its UUID, or an index column renamed in the same edit as its `id`, which read as one removed and another added.

A table removed in the same edit that adds another with the same column UUID, as two entities under one `@MappedSuperclass` have, reads as a rename whose table UUID changed, and is refused although no stored value changed. Delete the removed table's entry and run the command again, or make the two edits one at a time.

## Finding rows by an encrypted value

```java
List<Patient> hits = FieldsealQueries.of(session, Patient.class)
        .whereIndex("emailIndex", "Ada@Example.com")   // matches ada@example.com
        .where("status", "active")
        .list();
```

A blind index is a filter, not an answer: it deliberately matches some rows whose value is different (spec §7.4). The finder decrypts what the index returns and drops those rows, so what `list()`, `count()`, `first()` and `exists()` return is exact. `whereIndexIn` matches any of several values. `.candidates()` returns the unfiltered match set, if you will filter it yourself.

**On a `tenantBound` attribute, a lookup needs your own tenant filter.** Map your plaintext tenant attribute with Hibernate's `@TenantId`, and Hibernate adds the filter to the finder's query itself:

```java
@TenantId
public String tenantId;
```

Without `@TenantId`, write it in every lookup, as here for an `email` declared with `tenantBound = true`:

```java
List<Patient> hits = FieldsealQueries.of(session, Patient.class)
        .whereIndex("emailIndex", "ada@example.com")
        .where("tenantId", tenant)
        .list();
```

Index values are short on purpose, so another tenant's row can have the same one by chance. The database returns that row too, it cannot be decrypted under the session's tenant, and the whole lookup throws, even when the tenant's own row is there. It happens more often as the other tenants' rows grow: with 20,000 of them at `truncateBits = 15`, 146 of 300 lookups failed without the filter and none with it, written or from `@TenantId`. A lookup for a value nobody has fails as often. A row that an `EAGER` association loads with the matched one fails the same way when it is another tenant's.

The error is `CommitmentInvalidError`, or `KeyUnavailableError` from a key provider that looks keys up by the envelope's key id and does not hold the other tenant's. Its message says to check for the filter first, and what else it can be when the filter is there: a damaged row, or a key of your own tenant that is not available. The adapter does not skip the row, because a damaged row can fail the same way, and would then read as "not found".

**A building index is refused here**, naming the index that serves the column; see *Rebuilding an index*.

**HQL and Criteria cannot compare an encrypted column, and are refused if they try.** Every envelope is randomized, so `where p.email = :e` would match nothing. `is null`, `is not null`, a plain `count(p.email)` and `select p.email` are served.

## Rebuilding an index

An index's declaration never changes once rows are written under it (spec §7.8). A changed declaration is a new index, under a new `id` and in a new column, beside the old one, which keeps serving lookups while the new one fills:

```java
@BlindIndex(source = "email", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15, projectedPopulation = 100_000)
byte[] emailIndex;

@BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000,
            building = true)
byte[] emailIndexV2;
```

A column has one serving index and any number of building ones; two serving ones, or one `id` twice, fail when the session factory starts (FS-H003). Every write derives every index, each under its own declaration, and keeps each `NULL` when the value is. Lookups use the serving index only. A lookup through a building index is refused, naming the serving one, rather than miss the rows it does not hold yet; with no serving index, the column has no equality until the switch.

Rows written before the building index existed hold `NULL` in it until a reindex run fills them (`tools/backfill/PROCEDURE.md` §13); the next write of such a row through this adapter fills it too. This package's backfill frontend fills it: `reindex ENTITY --target ATTRIBUTE=INDEX_ID` derives the building index for every row that holds an envelope and no index value, and `--check` samples the filled rows and compares each with what the adapter derives now (*Migrating a plaintext column*). A building index refuses an unindexable value as any index does: under `onUnindexable = REFUSE` (the default), a building `NFC_CASEFOLD_V1` index beside a serving `IDENTITY` one makes writes fail that succeeded before, for values with a character the pinned Unicode tables do not define, and a reindex run fails on those rows. If the serving index accepts such values, declare the new one with `BUCKET` (*Unindexable values*). Switch only once all four conditions of §13.4 hold for the column and the new index:

1. A reindex run targeting it completed with no failures on the column.
2. Every application process derived the new index before that run started.
3. A second such run, started after the first completed, wrote nothing and failed nothing on the column. It finds rows written behind the first run's cursor without the new index.
4. The sample check (§13.5) reports no mismatch and no failure (a SHOULD).

Then remove `building = true` from the new index and either delete the old one or mark it `building = true`. The switch changes no stored value. Nothing in this adapter checks the four conditions or refuses an early switch: one made before the fill misses the unfilled rows with nothing raised. If the two indexes normalize differently, the switch changes what counts as a match.

**Bringing an index back takes the same route.** While a `@BlindIndex` is not declared, no write fills its column: a row written then has no index value, and a row changed then keeps the one of its old value. Declare the index again as it was, and lookups miss those rows with nothing raised. A reindex run does not repair them, because it fills only an empty value and never the serving index. So drop the index column together with the declaration, or set it to `NULL` in every row, and bring the index back with `building = true`. With a lockfile, the session factory refuses an index that was removed and declared again, `building` or not, until you delete its `retired` entry from the lock, which is your statement that the column is empty. A first index over a column that already holds rows takes the same route, and the lockfile does not notice that one.

**Two entities over one table have to declare its encrypted and index columns alike** (only `building` may differ). Each entity's writes fill the indexes that entity declares, so a row written through the other would be missed. The session factory refuses two that differ (FS-H013). Map the columns `@Column(insertable = false, updatable = false)` in an entity that only reads them. For the same reason an index and its source have the same `insertable` and `updatable` (FS-H003).

## Migrating a plaintext column

`FieldsealBackfill` is this package's frontend over `tools/backfill/PROCEDURE.md` version 5 ([docs/29](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/29-adapter-hibernate.md) §11), on H2 and Postgres. This release has `init`, `encrypt`, `rotate`, `reindex`, `clear`, `verify`, `resume` and `abandon`. Give it a class implementing `BackfillSetup`, with a public no-argument constructor, that returns the application's own session-factory settings, with `FieldsealSettings.apply`, and its entities; the frontend builds the session factory itself, refuses a schema action other than `none` (`validate` is set to `none` and printed), and runs native SQL on one connection:

```
java -cp "<the application's class path>" dev.fieldseal.hibernate.FieldsealBackfill init --setup com.acme.AcmeBackfill
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill encrypt Patient --setup com.acme.AcmeBackfill \
    --source email=emailLegacy --acknowledge-preexisting-backups
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill reindex Patient --setup com.acme.AcmeBackfill \
    --target email=exact-v2
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill reindex Patient --setup com.acme.AcmeBackfill \
    --target email=exact-v2 --check --sample 1000
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill rotate Patient --setup com.acme.AcmeBackfill
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill clear Patient --setup com.acme.AcmeBackfill \
    --columns email --tenant tenant --scope acme --acknowledge-lookups-end
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill verify Patient --setup com.acme.AcmeBackfill \
    --source email=emailLegacy --gate strict
java -cp "..." dev.fieldseal.hibernate.FieldsealBackfill resume RUN_ID --setup com.acme.AcmeBackfill
```

`FieldsealBackfill.run(args, setup)` is the same as a library call. Each legacy attribute is mapped on the entity with the encrypted attribute's Java type, or as a `String` over its text column when the encrypted attribute is an integer, decimal, date or date-time, which a strict conversion then reads (`"21"` is 21, `"21.9"` is refused for an integer). A legacy attribute whose Java type does not fit its column's type in the database catalog is warned of at start, and each of its values is refused, not read; the warning says what would let the column be read: a `String` over a text column (trimmed into a `VARCHAR` first where it is a padded `CHAR(n)`), for an `Instant` or `OffsetDateTime` the mapping that matches the column (`@JdbcTypeCode(SqlTypes.TIMESTAMP)` with `hibernate.jdbc.time_zone` over a plain `timestamp`, over `timestamptz` the default one, or `@JdbcTypeCode(SqlTypes.TIMESTAMP_UTC)` under a global setting that maps a plain `TIMESTAMP`), the encrypted attribute's own type where the compatibility table lists it over the column, or else a change to the column's type or the encrypted attribute's (docs/29 §11.6, BF-68). In place (`--in-place ATTRIBUTE`), the column must already be `VARBINARY` (`bytea`) holding the value's UTF-8 bytes, for `String` and `byte[]` attributes only. On Postgres, convert a `text` column with `ALTER TABLE t ALTER COLUMN c TYPE bytea USING convert_to(c, 'UTF8')`, which keeps the bytes, and not with `USING c::bytea`, which decodes backslash escapes without an error ([#252](https://github.com/fieldseal-dev/fieldseal-spec/issues/252)); every in-place run on Postgres asks for `--acknowledge-in-place-conversion` for that reason. A composite key is walked in the order the database's primary key defines, which may differ from the mapping's, and every column name the run records is the one the database stores (an unquoted `emailLegacy` is `emaillegacy` on Postgres), so runs resume across frontends. Exit status: 0, 1 for a refusal or a stop, 2 for a usage error.

`reindex` fills one building index per column (`tools/backfill/PROCEDURE.md` §13): each `--target` names an attribute and the `id` of an index declared on it with `building = true`, and a serving index is refused. A tenant-bound column takes `--tenant`, as for `encrypt`. Each row's value is read from its envelope under the row's tenant and its index derived as a write derives it, and the run writes the index column only, with one native `UPDATE` per row and no `@Version` change. A row whose column is `NULL` but whose target is not is recorded as `STALE_INDEX`, and a value the index refuses as `INVALID_ARGUMENT`; the report says the index is not complete while either is recorded, and ends with §9 item 7's text on when to switch. `--check` is the sample check of §13.5: it reads the table once, without locks, picks up to `--sample` rows (1,000 by default) uniformly among those whose target is filled, and derives each from the envelope read beside it. It writes nothing and no run row, and exits 1 on a mismatch or a failure, or when the column holds envelopes and nothing was compared (run `reindex` first).

`rotate` re-encrypts every envelope not under the client's write suite and current write key (`tools/backfill/PROCEDURE.md` §7), one column at a time with one native `UPDATE` and no `@Version` change; a tenant-bound column takes `--tenant`. It is refused under a `readonly` client. When the core raises `KEY_UNAVAILABLE` for a value, because its key is not cached or has aged out or used up its budget during the run, the run warms that value's context and tries once more, as `encrypt` does; a second miss is the value's failure. A warm before the run is not needed, and would not last a long run. A rotated envelope whose key id is not the one the batch's probe found stops the run with the batch rolled back.

`clear` ends lookups for one tenant's rows, or for every row (`tools/backfill/PROCEDURE.md` §14), by setting each index column declared on the named columns that holds a value to `NULL`; envelopes are untouched. Name the tenant with `--tenant ATTRIBUTE` and `--scope TENANT` (`--scope-hex HEX` for a `byte[]` tenant column), or give `--all-rows` for columns that are not tenant-bound; it asks for `--acknowledge-lookups-end`, and a resume names the tenant again. One `--tenant` binds a run to one tenant column, so BF-49's case of two tenant columns is not applicable here. `--check` reads the whole table without locks and writes nothing, and exits 1 while the scope holds an index value or a value that is not an envelope. A clear is one line of a shred's inventory, not the shred: destroying the scope's keys is the deployment's step.

`verify` (`tools/backfill/PROCEDURE.md` §8) runs under a `readonly` client, which the setup gives for `Job.VERIFY`, and writes nothing. It counts every value of the covered attributes (every encrypted attribute without `--columns`) as `encrypt` classifies them, and each envelope by its suite and key id; then it reads `--sample` rows (1,000 by default) again, decrypts them under their tenant and, where `--source` names the legacy attribute, compares the two as the write path renders them. State the shape: `--source ATTRIBUTE=LEGACY` or `--in-place ATTRIBUTE`; a column with neither, or verified in place where the latest `encrypt` run recorded a legacy column, is not determinable. It exits 1 on a sample failure or mismatch; `--gate strict` also exits 1 on anything `pending` or `anomalous` or a shape that is not determinable. The strict switch's third input, the plaintext-read count, is the client's: pass a `FieldsealMetrics` to the builder in your `FieldsealConfigurer` and sum its `plaintextRead()` count over every process through your metrics backend (`docs/27` §4). verify cannot see that count, and every report says so; a hook failure reported through `onWarning` during the window restarts it.

## Coverage matrix

Every row cites the tests that prove it. `scripts/coverage_report.py` reads this table and the JUnit results, and fails if a cited test is missing or not green.

| Path | Behaviour | Test |
|---|---|---|
| `persist`, flush of a changed entity | ✅ encrypts; index derived from the same bytes | `ValuePathTest.theColumnHoldsAnEnvelopeOverTheCanonicalRendering`, `ValuePathTest.theIndexSiblingIsTheCoresDerivation`, `ValuePathTest.aChangedSourceRederivesTheIndex` |
| every write, including an `UPDATE` of an unchanged value | ✅ a fresh envelope | `ValuePathTest.everyWriteIsAFreshEnvelope` |
| a second flush with nothing changed | ✅ no `UPDATE` | `HibernateBehaviourTest.persistThenFlushTwiceIssuesOneInsertAndNoUpdate`, `HibernateBehaviourTest.loadThenFlushIssuesNoUpdate`, `HibernateBehaviourTest.aChangedValueIssuesOneUpdateAndThenNone` |
| an in-place edit of an encrypted `byte[]` after an earlier flush in the session (#465) | ✅ written, with a fresh index | `InPlaceEditTest.anInPlaceEditInAFreshSessionIsWritten`, `InPlaceEditTest.anInPlaceEditAfterAssigningANewArrayIsWritten`, `InPlaceEditTest.anInPlaceEditAlongsideAnotherChangeGetsAFreshIndex`, `InPlaceEditTest.anInPlaceEditAfterAnUnrelatedUpdateIsWritten`, `InPlaceEditTest.anInPlaceEditAfterTheInsertIsWritten`, `InPlaceEditTest.theEntityKeepsItsOwnArray` |
| `merge`, JDBC batching, `IDENTITY` keys | ✅ encrypts | `HibernateBehaviourTest.mergeOfADetachedEntityGoesThroughTheListener`, `HibernateBehaviourTest.batchedInsertsStayBatched`, `HibernateBehaviourTest.identityInsertSeals` |
| `StatelessSession.insert`, `update` | ✅ encrypts | `HibernateBehaviourTest.statelessInsertAndUpdateGoThroughTheListener` |
| `find`, entity queries, projections | ✅ decrypts | `ValuePathTest.everySupportedTypeRoundTrips`, `ValuePathTest.aProjectionDecrypts` |
| `NULL`, and the empty string | ✅ `NULL` stays `NULL` in both columns; `""` is a value | `ValuePathTest.nullIsNullAndTheEmptyStringIsAValue` |
| an assignment to an index attribute | ✅ undone on flush | `ValuePathTest.anAssignedSiblingIsRestored` |
| a value spec §3.6 does not admit | 🛑 refused | `ValuePathTest.aNanosecondInstantIsRefusedNotTruncated`, `ValuePathTest.anUnpairedSurrogateIsRefused`, `CodecVectorsTest.codec` |
| a tenant-bound column | ✅ bound to the session's tenant identifier; 🛑 refused with none, with an empty one (#484), or with one that is not a `String` or `byte[]` | `ValuePathTest.aTenantBoundColumnBindsTheSessionsTenant`, `ValuePathTest.aTenantBoundColumnWithNoTenantFailsClosedOnWrite`, `ValuePathTest.aTenantBoundColumnWithNoTenantFailsClosedOnRead`, `ValuePathTest.aTenantBoundColumnReadUnderAnotherTenantIsRefused`, `ValuePathTest.anEmptyTenantIsRefusedOnWrite`, `ValuePathTest.anEmptyTenantIsRefusedOnRead`, `ValuePathTest.aTenantThatIsNotAStringOrBytesIsRefused` |
| `FieldsealQueries…list/count/first/exists` | ✅ exact: collisions dropped | `FinderTest.aCollidingRowIsDroppedByVerification`, `FinderTest.countFirstAndExistsAreVerified`, `FinderTest.anOrdinaryEqualityIsAndedInSql`, `FinderTest.theNormalizerDecidesEquality`, `FinderTest.aStatelessSessionCanUseTheFinder`, `FinderTest.aTenantBoundIndexIsDerivedUnderTheSessionsTenant` |
| a lookup on a `tenantBound` attribute that another tenant's row collides with (#556) | 🛑 raises `COMMITMENT_INVALID` or `KEY_UNAVAILABLE`, naming the missing tenant filter; ✅ the right rows with `.where("tenantId", …)`, or with `@TenantId` and nothing written | `TenantLookupTest.theErrorNamesTheTenantFilterAndTheFilterReturnsTheRow`, `TenantLookupTest.aValueNobodyHasFailsTheSameWay`, `TenantLookupTest.aTenantIdAttributeFiltersTheFinderItself`, `TenantLookupTest.aReadThatIsNotSuchALookupSaysNothing`, `TenantLookupTest.anUnloadedTenantsKeyNamesTheFilterToo`, `TenantLookupTest.aLookupOrAColumnThatIsNotTenantBoundSaysNothing`, `TenantLookupTest.aRelatedRowOfAnotherTenantIsNamedAsOne`, `TenantLookupTest.theKeyProvidersOwnExceptionStaysTheCause` |
| `whereIndexIn` | ✅ membership, verified per value | `FinderTest.membershipIsVerifiedPerValue` |
| `.candidates()` | ⚠️ the unfiltered match set, by request | `FinderTest.candidatesReturnTheBucket` |
| a building index (`building = true`, spec §7.8) | ✅ derived on every write under its own declaration, and `NULL` exactly when its source is, except on a row the rebuild has not reached, which the row's next write fills | `BuildingIndexTest.aWriteDerivesEveryIndexUnderItsOwnDeclaration`, `BuildingIndexTest.everySiblingIsNullExactlyWhenItsSourceIs`, `BuildingIndexTest.aWriteOfARowTheRebuildHasNotReachedFillsItsBuildingIndex`, `BuildingIndexTest.aStatelessUpdateFillsTheBuildingIndex` |
| lookups during a rebuild | ✅ through the serving index only; 🛑 a lookup through a building index is refused, `.candidates()` included, in the finder and in its own statement; with only building indexes, equality is refused | `BuildingIndexTest.lookupsUseTheServingIndex`, `BuildingIndexTest.aLookupThroughABuildingIndexIsRefused`, `BuildingIndexTest.aSourceWithOnlyBuildingIndexesRefusesEquality`, `BuildingIndexTest.candidatesDoNotLiftTheRefusal`, `BuildingIndexTest.hqlOverABuildingIndexIsRefusedAsAnyIndexOutsideTheFinder`, `BuildingIndexTest.theWalkerRefusesABuildingIndexInTheFindersOwnStatement` |
| the switch | ✅ a declaration change that changes no stored value; ⚠️ not checked: made before the fill, it misses the unfilled rows with nothing raised | `BuildingIndexTest.anEarlySwitchMissesAnUnfilledRowAndTheFilledSwitchFindsIt`, `BuildingIndexTest.theSwitchChangesNoStoredByte` |
| two serving indexes over one column, or one `id` twice | 🛑 refused at startup (FS-H003); any number of building indexes accepted | `BuildingIndexTest.twoServingIndexesOverOneSourceAreRefused`, `BuildingIndexTest.oneIdTwiceOverOneSourceIsRefusedEvenWhenOneIsBuilding`, `BuildingIndexTest.buildingIndexesAreAcceptedAndRegisteredWithTheCore` |
| a changed declaration, with a lockfile (#578) | 🛑 refused at startup (FS-H012) and by the command, naming the old and new value and the route, also when the table or the column is renamed in the same edit; ✅ a rename alone, once the command has recorded it | `LockTest.aChangedAttributeIsRefused`, `LockTest.aChangedArgon2CostIsRefused`, `LockTest.aChangedTableUuidIsRefusedOnceForTheTable`, `LockTest.anEditedEntityIsRefusedWithTheRoute`, `LockTest.aDeclarationRemovedFromAColumnThatIsStillMappedIsRefused`, `LockTest.aColumnThatChangesKindIsRefused`, `LockTest.aRenamedTableDoesNotHideAChangedIndex`, `LockTest.aTableReplacedByOneThatSharesItsColumnUuidIsRefusedWithTheWayOut`, `LockTest.renamedColumnsDoNotHideAChangedIndex`, `LockTest.aRenameAloneIsRecordedByTheCommand`, `LockTest.anEditedIndexWouldMissTheStoredRow`, `LockTest.anIndexEditedWithItsTableRenamedWouldMissTheStoredRow` |
| an index removed and declared again, with a lockfile (#579) | 🛑 refused, `building` or not, until its `retired` entry is deleted; the removal itself is refused at startup until the command has recorded it | `LockTest.aRemovalTheLockDoesNotRecordIsRefusedAtStartup`, `LockTest.aRemovedIndexDeclaredAgainIsRefused`, `LockTest.aNewIndexInANewColumnLeavesTheRecord`, `LockTest.theRecordFollowsARenamedTableAndGoesWithItsSource`, `LockTest.aRestoredIndexWouldMissTheRowWrittenWithoutIt` |
| a lockfile that is missing, malformed, or does not hold a column | 🛑 refused at startup; it writes nothing | `LockTest.aMissingLockIsRefusedAndNoneIsWritten`, `LockTest.aMalformedLockIsRefused`, `LockTest.aColumnTheLockDoesNotHoldIsRefusedAtStartupAndAddedByTheCommand` |
| no `fieldseal.lockfile` setting | ⚠️ starts, compares nothing, and logs one warning | `LockTest.withoutTheSettingTheFactoryStartsAndWarnsOnce` |
| two entities over one table | ✅ when they declare its encrypted and index columns alike, each finds the other's rows; 🛑 refused at startup when they differ (FS-H013) | `SharedTableTest.entitiesThatAgreeFindEachOthersRows`, `SharedTableTest.entitiesThatDisagreeAreRefusedInEitherOrder`, `SharedTableTest.anEntityThatWritesNeitherIsServed`, `SharedTableTest.aReadingEntityLeavesTheValueAndItsIndexAlone`, `SharedTableTest.theRolesMayDiffer` |
| an index that is not `insertable` or `updatable` like its source (#627) | 🛑 refused at startup (FS-H003) | `StartupChecksTest.fsH003WrittenByTheSameStatements` |
| a value the index cannot fingerprint | 🛑 refused on write and on lookup (`REFUSE`); ✅ stored and found (`BUCKET`) | `FinderTest.refuseRaisesOnWriteNamingTheCharacter`, `FinderTest.refuseRaisesOnLookupRatherThanReturningNothing`, `FinderTest.bucketStoresTheMarkerAndVerificationNarrows` |
| HQL/Criteria comparison of an encrypted attribute, parameter or literal | 🛑 refused | `QueryRefusalTest.aParameterOnAnEncryptedColumnIsRefused`, `QueryRefusalTest.encryptedAttributeShapesAreRefused`, `QueryRefusalTest.aCriteriaPredicateOnAnEncryptedAttributeIsRefused`, `BindingGuardTest.aPlainValueIsRefusedAndNothingIsBound` |
| ordering, grouping, `distinct`, functions and aggregates over an encrypted attribute | 🛑 refused | `QueryRefusalTest.encryptedAttributeShapesAreRefused`, `QueryRefusalTest.aCriteriaOrderingOnAnEncryptedAttributeIsRefused`, `QueryRefusalTest.hibernatesOwnTypingRefusesStringFunctionsOverTheColumn` |
| `union`, `intersect` or `except` selecting an encrypted or index attribute (#473) | 🛑 refused, `all` or not, in a subquery or a CTE too; ✅ `union all` served, exactly | `QueryRefusalTest.setOperationsOverEncryptedOrIndexAttributesAreRefused`, `QueryRefusalTest.setOperationsInASubqueryAreRefused`, `QueryRefusalTest.aCriteriaSetOperationOnAnEncryptedAttributeIsRefused`, `QueryRefusalTest.setOperationsThatCompareNoEncryptedOrIndexValueAreServed`, `QueryRefusalTest.unionAllOverAnEncryptedAttributeIsExact`, `QueryRefusalTest.aCriteriaUnionAllOnAnEncryptedAttributeIsServed` |
| `is [not] null`, plain `count(x)`, `select x` | ✅ served, exactly | `QueryRefusalTest.servedShapesAreServed`, `QueryRefusalTest.countOverAnEncryptedColumnIsExact` |
| `order by` or `group by` a select item by alias or position | ✅ served, or 🛑 refused, as the item it names would be in its place; on every entity, encrypted or not (#487) | `QueryRefusalTest.referencesToAServedItemAreServed`, `QueryRefusalTest.referencesToARefusedItemAreRefused`, `QueryRefusalTest.aReferenceOrdersAndGroupsTheRowsItNames`, `QueryRefusalTest.anUnresolvableReferenceIsRefused` |
| HQL/Criteria predicate on an index attribute | 🛑 refused outside the finder's own statement, including a query run on the same thread while the finder loads rows, and under negation anywhere | `QueryRefusalTest.indexAttributeShapesAreRefusedOutsideTheFinder`, `QueryRefusalTest.aCriteriaPredicateOnAnIndexIsRefused`, `QueryRefusalTest.negationAndNonEqualityAreRefusedEvenInScope`, `QueryRefusalTest.anOpenScopeGrantsNothingToAnotherStatement`, `QueryRefusalTest.aQueryRunDuringTheFindersLoadGetsNoPermission`, `FinderTest.theScopeDoesNotOutliveTheFindersQuery` |
| HQL/Criteria `update`, `insert`, `delete` touching an encrypted or index attribute | 🛑 refused | `QueryRefusalTest.mutationShapesAreRefused`, `QueryRefusalTest.anUpdateWithAParameterIsRefused`, `QueryRefusalTest.anInsertIsRefused` |
| `insert into Plain (…) select p.email …`, copying an encrypted or index attribute into another entity (#577) | 🛑 refused: the copy runs in the database, so the plain column would store the envelope. Load the rows and persist the new entities; ✅ an insert that selects plain values | `QueryRefusalTest.anInsertThatCopiesAnEncryptedOrIndexAttributeIsRefused`, `QueryRefusalTest.anInsertThatSelectsPlainValuesIsServed` |
| HQL/Criteria mutations of plain columns | ✅ served | `QueryRefusalTest.aMutationOnPlainColumnsIsServed` |
| native SQL, `@SQLRestriction`, `@Formula`, custom SQL | 🛑 **cannot be intercepted**: parameters are never encrypted, and a comparison silently matches nothing. Use the ORM paths above, or call the core yourself | `QueryRefusalTest.aNativeQueryParameterIsNotIntercepted` |
| second-level cache | 🛑 an entity with an encrypted attribute cannot be cacheable (FS-H006) | `StartupChecksTest.fsH006` |
| query cache | 🛑 refused at startup when any entity has an encrypted attribute (FS-H010): it stores decrypted results, where no adapter hook runs | `StartupChecksTest.fsH010`, `StartupChecksTest.withTheSettingOffACacheableQueryWritesNoRegion`, `StartupChecksTest.aQueryCacheOverAPlainEntityIsLeftAlone` |
| the persistence context (first-level cache) | ⚠️ holds decrypted entities for the session's life (spec §10.2) | `HibernateBehaviourTest.persistThenFlushTwiceIssuesOneInsertAndNoUpdate` |
| `FieldsealHibernate.warm` | ✅ warms every declared column and index; names the tenant-bound ones it skipped for want of a tenant | `WarmTest` |
| `@OptimisticLocking(DIRTY)` or `(ALL)` | 🛑 refused at startup when the lock compares an encrypted attribute (FS-H011): each style compares a column's old value in the `UPDATE`, and the snapshot holds the decrypted value, not the stored envelope. Use `@Version`; ✅ an encrypted attribute marked `@OptimisticLock(excluded = true)` is left out of the comparison and served | `StartupChecksTest.fsH011`, `StartupChecksTest.fsH011NamesTheEntityAndTheStyle`, `StartupChecksTest.fsH011LeavesVersionNoneAndPlainEntitiesAlone`, `StartupChecksTest.fsH011LeavesExcludedEncryptedAttributesAlone` |
| mappings the adapter refuses at startup | 🛑 FS-H001 to FS-H011 (docs/29 §5) | `StartupChecksTest` |
| an index's declared suite (`suiteId`, spec §7.2, #213) | ✅ the index is derived under the declared suite, not the write suite; 🛑 an unregistered suite, or a prebuilt client whose same-parameter index declares another suite, is refused at startup | `DeclaredSuiteTest.persistLookupAndStoredBytesUseTheDeclaredSuite`, `DeclaredSuiteTest.theAdapterCarriesTheDeclaredSuiteNotTheWriteSuite`, `StartupChecksTest.fsH003UnregisteredSuiteNamesTheAttribute`, `StartupChecksTest.fsH004SameParametersDifferentDeclaredSuite` |
| rows another language can read | ✅ the cross job (`cross/v3`, one index case under `0xFF02`): every core decrypts and re-derives what this adapter wrote | `CrossProduceTest` |
| backfill `encrypt`, both shapes (`tools/backfill/PROCEDURE.md` §6) | ✅ a legacy column into its target, or the column converted in place; every index in the same statement; `@Version` advanced once | `BackfillEncryptTest.bf01EncryptFreshTableTwoColumns`, `BackfillEncryptTest.bf01EncryptFreshTableInPlace`, `BackfillEncryptTest.bf08NullValuesInBothShapes`, `BackfillEncryptTest.bf65PendingValueBesideAnEnvelopeWritesItsIndexesOnly` |
| backfill kill, resume, abandon (§5) | ✅ resumes from the stored cursor; a killed batch leaves nothing; a second process cannot claim the run or start one on the table | `BackfillEncryptTest.bf02KillBetweenBatchesThenResume`, `BackfillEncryptTest.bf03KillInsideBatchBeforeCommit`, `BackfillEncryptTest.bf04NewRunOverCompletedTableWritesNothing`, `BackfillStartTest.bf06TwoProcessesResumeOneRunExactlyOneProceeds`, `BackfillStartTest.bf19TwoStartsOnOneTableOneRunRowTheOtherNamesIt`, `BackfillStartTest.bf32ARunStartedWhileAnotherComparesIsRefusedAndTheComparisonReadsCommitted` |
| an application write during a backfill batch | ✅ waits for the batch, then wins, encrypted; a stale session fails with the optimistic-lock error where the entity has `@Version` | `BackfillEncryptTest.bf07ApplicationUpdatesARowTheBatchSelected`, `BackfillEncryptTest.staleSessionOverNumericVersionFailsAndRetries`, `BackfillEncryptTest.staleSessionOverTimestampVersionFailsAndRetries`, `BackfillEncryptTest.staleSessionWithNoVersionWritesItsNullTargetBack`, `BackfillStartTest.bf58ApplicationWritesCompleteBetweenBatchesNotAfterTheRun` |
| backfill value failures, pacing, sizing (§5.3, §5.4, §7) | ✅ recorded per value and the run goes on; `--max-failures` stops it; rate and batch size follow the clock | `BackfillEncryptTest.bf09ReservedVersionValueInPlaceFails`, `BackfillEncryptTest.bf60LegacyValueOfAnotherTypeConvertsAndAnUnconvertibleOneFails`, `BackfillEncryptTest.bf14RowsPerSecondBinds`, `BackfillEncryptTest.bf20MaxFailuresStopsAfterTheCommitAndResumeGoesOn`, `BackfillEncryptTest.bf64BatchesAreSizedFromTheirCost`, `BackfillEncryptTest.bf30ColumnSumsEqualTheRunRowInsideAndAfterEveryBatch`, `BackfillEncryptTest.bf16NothingSensitiveInOutputOrState` |
| backfill `config`, its hash and the comparison with earlier runs (§4) | ✅ the worked example's hash; 🛑 a resume or a new run across a changed index, tenant column, suite, index key version or procedure version, naming the member, with nothing written | `BackfillStartTest.bf17TheFirstWorkedExampleReproducesItsHash`, `BackfillStartTest.bf17ALiveRunsStoredConfigIsItsOwnSerializationAndHash`, `BackfillStartTest.bf05ResumeWithAChangedIndexParameterOrWriteSuiteIsRefused`, `BackfillStartTest.bf18ResumingARunOfAnotherProcedureVersionIsRefused`, `BackfillStartTest.bf21ResumeWithAChangedIndexSuiteIsRefused`, `BackfillStartTest.bf22AbandonedRunThatWroteFixesTheIndexOneThatWroteNothingDoesNot`, `BackfillStartTest.bf25AbandonedTenantRunFixesTheTenantColumn`, `BackfillStartTest.bf29AVersion3RunIsComparedPerColumn`, `BackfillStartTest.bf31AVersion2RunIsComparedPerRun`, `BackfillStartTest.bf40IndexesAddedChangedAndDeclaredAgain`, `BackfillStartTest.bf57AChangedIndexKeyVersionIsRefusedAndAVersion4RunReadsAsOne` |
| backfill tenant column (§5.5) | ✅ each value under its own row's tenant; NULL or empty is `CONTEXT_UNAVAILABLE`; 🛑 a mismatched `--tenant` at start | `BackfillStartTest.bf23EachRowsValueIsBoundToItsOwnTenant`, `BackfillStartTest.bf24ResumeWithTheTenantColumnChangedIsRefused`, `BackfillStartTest.bf26TenantColumnMismatchesAreRefusedAtStart`, `BackfillStartTest.bf28ATenantColumnNullOnEveryRowFixesNothingForItsColumn` |
| backfill key order and recorded names (§4, §5.1, BF-67) | ✅ a composite key walked in the catalog's order, not the mapping's; every name `config` records is the catalog's spelling; a schema-qualified table; exact-match catalog lookups; 🛑 a key whose columns differ from the table's, naming both | `BackfillCatalogTest.bf67ACompositeKeyAndFoldedNamesAreRecordedAsTheCatalogHasThem`, `BackfillCatalogTest.aCompositeKeyIsTakenInTheCatalogsOrderNotTheMappings`, `BackfillCatalogTest.aKeyOfOtherColumnsThanTheMappingsIsRefusedNamingBoth`, `BackfillCatalogTest.everyRecordedNameIsTheCatalogs`, `BackfillCatalogTest.aTextKeyThatNeedsEscapingIsSavedAndReadBack`, `BackfillCatalogTest.aTableThatNamesItsSchemaIsReadAndWritten`, `BackfillCatalogTest.anUnderscoreInATableNameMatchesOnlyItself` |
| backfill legacy reads and tenant types (§5.5, §7.4) | ✅ only a value the client cannot convert is `RENDERING_REFUSED`, anything else `INTERNAL`; a missing tenant is `CONTEXT_UNAVAILABLE` before the value is read; `int`, `uuid` and `binary` tenants; a commit stands when the connection's reset fails after it | `BackfillReadTest.onlyAConversionFailureIsRenderingRefusedAndATenantIsCheckedFirst`, `BackfillReadTest.conversionFailuresAreClassifiedByKind`, `BackfillReadTest.eachTenantTypeBindsTheRowsOwnTenantAndAStringUuidKeyIsAUuidKey`, `BackfillReadTest.aCommitStandsWhenTheConnectionsResetFailsAfterIt` |
| backfill a legacy value the read could change (§6.3 step 1, BF-68; docs/29 §11.6) | ✅ on H2 and on Postgres: a legacy attribute over a column of another type (an `Integer` over `varchar`, which pgjdbc reads leniently: "21.9" as 21) is found in the catalog before any batch, warned of once at start, and every non-NULL value of it is `RENDERING_REFUSED` in its own row and column: left as it was and not counted written in `encrypt`, a failure and never a comparison in `verify`'s sample, while the rest of its row and batch converts. Every pair the compatibility table allows reads each value as itself, measured on both databases; a `String` over text feeds an integer, decimal, date or date-time target through a strict conversion ("21" is 21; "21.9", "1e1", "" and " 21 " are refused for an integer target, and "1e1", "" and " 21 " for a decimal one) | `BackfillEncryptTest.bf68ALegacyValueTheReadCouldChangeIsRefusedInItsOwnRowAndColumnAndTheRestConverts`, `BackfillVerifyTest.bf68ALegacyValueTheReadCouldChangePlantedInTheSampleIsAFailureNotAComparison`, `BackfillLegacyTypesTest` |
| backfill acknowledgements (§9 items 1, 6) | 🛑 a populated table without them: the text printed, no run row; on Postgres every in-place column is named | `BackfillStartTest.bf10NoAcknowledgementPrintsText1AndCreatesNoRun`, `BackfillStartTest.bf27InPlaceConversionAcknowledgement` |
| backfill setup (docs/29 §11.3) | 🛑 a schema action other than `none` or `validate`, a tenant by connection, schema or credentials, a plain-`TIMESTAMP` `Instant` with no `hibernate.jdbc.time_zone`; ✅ `validate` set to `none` and printed | `BackfillStartTest.schemaActionsAreRefusedExceptValidateWhichIsSetToNone`, `BackfillStartTest.aTenantChosenByConnectionSchemaOrCredentialsIsRefused`, `BackfillStartTest.aPlainTimestampInstantNeedsTheJdbcTimeZone`, `BackfillStartTest.theCommandLine` |
| backfill `reindex` (§13) | ✅ fills a building index from each row's envelope, under the row's tenant, writing the index column only, no `@Version` change; a new run after a complete one writes nothing; NULL, a non-envelope and a stale index counted and left alone; a refused value is `INVALID_ARGUMENT` and the run goes on; §9 item 7 printed | `BackfillReindexTest.bf33CompleteRunFillsTheTargetAndLookupsWorkAfterTheSwitch`, `BackfillReindexTest.bf34KillAndResumeThenANewRunWritesNothing`, `BackfillReindexTest.bf36NullNonEnvelopeAndStaleRowsAreCountedAndLeftAlone`, `BackfillReindexTest.bf37EachRowsIndexIsUnderItsOwnTenant`, `BackfillReindexTest.bf41AValueTheRefuseIndexCannotIndexFailsAndTheRunGoesOn`, `BackfillReindexTest.bf42ANonDerivingWriterAfterACompletedRunIsFoundByTheNextRun`, `BackfillReindexTest.bf44ColumnSumsEqualTheRunRowInsideAndAfterEveryBatch`, `BackfillReindexTest.bf16NothingSensitiveInOutputOrState` |
| an application write during a `reindex` batch | ✅ waits for the batch, then both indexes are its value's | `BackfillReindexTest.bf38ApplicationUpdatesARowTheBatchSelected` |
| `reindex` refusals and its `config` (§4, §13.1) | 🛑 a serving or undeclared target, two targets on one column, a resume whose target now serves, a changed member on resume or after an abandoned run, runs of the other job under other members or another tenant column, with nothing written; ✅ the second worked example's hash; a serving index a reindex run filled lets `encrypt` start | `BackfillReindexTest.bf39RefusedTargetsWriteNothing`, `BackfillReindexTest.bf39AResumeWhoseTargetNowServesIsRefused`, `BackfillReindexTest.bf35AChangedMemberIsRefusedOnResumeAndAfterAnAbandonedRunThatWrote`, `BackfillReindexTest.bf43RunsOfTheOtherJobUnderOtherMembersAreRefused`, `BackfillReindexTest.bf17TheSecondWorkedExampleReproducesItsHash`, `BackfillReindexTest.bf17AReindexRunsStoredConfigNamesOnlyItsTarget`, `BackfillReindexTest.bf40AServingIndexFilledByAReindexRunLetsANewEncryptRunStart` |
| the sample check (§13.5) | ✅ uniform among filled rows, read-only, no run row; 🛑 exit 1 on a mismatch, or when it compared nothing over envelopes; ✅ exit 0 over a column with no envelope; `gone` always 0 (BF-66 not applicable: one read) | `BackfillReindexTest.bf45APlantedMismatchIsFoundAndTheCheckWritesNothing`, `BackfillReindexTest.sampleCheckBeforeReindexProvesNothingAndExitsNonZero`, `BackfillReindexTest.sampleCheckOverAColumnWithNoEnvelopeExitsZeroAndNeedsNoStateTables`, `BackfillReindexTest.sampleCheckDrawsAtMostNRowsUniformly`, `BackfillReindexTest.bf66NotApplicableGoneIsAlwaysZero` |
| backfill `rotate` (§7) | ✅ re-encrypts stale envelopes under the row's tenant, one column per `UPDATE`, no `@Version` change; current, NULL and anomalous values left; resumes; a key miss retried once after a warm, here and in `encrypt`; the probe's key id per tenant; failures recorded per value; 🛑 a rotated key id that is not the probe's stops the run; `readonly` and `--source` refused | `BackfillRotateTest.printsSection9Item2Verbatim`, `BackfillRotateTest.bf11RotatesStaleEnvelopesAndLeavesTheRest`, `BackfillRotateTest.bf11AStaleSuiteEnvelopeIsAttemptedAndAReservedVersionValueIsAnomalous`, `BackfillRotateTest.bf11TheRotatedEnvelopeDecryptsToTheSamePlaintextBytes`, `BackfillRotateTest.recordsTheWriteSuiteAndNoIndexAndComparesWithNoEarlierRun`, `BackfillRotateTest.takesTheWriteKeyIdOncePerBatchSoANewVersionIsPickedUpAtTheNextBatch`, `BackfillRotateTest.aRotatedKeyIdOtherThanTheProbesStopsTheProcessWithTheBatchRolledBack`, `BackfillRotateTest.bf12KilledBetweenBatchesResumedThenANewRunFindsEveryValueCurrent`, `BackfillRotateTest.bf13AnUndecryptableEnvelopeAndOneUnderADestroyedKeyFailAlone`, `BackfillRotateTest.failsATenantBoundValueWhoseRowHasNoTenantAndNeedsATenantColumn`, `BackfillRotateTest.isRefusedUnderAReadonlyClient`, `BackfillRotateTest.hasNoSourceOption`, `BackfillRotateTest.takesTheWriteKeyIdPerTenantSoEachTenantsValuesGoToItsOwnVersion`, `BackfillRotateTest.rotateRetriesAKeyMissOnceAfterAWarmAndAMissTheWarmCannotCureFailsTheValue`, `BackfillRotateTest.encryptRetriesAKeyMissOnceAfterAWarm` |
| backfill `clear` (§14) | ✅ one tenant's index values, or every row's, set to NULL; envelopes, `@Version` and other rows untouched; lookups end for the scope only; resumes with its tenant; the run's counts are its columns' sums; 🛑 without the acknowledgement, a mixed or unnamed scope, a scope typed wrongly, `readonly`, a tenant column other than an earlier run's; a clear run never blocks a later encrypt, reindex or clear under other declarations (BF-53); a uuid scope canonicalized | `BackfillClearTest.printsSection9Items8And9Verbatim`, `BackfillClearTest.bf17TheThirdWorkedExampleReproducesItsHash`, `BackfillClearTest.bf46PrintsItem8AndRefusesWithoutTheAcknowledgement`, `BackfillClearTest.bf46ClearsOneTenantsIndexValuesAndNothingElseThenTheLookups`, `BackfillClearTest.saysWhenARunFoundNoValueOfItsScope`, `BackfillClearTest.bf47AllRowsClearsEveryDeclaredIndexOfAColumnThatIsNotTenantBound`, `BackfillClearTest.bf49RefusesAStartThatNamesItsScopeWrongly`, `BackfillClearTest.bf49AReadonlyClientIsRefusedAndTheCheckIsNot`, `BackfillClearTest.clearsABinaryTenantNamedInHex`, `BackfillClearTest.bf50RowsOfAnotherTenantThePrefilterLetsThroughAreComparedAndSkipped`, `BackfillClearTest.bf51ARowThePrefilterMissesKeepsItsIndexValueAndTheCheckFindsIt`, `BackfillClearTest.bf48KilledAndResumedWithItsTenantEndsAsAWholeRunAnotherOrNoneIsRefused`, `BackfillClearTest.bf48TheResumeOfAnAllRowsRunNamingATenantIsRefused`, `BackfillClearTest.bf54TwoColumnsKilledBetweenBatchesAndBeforeACommitKeepTheirSums`, `BackfillClearTest.bf55RefusesATenantColumnOtherThanTheOneAnEarlierRunBoundItsValuesTo`, `BackfillClearTest.bf55AVersion1RunIsNotCompared`, `BackfillClearTest.aUuidScopeIsCanonicalizedBeforeItIsHashedAndBound`, `BackfillClearTest.aClearRunWithFailuresSaysTheScopeIsNotCleared`, `BackfillClearTest.bf53NewEncryptAndReindexRunsAfterAClearRunUnderOtherDeclarationsAndTenantAreNotRefused`, `BackfillClearTest.bf53ANewClearRunAfterAnEncryptRunUnderOtherDeclarationsIsNotRefused` |
| the clear check (§14.5) | ✅ counts the scope's index values and non-envelopes with no prefilter; exit 0 at the gate, 1 before it; with no state tables it says so and creates none; an int scope outside 64 bits or another normalization is a scope no row is in; paced by `--rows-per-second` | `BackfillClearTest.bf52TheCheckCountsTheScopesIndexValuesBeforeARunAndIsAtItsGateAfter`, `BackfillClearTest.bf52AValueOfTheScopeThatIsNotAnEnvelopeKeepsItFromItsGate`, `BackfillClearTest.bf55Bf56TheCheckSaysWhenThereAreNoStateTablesAndWhenNoRowIsInTheScope`, `BackfillClearTest.bf55WithOneStateTableMissingTheRunAndTheCheckAreRefusedNamingInit`, `BackfillClearTest.bf56RefusesAnIntScopeNo64BitColumnHoldsAndTheCheckSaysNoRowIsInIt`, `BackfillClearTest.bf56ATextTenantInAnotherUnicodeNormalizationIsAScopeNoRowIsIn`, `BackfillClearTest.theCheckIsPacedByRowsPerSecond` |
| backfill `verify` (§8) | ✅ census by §6.2's classes and by suite and key id, read-only; reserved versions pending in place and anomalous in two columns; a sample decrypted under its row's tenant and compared as the write path renders it; nothing sensitive printed | `BackfillVerifyTest.bf15TwoColumnsACleanTableMeetsTheGateAndAMismatchFailsTheSample`, `BackfillVerifyTest.bf15InPlacePendingAndAReservedVersionAreCountedAndATargetThisToolDidNotWriteIsAnomalous`, `BackfillVerifyTest.bf15kTheCensusCountsCurrentValuesBySuiteAndKeyAndAStaleSuiteFailsToDecrypt`, `BackfillVerifyTest.bf16NothingSensitiveInTheReport`, `BackfillVerifyTest.theSampleDecryptsUnderEachRowsTenantAndAMissingTenantOrARefusedConversionIsAFailure` |
| `verify`'s sample, exit and shape (§8) | ✅ a row no run reached is pending; an unconvertible legacy value is a failure, not a mismatch; a write after the pass is read whole and a deleted row is gone; the default exit is the sample's, `--gate strict` everything verify can see, with the plaintext-read count named as the client's metrics hook; with no state tables it says so and creates none; 🛑 a shape the latest `encrypt` run contradicts is not determinable; some state tables missing, a client that can write, a bad `--sample` or `--gate`, a `--source` named twice; ✅ the census and each sampled row paced; read-only transactions | `BackfillVerifyTest.bf59ARowNoRunReachedIsPendingInTwoColumnsNotNull`, `BackfillVerifyTest.bf60ALegacyValueOfAnotherTypeComparesAndAnUnconvertibleOneIsAFailure`, `BackfillVerifyTest.bf61AnApplicationWriteAfterThePassIsReadWholeAndADeletedRowIsGone`, `BackfillVerifyTest.bf62TheDefaultExitIsTheSamplesAndTheStrictGateIsEverythingVerifyCanSee`, `BackfillVerifyTest.bf63WithNoStateTablesTheShapeIsComparedWithNothingAndNothingIsCreated`, `BackfillVerifyTest.bf63AColumnVerifiedInPlaceThatTheLatestEncryptRunGaveALegacyColumnIsNotDeterminable`, `BackfillVerifyTest.verifyRefusesAClientThatCanWriteAndABadSampleOrGate`, `BackfillVerifyTest.theCensusIsPacedByRowsPerSecond`, `BackfillVerifyTest.eachSampledRowIsPacedByRowsPerSecond`, `BackfillVerifyTest.verifysTransactionsAreMarkedReadOnlyAndARunsAreNot`, `BackfillVerifyTest.aSourceNamedTwiceForOneAttributeIsRefused` |
| row-id binding (L3-row) | ❌ not built (docs/29 §4) | — |

## Unindexable values

A value containing a character the pinned Unicode tables (17.0.0) do not define can be encrypted but not fingerprinted by `NFC_CASEFOLD_V1`. With `onUnindexable = REFUSE` (the default) the write fails with `FieldsealUnindexableException`, which names the character and its position so you can tell the user; it is a gap in the system's tables, not a fault in the value. With `onUnindexable = BUCKET` the row is stored under the column's reserved index value and is still found, at a cost: those rows are visible as one unusually frequent index value, and anyone who can write to the column can make that bucket, and so every lookup against it, larger. `BUCKET` requires `unindexableOverride` with a reason, an approver and a date. See `docs/12` §10 for choosing per column.

## Tenant identifiers

A lookup on a tenant-bound attribute also needs a tenant filter: see *Finding rows by an encrypted value*.

A tenant identifier is at most 4,096 bytes once encoded (spec §6.1). The core refuses a longer one with the error code `CONTEXT_LENGTH_EXCEEDED` on every read, write and lookup, before any key is fetched. UUIDs, integers, slugs and tenant paths are far below that. If your natural tenant identifier can be longer, bind a stable, collision-resistant surrogate as the session's tenant identifier instead, such as its SHA-256 digest (32 bytes), and use the same surrogate everywhere, because a value written under one identifier only decrypts under the same one.

## Limitations

The specification requires every implementation to state these (spec §2, §3.3, §5.5, §7.3, §8.1, §10.2).

- **No protection against a compromised application process.** The keys are in that process, so anything the application can read, an attacker inside it can read.
- **Native SQL is not intercepted.** `createNativeQuery`, `@SQLRestriction`, `@Formula` and custom SQL never pass through the adapter: raw SQL writes whatever bytes it is given, and reads return envelopes. Every write to an encrypted column must go through the session.
- **Plaintext caches.** The persistence context holds decrypted entities for the session's life. Second-level caching of an entity with an encrypted attribute, and the query cache, are refused at startup, because they would store decrypted values where no adapter hook runs.
- **Logs are sensitive.** A lookup sends a blind-index value as a query parameter, so query logs, slow-query logs and replication logs record it, and Hibernate's own SQL parameter logging prints it. Protect them like the ciphertext.
- **Matches are compared under the index's normalizer**, never byte for byte: an index with `NFC_CASEFOLD_V1` finds `Ana@x.org` for `ana@x.org`, and the finder re-checks each candidate under that normalizer.
- **Storage overhead.** Every envelope is 111 bytes plus the plaintext.
- **Argon2id blind indexes cost roughly 10–100 ms per value** written with an index and per lookup term. It is a security property, not a tuning option.
- **The key service is a hard dependency of the read path.** With an envelope key provider, a KMS outage fails every read the cache cannot serve with `KEY_UNAVAILABLE`.
- **Cached keys are exposed in memory**, to memory dumps, core files and swap. The core zeroes a key when it evicts it, but the JVM cannot lock memory against swapping.

## Limits of this version

No row-id binding; no transparent query rewriting (you name the index); no `OR`, negation or pagination in the finder; no second-level caching of entities with encrypted attributes, and no query cache on a session factory that has them; no encrypted attributes in embeddables, element collections or inheritance hierarchies; no `@DynamicUpdate` on an entity with a blind index; no Hibernate Reactive or Envers; no check that a first index was filled, or that a switch waited for the fill (*Rebuilding an index*); no notice of a changed declaration without a lockfile (*The lockfile*). The backfill frontend has `init`, `encrypt`, `rotate`, `reindex` with its sample check, `clear` with its check, `verify` with its census, sample and strict gate, `resume` and `abandon` (*Migrating a plaintext column*). The strict switch's third input, the plaintext-read count, is the core's metrics hook (`FieldsealMetrics`), which `verify` cannot see (`tools/backfill/PROCEDURE.md` §8). An HQL bulk `update` is refused. Two entities that name one table differently, one with `@Table(schema = …)` and one without, are two tables to Hibernate, so FS-H013 does not compare them and each one's lookups can miss the other's rows, or one can store plaintext in the other's encrypted column. On H2 the same holds for a table or a column that one entity names in quotes and the other does not (`"ACCOUNT"` and `account`); on Postgres every such pair tried is refused, by FS-H013 or by Hibernate. Name the table and its columns the same way in both.

And the limits no adapter removes: the application process holds the keys, so a compromise of it is out of scope; storage grows by about a hundred bytes per value; and the key service is in the read path's availability (spec §2, §3.3, §5).

## Building and testing

JDK 21. Built here, the core comes from this checkout (`includeBuild("../../core/java")`), never a published one.

```
./gradlew build                                   # H2
FIELDSEAL_TEST_DB=postgres ./gradlew test         # Postgres at 127.0.0.1:5432 (PG* variables)
./gradlew -q crossProduce --args="--out cross-hibernate.json"
python scripts/coverage_report.py                 # after a test run: the docs/14 §4 report
python scripts/bite_checks.py                     # the mutation checks (not in CI; ~10 min)
```
