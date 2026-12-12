# fieldseal-hibernate

Transparent field-level encryption for Hibernate ORM 7.4, over the Fieldseal Java core (`core/java`). Pre-alpha: nothing here is frozen, released as stable, or offered for production use (PRD §8, Gate 0b). The design, and the reasons behind every rule below, are in [`docs/29-adapter-hibernate.md`](../../docs/29-adapter-hibernate.md).

**Conformance (spec §10):** L1 ✅ · L2 (a) ✅, re-verified · L3 ✅ (the session's tenant identifier) · L3-row ❌ not built · L4 ❌ (Hibernate cannot await in the value path). The adapter contains no cryptographic code (spec §11.3); every cryptographic operation is the core's. One file is excluded from CI's check by name, `BackfillConfigHash.java`: it takes the SHA-256 of the backfill's public configuration and mints its run id, which `tools/backfill/PROCEDURE.md` §4 puts outside AD-1 ([docs/29](../../docs/29-adapter-hibernate.md) §11.2).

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

## Finding rows by an encrypted value

```java
List<Patient> hits = FieldsealQueries.of(session, Patient.class)
        .whereIndex("emailIndex", "Ada@Example.com")   // matches ada@example.com
        .where("status", "active")
        .list();
```

A blind index is a filter, not an answer: it deliberately matches some rows whose value is different (spec §7.4). The finder decrypts what the index returns and drops those rows, so what `list()`, `count()`, `first()` and `exists()` return is exact. `whereIndexIn` matches any of several values. `.candidates()` returns the unfiltered match set, if you will filter it yourself.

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

## Migrating a plaintext column

`FieldsealBackfill` is this package's frontend over `tools/backfill/PROCEDURE.md` version 5 ([docs/29](../../docs/29-adapter-hibernate.md) §11), on H2 and Postgres. This release has `init`, `encrypt`, `rotate`, `reindex`, `clear`, `verify`, `resume` and `abandon`. Give it a class implementing `BackfillSetup`, with a public no-argument constructor, that returns the application's own session-factory settings, with `FieldsealSettings.apply`, and its entities; the frontend builds the session factory itself, refuses a schema action other than `none` (`validate` is set to `none` and printed), and runs native SQL on one connection:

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

`FieldsealBackfill.run(args, setup)` is the same as a library call. Each legacy attribute is mapped on the entity with the encrypted attribute's Java type. In place (`--in-place ATTRIBUTE`), the column must already be `VARBINARY` (`bytea`) holding the value's UTF-8 bytes, for `String` and `byte[]` attributes only. On Postgres, convert a `text` column with `ALTER TABLE t ALTER COLUMN c TYPE bytea USING convert_to(c, 'UTF8')`, which keeps the bytes, and not with `USING c::bytea`, which decodes backslash escapes without an error ([#252](https://github.com/fieldseal-dev/fieldseal-spec/issues/252)); every in-place run on Postgres asks for `--acknowledge-in-place-conversion` for that reason. A composite key is walked in the order the database's primary key defines, which may differ from the mapping's, and every column name the run records is the one the database stores (an unquoted `emailLegacy` is `emaillegacy` on Postgres), so runs resume across frontends. Exit status: 0, 1 for a refusal or a stop, 2 for a usage error.

`reindex` fills one building index per column (`tools/backfill/PROCEDURE.md` §13): each `--target` names an attribute and the `id` of an index declared on it with `building = true`, and a serving index is refused. A tenant-bound column takes `--tenant`, as for `encrypt`. Each row's value is read from its envelope under the row's tenant and its index derived as a write derives it, and the run writes the index column only, with one native `UPDATE` per row and no `@Version` change. A row whose column is `NULL` but whose target is not is recorded as `STALE_INDEX`, and a value the index refuses as `INVALID_ARGUMENT`; the report says the index is not complete while either is recorded, and ends with §9 item 7's text on when to switch. `--check` is the sample check of §13.5: it reads the table once, without locks, picks up to `--sample` rows (1,000 by default) uniformly among those whose target is filled, and derives each from the envelope read beside it. It writes nothing and no run row, and exits 1 on a mismatch or a failure, or when the column holds envelopes and nothing was compared (run `reindex` first).

`rotate` re-encrypts every envelope not under the client's write suite and current write key (`tools/backfill/PROCEDURE.md` §7), one column at a time with one native `UPDATE` and no `@Version` change; a tenant-bound column takes `--tenant`. It is refused under a `readonly` client. Under a key provider that does I/O, warm the run's contexts first with `FieldsealHibernate.warm`: a key the cache does not hold is the value's failure, `KEY_UNAVAILABLE`. A rotated envelope whose key id is not the one the batch's probe found stops the run with the batch rolled back.

`clear` ends lookups for one tenant's rows, or for every row (`tools/backfill/PROCEDURE.md` §14), by setting every index column declared on the named columns to `NULL`; envelopes are untouched. Name the tenant with `--tenant ATTRIBUTE` and `--scope TENANT` (`--scope-hex HEX` for a `byte[]` tenant column), or give `--all-rows` for columns that are not tenant-bound; it asks for `--acknowledge-lookups-end`, and a resume names the tenant again. `--check` reads the whole table without locks and writes nothing, and exits 1 while the scope holds an index value or a value that is not an envelope. A clear is one line of a shred's inventory, not the shred: destroying the scope's keys is the deployment's step.

`verify` (`tools/backfill/PROCEDURE.md` §8) runs under a `readonly` client, which the setup gives for `Job.VERIFY`, and writes nothing. It counts every value of the covered attributes (every encrypted attribute without `--columns`) as `encrypt` classifies them, and each envelope by its suite and key id; then it reads `--sample` rows (1,000 by default) again, decrypts them under their tenant and, where `--source` names the legacy attribute, compares the two as the write path renders them. State the shape: `--source ATTRIBUTE=LEGACY` or `--in-place ATTRIBUTE`; a column with neither, or verified in place where the latest `encrypt` run recorded a legacy column, is not determinable. It exits 1 on a sample failure or mismatch; `--gate strict` also exits 1 on anything `pending` or `anomalous` or a shape that is not determinable. The strict switch's third input, the plaintext-read count, is the client's: pass a `FieldsealMetrics` to the builder in your `FieldsealConfigurer` and sum its `plaintextRead()` count over every process through your metrics backend (`docs/27` §4). verify cannot see that count, and every report says so; a hook failure reported through `onWarning` during the window restarts it.

## Coverage matrix

Every row cites the tests that prove it. `scripts/coverage_report.py` reads this table and the JUnit results, and fails if a cited test is missing or not green.

| Path | Behaviour | Test |
|---|---|---|
| `persist`, flush of a changed entity | ✅ encrypts; index derived from the same bytes | `ValuePathTest.theColumnHoldsAnEnvelopeOverTheCanonicalRendering`, `ValuePathTest.theIndexSiblingIsTheCoresDerivation`, `ValuePathTest.aChangedSourceRederivesTheIndex` |
| every write, including an `UPDATE` of an unchanged value | ✅ a fresh envelope | `ValuePathTest.everyWriteIsAFreshEnvelope` |
| a second flush with nothing changed | ✅ no `UPDATE` | `HibernateBehaviourTest.persistThenFlushTwiceIssuesOneInsertAndNoUpdate`, `HibernateBehaviourTest.loadThenFlushIssuesNoUpdate`, `HibernateBehaviourTest.aChangedValueIssuesOneUpdateAndThenNone` |
| `merge`, JDBC batching, `IDENTITY` keys | ✅ encrypts | `HibernateBehaviourTest.mergeOfADetachedEntityGoesThroughTheListener`, `HibernateBehaviourTest.batchedInsertsStayBatched`, `HibernateBehaviourTest.identityInsertSeals` |
| `StatelessSession.insert`, `update` | ✅ encrypts | `HibernateBehaviourTest.statelessInsertAndUpdateGoThroughTheListener` |
| `find`, entity queries, projections | ✅ decrypts | `ValuePathTest.everySupportedTypeRoundTrips`, `ValuePathTest.aProjectionDecrypts` |
| `NULL`, and the empty string | ✅ `NULL` stays `NULL` in both columns; `""` is a value | `ValuePathTest.nullIsNullAndTheEmptyStringIsAValue` |
| an assignment to an index attribute | ✅ undone on flush | `ValuePathTest.anAssignedSiblingIsRestored` |
| a value spec §3.6 does not admit | 🛑 refused | `ValuePathTest.aNanosecondInstantIsRefusedNotTruncated`, `ValuePathTest.anUnpairedSurrogateIsRefused`, `CodecVectorsTest.codec` |
| a tenant-bound column | ✅ bound to the session's tenant identifier; 🛑 refused with none, or with one that is not a `String` or `byte[]` | `ValuePathTest.aTenantBoundColumnBindsTheSessionsTenant`, `ValuePathTest.aTenantBoundColumnWithNoTenantFailsClosedOnWrite`, `ValuePathTest.aTenantBoundColumnWithNoTenantFailsClosedOnRead`, `ValuePathTest.aTenantBoundColumnReadUnderAnotherTenantIsRefused`, `ValuePathTest.aTenantThatIsNotAStringOrBytesIsRefused` |
| `FieldsealQueries…list/count/first/exists` | ✅ exact: collisions dropped | `FinderTest.aCollidingRowIsDroppedByVerification`, `FinderTest.countFirstAndExistsAreVerified`, `FinderTest.anOrdinaryEqualityIsAndedInSql`, `FinderTest.theNormalizerDecidesEquality`, `FinderTest.aStatelessSessionCanUseTheFinder`, `FinderTest.aTenantBoundIndexIsDerivedUnderTheSessionsTenant` |
| `whereIndexIn` | ✅ membership, verified per value | `FinderTest.membershipIsVerifiedPerValue` |
| `.candidates()` | ⚠️ the unfiltered match set, by request | `FinderTest.candidatesReturnTheBucket` |
| a building index (`building = true`, spec §7.8) | ✅ derived on every write under its own declaration, and `NULL` exactly when its source is, except on a row the rebuild has not reached, which the row's next write fills | `BuildingIndexTest.aWriteDerivesEveryIndexUnderItsOwnDeclaration`, `BuildingIndexTest.everySiblingIsNullExactlyWhenItsSourceIs`, `BuildingIndexTest.aWriteOfARowTheRebuildHasNotReachedFillsItsBuildingIndex`, `BuildingIndexTest.aStatelessUpdateFillsTheBuildingIndex` |
| lookups during a rebuild | ✅ through the serving index only; 🛑 a lookup through a building index is refused, `.candidates()` included, in the finder and in its own statement; with only building indexes, equality is refused | `BuildingIndexTest.lookupsUseTheServingIndex`, `BuildingIndexTest.aLookupThroughABuildingIndexIsRefused`, `BuildingIndexTest.aSourceWithOnlyBuildingIndexesRefusesEquality`, `BuildingIndexTest.candidatesDoNotLiftTheRefusal`, `BuildingIndexTest.hqlOverABuildingIndexIsRefusedAsAnyIndexOutsideTheFinder`, `BuildingIndexTest.theWalkerRefusesABuildingIndexInTheFindersOwnStatement` |
| the switch | ✅ a declaration change that changes no stored value; ⚠️ not checked: made before the fill, it misses the unfilled rows with nothing raised | `BuildingIndexTest.anEarlySwitchMissesAnUnfilledRowAndTheFilledSwitchFindsIt`, `BuildingIndexTest.theSwitchChangesNoStoredByte` |
| two serving indexes over one column, or one `id` twice | 🛑 refused at startup (FS-H003); any number of building indexes accepted | `BuildingIndexTest.twoServingIndexesOverOneSourceAreRefused`, `BuildingIndexTest.oneIdTwiceOverOneSourceIsRefusedEvenWhenOneIsBuilding`, `BuildingIndexTest.buildingIndexesAreAcceptedAndRegisteredWithTheCore` |
| a value the index cannot fingerprint | 🛑 refused on write and on lookup (`REFUSE`); ✅ stored and found (`BUCKET`) | `FinderTest.refuseRaisesOnWriteNamingTheCharacter`, `FinderTest.refuseRaisesOnLookupRatherThanReturningNothing`, `FinderTest.bucketStoresTheMarkerAndVerificationNarrows` |
| HQL/Criteria comparison of an encrypted attribute, parameter or literal | 🛑 refused | `QueryRefusalTest.aParameterOnAnEncryptedColumnIsRefused`, `QueryRefusalTest.encryptedAttributeShapesAreRefused`, `QueryRefusalTest.aCriteriaPredicateOnAnEncryptedAttributeIsRefused`, `BindingGuardTest.aPlainValueIsRefusedAndNothingIsBound` |
| ordering, grouping, `distinct`, functions and aggregates over an encrypted attribute | 🛑 refused | `QueryRefusalTest.encryptedAttributeShapesAreRefused`, `QueryRefusalTest.aCriteriaOrderingOnAnEncryptedAttributeIsRefused`, `QueryRefusalTest.hibernatesOwnTypingRefusesStringFunctionsOverTheColumn` |
| `is [not] null`, plain `count(x)`, `select x` | ✅ served, exactly | `QueryRefusalTest.servedShapesAreServed`, `QueryRefusalTest.countOverAnEncryptedColumnIsExact` |
| HQL/Criteria predicate on an index attribute | 🛑 refused outside the finder's own statement, including a query run on the same thread while the finder loads rows, and under negation anywhere | `QueryRefusalTest.indexAttributeShapesAreRefusedOutsideTheFinder`, `QueryRefusalTest.aCriteriaPredicateOnAnIndexIsRefused`, `QueryRefusalTest.negationAndNonEqualityAreRefusedEvenInScope`, `QueryRefusalTest.anOpenScopeGrantsNothingToAnotherStatement`, `QueryRefusalTest.aQueryRunDuringTheFindersLoadGetsNoPermission`, `FinderTest.theScopeDoesNotOutliveTheFindersQuery` |
| HQL/Criteria `update`, `insert`, `delete` touching an encrypted or index attribute | 🛑 refused | `QueryRefusalTest.mutationShapesAreRefused`, `QueryRefusalTest.anUpdateWithAParameterIsRefused`, `QueryRefusalTest.anInsertIsRefused` |
| HQL/Criteria mutations of plain columns | ✅ served | `QueryRefusalTest.aMutationOnPlainColumnsIsServed` |
| native SQL, `@SQLRestriction`, `@Formula`, custom SQL | 🛑 **cannot be intercepted**: parameters are never encrypted, and a comparison silently matches nothing. Use the ORM paths above, or call the core yourself | `QueryRefusalTest.aNativeQueryParameterIsNotIntercepted` |
| second-level cache | 🛑 an entity with an encrypted attribute cannot be cacheable (FS-H006) | `StartupChecksTest.fsH006` |
| query cache | 🛑 refused at startup when any entity has an encrypted attribute (FS-H010): it stores decrypted results, where no adapter hook runs | `StartupChecksTest.fsH010`, `StartupChecksTest.withTheSettingOffACacheableQueryWritesNoRegion`, `StartupChecksTest.aQueryCacheOverAPlainEntityIsLeftAlone` |
| the persistence context (first-level cache) | ⚠️ holds decrypted entities for the session's life (spec §10.2) | `HibernateBehaviourTest.persistThenFlushTwiceIssuesOneInsertAndNoUpdate` |
| `FieldsealHibernate.warm` | ✅ warms every declared column and index; names the tenant-bound ones it skipped for want of a tenant | `WarmTest` |
| mappings the adapter refuses at startup | 🛑 FS-H001 to FS-H010 (docs/29 §5) | `StartupChecksTest` |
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
| backfill acknowledgements (§9 items 1, 6) | 🛑 a populated table without them: the text printed, no run row; on Postgres every in-place column is named | `BackfillStartTest.bf10NoAcknowledgementPrintsText1AndCreatesNoRun`, `BackfillStartTest.bf27InPlaceConversionAcknowledgement` |
| backfill setup (docs/29 §11.3) | 🛑 a schema action other than `none` or `validate`, a tenant by connection, schema or credentials, a plain-`TIMESTAMP` `Instant` with no `hibernate.jdbc.time_zone`; ✅ `validate` set to `none` and printed | `BackfillStartTest.schemaActionsAreRefusedExceptValidateWhichIsSetToNone`, `BackfillStartTest.aTenantChosenByConnectionSchemaOrCredentialsIsRefused`, `BackfillStartTest.aPlainTimestampInstantNeedsTheJdbcTimeZone`, `BackfillStartTest.theCommandLine` |
| backfill `reindex` (§13) | ✅ fills a building index from each row's envelope, under the row's tenant, writing the index column only, no `@Version` change; a new run after a complete one writes nothing; NULL, a non-envelope and a stale index counted and left alone; a refused value is `INVALID_ARGUMENT` and the run goes on; §9 item 7 printed | `BackfillReindexTest.bf33CompleteRunFillsTheTargetAndLookupsWorkAfterTheSwitch`, `BackfillReindexTest.bf34KillAndResumeThenANewRunWritesNothing`, `BackfillReindexTest.bf36NullNonEnvelopeAndStaleRowsAreCountedAndLeftAlone`, `BackfillReindexTest.bf37EachRowsIndexIsUnderItsOwnTenant`, `BackfillReindexTest.bf41AValueTheRefuseIndexCannotIndexFailsAndTheRunGoesOn`, `BackfillReindexTest.bf42ANonDerivingWriterAfterACompletedRunIsFoundByTheNextRun`, `BackfillReindexTest.bf44ColumnSumsEqualTheRunRowInsideAndAfterEveryBatch`, `BackfillReindexTest.bf16NothingSensitiveInOutputOrState` |
| an application write during a `reindex` batch | ✅ waits for the batch, then both indexes are its value's | `BackfillReindexTest.bf38ApplicationUpdatesARowTheBatchSelected` |
| `reindex` refusals and its `config` (§4, §13.1) | 🛑 a serving or undeclared target, two targets on one column, a resume whose target now serves, a changed member on resume or after an abandoned run, runs of the other job under other members or another tenant column, with nothing written; ✅ the second worked example's hash; a serving index a reindex run filled lets `encrypt` start | `BackfillReindexTest.bf39RefusedTargetsWriteNothing`, `BackfillReindexTest.bf39AResumeWhoseTargetNowServesIsRefused`, `BackfillReindexTest.bf35AChangedMemberIsRefusedOnResumeAndAfterAnAbandonedRunThatWrote`, `BackfillReindexTest.bf43RunsOfTheOtherJobUnderOtherMembersAreRefused`, `BackfillReindexTest.bf17TheSecondWorkedExampleReproducesItsHash`, `BackfillReindexTest.bf17AReindexRunsStoredConfigNamesOnlyItsTarget`, `BackfillReindexTest.bf40AServingIndexFilledByAReindexRunLetsANewEncryptRunStart` |
| the sample check (§13.5) | ✅ uniform among filled rows, read-only, no run row; 🛑 exit 1 on a mismatch, or when it compared nothing over envelopes; ✅ exit 0 over a column with no envelope; `gone` always 0 (BF-66 not applicable: one read) | `BackfillReindexTest.bf45APlantedMismatchIsFoundAndTheCheckWritesNothing`, `BackfillReindexTest.sampleCheckBeforeReindexProvesNothingAndExitsNonZero`, `BackfillReindexTest.sampleCheckOverAColumnWithNoEnvelopeExitsZeroAndNeedsNoStateTables`, `BackfillReindexTest.sampleCheckDrawsAtMostNRowsUniformly`, `BackfillReindexTest.bf66NotApplicableGoneIsAlwaysZero` |
| backfill `rotate` (§7) | ✅ re-encrypts stale envelopes under the row's tenant, one column per `UPDATE`, no `@Version` change; current, NULL and anomalous values left; resumes; failures recorded per value; 🛑 a rotated key id that is not the probe's stops the run; `readonly` and `--source` refused | `BackfillRotateTest.printsSection9Item2Verbatim`, `BackfillRotateTest.bf11RotatesStaleEnvelopesAndLeavesTheRest`, `BackfillRotateTest.bf11AStaleSuiteEnvelopeIsAttemptedAndAReservedVersionValueIsAnomalous`, `BackfillRotateTest.bf11TheRotatedEnvelopeDecryptsToTheSamePlaintextBytes`, `BackfillRotateTest.recordsTheWriteSuiteAndNoIndexAndComparesWithNoEarlierRun`, `BackfillRotateTest.takesTheWriteKeyIdOncePerBatchSoANewVersionIsPickedUpAtTheNextBatch`, `BackfillRotateTest.aRotatedKeyIdOtherThanTheProbesStopsTheProcessWithTheBatchRolledBack`, `BackfillRotateTest.bf12KilledBetweenBatchesResumedThenANewRunFindsEveryValueCurrent`, `BackfillRotateTest.bf13AnUndecryptableEnvelopeAndOneUnderADestroyedKeyFailAlone`, `BackfillRotateTest.failsATenantBoundValueWhoseRowHasNoTenantAndNeedsATenantColumn`, `BackfillRotateTest.isRefusedUnderAReadonlyClient`, `BackfillRotateTest.hasNoSourceOption` |
| backfill `clear` (§14) | ✅ one tenant's index values, or every row's, set to NULL; envelopes, `@Version` and other rows untouched; lookups end for the scope only; resumes with its tenant; the run's counts are its columns' sums; 🛑 without the acknowledgement, a mixed or unnamed scope, a scope typed wrongly, `readonly`, a tenant column other than an earlier run's | `BackfillClearTest.printsSection9Items8And9Verbatim`, `BackfillClearTest.bf17TheThirdWorkedExampleReproducesItsHash`, `BackfillClearTest.bf46PrintsItem8AndRefusesWithoutTheAcknowledgement`, `BackfillClearTest.bf46ClearsOneTenantsIndexValuesAndNothingElseThenTheLookups`, `BackfillClearTest.saysWhenARunFoundNoValueOfItsScope`, `BackfillClearTest.bf47AllRowsClearsEveryDeclaredIndexOfAColumnThatIsNotTenantBound`, `BackfillClearTest.bf49RefusesAStartThatNamesItsScopeWrongly`, `BackfillClearTest.bf49AReadonlyClientIsRefusedAndTheCheckIsNot`, `BackfillClearTest.clearsABinaryTenantNamedInHex`, `BackfillClearTest.bf50RowsOfAnotherTenantThePrefilterLetsThroughAreComparedAndSkipped`, `BackfillClearTest.bf51ARowThePrefilterMissesKeepsItsIndexValueAndTheCheckFindsIt`, `BackfillClearTest.bf48KilledAndResumedWithItsTenantEndsAsAWholeRunAnotherOrNoneIsRefused`, `BackfillClearTest.bf48TheResumeOfAnAllRowsRunNamingATenantIsRefused`, `BackfillClearTest.bf54TwoColumnsKilledBetweenBatchesAndBeforeACommitKeepTheirSums`, `BackfillClearTest.bf55RefusesATenantColumnOtherThanTheOneAnEarlierRunBoundItsValuesTo`, `BackfillClearTest.bf55AVersion1RunIsNotCompared` |
| the clear check (§14.5) | ✅ counts the scope's index values and non-envelopes with no prefilter; exit 0 at the gate, 1 before it; with no state tables it says so and creates none; an int scope outside 64 bits or another normalization is a scope no row is in | `BackfillClearTest.bf52TheCheckCountsTheScopesIndexValuesBeforeARunAndIsAtItsGateAfter`, `BackfillClearTest.bf52AValueOfTheScopeThatIsNotAnEnvelopeKeepsItFromItsGate`, `BackfillClearTest.bf55Bf56TheCheckSaysWhenThereAreNoStateTablesAndWhenNoRowIsInTheScope`, `BackfillClearTest.bf55WithOneStateTableMissingTheRunAndTheCheckAreRefusedNamingInit`, `BackfillClearTest.bf56RefusesAnIntScopeNo64BitColumnHoldsAndTheCheckSaysNoRowIsInIt`, `BackfillClearTest.bf56ATextTenantInAnotherUnicodeNormalizationIsAScopeNoRowIsIn` |
| backfill `verify` (§8) | ✅ census by §6.2's classes and by suite and key id, read-only; reserved versions pending in place and anomalous in two columns; a sample decrypted under its row's tenant and compared as the write path renders it; nothing sensitive printed | `BackfillVerifyTest.bf15TwoColumnsACleanTableMeetsTheGateAndAMismatchFailsTheSample`, `BackfillVerifyTest.bf15InPlacePendingAndAReservedVersionAreCountedAndATargetThisToolDidNotWriteIsAnomalous`, `BackfillVerifyTest.bf15kTheCensusCountsCurrentValuesBySuiteAndKeyAndAStaleSuiteFailsToDecrypt`, `BackfillVerifyTest.bf16NothingSensitiveInTheReport`, `BackfillVerifyTest.theSampleDecryptsUnderEachRowsTenantAndAMissingTenantOrARefusedConversionIsAFailure` |
| `verify`'s sample, exit and shape (§8) | ✅ a row no run reached is pending; an unconvertible legacy value is a failure, not a mismatch; a write after the pass is read whole and a deleted row is gone; the default exit is the sample's, `--gate strict` everything verify can see, with the plaintext-read count reported as not measurable; with no state tables it says so and creates none; 🛑 a shape the latest `encrypt` run contradicts is not determinable; some state tables missing, a client that can write, a bad `--sample` or `--gate` | `BackfillVerifyTest.bf59ARowNoRunReachedIsPendingInTwoColumnsNotNull`, `BackfillVerifyTest.bf60ALegacyValueOfAnotherTypeComparesAndAnUnconvertibleOneIsAFailure`, `BackfillVerifyTest.bf61AnApplicationWriteAfterThePassIsReadWholeAndADeletedRowIsGone`, `BackfillVerifyTest.bf62TheDefaultExitIsTheSamplesAndTheStrictGateIsEverythingVerifyCanSee`, `BackfillVerifyTest.bf63WithNoStateTablesTheShapeIsComparedWithNothingAndNothingIsCreated`, `BackfillVerifyTest.bf63AColumnVerifiedInPlaceThatTheLatestEncryptRunGaveALegacyColumnIsNotDeterminable`, `BackfillVerifyTest.verifyRefusesAClientThatCanWriteAndABadSampleOrGate` |
| row-id binding (L3-row) | ❌ not built (docs/29 §4) | — |

## Unindexable values

A value containing a character the pinned Unicode tables (17.0.0) do not define can be encrypted but not fingerprinted by `NFC_CASEFOLD_V1`. With `onUnindexable = REFUSE` (the default) the write fails with `FieldsealUnindexableException`, which names the character and its position so you can tell the user; it is a gap in the system's tables, not a fault in the value. With `onUnindexable = BUCKET` the row is stored under the column's reserved index value and is still found, at a cost: those rows are visible as one unusually frequent index value, and anyone who can write to the column can make that bucket, and so every lookup against it, larger. `BUCKET` requires `unindexableOverride` with a reason, an approver and a date. See `docs/12` §10 for choosing per column.

## Tenant identifiers

A tenant identifier is at most 4,096 bytes once encoded (spec §6.1). The core refuses a longer one with the error code `CONTEXT_LENGTH_EXCEEDED` on every read, write and lookup, before any key is fetched. UUIDs, integers, slugs and tenant paths are far below that. If your natural tenant identifier can be longer, bind a stable, collision-resistant surrogate as the session's tenant identifier instead, such as its SHA-256 digest (32 bytes), and use the same surrogate everywhere, because a value written under one identifier only decrypts under the same one.

## Limits of this version

No row-id binding; no transparent query rewriting (you name the index); no `OR`, negation or pagination in the finder; no second-level caching of entities with encrypted attributes, and no query cache on a session factory that has them; no encrypted attributes in embeddables, element collections or inheritance hierarchies; no `@DynamicUpdate` on an entity with a blind index; no Hibernate Reactive or Envers; no check that an index switch waited for the fill (*Rebuilding an index*). The backfill frontend has `init`, `encrypt`, `rotate`, `reindex` with its sample check, `clear` with its check, `resume` and `abandon`; `verify` is not built yet, so there is no procedure-sanctioned path to `strict` from this package alone (*Migrating a plaintext column*). An HQL bulk `update` is refused. FS-H003's one-serving-index check runs per entity, so map each table through one entity: two entities over one table can each serve a different index over the same column, and each one's lookups miss the other's rows.

And the limits no adapter removes: the application process holds the keys, so a compromise of it is out of scope; storage grows by about a hundred bytes per value; and the key service is in the read path's availability (spec §2, §3.3, §5).

## Building and testing

JDK 21. The core is built from this checkout (`includeBuild("../../core/java")`), never a published one.

```
./gradlew build                                   # H2
FIELDSEAL_TEST_DB=postgres ./gradlew test         # Postgres at 127.0.0.1:5432 (PG* variables)
./gradlew -q crossProduce --args="--out cross-hibernate.json"
python scripts/coverage_report.py                 # after a test run: the docs/14 §4 report
python scripts/bite_checks.py                     # the mutation checks (not in CI; ~10 min)
```
