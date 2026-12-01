# Hibernate Adapter Technical Specification

**Date:** 2026-09-29 · **Status:** Draft 1, written before the code (`docs/26` §2.1, WS-N) and updated as built. **Built 2026-09-29**: everything below except the backfill frontend (§9), green on H2 and Postgres, with a cross-job producer leg · **Purpose:** the engineering design for `adapters/hibernate` (artifact `fieldseal-hibernate`), targeting **Hibernate ORM 7.4** (7.4.11.Final, the latest 7.x release on 2026-09-29; 8.0 is at Beta3) on the Java core of `docs/27`. It is the first Phase 2 adapter. `docs/04` §5 is verified against Hibernate's own source in §1 before any level is claimed here, as `docs/26` §6 requires, and corrected where it is wrong.

**Conformance target (spec §10.1):** L0 (the core's) · L1 ✅ · L2 (a) ✅ with mandatory re-verification · L3 tenant ✅ from the session's tenant identifier · L3-row ❌ not in v0 (§4) · L4 ❌ (spec §10.1: Hibernate cannot await in the value path).

**Hard rule (spec §11.3, AD-1):** zero cryptography in this package. It builds the core's `Fieldseal` client and calls `encrypt`, `decrypt`, `blindIndex` and `warm` on it; `Fieldseal.validateIndexDeclaration`, for FS-H003's per-declaration refusal and, with `ValidatedIndex.registryKey()` and the client's configuration reflection `indexes()` (`docs/09` §2, §7), for FS-H004's registry check (§5); the core's normalizer for spec §7.5's comparison (`IndexDeclaration.Normalizer.normalize`, public for exactly that); and `Fieldseal.firstUnassigned` with `Fieldseal.UNICODE_VERSION` for §10's message. Each is a call spec §11.3 permits. (Until [#278](https://github.com/fieldseal-dev/fieldseal-spec/issues/278) this line also named `isCiphertext`, which `src/main` does not call, and left out the registry check's calls and `UNICODE_VERSION`.) CI greps `src/main` for crypto imports.

**What this document does not cover:** the backfill frontend `docs/26` §4 requires of every Phase 2 adapter. It is built against `tools/backfill/PROCEDURE.md` unchanged, which is written (its §13 is the `reindex` job), but this adapter's frontend has not been built, and WS-N does not close without it (`docs/26` §5 item 4). §9 says what exists meanwhile.

---

## 1. `docs/04` §5 checked against Hibernate 7.4.11

Read from the `hibernate-core-7.4.11.Final` sources jar, and where a claim is about behaviour rather than a signature, measured with the adapter's own test suite on H2 and Postgres. Each line is *confirmed*, *corrected*, or *not checked* with the reason.

| `docs/04` §5 claim | Result |
|---|---|
| `Interceptor.onPersist(entity, id, state[], propertyNames, types)`, where "the interceptor may modify the `state`, which will be used for the SQL `INSERT`" | **Confirmed**, verbatim, in `org.hibernate.Interceptor`. `onSave` is deprecated since 6.6 and `onPersist` delegates to it by default |
| The id is allocated before the INSERT with `SEQUENCE`, `TABLE`, assigned or UUID generators, and not with `IDENTITY` | **Confirmed by measurement**, at the event-listener layer this adapter uses (`PreInsertEvent.getId()`): a UUID and a sequence value are present; `IDENTITY` gives `null` |
| `UserType` has `nullSafeGet`, `nullSafeSet`, `equals`, `disassemble`/`assemble` | **Confirmed**, with a change of signature: in 7.x both value methods take `WrapperOptions` (which carries the session), and the `SharedSessionContractImplementor` overloads are deprecated for removal |
| `CompositeUserType` maps one property to several columns | **Confirmed** that it exists (`org.hibernate.usertype.CompositeUserType`). Not used: §3 says why |
| `@ColumnTransformer` gives server-side, query-integrated decryption and needs the key in the database | **Not checked**; this adapter does not use it, for the reason `docs/04` gives |
| "Non-deterministic encryption inside a converter makes `equals` compare ciphertexts → spurious updates" | **Corrected: false on 7.4.11.** Measured with an `AttributeConverter` that encrypts under a fresh nonce on every call: `persist` then two flushes issues one `INSERT`, and a load then a flush issues no `UPDATE`. Hibernate compares converted attributes on their domain values, not on what the converter produced. The reason this adapter uses a `UserType` anyway is a different one, in §2: a converter cannot tell a write from a query parameter |
| The second-level cache stores disassembled state, and `UserType.disassemble()` is where to keep ciphertext in it | **Confirmed** that the insert action builds its cache entry from the insert's state array (`EntityInsertAction`). Not relied on: v0 refuses second-level caching of an entity with an encrypted attribute (§5, `FS-H006`), because `disassemble(J)` and `assemble(Serializable, Object)` receive no session, so a tenant-bound column could not be decrypted or encrypted there. **The query cache is a different region, and neither hook runs for it** (found in the #238 review, reproduced with a recording region factory): a cached projection of an encrypted attribute stores its decrypted value, and an entity result stores the entity's state. Nothing per query can see it, so v0 refuses the query cache at startup (FS-H010). That is enough only because Hibernate uses the query cache solely when the setting is on, whatever a query's `setCacheable(true)` says; `StartupChecksTest.withTheSettingOffACacheableQueryWritesNoRegion` pins it, with a region factory present and nothing written |
| `AttributeConverter` may not be applied to `@Id`, `@Version`, relationships or `@Enumerated` attributes | **Not checked**; this adapter declares no converter |
| Query rewriting: no per-operator comparator hook; options are an explicit `CompositeUserType` path, `@Filter`, or `StatementInspector` regex, and `StatementInspector` cannot see parameter values | **Confirmed** for `StatementInspector` (`inspect(String sql)` receives SQL text only). **Incomplete** as a list: `hibernate.query.sqm.translator` (`QuerySettings.SEMANTIC_QUERY_TRANSLATOR`) takes an `SqmTranslatorFactory`, which receives every HQL and Criteria statement as a typed semantic tree (SQM) before SQL is generated. Measured: both HQL and Criteria reach it; `Session.find` and association loads do not. This adapter uses it for **refusals only** (§3.3). Whether it could carry a transparent rewrite, L2 (b), is not tested, and spec §10.1's "(b) not available" for Hibernate is not changed by this document |
| Pooling: a KMS round trip inside `convertToDatabaseColumn` holds a connection inside an open transaction | **Not measured**; the core's design already keeps KMS calls out of the value path (`warm`, spec §11.2), so the adapter inherits the fix rather than needing one |
| Hibernate Reactive blocks the Vert.x event loop; Envers writes converted values into `_AUD` tables | **Not checked**: neither is supported by v0 (§9) |

## 2. Declaration surface and value path

```java
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000001")     // REQUIRED on an entity with encrypted attributes
public class Patient {
    @Id UUID id;                                             // any generator: the id is not bound in v0 (§4)

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000002")
    String email;                                            // the logical type comes from the Java type (§2.2)

    @BlindIndex(source = "email", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15, projectedPopulation = 100_000)
    byte[] emailIndex;                                       // the sibling column, declared explicitly

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000003", tenantBound = true)
    String note;
}
```

- **Surrogates in code** (spec §6.1), as in `docs/12` §1.1: the table and column UUIDs are literals in the source, never derived from entity or column names, so a rename changes nothing.
- **`@Encrypted` is a Hibernate `@Type` meta-annotation**, so the attribute is mapped by the adapter's `UserType`, constructed with the annotation and Hibernate's `UserTypeCreationContext`. The type reads the attribute's Java type from the creation context, and the integrator refuses an unmapped one when the session factory is built (FS-H009; spec §3.6: at declaration).
- **The index sibling is a `byte[]` attribute** holding spec §7.11's raw index bytes, `ceil(b/8)` long. Explicit, for `docs/12` §1.2's reasons: the DDL is visible, and a query names it.
- **`suiteId` is required, and has no default** (spec §7.2, #213; `docs/09` §7 "The declared suite"). It is an `int` such as `0xFF01`, and it is the `suite_id` in the index context and the suite whose KDF derives the index key. It is never the client's write suite or anything the adapter infers: omitting it is a compile error, and the adapter hands the value to the core's `IndexDeclaration.Builder.suiteId` unchanged. The adapter does not check it (AD-1): a suite the core does not register is refused when the session factory starts, as FS-H003 naming the entity and attribute (§5). The suite is fixed for the life of the index (spec §7.8): changing it re-keys every stored index value, so it is a re-index, never an edit. Conversely, changing the client's write suite no longer affects any blind index.

### 2.1 Where encryption happens, and why not in the type

`nullSafeSet` is called for **both** a write and a query parameter, with nothing to tell them apart. A type that encrypted there would encrypt `where p.email = :e` with a fresh nonce and match nothing, silently: the Prisma failure spec §10.2 names, one ORM over. An `AttributeConverter` has the same problem and no way out of it.

So the adapter splits the job:

1. **An event listener seals on write.** `PreInsertEventListener` and `PreUpdateEventListener` receive the state array the SQL statement binds. For each encrypted attribute the listener renders the value (§2.2), encrypts it under the column's context, and replaces the state entry with a `Sealed` value that holds the plaintext and the envelope. It derives each blind index from the same rendered bytes and writes it to the sibling's state entry **and** to the entity.
2. **The type binds only what was sealed.** `nullSafeSet` binds a `Sealed` value's envelope, binds `NULL` for `null`, and **refuses anything else**: a plain value at an encrypted column's JDBC binding is a query parameter or a write path the listener did not see, and either way binding it would write plaintext or mis-serve a query. This is the adapter's backstop, below every entry point, and it is why an unintercepted write path fails loudly instead of degrading. *As built:* no configured path reaches it today, because the listener seals every write it sees and the walker (§3.3), which FS-H005 makes mandatory, refuses a query shape before a parameter is bound. So it is tested directly (`BindingGuardTest`), and its bite check turns that test red; end to end it is defence in depth, stated as such rather than counted as a second refusal.
3. **The type decrypts on read.** `nullSafeGet` decrypts under the column's context and parses (§2.2). Projections (`select p.email from Patient p`) therefore decrypt as entity loads do.

Measured, and pinned by `HibernateBehaviourTest` so a Hibernate upgrade that changes it goes red:
- The state array the pre-insert listener receives is the one the `INSERT` binds and the one kept as the dirty-checking snapshot (`EntityInsertAction`: `preInsert()`, then `insert(…, getState(), …)`, then `entry.postInsert(getState())`), and the entity keeps its plaintext.
- `persist` then a second flush issues one `INSERT` and no `UPDATE`: the type's `equals` compares a `Sealed` value by its plaintext.
- A changed value issues one `UPDATE`, with a fresh envelope, and a further flush issues none.
- `StatelessSession.insert` and `Session.merge` go through the listener; JDBC batching (`hibernate.jdbc.batch_size`) still batches.

**Every `UPDATE` re-encrypts every encrypted column of the entity.** Hibernate's default update writes every column, from the entity's current state, which holds plaintext. That is a fresh nonce on every write, which spec §3.1 requires, at the cost of an AES-GCM operation per column per update. A blind index is **not** re-derived when its source did not change (Argon2id costs 10–100 ms, spec §7.3): the listener restores the loaded index bytes instead, which also undoes any assignment the application made to the sibling.

### 2.2 The codec (spec §3.6)

The attribute's Java type fixes the logical type, at metadata build:

| Java type | Logical type | Notes |
|---|---|---|
| `String` | `string` | An unpaired surrogate is refused; read with a strict UTF-8 decoder |
| `byte[]` | `bytes` | |
| `long`/`Long`, `int`/`Integer`, `short`/`Short`, `BigInteger` | `int` | A read beyond the attribute's range is refused, never truncated |
| `BigDecimal` | `decimal` | Canonical by value: `1.50` is written `1.5`, and read back as `1.5` |
| `double`/`Double` | `float` | ECMAScript `Number::toString` from the JDK's shortest-repr digits (`Double.toString` since JDK 19); `-0` kept |
| `boolean`/`Boolean` | `boolean` | |
| `LocalDate` | `date` | Years 1–9999 |
| `Instant`, `OffsetDateTime` | `datetime` | Rendered in UTC with six fractional digits; a value with a nonzero digit below the microsecond is **refused, not truncated**; an `OffsetDateTime` reads back at `UTC` |

Refused at declaration: `float`/`Float` (binary32 is not in the vocabulary, and a binary64 read back into one would round), `LocalDateTime` (naive, spec §3.6), `ZonedDateTime`, `LocalTime`, `UUID`, enums, `char`, and every other type. An application that needs one stores a `String` it renders itself, as spec §3.6 says.

The codec is the function both the write path and the index path call, and the `codec/` family runs through it (§8). *As built:* `float` is not `Double.toString`, which since JDK 19 may print two digits where one round-trips (the smallest subnormal is `4.9E-324` there and `5e-324` in ECMAScript); the codec finds the fewest round-tripping digits itself, and the closest of them. Checked once at authoring time, not in CI, against Node 24.16.0's `String(x)` on 220,000 doubles (random bit patterns, a decade-spread sample and the edge values): no disagreement, and every rendering parsed back to the same bits. `BigDecimal` cannot hold NaN or ±Infinity, so the two `decimal` write vectors for them hand the codec the literal's text, which it refuses as a value of the wrong type; `CodecVectorsTest` says so. The platform holds `calendar-date`, `microsecond-instants` and `naive-datetimes`, so four vectors are skipped for a capability, the same four as Django's.

### 2.3 Rebuilding an index: serving and building (spec §7.8, [#331](https://github.com/fieldseal-dev/fieldseal-spec/issues/331))

Spec §7.8 says a change to an index's IDF, normalize function, truncation length, key-derivation context or stored representation is a new index in a new column, filled by a full backfill, and that until it is complete the new index is derived on every write and serves no lookup. `tools/backfill/PROCEDURE.md` §13 names the two roles, the **serving** index, which equality lookups use, and the **building** index, which every write derives and nothing queries, and leaves how an adapter declares them to its binding doc. This is Hibernate's. The Django adapter's is `docs/12` §1.3 and the Prisma adapter's `docs/13` §1.1.

```java
@Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000002")
String email;

@BlindIndex(source = "email", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15, projectedPopulation = 100_000)
byte[] emailIndex;                                       // serves every lookup

@BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000,
            building = true)
byte[] emailIndexV2;                                     // written on every write, never queried
```

- **The declaration.** `building = true` on a `@BlindIndex` makes it building; absent or `false`, it serves. A source has at most one serving index and any number of building ones, each under its own `id`. A source whose only indexes are building is allowed: that is a first index over a column that already holds envelopes, which has to be filled before it can serve. FS-H003 (§5) refuses two serving indexes over one source, naming the building route, and one `id` twice over one source, building or not: the id is in the index's key context (spec §7.2), so the two would hold the same bytes. Without that check the core's registry refuses the second as FS-H004, without naming the attribute. Each index's spec §7.6 and §7.2 overrides are on its own annotation already, so a rebuild needs nothing more there.
- **Every write derives every index.** The listener (§2.1) treats a building index as any other, so every path it reaches fills it: `persist`, `merge`, a flushed change, `StatelessSession.insert` and `update`, the upsert. Each sibling is `NULL` exactly when its source is (spec §10.2), with the rebuild's exception: a row written before the building index was declared holds `NULL` there, though its source does not. §2.1's rule that an unchanged source keeps its stored index applies only where an index value is stored, so the next write of such a row through the adapter derives the building index, even a write that changes another attribute only. That is a side effect, not a backfill: a row nobody writes stays `NULL`.
- **Lookups use the serving index only.** `whereIndex` or `whereIndexIn` through a building index raises `FieldsealNotSupportedException`, naming the index that serves the source, or saying that none does yet, and naming `PROCEDURE.md` §13.4. `.candidates()` does not lift it. The hatch hands over a superset for the caller to filter (spec §7.5); a bucket drawn from a column the reindex has not filled is short, not wide. The walker (§3.3) refuses a building index even in the finder's own statement, one layer below the finder's check. The rest is as for any index: an HQL or Criteria predicate on it is refused, and `select`, `order by` and `is [not] null` are served. `BuildingIndexTest` measures why the refusal exists: through a mapping switched before the fill, a lookup for a row the fill had not reached returned an empty list and raised nothing.
- **The switch** is a declaration change: remove `building = true` from the new index, and delete the old one or mark it `building`. It changes no stored value and no index declaration, so the core's index registry is the same before and after. When the two indexes normalize differently, it changes what an equality lookup matches (spec §7.5): after a switch from `NFC_CASEFOLD_V1` to `IDENTITY`, `Ada@Example.com` no longer finds `ada@example.com`. The switch waits for all four conditions of `PROCEDURE.md` §13.4, each for that column and that index: (1) a `reindex` run targeting the index completed with the column's `values_failed` at zero; (2) every application process derived the index before that run started; (3) a second such run, started after the first completed, completed with the column's `values_written` and `values_failed` both zero, which finds a row written behind the first run's cursor without the index; and (4), a SHOULD, §13.5's sample check reports no mismatch and no failure. Nothing in this adapter checks them, or refuses a switch made early (§9).
- **A building index refuses unindexable values as any index does** (§10). Under `onUnindexable = REFUSE`, the default, a write whose value the building index's normalizer refuses fails with `FieldsealUnindexableException`, even when the serving index accepts the value: declaring a building `NFC_CASEFOLD_V1` index beside a serving `IDENTITY` one makes writes fail that succeeded before, for values with a character the pinned Unicode tables do not define. A `reindex` run fails on the same values, so §13.4's first condition cannot hold while one is stored (`PROCEDURE.md` §13.4). Where the serving index accepts values the new one cannot fingerprint, declare the new one with `BUCKET` (§10) from the start; changing that later is another index under another `id`.
- **Which index serves** is the annotation's `building` member, which is where a frontend reading this adapter's declarations would learn it (`PROCEDURE.md` §13.1).

**What a Hibernate deployment cannot do yet: fill the building index.** This adapter has no backfill frontend (§9). Rows written before the building index was declared hold `NULL` in it until a `reindex` run fills them, and that run has to come from another frontend over the same database, such as the Django adapter's `manage.py fieldseal_backfill reindex` ([#328](https://github.com/fieldseal-dev/fieldseal-spec/issues/328), `docs/12` §7) over models that declare the same table, columns and indexes, or from other means. The switch waits for it.

## 3. Query path

### 3.1 L2 (a): the finder, and why raw HQL over an index is refused

Spec §10.1 gives Hibernate L2 (a): the index is its own property, queried explicitly. Spec §7.5 makes the answer a *filter*: the rows an index returns are candidates, and a row whose value differs but collides under §7.4's truncation must be dropped. HQL cannot do that, because the database answers it. So the adapter's query surface is a finder that runs the index query and re-verifies what comes back:

```java
List<Patient> hits = FieldsealQueries.of(session, Patient.class)
        .whereIndex("emailIndex", "ada@example.com")   // derives the index from the plaintext
        .where("status", Status.ACTIVE)                // an ordinary column, compared in SQL
        .list();                                       // verified: every row's email normalizes equal
```

- **What it runs** is a Criteria query with the derived index bytes as an ordinary parameter, `AND`ed with the ordinary equalities. `whereIndexIn(attr, values)` is spec §7.10's membership form (one `IN` over the N index values).
- **What it returns** is re-verified: each candidate's decrypted source value is compared with the queried value under the index's own normalizer (spec §7.5, G19), through the core's `Normalizer.normalize`, never a reimplementation. A refused value falls back to its raw bytes, as the core documents.
- **The surface is conjunctive on purpose.** Under `AND`, every returned row must satisfy each index term, so per-term verification is exact (`docs/12` §3.2). There is no `OR`, no negation and no pagination: `docs/12` §3.2's table gives the reasons, and none of them is Django's alone.
- **`count()`, `first()`, `exists()`** materialize and verify; the bucket bounds the cost (spec §7.4).
- **`.candidates()`** returns the unverified bucket, documented as such: spec §10.2's escape hatch. It lifts nothing else, because the finder builds no negation for it to lift.

**Raw HQL or Criteria naming an index attribute in a predicate is refused** (§3.3), because nothing re-verifies what it returns. The finder's own query passes because the walker grants the permission **to that statement only**: each finder call opens a scope with a token of its own, sets it as its query's comment, and the walker allows an index predicate only in a statement whose comment is a token open on the translating thread. *Corrected in the #238 review:* the first design made the permission the thread's for the length of `getResultList()`, and that call materializes entities, so a query issued by application code on the same thread (`@PostLoad`, an interceptor, an event listener) was translated with the permission and served, unverified. Such a query carries no token and is refused (`QueryRefusalTest.aQueryRunDuringTheFindersLoadGetsNoPermission`). The token is a counter, not a secret: this guards against code that runs by accident inside the window, not against code that forges the comment on purpose. The finder also turns off plan caching for its query, so a translation carrying the permission is never reused. With `hibernate.use_sql_comments` on, the token appears in the SQL as a comment.

### 3.2 Why not `CompositeUserType`

`docs/04` §5 calls `CompositeUserType` "the architecturally correct home for (ciphertext, blind index)". It is a type-safe surface for `where p.email.index = :p`, but the parameter would bind through the index sub-attribute's type, which has the same write-or-query blindness as §2.1, and it would still return an unverified bucket. The explicit sibling plus the finder gives the same explicit surface, keeps the index and the envelope derived in one place (the listener), and puts §7.5 in the only place it can run.

### 3.3 Refusals (spec §10.2: throw, never degrade)

Two layers, deliberately one below the other, as `docs/12` §3.2 argues for Django: an entry point list is the failure mode.

**At the JDBC binding (§2.1, item 2).** Any plain value bound to an encrypted column raises `FieldsealNotSupportedException`. That covers, with no query analysis at all: `where p.email = :e`, `in (:list)`, HQL and Criteria `update … set email = :e`, `insert … values (…)`, `@NaturalId` lookups, and any write path the listener does not reach.

**Before SQL is generated.** A `SqmTranslatorFactory` wrapping Hibernate's own walks every HQL and Criteria statement's semantic tree and refuses, naming the attribute and the reason:

| Shape over an encrypted attribute `E` or an index attribute `I` | Behaviour | Why |
|---|---|---|
| `E` in any predicate but `is [not] null` — a comparison, `like`, `between`, `in`, including against a literal or another path | **refused** | A literal never reaches the binding: HQL renders it inline, and on Postgres an untyped literal compared with `bytea` is coerced and matches nothing. Measured on H2: a literal reaches the database |
| `E is null`, `E is not null`, under any negation | **served** | Spec §10.2's NULL-preservation invariant: exact, no bucket involved |
| `E` in `order by`, `group by`, `distinct` selection of the column, a subquery's selection, or as an argument to a function or aggregate | **refused** | Reads envelope bytes (spec §10.2, G20) |
| `count(E)`, plain and not distinct | **served** | Spec §10.2's carve-out: it reads null-ness only |
| `select E` | **served** | Decrypted by the type |
| `I` in any predicate, outside the finder's scope | **refused** | An unverified bucket (spec §7.5) |
| `I` under a negation, in or out of the finder | **refused** | Spec §10.2 (G24): an exclusion's false negatives are not recoverable. The finder never builds one; the refusal is for a query that does |
| `E` or `I` as the target of an HQL `update … set` or `insert` | **refused** | `I` has no binding guard, and its value must come from the listener, which a bulk mutation bypasses |
| `order by I` | **served** | Deterministic and meaningless, as `docs/12` §3.2 allows |
| `I` declared `building` (§2.3), in a predicate of the finder's own statement | **refused** | Spec §7.8: a building index serves no lookup. The finder refuses it before it builds a query; this is the layer below |

**Refused before either layer, by Hibernate itself** (measured, and pinned by `QueryRefusalTest.hibernatesOwnTypingRefusesStringFunctionsOverTheColumn`): `like`, `lower`, `upper`, `length`, `min` and `max` over an encrypted or index attribute. The column is `VARBINARY`, and Hibernate's own typing rejects a string or comparable function over it when the query is created, so the statement never reaches the walker. The walker is default-deny, so a Hibernate that stopped rejecting them would reach its refusal instead.

**What neither layer can reach**, documented rather than claimed: native SQL (`createNativeQuery`, `@SQLRestriction`, `@Formula`, `@SQLInsert`): its parameters and text never pass through the type's JDBC binding or through SQM. `StatementInspector` could see the text but not the parameters, so it is not a refusal layer either. The README lists this with the remediation.

## 4. Context assembly and modes

- **Table and column** come from `@FieldsealTable` and `@Encrypted`, fixed at metadata build.
- **Tenant (L3):** from the session's tenant identifier, `SharedSessionContractImplementor.getTenantIdentifierValue()`, the value Hibernate's own multi-tenancy sets (`SessionBuilder.tenantIdentifier(Object)`, or a `CurrentTenantIdentifierResolver`). It is the ORM's per-operation context, not a side channel, which is what spec §10.1's ✅ for Hibernate asks for. Measured: the identifier reaches the pre-insert listener even with no multi-tenancy strategy configured. A `String` becomes its UTF-8 bytes (as the Django adapter's contextvar does), a `byte[]` is used as is, and any other type is refused. A column declared `tenantBound = true` with no tenant on the session **fails closed** on read and on write, never falling back to a tenantless context.
- **Row (L3-row): not in v0.** The pre-insert listener has the id (§1), so binding it on write is easy. Reading is not: `nullSafeGet` has no id, so a row-bound column would have to be decrypted after hydration, which a projection never passes through. The design that works (a sealed placeholder opened in `Interceptor.onLoad`, and projections of row-bound columns refused) is recorded here for the increment that builds it.
- **Read mode** is the client's, fixed at construction (`docs/09` §2). `permissive` and `readonly` warn through the client's hook; the plaintext-read metric is the core's, and not built yet (`docs/27` §4).

### 4.1 Client construction

The adapter builds the `Fieldseal` client, because only it knows the declared indexes, and the core's construction-time validation (spec §7.4's band, §7.6's gate) must run against the indexes actually declared. The application passes a configurer under one setting:

```java
settings.put(FieldsealSettings.CLIENT, (FieldsealConfigurer) b -> b
        .keyProvider(keys).allowedSuites(Set.of(0xFF01)).writeSuite(0xFF01).readMode(ReadMode.STRICT));
settings.put(QuerySettings.SEMANTIC_QUERY_TRANSLATOR, FieldsealSqmTranslatorFactory.class.getName());
```

The adapter hands the configurer a builder that already carries the declared indexes and builds it. A prebuilt `Fieldseal` is accepted under the same key for a deployment that must own its wiring, and its `indexes()` must then equal the declared set **exactly**, each index's declared suite included (`FS-H004`): `docs/12` §5's E006 argument, that only one direction of a mismatch is loud.

## 5. Startup checks

Run by the adapter's `Integrator` when the session factory is built; a failure is a `FieldsealConfigurationException` naming the entity and attribute. Ids are this adapter's own.

| Id | Condition |
|---|---|
| FS-H001 | An encrypted attribute on an entity with no `@FieldsealTable`, or a table or column UUID that is not a UUID, or two columns of one table with the same UUID |
| FS-H002 | An encrypted or index attribute that is the id, the version, a natural id, `unique`, or part of a unique constraint (spec §7.10, G12) |
| FS-H003 | `@BlindIndex` whose `source` is not an encrypted attribute of the same entity, or an index attribute that is not `byte[]`, or two indexes serving one source, or one `id` twice over one source, building or not (§2.3; spec §7.5, §7.2), or an index declaration the core refuses (spec §7.4, §7.6, `docs/09` §7.2, and a `suiteId` that is not a registered suite, spec §7.2); the core's reason is carried, after `Entity.attribute` |
| FS-H004 | No `FieldsealSettings.CLIENT`, a value of the wrong type, or a prebuilt client whose index registry differs from the declared one (the comparison is the core's whole `ValidatedIndex`, the declared `suiteId` included: the same parameters under another suite are a mismatch) |
| FS-H005 | `hibernate.query.sqm.translator` is not this adapter's factory: without it every §3.3 query refusal but the binding guard is absent, silently |
| FS-H006 | An entity with an encrypted attribute is second-level cacheable (§1: the cache would hold plaintext, or could not decrypt a tenant-bound column) |
| FS-H007 | An entity with a blind index uses `@DynamicUpdate`: the `UPDATE` would name only the columns Hibernate found dirty, and the index sibling is written by the listener after that decision, so the index would go stale — a silent lookup miss |
| FS-H008 | An encrypted or index attribute in an embeddable, an element collection, or an entity in an inheritance hierarchy (§9) |
| FS-H009 | An encrypted attribute whose Java type §2.2 does not map to a spec §3.6 logical type |
| FS-H010 | `hibernate.cache.use_query_cache` on a session factory with an encrypted attribute (§1: the query cache stores decrypted results, and no type hook runs on that path) |

## 6. Coverage matrix (AD-2)

Published in the package README, with each row citing the tests that prove it; `scripts/coverage_report.py` fails if a cited test is missing or not green (`docs/14` §4, "generated from the published table").

| Path | Behaviour |
|---|---|
| `persist`, `merge`, flush of a changed entity, JDBC batching | ✅ encrypts; index derived |
| `StatelessSession.insert`, `update` | ✅ encrypts; index derived |
| `session.find`, association loads, HQL/Criteria entity results, projections | ✅ decrypts |
| `FieldsealQueries…whereIndex/whereIndexIn…list/count/first` | ✅ L2 (a), verified |
| `.candidates()` | ⚠️ unverified bucket, by request |
| a building index (`building = true`, §2.3) | ✅ derived on every write, `NULL` with its source; 🛑 refused in the finder, `.candidates()` included, and in the finder's own statement |
| two serving indexes over one source, or one `id` twice | 🛑 refused at startup (FS-H003) |
| HQL/Criteria predicate on an encrypted attribute (parameter or literal) | 🛑 refused |
| HQL/Criteria predicate on an index attribute | 🛑 refused |
| ordering, grouping, `distinct`, functions and aggregates over an encrypted attribute | 🛑 refused; plain `count(E)` served |
| HQL/Criteria `update`/`insert` targeting an encrypted or index attribute | 🛑 refused |
| `is [not] null` on an encrypted attribute | ✅ served exactly |
| native SQL, `@SQLRestriction`, `@Formula`, custom SQL | 🛑 **cannot intercept**: documented hazard |
| an index's declared suite (`suiteId`) | ✅ derived under the declared suite, not the write suite; 🛑 unregistered, or a registry mismatch, refused at startup |
| second-level cache | 🛑 refused at startup (FS-H006) |
| query cache | 🛑 refused at startup (FS-H010) |
| persistence context (first-level cache) | ⚠️ holds plaintext entities for the session's life (spec §10.2), documented |
| L3-row binding | ❌ not in v0 (§4) |

## 7. Warm-up and operations

The type and the listener call the core synchronously, inside the flush, while a JDBC connection is checked out. Under an envelope provider nothing in that path may block on the KMS (spec §11.2), so something must warm the cache first: `FieldsealHibernate.warm(sessionFactory, tenants)` builds the context for every declared column and index and calls the core's `warm`. As in `docs/12` §7, a tenant-bound column needs its tenants named, and a run that omits them names the columns it skipped.

## 8. Test plan

- **Path matrix:** one test per §6 row, on **H2 and Postgres** (`FIELDSEAL_TEST_DB=h2|postgres`); CI runs both.
- **Refusals:** every 🛑 row asserts `FieldsealNotSupportedException` (or the startup exception) by type, not a generic error.
- **Hibernate behaviour pins:** the §2.1 measurements, so an upgrade that changes one goes red.
- **The declared suite (#213):** `DeclaredSuiteTest` persists and finds a row through an index declared under `0xFF02` with the write suite and allow-list at `0xFF01`, and compares the stored bytes with a core client's derivation under `0xFF02` and under `0xFF01`. `StartupChecksTest` pins the refusal of an unregistered suite (FS-H003) and of a prebuilt client with the same index under another suite (FS-H004). `scripts/bite_checks.py` carries a mutation that passes `0xFF01` whatever the annotation says.
- **Serving and building indexes (#331):** `BuildingIndexTest`, over a `Rebuild` fixture with a serving and a building index on one column and only a building one on another: every index derived under its own declaration on every write path the listener reaches, the NULL invariant per sibling with the rebuild's exception, an unfilled building index filled by the next write of its row, the finder's and the walker's refusals, `.candidates()` not lifting them, and FS-H003's two refusals. A second session factory maps the same table as `RebuildSwitched`, with the roles moved, to measure an early switch (the unfilled row is silently missed) and the switch after the fill (found, under the new equality).
- **Re-verification:** two plaintexts that collide at a small `b`, found by brute force in the test; the finder drops the collision and `.candidates()` returns it.
- **Codec:** the whole `codec/` family (`MANIFEST.adapter_files`) through the adapter's codec, hash- and status-checked, with the skip count asserted.
- **Cross-language:** `CrossProduce` writes rows through the real session path (runtime CSPRNG, no test mode), reads the columns back over JDBC, and emits a `fieldseal-vectors/cross/v3` document with envelope and index cases; every index case's `declaration.suite_id` is the suite the core client reports for the validated declaration, and one case (`Archive.refIndex`) is declared under `0xFF02` while the write suite stays `0xFF01`. The local test decrypts it with a client built independently from `vectors/keys/`; CI adds `hibernate` to `CROSS_PRODUCERS`, so every core consumes it. *As built:* 13 envelope and 6 index cases before #213, 13 and 7 after; before the first push, the Python, TypeScript and Java consumers each passed all 19 locally, and the #213 document was consumed by the Java and Python consumers (the TypeScript consumer was not run for #213).
- **Coverage report:** `scripts/coverage_report.py` parses §6's table from the package README and scores each row against the JUnit results; a row naming a test that did not run, or claiming behaviour with none, fails it. Both failure modes were seen to fire before it was committed.
- **Bite checks:** `scripts/bite_checks.py`, the Java core's runner with this adapter's list, not run in CI. After the #238 review rounds: 24 mutations, 22 turn their named tests red, and 2 change nothing as stated: re-deriving an unchanged source's index (the same bytes; only Argon2id's cost would show it), and letting the finder's query plan be cached (Criteria plans are not cached by default, so the finder's query is translated on every run either way; the call is kept so that enabling that cache cannot carry the scope to another query). #213 added a 25th, which turns `DeclaredSuiteTest` and `CrossProduceTest` red (run by hand in a container, not through the script, for want of a host JDK). #331 added five, run through the script: four turn `BuildingIndexTest` red, and one, removing the finder's own building check, changes nothing as stated, because the walker refuses the same statement with the same message.

## 9. Deliberate non-goals (v0)

No L3-row binding (§4); no transparent rewrite; no `OR`, negation or pagination in the finder; no second-level caching of encrypted entities, and no query cache on a session factory that has them; no encrypted attributes in embeddables, element collections or inheritance hierarchies; no Hibernate Reactive; no Envers; no `@DynamicUpdate` on an indexed entity; Hibernate 7.4 only. **The backfill frontend** is not built: it implements `tools/backfill/PROCEDURE.md` (written; the Django adapter's frontend is the only one built against it so far), and `docs/26` §5 item 4 makes it part of WS-N's definition of done. Until it exists, a migration writes through the listener with ordinary `merge`/flush in batches, which encrypts; an HQL bulk `update` is refused (§3.3), which is the `docs/04` §11 rule that a backfill must go through the encrypting path, enforced. With no frontend there is no `reindex` job either, so a building index (§2.3) is filled from another frontend over the same database, or by other means.

**Not yet built: a guard against a changed declaration.** Changing an `@Encrypted` or `@BlindIndex` declaration produces no migration, so nothing refuses a change that leaves stored values undecryptable or an index silently empty (spec §6.1, §7.8). §2.3 gives the route a changed index should take, a building index beside the old one, but nothing refuses a declaration changed in place instead, a building declaration changed under its column, or a switch made before §2.3's four conditions hold. Nor does anything compare entities: FS-H003's one-serving-index check (§2.3) runs per entity, so two entities mapped to one table can each declare a serving index over the same column under different ids. The session factory starts, and each entity's lookups miss every row the other wrote, with nothing raised (checked by hand on H2 with two such entities: a row persisted through one was found through its index and not through the other's). One entity per table avoids it, and the lockfile would catch it. The Prisma adapter closes this with a committed lockfile compared at generation ([#317](https://github.com/fieldseal-dev/fieldseal-spec/issues/317), `docs/13` §1), and the Django adapter at `migrate` (#288, #303). This adapter should adopt the same lockfile design, keyed by physical table and column name, when it reaches declarations that can change.

## 10. Unindexable values (`docs/09` §7.2 — normative for this adapter)

As `docs/12` §10, with Hibernate's shapes:

| `onUnindexable` | Write | Finder |
|---|---|---|
| `REFUSE` (default) | The listener raises `FieldsealUnindexableException` before the statement is bound, naming the attribute, the character and its position in code points (from `Fieldseal.firstUnassigned`), with the message shape of `docs/12` §10.2. It propagates out of the flush like any exception there | A lookup for such a value raises the same exception; it never returns an empty list |
| `BUCKET` | The core returns the column's reserved marker; the row is written | The core derives the same marker; re-verification narrows |

`BUCKET` requires `unindexableOverride` with a reason, an approver and a date, refused at startup through the core's declaration validation (FS-H003) if absent. Its cost is `docs/12` §10.4's, and the README states it.
