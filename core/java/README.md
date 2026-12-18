# fieldseal (Java core)

Field-level encryption for JVM applications, with a format that other languages can read.

> **Experimental release: not independently reviewed, not for production data.**
> The cryptographic design this library implements has not been reviewed by
> anyone outside the project. It is pre-1.0: the stored format may change
> before 1.0, and data written with it now may have to be re-encrypted if
> review changes a construction. Writing refuses until you explicitly arm
> provisional use (spec §4.8). This release is for evaluation and feedback;
> the terms it is published under are in [PRD §8](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/01-prd.md#8-scope-and-phasing).

CI's cross-implementation job has this core decrypt what the Python and TypeScript cores and the Django, Prisma and Hibernate adapters write, and has them decrypt what it writes. Its divergence report, [`docs/28`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/28-java-core-report.md), states what that agreement does and does not show, including that the same kind of AI assistant wrote all three cores.

This library encrypts individual database values, one field at a time, into a self-describing **envelope**: bytes in, bytes out. Every envelope is bound to the table and column it belongs to, and to the tenant and row when you supply them, so a value copied to the wrong place fails to decrypt instead of decrypting silently.

It implements the [Fieldseal specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md). Envelopes it writes are meant to be readable by the Python and TypeScript cores, and theirs by it; cross-implementation CI checks that in both directions. Most applications will not call this core directly: they use the Hibernate adapter, [`fieldseal-hibernate`](https://central.sonatype.com/artifact/dev.fieldseal/fieldseal-hibernate).

## Features

The design this core is built against ([`docs/27`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/27-core-java.md)). Everything here works now.

- **One cipher suite, no knobs.** Suite `0xFF01` is AES-256-GCM with HKDF-SHA-512 and an explicit key commitment. There is no algorithm parameter to get wrong.
- **A fresh key for every write.** Each encryption draws a new 32-byte seed and derives a key from it that is used once and never again, updates included (spec §5.3).
- **Key commitment.** A ciphertext cannot be made to decrypt under two different keys. The construction is provisional until review (spec §4.6).
- **Context binding.** Table, column, tenant and (optionally) row identifiers are bound into every envelope.
- **Blind indexes for equality search.** Argon2id or HMAC-SHA-512, truncated to a declared length, with a cardinality gate that refuses to index low-cardinality columns by default.
- **Synchronous, I/O-free operations.** Safe to call from an ORM converter, which cannot wait on a network call.

## Requirements

JDK 21 or later. The only runtime dependency is BouncyCastle (`bcprov-jdk18on`), used for Argon2id and nothing else; everything else is the JDK's own cryptography.

## Install

From Maven Central, group `dev.fieldseal`. Gradle:

```kotlin
implementation("dev.fieldseal:fieldseal-core:VERSION")
```

Maven:

```xml
<dependency>
  <groupId>dev.fieldseal</groupId>
  <artifactId>fieldseal-core</artifactId>
  <version>VERSION</version>
</dependency>
```

`VERSION` is the release you want; every Fieldseal package of one release shares it. `fieldseal-core-testing` holds `encryptWithMaterials`, the deterministic encrypt the test vectors need. It refuses to run outside `FIELDSEAL_TEST_MODE=1`, so keep it a test dependency.

To build from source:

```
git clone https://github.com/fieldseal-dev/fieldseal-spec.git
cd fieldseal-spec/core/java
./gradlew build
```

The Gradle wrapper downloads Gradle 9.7.1 and checks its checksum.

## Quickstart

This runs today.

```java
Fieldseal fs = Fieldseal.builder()
    .keyProvider(provider)                 // where your keys come from (see Keys)
    .allowedSuites(Set.of(0xFF01))         // which suites this client may decrypt
    .writeSuite(0xFF01)                    // which suite it writes
    .readMode(ReadMode.STRICT)             // see Read modes
    .armProvisionalSuites(true)            // required to write under 0xFF01 (see Arming)
    .indexes(List.of(emailIndex))          // the blind indexes it derives (see Blind indexes)
    .build();                              // validates everything; immutable afterwards

byte[] envelope  = fs.encrypt("123-45-6789".getBytes(UTF_8), ctx);   // 11 bytes in, 122 out
byte[] plaintext = fs.decrypt(envelope, ctx);
boolean isEnc    = fs.isCiphertext(envelope);                        // true
byte[] index     = fs.blindIndex("ada@example.com", ctx.forIndex("email-eq"));   // store beside the envelope
byte[] rotated   = fs.rotate(envelope, ctx);                         // re-encrypt under the current key
```

Store the envelope in a binary column (`BYTEA`, `VARBINARY`, `BLOB`), and the blind index in its own binary column.

## Blind indexes

A blind index lets you find rows by an encrypted value's equality without decrypting the column. You declare each index up front (table, column, index id, derivation function, truncation length); the core then derives a short, keyed, deterministic value you store alongside the envelope.

```java
IndexDeclaration emailIndex = IndexDeclaration.builder(tableUuid, columnUuid)
    .suiteId(0xFF01)                              // required, no default: the index's own suite (spec §7.2)
    .indexKeyVersion(1)                           // optional, default 1: the tenant index-key version (spec §5.6)
    .indexId("email-eq")                          // [a-z0-9-]{1,32}; default "exact"
    .idf(IndexDeclaration.Idf.ARGON2ID)           // an enumerable domain: Argon2id (spec §7.3)
    .normalize(IndexDeclaration.Normalizer.NFC_CASEFOLD_V1)
    .truncateBits(15)                             // b, within spec §7.4's band for P
    .projectedPopulation(100_000)                 // P, the distinct values you expect
    .build();

byte[] index = fs.blindIndex("Ada@Example.com", ctx.forIndex("email-eq"));   // 2 bytes
```

To look a value up, compute its index, query the index column, then decrypt the candidates and compare them under the index's normalizer (`IndexDeclaration.Normalizer.normalize`), not byte for byte. The index is a filter, never an answer: truncation makes collisions deliberate. For the same reason, pagination built directly on an indexed column is wrong: fetch more candidates than the page needs, decrypt, filter, then paginate. See spec [§7](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md) for what an index does and does not hide.

**An index names its own suite.** `suiteId` is required and has no default: it is not taken from the client's write suite or allow-list, so a change of write suite does not change a stored index value. A declaration with no suite, or one that is not registered (`0xFF01` and `0xFF02` are; `0x0001` and `0x0002` are not), is refused with a `ConfigurationError` when the client is built; the builder itself checks nothing, so omitting `suiteId(...)` is caught there and not by the compiler. The declared suite need not be the write suite or on the allow-list, and only its KDF is used, so `0xFF02` can be declared although this core cannot seal under it. The suite is part of the index (spec §7.8): moving an index to another suite is a new index column and a backfill. `fs.indexes()` reports it as `ValidatedIndex.suiteId()`, and it takes part in `ValidatedIndex` equality.

**An index names its tenant index-key version** (spec §5.6, §7.2; [#332](https://github.com/fieldseal-dev/fieldseal-spec/issues/332)). `indexKeyVersion` is optional and defaults to 1, a fixed number rather than "the current key": there is no active index-key version. A version below 1 is refused with a `ConfigurationError` when the client is built. The version selects which tenant index key the provider returns and is not part of the derived context, so a declaration naming 1, or none, derives what it derived before #332. It is part of the index (spec §7.8) and of `ValidatedIndex` equality. Rotating the tenant index key is therefore a rebuild: the scope gains a new version, a new index under its own `indexId` names it and is backfilled, and the old index keeps serving under the old version until lookups move. Never change the version of a declaration in place.

The client checks each declaration when it is built, and refuses one that breaks the rules: a truncation length outside the band for its population, fewer than 2¹⁰ distinct values, or a column declared `skewed`, without a recorded, reviewed override, or an Argon2id cost below the minimum. `Fieldseal.validateIndexDeclaration` runs the same checks on its own, and `fs.indexes()` reports what the client was built with, defaults filled in.

`nfc-casefold-v1` is pinned to Unicode 17.0.0 and refuses a value containing a character that version does not define. By default that refusal is an `INVALID_ARGUMENT` error. A column declared `onUnindexable(BUCKET)`, with a reviewed override, indexes such a value under a reserved marker instead (`fs.unindexableMarker(ctx)`), so the row is still stored and findable. `Fieldseal.firstUnassigned(text)` finds the offending character, and its position in characters, before you call.

## Concepts

### Contexts

A context (`FieldContext`) names where a value lives: a table UUID, a column UUID, an optional tenant id and an optional row id. The core adds the suite and the purpose itself. `ctx.forIndex(id)` names one of the column's blind indexes; `encrypt`, `decrypt` and `rotate` refuse a context that names one. The same context must be supplied to decrypt as to encrypt. A mismatch is refused, not silently tolerated. A tenant id or row id may be at most 4,096 bytes each (spec §6.1); a longer one is refused by `encrypt`, `decrypt`, `rotate` and `blindIndex` with `ContextLengthExceededError` (`CONTEXT_LENGTH_EXCEEDED`) before any key is fetched. For a longer natural identifier, bind a fixed-length surrogate such as its SHA-256.

### Operations

| Method | What it does |
|---|---|
| `encrypt(plaintext, ctx)` | Plaintext bytes to an envelope |
| `decrypt(envelope, ctx)` | An envelope back to plaintext |
| `isCiphertext(bytes)` | Whether bytes are an envelope this core recognizes; never decrypts |
| `blindIndex(value, ctx)` | The index value for an equality lookup, for the index `ctx.forIndex(id)` names |
| `unindexableMarker(ctx)` | The reserved index value a `BUCKET` column stores for a value it cannot index |
| `rotate(envelope, ctx)` | Re-encrypts under the current write suite and key |
| `warm(contexts)` | Fetches and caches keys ahead of time, off the value path |

For tooling such as a backfill's rotation sweep or key-version census, the static `Fieldseal.readHeader(bytes)` returns an envelope's suite id and key id as a `HeaderFields`, without a client or a key, and `Optional.empty()` for anything `isCiphertext` would reject. Its result is unauthenticated: only a `decrypt` that succeeds shows the bytes are sound, so use it to classify and count, never to trust a value. One difference from the Python and TypeScript cores, which have both at package level: here `isCiphertext` is a client method and `readHeader` is static, so `Fieldseal.readHeader(bytes).isPresent()` is the way to ask whether bytes are an envelope without building a client. It answers exactly when `isCiphertext` would.

### Keys

A `KeyProvider` supplies keys, and `KeyProviders` has the three the specification requires:

- `staticKeys(dek, indexKey, keyId)`: for tests and development only. A client built with it warns unless `FIELDSEAL_TEST_MODE=1`. `indexKey` is index-key version 1; `staticKeys(dek, Map.of(1, k1, 2, k2), keyId)` gives several versions, each different from the DEK and from each other.
- `derived(rootSecret)`: per-tenant keys derived from one root secret, with no I/O. Every index-key version exists; version 1 is the key it derived before #332.
- `envelope(wrapper, store)`: the production path. Your `Wrapper` unwraps keys from your KMS, and only inside `warm()`; encryption and decryption read an in-memory cache and never wait on the KMS. Your `WrappedKeyStore` lists each tenant's wrapped DEK versions (`keys`, active first) and, separately, its wrapped index-key versions (`indexKeys`, a list of `WrappedIndexKey(version, blob)`). The two are independent: making a new DEK version active changes no blind index.

**Migrating a key store from 0.1.3.** In 0.1.3 the envelope provider asked `keys` for an index purpose too, and served the first index key listed. `indexKeys` has no default, so a store written to that shape does not compile until it implements it. Return the tenant's index key from `indexKeys` as version 1, and make version 1 **the index key your store listed first for an index purpose**: every stored index value was derived under it. Registering another one makes every lookup return nothing, and nothing is raised. If your store ever listed different index keys first over time, the stored index values are already mixed, and the column needs a reindex (spec §7.8).

The envelope provider needs a `CachePolicy`: a maximum age, a maximum number of encryptions per key, and a capacity. None of them has a default. **They are security parameters, not performance tuning:** every cached key is plaintext key material in your process's memory for as long as it stays there. Use the smallest values your cost and latency allow. When a key is not in the cache, encryption and decryption fail closed with `KEY_UNAVAILABLE`, so call `warm()` ahead of the traffic that needs it.

You can implement `KeyProvider` yourself. It has three value-path methods: `encryptionKey(request)` for the DEK (purpose `"encrypt"` only; the core never asks it for an index purpose), `decryptionKeys(header)`, and `indexKey(request, version)`, which returns the tenant index key in exactly that version or throws `KeyUnavailableError`, never another version (spec §8). `indexKey` has no default, so a provider written before #332 does not compile until it adds one.

### Arming

Suite `0xFF01` is provisional until the specification's cryptographic review closes. Writing under it requires arming, either in code (`armProvisionalSuites(true)`) or with the environment variable `FIELDSEAL_ARM_PROVISIONAL_SUITES=1`. Without it, `encrypt` and `rotate` fail with `SUITE_PROVISIONAL`. Decrypting needs no arming.

### Read modes

`STRICT` (the default) refuses non-envelope input on decrypt. `PERMISSIVE` returns it as-is, for migrations where some rows are still plaintext. `READONLY` does the same and also refuses `encrypt` and `rotate`, for replicas and analytics jobs.

### Errors

Every failure is a subclass of `FieldsealError`, which is unchecked and sealed. Its `code()` returns one of the specification's codes: `UNKNOWN_FORMAT_VERSION`, `SUITE_NOT_ALLOWED`, `KEY_UNAVAILABLE`, `AAD_MISMATCH`, `TAG_INVALID`, `COMMITMENT_INVALID`, `NOT_CIPHERTEXT`, `MODE_VIOLATION`, `LENGTH_EXCEEDED`, `SUITE_PROVISIONAL` or `CONTEXT_LENGTH_EXCEEDED`. There are two more: `INVALID_ARGUMENT` for a refused operand, and `CONFIGURATION_ERROR` for a client that fails validation. Messages never contain plaintext or key material. **These types exist today.**

## Limitations

The specification requires every implementation to state these.

- **Not independently reviewed, and pre-1.0.** See the box at the top.
- **What it protects against, and how well** (spec [§2](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md)):
  - Someone who obtains a backup, a stolen disk, a dump or a detached replica volume gets ciphertext without keys. This is the main protection.
  - Someone who can read the tables gets ciphertext too, **except that a column with a blind index leaks which rows share a value**. The longer the truncation length you declare, the fewer collisions there are to blur that: in spec §7.4's example, a match at 16 bits is the same plaintext about 66% of the time, and at 14 bits about 33%.
  - Ciphertext moved to another column fails to decrypt, because the column is bound into every envelope. **Ciphertext moved to another tenant fails only if you supply the tenant id** (`withTenant`), and **to another row of the same column only if you bind the row id** (`withRow`); both are optional. The specification rates protection against such moves as none below conformance level L3.
  - One tenant's key exposes only that tenant's data, provided each tenant has its own key.
- **What it does not protect against:**
  - **A compromised application process.** No protection: the keys are in that process, so anything the application can read, an attacker there can read.
  - **Someone watching queries over time**: query logs, slow-query logs, the database's buffer cache or its replication logs. Weak protection; see the bullet on logs below.
  - **Someone watching result sizes and access patterns** across many queries. Weak protection: this is the leakage-abuse setting the specification describes in §7.4.
  - **Someone who can submit values and see their blind indexes**, such as through a registration or search endpoint. Degraded protection: such an endpoint is a chosen-plaintext oracle for the index (spec §7.5).
- **Storage overhead is real.** Every envelope is 111 bytes plus the plaintext: an 11-byte SSN becomes 122 bytes.
- **Your key service becomes a hard dependency of every read.** A KMS outage fails every query on an encrypted field once the cached keys age out. The envelope provider's degradation mode is fail-closed: what the cache cannot serve is `KEY_UNAVAILABLE`.
- **Cached keys are exposed in memory.** The DEK cache holds plaintext keys, which memory dumps, core files and swap can capture. The core zeroes a key when it evicts it, but cannot lock memory against swapping.
- **Argon2id blind indexes cost roughly 10–100 ms per lookup term.** That is a product constraint, not tuning.
- **Database query logs are sensitive.** Index values and envelopes that reach them are in scope for your threat model.
- **The JVM's array limit.** A Java `byte[]` holds at most 2³¹−3 bytes on HotSpot, so the largest plaintext this core can encrypt is 2,147,483,534 bytes, a little under the specification's 2³¹−1 bound. Values that large indicate a design problem anyway.
- **`warm` blocks on the key service, on the core's own threads.** By default four daemon threads shared by every envelope provider in the process: one provider's burst of warms delays another's. Pass an executor to `KeyProviders.envelope` to size the pool or isolate a provider.
- **Best-effort erasure only.** The core overwrites the keys it derives, but the JVM can leave copies it cannot reach (JIT, garbage collection, the JDK's own cipher objects).

## Learn more

- [`docs/27-core-java.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/27-core-java.md): this core's design, and the stage it is at
- [The specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md)
- [The reviewer brief](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/16-reviewer-brief.md): what the independent review is asked to check
- [Issues](https://github.com/fieldseal-dev/fieldseal-spec/issues)
- [SECURITY.md](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/SECURITY.md): how to report a vulnerability

## Contributing to this core

It was built in stages (`docs/27` §8), and all eight are done: the Gradle scaffold and CI, an audit of the JDK and BouncyCastle against the test vectors, the envelope codec, registry and error types, the crypto pipeline, key providers and client, blind indexes, the testing artifact with the conformance report, the cross-implementation job, and `docs/27` brought up to date with what was built, with the divergence report ([`docs/28`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/28-java-core-report.md)).

```
./gradlew build          # compile (-Xlint:all -Werror) and run every test
./gradlew -q vectors     # the conformance report (docs/14 §4) on stdout; exit 1 on any failure
./gradlew memoryProbe    # informational: the largest byte[] this JVM allocates (~6 GiB heap)
./gradlew -q crossProduce --args="--out <file>"                         # the cross job's producer leg
./gradlew -q crossConsume --args="<cross-*.json …> --verdict <file>"    # its consumer leg
python scripts/bite_checks.py   # each recorded mutation must turn its tests red (JAVA_HOME set)
```

CI runs these in the `java-core` and `java-memory-probe` jobs of `.github/workflows/conformance.yml`, and the two cross legs in `cross-produce` and `cross-consume`. This core is built without reading the other cores' source: the reading path is at the top of `docs/27`.
