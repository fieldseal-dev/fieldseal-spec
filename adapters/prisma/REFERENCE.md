# @fieldseal/prisma reference

The detail behind [`README.md`](README.md): why declarations come from a
generator, how key acquisition in the query path works, what the index can and
cannot answer in Prisma, what every query path does today and the test that
proves it, and development setup. The README is the place to start; this file
is for when a behaviour surprises you, or you are reviewing the adapter. The
design it implements is [`docs/13-adapter-prisma.md`](../../docs/13-adapter-prisma.md).

Everything here describes an experimental, unreviewed pre-1.0 release; the
README's warning applies to all of it.

## No cryptography in this package

**AD-1 (spec §11.3): this package contains no cryptography.** It calls the
core only where spec §11.3 permits, and `docs/13` lists each call. Installing it pulls in
`@fieldseal/core`, and that is where every cipher, KDF and random draw lives.
CI asserts this with a grep rather than trusting review — a tripwire, not a
proof. Since #477 it matches the word `crypto` anywhere (so
`crypto.getRandomValues` and `globalThis.crypto.subtle` fail it, not only an
import of `node:crypto`), `process.getBuiltinModule`, the core's test-only
`@fieldseal/core/testing`, and an import whose quoted name contains `crypto`,
`argon2`, `bcrypt`, `sodium`, `nacl`, `@noble/` or the word `forge`
(`tools/conformance/ad1_grep.py`). The list is fixed: a crypto package named
otherwise, or a module name built from pieces, would still pass it.

## Why a generator, and not runtime introspection

`docs/13` §1 was written against reading the `///` comments "from the DMMF at
runtime". **That is not possible in Prisma 7.** Measured against 7.10.0 on
2026-08-27:

- `Prisma.dmmf` no longer exists — the generated namespace exports `DMMF` as a
  *type* only.
- The client's private `_runtimeDataModel` carries the model and relation graph
  but **no `documentation`**. The annotations are simply not in it.
- They survive only in the schema source text.

So the declarations are read where they *are* available and the route is
supported: at `prisma generate`, from `options.dmmf`, which Prisma's own parser
populates with documentation on every model and field. Two consequences, both
better than the original design:

- A malformed declaration **fails `prisma generate`**, not the first request —
  the Prisma analogue of Django's startup system checks.
- The declarations and the relation graph arrive together, from one source. The
  args-tree visitor needs both, and at runtime they live in different places.

The emitted file contains declarations only — no key material, nothing derived,
nothing secret. Commit it.

**The lockfile ([#317](https://github.com/fieldseal-dev/fieldseal-spec/issues/317)).**
Changing a `///` annotation produces no migration, so the generator keeps a
committed baseline, `fieldseal.lock.json` beside the schema (or the generator
block's `lockfile`), and fails `prisma generate`, writing neither file, when a
column's identity or a blind index's declaration differs from it. Keyed by
physical table and column name (`@@map`, `@map`). A hand-supplied `fieldMap`
bypasses it. It records each index column's declaration and not whether the
index serves or is building (#330), so the switch passes; a building index
whose declaration changes under its column is refused like any other. An index
removed while its source stays encrypted moves to the table's `retired`, and
declaring it again is refused, since no write filled it in between (#579). Full
description: `docs/13` §1.

## Why the index sibling is optional and never unique

**The index sibling must be optional (`Bytes?`).** Prisma's generated `create`
input requires every non-optional column, so a required sibling would force
callers to supply the one value the adapter refuses to accept from them — it is
derived. A NULL value also has no index, so the column must accept NULL anyway.
The generator refuses a required sibling.

`truncate_bits` must sit inside the spec §7.4 band (9–15 bits at
P = 100,000), which **mandates collisions**. A `@unique` sibling is therefore
wrong and spec §7.10 forbids it outright.

## The index declares its own suite (spec §7.2, #213)

**An index's `suite_id` is part of its declaration, is required, and has no
default.** The index-key context carries the suite the *declaration* names, never
the client's `writeSuite`. A default filled in from the write suite would
recreate the coupling the spec removed: changing the write suite would silently
change every index and orphan every stored value. So the generator refuses an
index annotation with no `suite_id` (`Patient.emailBidx: an index declares no
suite_id. State the suite explicitly, …`), and the extension refuses a field map
whose index lacks one (a map generated before #213, or edited) with the same
words, naming `Model.sourceField`. Both read the literal `"0xFF01"` (or a
decimal integer); a value that is not a suite literal is refused as syntax.

The value passes through to the core's `IndexDeclaration.suiteId` untouched.
Whether it is a 16-bit identifier, registered, and one whose KDF the core can
perform is the **core's** gate (AD-1: this package re-implements none of the
core's gates), run at construction by the same `validateIndexDeclaration` call
that already attributes a refusal to its column. In the TypeScript core, `0xFF02`
cannot be a write suite or be allow-listed but is accepted as an index's declared
suite, because index derivation uses only the suite's KDF.

It is fixed for the life of the index (spec §7.8). **What breaks:** every index
declaration must add `suite_id`, and the field map must be regenerated. **What
does not:** stored index bytes are unchanged when the declared suite equals the
write suite that was in use.

There is no registry check against a supplied core client here, because there is
no `client` option (below), so there is nothing to compare; `Fieldseal.indexes`
reports each index's `suiteId`, and `tests/index-suite.test.ts` reads it.

## Register fieldseal last

**Register fieldseal last.** The extension registered *first* is outermost, so
the one registered last sits closest to the engine — which is where this must
be, so every other extension sees plaintext rather than envelopes. "Last"
reading like "runs last" is exactly backwards, which is why it is spelled out;
`tests/prisma-private-api.test.ts` pins the ordering so a Prisma change cannot
invert it quietly.

There is no `client` option. This extension always builds the index registry
from the schema, so a supplied client would be a second source for declarations
that already have one.

## Fluent relation reads (#518)

**A fluent relation read is decrypted and re-verified like an `include`.** A
call such as `prisma.patient.findUnique({ where: { id } }).visits()` reaches the
extension as the *parent's* operation, with the relation added as a `select`:
`{ where: { id }, select: { visits: true } }`, the same arguments as an ordinary
`select: { visits: true }`. Prisma then unpacks the relation below the
extension, so the result the extension is handed is the relation's rows, not
the parent row. Until #518 the read pass walked those rows against the parent's
shape, found none of its columns, and returned the stored envelope as the value;
and a filtered fluent read, `.visits({ where: { reason } })`, was rewritten onto
the index but its §7.5 obligation pointed at a `visits` key the unpacked rows do
not have, so re-verification was skipped and §7.4 collision rows came back as
matches.

What tells the two calls apart is not in the arguments: Prisma passes its own
request parameters beside them as `__internalParams`, an undocumented value whose
`dataPath` is `[]` for an ordinary call and `["select", "visits"]` for the
fluent one, with one pair per hop of a chain. The analyse, write and rewrite
passes keep the operation's own model and arguments, which is what the
arguments are; the read pass walks the relation's model, and each obligation
loses the relation chain from the front of its result path. A path the extension
does not recognise (an `include` segment, a field that is not a relation, an odd
length, a hop past a list) is refused with `FieldsealNotSupported`, and so is an
obligation outside the chain, before the statement runs.

**A missing `dataPath` refuses every model query**, with
`FieldsealConfigurationError` naming the installed `@prisma/client` version. The
peer range allows Prisma versions this repository's CI never runs, and defaulting
to `[]` would reopen both defects silently there. `tests/prisma-private-api.test.ts`
pins the parameter's shape, the unpacked result, batching and composition for
this repository's own CI. An extension registered before fieldseal that calls
`query(args)` passes the parameter through unchanged (measured).

`tenantScope`'s wrapper still has no fluent methods: read the relation inside
the callback, or with `include` / `select` (*Tenant binding* in the README).

## Tenant binding

**An unresolvable tenant on a tenant-bound column refuses the write.** Falling
back to a tenantless context would store a row no correctly configured reader
can decrypt — and because spec §6.3 binds the context into the derived key, the
reader's error would be `COMMITMENT_INVALID`: a decrypt-side failure reported
for a write-side mistake, arbitrarily far from the cause. (`AAD_MISMATCH` never
fires on the `0xFF01` path, for the same reason.)

## Key acquisition in the value path (L4)

Every field hook in Django, SQLAlchemy, Hibernate and GORM is synchronous, so
`docs/09` §8.2 confines KMS unwrapping to `warm()` and forbids the value path
from blocking on the network. The consequence is exact: an
`EnvelopeKeyProvider` deployment whose cache is cold serves `KEY_UNAVAILABLE`
for **every** operation until something warms it — and in a sync adapter that
something is an operator, a management command, or a startup hook that guessed
the right tenants.

Prisma does not have to guess. `$allOperations` is `async` and runs **before
the query engine acquires a connection**, so on a `KEY_UNAVAILABLE` the
extension awaits `client.warm(…)` for the contexts this operation actually
named and runs the pass again. That is spec §10.1's L4, and it is why the matrix
marks it reachable for Prisma and for almost nothing else.

```ts
fieldsealExtension({ …, warmOnKeyMiss: true })  // the default
```

Three things worth being precise about:

- **The core's rule is not bent.** `encrypt`, `decrypt` and `blindIndex` are
  still synchronous and still refuse a cache miss. What changed is what the
  *adapter* does with the refusal — it awaits between two synchronous core
  calls. `tests/l4.test.ts` instruments the key provider and fails the run if an
  unwrap is ever observed from inside a synchronous core call, so a regression
  that "fixed" L4 by making the core block on the network would be caught.
- **It is reactive, not a pre-flight check.** There is no cache-membership
  probe, and there should not be one: a §5.5 cache can evict between the probe
  and the use, and `encryptionKey` used as a probe would advance the §5.5 use
  counter for a key nobody used. The miss is the signal.
- **It gives up rather than looping.** A cycle runs only if the next attempt
  needs a context no previous cycle warmed. A miss on a context that *was* just
  warmed means warming did not help (key destroyed, wrong tenant, an eviction
  faster than the pass), and the error is raised — blocking a query on
  repeated KMS round trips is the availability failure spec §8.1 warns about.
  The accounting is per **pass**, not per operation: the write pass and the
  read pass each keep their own ledger, because a §5.5 cache can evict between
  them — the write pass's own derivations advance the use counter — and the
  warm that saved the write pass says nothing about the read side's misses.

Set `warmOnKeyMiss: false` to keep the stricter property that no query ever
blocks on the key service. The option is inert either way unless the provider
implements `warm`, so `StaticKeyProvider` and `DerivedKeyProvider` deployments
are unaffected.

**Retrying a pass is only safe because the failed attempt leaves nothing
behind.** Every mutation the visitors make is journalled and rolled back before
a retry (`src/journal.ts`); without it the retry would read the envelope the
first attempt wrote as if it were the caller's value and encrypt it twice.

## Querying an indexed column

A declared index makes equality and membership serveable:

```ts
await prisma.patient.findMany({ where: { email: "ada@example.com" } });
await prisma.patient.findMany({ where: { email: { in: ["a@x.com", "b@x.com"] } } });
```

The predicate never reaches the database as written — the suite is randomized,
so comparing against ciphertext matches nothing. It is rewritten onto the
sibling (`emailBidx`), which is spec §7.10's supported membership shape and is
what spec §10.2 permits for Prisma as of G13.

### The index is a filter, never an answer

Spec §7.4 **mandates** collisions: the truncation band is chosen so that every
index value corresponds to at least two distinct plaintexts, because that
ambiguity is the privacy mechanism. So the database returns a *superset*, and
the adapter decrypts the candidates and drops the ones that do not hold the
value (spec §7.5) before you see them.

That is only possible where the rows come back. Measured against Prisma 7.10.0
(the classification, with the evidence, is
[`docs/13` §2.0](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/13-adapter-prisma.md)), exactly **two** `where`
sites in Prisma's surface qualify:

1. the top-level `where` of **`findMany`**, and
2. a relation `where` under **`include` / `select`**, whose matched rows arrive
   nested inside their parents.

Everywhere else the database computes the answer and only the answer comes
back — `count`, `aggregate`, `groupBy`, `findFirst` (its `LIMIT 1` is applied
below the extension and cannot be widened: Prisma refuses a `take` on
`findFirst` that is not 1 or -1), `updateMany`, `deleteMany`, `update`,
`delete`, `upsert`, relation filters (`some`/`every`/`none`/`is`), `_count`,
and the filters nested writes carry. Those are **refused**, and each refusal
names what to run instead. `take`, `skip`, `cursor` and `distinct` are refused
*beside* a rewritten filter for the same reason: the database applies them to
the candidate set before re-verification shrinks it.

This is narrower than the Django adapter, which can serve `count()`,
`first()` and `get()` by materializing the bucket itself. A Prisma extension
cannot: `query` is bound to the operation it was called for, so an operation
whose result is a number cannot be turned into a row fetch.

**Pagination built directly on an indexed encrypted column is incorrect**
(spec §7.5). The correct pattern is over-fetch → decrypt → filter → paginate:
fetch the verified rows with `findMany` and slice them in application code.

### Equality is the index's own equality

**On a column whose declared normalizer is not `identity`, an equality lookup
is equality under that normalizer, not byte equality of the plaintext.** With
`nfc-casefold-v1`, a query for `ada@example.com` can return a row stored as
`Ada@Example.COM`. That is spec §7.5's rule (G19), and it is why
`mode: "insensitive"` is refused rather than mapped onto the index: the column
has exactly one equality, and no second, differently-folded one may be offered
beside it.

### `candidateScope` — the documented opt-out

When bucket semantics are what you want, say so:

```ts
import { candidateScope } from "@fieldseal/prisma";

const approx = await candidateScope(() =>
  prisma.patient.count({ where: { email: "ada@example.com" } }),
);
```

Inside the callback, §7.5 re-verification is **off** and every *read* above is
served. What comes back is the raw candidate set: a superset of the answer, and
decrypt-and-compare becomes yours. `count` returns the bucket size, and a
`take`-limited page can hold rows that do not match and miss ones that do — the
test suite measures each of these rather than describing them. It mirrors the
Django adapter's `.candidates()`.

Four caveats:

- **It does not lift a write (since 0.5.0).** Where a lookup picks or guards
  the rows a statement changes, the scope refuses it as the plain client does:
  the `where` of `updateMany`, `updateManyAndReturn`, `deleteMany`, `update`,
  `delete` and `upsert`; the filters and unique inputs of nested writes,
  `connect` and `connectOrCreate` in a `create` included; and a relation filter
  inside any of them. A read hands you a superset you can check. A write has
  changed the rows that do not match before you hold anything, and on a
  `tenant_bound` field another tenant's rows with them. Read the matches with
  `findMany`, with your tenant filter, and write by primary key. A write whose
  filter names no encrypted column, an exact `null` filter, and a lookup in the
  `include` or `select` of a write are served.

- **The scope is the callback, not the next call.** Everything awaited inside
  it is unverified. The idiom is one operation per scope.
- **It must be awaited from `candidateScope` itself.** A Prisma client method
  returns a lazy promise that dispatches nothing until something awaits it, so
  a callback that merely *constructs* a promise and returns it unawaited would
  escape the scope. `candidateScope` awaits inside for exactly this reason.
  The boundary is dispatch, not construction — which also means a promise
  constructed *before* the scope but first awaited *inside* it dispatches
  inside and is served at bucket semantics (measured). Construct the operation
  inside the callback, and nowhere else.
- **It does not lift everything.** Ordering, grouping, `DISTINCT` and
  byte-reading aggregates over an encrypted column stay refused (G20) — bucket
  semantics are a meaningful thing to accept, ciphertext order is not. Nor does
  it lift **negation in any position** — `not`, `notIn`, a term under `NOT`,
  or the relation filters `none` and `isNot` (G24, [#100](https://github.com/fieldseal-dev/fieldseal-spec/issues/100), spec §10.2):
  the scope hands you §7.5, and §7.5 is a *filter* obligation. A superset can be
  narrowed to the answer; an exclusion cannot be widened back to it, because the
  rows the database dropped are not in what you were handed. `OR`, `some`,
  `every` and `is` all widen when the bucket widens, so those stay lifted in a
  read.
  Equality on a column with no declared index and `findUnique` on an encrypted
  column stay refused too.

### `sharedEnvelopeScope` — the multi-row opt-in

`updateMany` and `updateManyAndReturn` carry one `data` payload for every row
their `where` matches, and the extension sees it before the statement does.
Encrypting there produces **one** envelope — one `msg_seed`, one nonce, one
ciphertext — stored byte for byte on all matched rows. Spec §3.1 and §4.4 draw
a fresh nonce and `msg_seed` per write; the statement is one write, so this is
not a nonce reuse, but on a column with no blind index the matched rows become
visibly equal, which randomized encryption exists to prevent. Prisma offers no
per-row payload for the shape, so it is refused (#250).

A `where` that pins a unique key is not that shape. When it sets every column
of one `@id`, `@unique`, `@@id` or `@@unique` to a value — in the `where`
itself or under `AND`, not under `OR` or `NOT`, and not with
`mode: "insensitive"` — the statement matches at most one row and is served
without the scope, so `updateMany({ where: { id } })` still works as "update if
it exists".

When the same value on every matched row is the intent, open the scope:

```ts
import { sharedEnvelopeScope } from "@fieldseal/prisma";

await sharedEnvelopeScope(() =>
  prisma.patient.updateMany({
    where: { id: { in: [1, 2] } },
    data: { email: "moved@example.com" },
  }),
);
```

It lifts the refusal and nothing else: the payload is still encrypted once with
a fresh nonce, and index siblings are still derived for every declared index.
There is no second write path, no re-verification to discharge, and no way back
— the stored equality is the acknowledgement. A `null` payload, a payload that
touches no encrypted column, and `createMany` (one payload per row) are served
without it.

The dispatch boundary is the same measurement as `candidateScope`'s:
`sharedEnvelopeScope` awaits inside, so a promise the callback merely constructs
and does not return would dispatch after the scope closed and be refused.
Construct and await the operation in the callback.

## Coverage matrix

What the code does **today**, each row verified by the test named in it — not
the target matrix in `docs/13` §6.

| Path | Behaviour | Test |
|---|---|---|
| `create`, `createMany`, `update` | ✅ encrypts; index sibling derived | `round-trips the plaintext…`, `encrypts through createMany and updateMany` |
| The index sibling on each top-level write path: `update`, `updateMany`, `updateManyAndReturn`, `upsert`, `createMany`, `createManyAndReturn`, and `update` / `updateMany` inside an interactive transaction | ✅ the stored sibling holds the new value's index; a lookup finds the row by the new value and not by the old. The `updateMany` cases run inside `sharedEnvelopeScope()` (#250), because there the payload is deliberately shared. Each path runs over a building index too (`Rebuild.emailBidxV2`, #330), found by a lookup through the switched field map | `update writes it`, `update with { set } writes it`, `updateMany writes it`, `updateManyAndReturn writes it`, `upsert writes it on the update branch`, `upsert writes it on the create branch`, `createMany writes it…`, `createManyAndReturn writes it…`, `update inside an interactive transaction…`, `updateMany inside an interactive transaction…` |
| **`updateMany` / `updateManyAndReturn` writing a declared encrypted column**, and a nested `updateMany` under any operation | 🛑 refused by default (#250) — one payload, so one envelope byte for byte on every matched row, and on a column with no blind index the rows become visibly equal. `sharedEnvelopeScope(fn)` lifts the refusal and nothing else; the payload is still encrypted once and index siblings still derived. `null`, a payload touching no encrypted column, and `createMany` (one payload per row) are served without it | `refuses updateMany that would write an indexed encrypted column`, `refuses updateMany on a column with no blind index`, `refuses updateManyAndReturn`, `refuses a nested updateMany`, `refuses inside an interactive transaction and writes nothing`, `refuses a payload before it fetches a key for it (#250)`, `allows a payload that touches no encrypted column`, `allows null, which duplicates no envelope`, `allows createMany, which gives every row its own payload`, `stores one envelope on every matched row…`, `does not leak out of the callback`, `does NOT cover a statement constructed inside but awaited after the callback` |
| `updateMany` / `updateManyAndReturn` / nested `updateMany` whose `where` pins every column of one unique key | ✅ served without the scope — at most one row matches, so the one draw is that row's own. An equality under `OR` or `NOT`, `in`, `not` and `mode: "insensitive"` do not pin, and a map generated before `uniqueKeys` existed pins nothing | `serves updateMany pinned by…`, `serves updateManyAndReturn pinned by its primary key`, `serves a nested updateMany pinned by the target's primary key`, `still refuses a where that only looks pinned…`, `still refuses on a map generated before unique keys were emitted`, `needs every column of a compound key`, `serves the remedy it names…` |
| Nested relation writes (`create`, `connectOrCreate`, `upsert`, nested `update`) | ✅ reached through the relation graph, not path patterns | `encrypts a nested relation write…` |
| **Filters inside nested writes** (`updateMany.where`, `deleteMany`, `upsert.where`, unique inputs) | 🛑 refused when they name an encrypted column, in `candidateScope` too — same walk as the top-level `where` | `refuses a nested updateMany.where…`, `refuses a nested deleteMany…`, `refuses a nested connect, and writes nothing` and its siblings |
| Nested `deleteMany`/`connect`/`disconnect`/`delete`/`set` off encrypted columns | ✅ served — they write no ciphertext | `serves a nested deleteMany over plaintext columns…` |
| A nested to-one `update` on a target with a field named `data` or `where` (#463) | ✅ encrypts, told apart from the `{ where, data }` wrapper by the target's fields: a key other than `where` and `data`, or a `data` that is not a plain object, is the bare payload; a key the target has no field for is the wrapper; a key of `data` the target has no field for is the bare payload. The same split decides which filters the reject pass walks. 🛑 refused when it still reads both ways (`{ data: { data: v } }` on a target with a `data` field, which stored an envelope before), naming the explicit spellings. The to-many side takes only the wrapper | `#463: a nested to-one update on a target with a field named…` |
| `undefined` in a payload | ✅ touches nothing — not the value, not the sibling (Prisma's "do not touch" contract) | `touches nothing: not the value, and not the sibling` |
| **A model with no declarations** (relations to declared ones) | ✅ in the map as a relation-only entry; writes, reads and filters through it traverse the pipeline | `reaching Patient through the undeclared Referral model` |
| A model missing from the field map — as the operation's model **or as a relation target** any walk reaches | 🛑 refused — a stale or edited map, never a passthrough; a skipped relation would write plaintext or return envelopes one hop down | `refuses an operation on a model the field map does not carry`, `refuses a nested write through a relation…` |
| Database holds an envelope, never plaintext | ✅ | `stores an envelope in the database…` |
| **Both database backends** — an encrypted column is a SQLite `BLOB` and a Postgres `bytea`; `storage: "base64"` is text on both | ✅ the whole suite runs on each as a separate CI leg | `stores an envelope in the database…`, `round-trips through a String column…` |
| Repeated writes of one value | ✅ fresh nonce + `msg_seed` each time (spec §4.4) | `writes a different envelope every time…` |
| `update` re-encrypts | ✅ including the `{ set: … }` form | `re-encrypts on update…`, `accepts the { set: value } update form` |
| `update` with `increment`/arithmetic | 🛑 refused — the database would compute on an envelope | `refuses an arithmetic update…` |
| Reads, including `include` nesting | ✅ decrypts recursively | `encrypts a nested relation write…` |
| Non-ASCII values | ✅ round-trip byte-for-byte | `round-trips a non-ASCII value…` |
| Empty string | ✅ a value, not an absence | `treats the empty string as a value…` |
| `NULL` | ✅ stays NULL; its index is NULL too | `stays NULL rather than becoming an envelope` |
| `where: { field: null }`, `{ equals: null }`, `{ not: null }` | ✅ served — `IS [NOT] NULL` is exact over envelopes, because NULL stays NULL | `serves literal-NULL equality…` |
| Non-text logical types in the fixture (`as: "int"`, `"datetime"`, `"boolean"`, `"float"`, `"bytes"`) | ✅ round-trip as their own type, incl. a bare `Date` | `every declared \`as:\` type round-trips as itself` |
| Spec §3.6 renderings, all eight `as:` types incl. `"decimal"` and `"date"`, both directions and the refusals | ✅ byte-exact against the `codec/` vectors (the 4 needing a CPython-only capability are skipped with the reason) | `codec/` |
| A value that does not match the declared `as:` | 🛑 refused rather than coerced | `refuses a value whose type does not match…` |
| `storage: "base64"` on a `String` column | ✅ ASCII in the column, ~33% overhead | `round-trips through a String column…` |
| Blind index written on insert | ✅ deterministic, case-folded, `ceil(b/8)` bytes | `is derived on write…`, `folds case…` |
| Index sibling in results | ✅ stripped unless `exposeIndexColumns` | `is stripped from returned objects…` |
| `groupBy` by the index sibling | ✅ the key stays in each group, `exposeIndexColumns` or not (#485) | `keeps the key of a groupBy by the index column…` |
| `groupBy` by a building index sibling | 🛑 refused — unfilled rows would count as the NULL group (spec §7.8) | `refuses groupBy by a building index…` |
| A hand-written index value | 🛑 refused — those bytes are derived | `refuses a hand-written index value` |
| Tenant-bound column, no tenant | ✅ refuses the write | `refuses the write when no tenant is resolvable` |
| An empty tenant (`""` or empty bytes), from `tenantScope` or the `tenant` callback (#484) | 🛑 refused when bound, before any query, whether or not the query touches a tenant-bound column; nothing is written | `refuses an empty tenant in tenantScope (string)`, `(bytes)`, `refuses an empty tenant from the tenant callback (string), writing nothing`, `(bytes)` |
| Wrong tenant reading a row | ✅ raises — the binding is cryptographic, not a filter | `cannot be read under a different tenant…` |
| A lookup on a tenant-bound field that another tenant's row collides with (#556) | 🛑 throws `COMMITMENT_INVALID`, or `KEY_UNAVAILABLE` where that tenant's keys are not loaded, naming the missing tenant filter; ✅ the right row with the tenant field in the same `where` | `raises COMMITMENT_INVALID naming the tenant filter, and the filter returns the row`, `names the tenant filter, and the filter returns the row` |
| A Prisma query returned unawaited from `tenantScope`'s callback (#470) | ✅ runs under that scope's tenant, nested inside another or not: the result comes back still lazy, and is started inside the scope when it is awaited. 🛑 `$transaction([…])` refuses it before anything runs; put the scope around the transaction | `a query returned unawaited from the callback (#470)` |
| Tampered ciphertext | ✅ raises; never returns garbage | `raises rather than returning garbage` |
| **`findMany` equality / `in` on an indexed encrypted column** | ✅ rewritten onto the sibling + §7.5 re-verified | `finds the row by its plaintext value`, `rewrites \`in\` as spec §7.10 membership`, `returns only the true match when the bucket holds another row` |
| Equality on a column with **no declared index** | 🛑 refused — nothing to rewrite onto | `refuses on a column with no declared index…` |
| Equality under a **non-identity normalizer** | ⚠️ equality *under that normalizer* — a query for `ada@…` returns a row stored `Ada@Example.COM` (spec §7.5, G19) | `a query for the lowercase value returns the row stored mixed-case` |
| A relation `where` under `include`/`select` | ✅ rewritten + re-verified in the nested rows, at any depth incl. a to-one hop | `filters the nested rows and re-verifies them`, `verifies through a to-one hop in the path` |
| **A fluent relation read** (`findUnique(…).visits()`, `.dataText()`, chained, with its own `select`, from `create` / `update`, in a batch or a transaction, under an outer extension) (#518) | ✅ the relation's rows are decrypted against the relation's model, its index siblings stripped, and the read mode and `onPlaintextRead` applied to the relation's fields; a missing parent returns `null` | `to-one: returns the value, as findFirst and include do`, `to-one on a binary column…`, `to-many: decrypts every row and strips the index sibling`, `with its own select…`, `chained: decrypts the last relation of the chain`, `from create: encrypts the write…`, `from update…`, `over a missing parent: returns null…`, `strict: NOT_CIPHERTEXT on the child's legacy value…`, `two different fluent findUnique calls in one Promise.all…`, `a fluent and a plain findUnique of one model in one Promise.all…`, `inside a batch $transaction and an interactive one`, `composed under an outer extension…`, `decrypts and filters under the scope's tenant` |
| **A relation `where` in a fluent read** (`findUnique(…).visits({ where })`) (#518) | ✅ rewritten + §7.5 re-verified in the returned rows, through a chain too; the sibling stripped unless `exposeIndexColumns`; 🛑 refused when the fluent `select` drops the verified column | `drops the §7.4 collision candidate`, `measures why: with §7.5 off the collision comes back too`, `strips the index sibling from the verified rows`, `with exposeIndexColumns: keeps the sibling…`, `through a chain: drops the collision…`, `refuses a filter on a column the fluent select projects away` |
| A fluent path the extension cannot read (#518): Prisma's `__internalParams.dataPath` missing or not a list of strings; an `include` segment, a non-relation, an odd length, a hop past a list; an obligation outside the chain | 🛑 `FieldsealConfigurationError` for a missing or malformed `dataPath`, on every model operation and before the query runs, naming the installed `@prisma/client`; `FieldsealNotSupported` for the rest | `refuses a model operation with no __internalParams…`, `refuses a dataPath that is missing…`, `refuses an include segment…`, `refuses an obligation outside the fluent chain…` |
| Bucketed unindexable values sharing one index value | ✅ separated by §7.5's raw-bytes fallback | `returns only the queried value, though both share one index value` |
| **`findFirst`/`findFirstOrThrow`** on a rewritten filter | 🛑 refused — the `LIMIT 1` is applied below the extension and cannot be widened (`take` must be 1 or -1) | `names findFirst's invisible LIMIT…`, `measures why findFirst is refused…` |
| **`count`, `aggregate`, `groupBy`** on a rewritten filter | 🛑 refused — the database answers over the §7.4 bucket; measured overcount 2 vs 1 | `measures why count is refused: it counts the bucket` |
| **`updateMany`, `updateManyAndReturn`, `deleteMany`, `update`, `delete`, `upsert`** on a rewritten filter | 🛑 refused, in `candidateScope` too — would write to or delete rows that do not match; measured `deleteMany` = 2 of 2 | `measures why deleteMany is refused…`, `refuses deleteMany, and writes nothing` and the other cases of `candidateScope does NOT lift a write…` |
| `take`, `skip`, `cursor`, `distinct` beside a rewritten filter | 🛑 refused — applied to the candidate set before §7.5 shrinks it; the page holds the collision and misses the match | `measures why \`take\` is refused…`, `refuses \`distinct\` even on a plaintext column` |
| A `take` on the **parent** of a nested obligation | ✅ served — dropping child rows cannot change which parents matched | `a \`take\` on the *parent* is fine…` |
| An encrypted term under `OR` | 🛑 refused — a returned row may be there for the other branch, so §7.5 cannot attribute it; `candidateScope` lifts it | `refuses \`OR\`…` |
| An encrypted term under `NOT`, or under the relation filters `none` / `isNot` | 🛑 refused on **every** scope (G24) — a widened bucket removes rows from the answer, and nothing recovers them | `does NOT lift NOT…` |
| Relation filters (`some`/`every`/`none`/`is`, unwrapped to-one) naming an encrypted column | 🛑 refused — the rewrite lands in a join the database answers (spec §10.2: a path the surface does not reach) | `refuses the \`some\` form` (5-way sweep) |
| `_count` whose relation filter names an encrypted column | 🛑 refused — computed in the database | `refuses a \`_count\` whose relation filter…` |
| A projection that drops the column being verified (`select`, query `omit`, **client-level `omit`**) | 🛑 refused on the result — the client-level form never appears in `args` at all | `refuses a *client-level* omit…` |
| `candidateScope(fn)` | ⚠️ serves the reads above at **bucket semantics**, negation excepted; §7.5 becomes the caller's. Not the writes | `candidateScope: what it hands over, and what it does not` (18 tests), `candidateScope does NOT lift a write that a lookup picks the rows of` |
| `candidateScope` over G20 shapes, **any negated position** (`not`, `notIn`, `NOT`, `none`, `isNot`), an unindexed column, `findUnique` | 🛑 still refused | `does NOT lift the G20 family…`, `does NOT lift \`notIn\` or \`not\`…`, `does NOT lift NOT…` |
| `contains`, `startsWith`, `endsWith`, `lt`/`gte`, `search` | 🛑 refused (spec §7.1, §4.7) | `refuses \`contains\`…` (8-way sweep) |
| `mode: "insensitive"` | 🛑 refused — the column has exactly one equality (G19) | `refuses \`mode: insensitive\`…` |
| `not`, `notIn` (non-null operands) | 🛑 refused — an exclusion's false negatives are unrecoverable, and no scope lifts that (G24) | `explains notIn as an exclusion asymmetry…` |
| An unrecognised filter operator | 🛑 hard error — fails closed, never passed through | `fails closed on an operator it does not recognise` |
| Filtering the index sibling directly | 🛑 refused — cannot re-verify a filter it did not construct | `refuses a filter on the index sibling directly` |
| `findUnique` on an encrypted column or its sibling | 🛑 refused — neither can be unique (spec §7.10); use `findMany` + equality | `refuses findUnique on an encrypted column…` |
| `orderBy` over an encrypted column | 🛑 refused (G20) — sorts envelope bytes | `refuses orderBy…` |
| `distinct`, `groupBy.by`, `having` over one | 🛑 refused (G20) — one group per row, wrong counts | `refuses distinct…`, `refuses groupBy…` |
| `distinct` on the **index sibling** | ⚠️ served — deduplicates by index value, §7.4 collisions included: a filter-grade answer, not an exact one | `serves distinct on the index sibling…` |
| `_min`/`_max`/`_sum`/`_avg` over one | 🛑 refused (G20) — computes on bytes | `refuses aggregates…` |
| `_count` over an encrypted field | ✅ served — counts non-NULL rows, reads no bytes, exact under spec §10.2's NULL-preservation invariant (G23 [#89](https://github.com/fieldseal-dev/fieldseal-spec/issues/89), closed) | `serves _count over an encrypted field…` |
| `cursor` on an encrypted column | 🛑 refused — ciphertext has no stable total order | `refuses cursor pagination…` |
| A field reference that compares a plain column with an encrypted or index column, or an encrypted column with any other | 🛑 refused, `candidateScope` included ([#577](https://github.com/fieldseal-dev/fieldseal-spec/issues/577)) — the database would compare with an envelope: `equals` finds nothing, and `NOT` around it finds, or deletes, every row. Between two plain columns it is served | `refuses equals in deleteMany, on the model and through a relation`, `refuses NOT equals in deleteMany, on the model and through a relation`, `refuses it in the filters of nested writes, includes and having`, `refuses a reference to a binary column and to an index column`, `names both columns when the encrypted one is on the left`, `a reference between two plain columns` |
| Plaintext columns of the same model | ✅ untouched — filter, sort and group normally | `leaves filters on plaintext columns…`, `leaves orderBy and groupBy…` |
| `count()` over rows | ✅ counts rows, reads no bytes | `allows _count over rows…` |
| Raw SQL (`$queryRaw`, `$executeRaw`) | ⚠️ passthrough + hook (default) / 🛑 `strictRaw` | `passes through with a hook…`, `throws under strictRaw` |
| Malformed declaration | 🛑 fails `prisma generate` | `fails the generate on a malformed declaration…` |
| `@unique`/`@id`/`@@unique` on an encrypted column or sibling | 🛑 fails `prisma generate` (spec §7.10) — a unique sibling is delayed data loss under §7.4 collisions | `uniqueness refusals (spec §7.10)` |
| Legacy plaintext row on a base64 column | 🛑 strict raises NOT_CIPHERTEXT / ⚠️ permissive returns the actual value and fires `onPlaintextRead` | `a stored value that is not an envelope…` |
| `onPlaintextRead` against the core's plaintext-read count | ✅ agrees read for read (#293): fires after `decrypt` passed a non-envelope through, before the codec; never in `strict`, not on a reserved version in a `Bytes` column, not on a read refused before the core; counted again, in both, when an L4 retry repeats the pass | `onPlaintextRead agrees with the core's plaintext-read count…` |
| A throwing or rejecting `onPlaintextRead` | ✅ the read is returned (#298); the first failure goes to `onWarning` as `"plaintext-read-hook-failed"`, or to `console.error` with no `onWarning`; later failures are counted in `plaintextReadHookFailures(extension)`; never the value | `a throwing hook over several legacy rows`, `with no onWarning the first failure goes to console.error` |
| Unindexable value, `on_unindexable: "refuse"` | 🛑 `FieldsealUnindexable` carrying the code point and offset | `refuse mode raises FieldsealUnindexable…` |
| Unindexable value, `on_unindexable: "bucket"` | ✅ real value stored; the §7.2 reserved marker's index derived | `bucket mode stores the real value…` |
| `on_unindexable: "bucket"` without the §7.2 ceremony | 🛑 refused at construction, naming the column | `refuses \`on_unindexable: "bucket"\` without the §7.2 ceremony`, `constructs once the ceremony is supplied in code` |
| A §7.6 / §7.2 override naming a column with no declared index, or naming one twice | 🛑 refused — a recorded human approval pointing at the wrong place, while the column it was meant for stays ungated | `refuses an override that names a column with no declared index`, `refuses the same column listed twice in one override` |
| **Cross-language: a row written here, read by another core** | ✅ `tests/cross/produce.ts` emits `fieldseal-vectors/cross/v3`; the N×N CI job has both cores decrypt it | `decrypts every case from the shared key material alone`, `pins every \`as:\` rendering…` |
| **Cross-language: a blind index written here, re-derived by another core** | ✅ the index half — eight cases including the fold pair, a base64-stored source column, the §7.2 marker the extension stores unasked, and one index declared under `0xFF02` while the write suite is `0xFF01`. Each case's `declaration.suite_id` is the core client's validated declaration. A mismatched index is a *silent lookup miss*, which the envelope half above cannot catch | `derives every index case from the shared key material alone`, `lands the fold pair on one index value`, `stores the §7.2 marker for a value the normalizer refuses, unasked`, `names the declared suite on every index case, taken from the core's report`, `carries one index case declared under 0xFF02, derived under that suite and no other` |
| **An index declares its own suite** (spec §7.2, #213) | 🛑 a declaration with no `suite_id` fails `prisma generate`, and a map without one fails construction, naming the model and field; never completed from `writeSuite`. ✅ an index declared under `0xFF02` on a `0xFF01`-only client is written, found by equality, and stored as the core's `0xFF02` derivation, which differs from the `0xFF01` one | `refuses a declaration with no suite, naming the model and field`, `refuses a suite_id that is not a suite identifier literal`, `names the model and field, and never completes it from writeSuite`, `passes the core's own refusal of an unregistered suite, with the column named`, `accepts 0xFF02 as a declared suite although it is not a write suite`, `creates, and finds the row by equality`, `stores the core's 0xFF02 derivation, which differs from the 0xFF01 one` |
| **A building index beside the serving one** (spec §7.8, [#330](https://github.com/fieldseal-dev/fieldseal-spec/issues/330)) | ✅ every write derives every index of the column, each under its own declaration, and sets each NULL with its source (spec §10.2); a read strips the building columns; lookups use the serving index only (spec §7.5), and the test measures what an early switch would cost: the row the reindex has not reached is missed with nothing raised | `fills the serving and the building index on create…`, `re-derives every index on update`, `sets every index NULL when the source is set NULL…`, `leaves every index alone when the source is not written`, `strips the building columns from a read`, `answers through the serving index while the building one is unfilled`, `measures why a building index must not serve…`, `finds the row through the new index after the switch…` |
| Writing or filtering a building sibling directly | 🛑 refused, as for the serving sibling | `refuses a building sibling written by hand`, `refuses a filter that names a building sibling directly` |
| Equality on a column whose only index is building | 🛑 refused, saying the index is still building, rather than answered by an index the reindex has not filled; under `NOT` the message names the building index and says it answers no lookup, not that a bucket exists | `refuses equality on a column whose only index is building…`, `does not claim a bucket on a building-only column under NOT` |
| Declaring a building index (`building: true` or the bare flag) | ✅ one serving index with any number of building ones, or building ones alone. 🛑 at `prisma generate`: two serving indexes over one column, one `index_id` twice on a column (spec §7.2), a `building` value other than `true`/`false`, both forms at once, and any key or flag an index annotation does not take, so a misspelled `building` cannot declare a serving index | `reads \`building: true\` and the bare flag…`, `treats \`building: false\` as serving`, `allows one serving index with several building ones beside it`, `allows a column whose only index is building…`, `refuses two serving indexes over one column…`, `refuses two indexes of one column under one index_id…`, `refuses a \`building\` value that is not true or false`, `refuses \`building\` given both as a flag and a value`, `refuses a misspelled building key…`, `refuses any key an index annotation does not take…` |
| The field map with building indexes | ✅ written as version 3; a version-2 map, which holds no building index, is still read; 🛑 any other version is refused at construction | `emits version 3`, `still reads a version-2 map…`, `refuses a map version it does not know` |
| The field map's physical names, for the backfill (`docs/13` §10.3, [#390](https://github.com/fieldseal-dev/fieldseal-spec/issues/390)) | ✅ every model records its table's SQL name and schema, each stored column's SQL name, type and kind, and its primary key in key order, with no version bump; a map generated before them still loads, and `physicalModel` tells the two apart | `come without a version bump: the map stays version 3`, `carries table, columns and primaryKey for every model, declared or not`, `takes the database schema from the model`, `physicalModel is null for a model without the physical fields`, `still reads a map generated before the physical names…` |
| The backfill's internal handle and shared derivation (`docs/13` §10.3) | ✅ the extension's core client, map and derivation are reachable from `src/backfill/` only, never from the package entry, and the derivation is the write path's own | `is not on the package entry`, `is imported by extension.ts and backfill/ only`, `holds the client, the map and a derivation equal to the write path's` |
| The switch, against the lockfile (#317) | ✅ the lockfile records no serving/building mark, so the switch (drop `building`, and delete the old index or mark it building) and adding a building index pass `prisma generate`; 🛑 a building index whose declaration changed under its column is refused like any other index | `records no serving/building mark`, `lets the switch through: the building index serves…`, `lets the switch through with the old index kept…`, `lets a building index be added beside the serving one`, `refuses a building index whose declaration changed under its column` |
| A §7.6 / §7.2 override on a column with two indexes | ✅ `indexId` scopes it to one index; every index, building ones included, is registered with the core. 🛑 an override with no `indexId` there, or naming an `indexId` the field does not declare | `applies an override scoped by indexId to that index only`, `registers every index with the core…`, `accepts an override with no indexId on a field whose one index is building`, `refuses an override with no indexId on a field that has two indexes`, `refuses an indexId the field does not declare` |
| `fieldseal-prisma-backfill init`, and every subcommand's check for the state tables (`docs/13` §10, PROCEDURE §3) | ✅ creates the three state tables that are missing, and nothing else; every other subcommand names `init` when one is missing | `creates the three state tables…`, `is what every other subcommand tells you to run when a table is missing` |
| `encrypt`, both shapes (PROCEDURE §6, §10: BF-01, BF-04, BF-08, BF-09, BF-10, BF-27, BF-65, BF-68) | ✅ two columns (`--source FIELD=LEGACY`) and in place (`--in-place`): each row converted once, the envelope and every declared index sibling in one `update`; a second run writes nothing; NULLs counted and left; a reserved-version value, and (SQLite) a TEXT, INTEGER or REAL in a BLOB column or a BLOB in a text one, is a failure (`UNKNOWN_FORMAT_VERSION`, `RENDERING_REFUSED`) and keeps its bytes, and so is (SQLite) a two-column legacy value the client cannot read as its Prisma type (text in a `BigInt` or `Decimal` column, a BLOB in a `BigInt` or `DateTime` one): `RENDERING_REFUSED` in its own row and column, every other value read and written, the run going on ([#420](https://github.com/fieldseal-dev/fieldseal-spec/issues/420)), and so is (SQLite) a two-column legacy value the client would read as another value with no error (a REAL in an `Int` or `BigInt` column, an integer other than 0 or 1 in a `Boolean` one, microseconds, a day the month lacks or text that is not a date in a `DateTime` column: [#435](https://github.com/fieldseal-dev/fieldseal-spec/issues/435)), found before the read by the value's SQLite storage class in the batch's select ([#447](https://github.com/fieldseal-dev/fieldseal-spec/pull/447)), and so is a value the serving index refuses (`INVALID_ARGUMENT`); a populated table needs `--acknowledge-preexisting-backups`, an empty one and a resume do not. BF-27 does not apply: this adapter names no column whose conversion can rewrite a value. BF-65 ([#408](https://github.com/fieldseal-dev/fieldseal-spec/issues/408)): a run leaves every envelope and index value it does not write as it was, a column outside the run and a `current` column in it, in both shapes. BF-68 ([#445](https://github.com/fieldseal-dev/fieldseal-spec/issues/445)) passes on SQLite through that storage-class check: each such value is `RENDERING_REFUSED` and left as it was, every other value of its row and batch is converted, `verify`'s sample counts one planted after the run as failed with no mismatch, and no value appears in any output or state table. BF-68 passes on Postgres too ([#456](https://github.com/fieldseal-dev/fieldseal-spec/issues/456)): a legacy field whose Prisma type is not its column's database type (an `Int` over `text`, which Prisma reads `'12.5'` as 12) is refused, not parsed. At start each legacy column's catalog type is compared with its field's type through a table of measured pairs; a mismatched column prints one warning naming both types and no value, and every non-NULL value of it is `RENDERING_REFUSED` and left, never read, while the rest of the row and batch converts. A `DateTime` over a `timestamp` finer than the millisecond refuses each value with a digit past it. A `String` legacy field over a text column feeding an `int`, `decimal`, `date` or `datetime` target converts by one strict spelling and refuses every other text (`'12.5'`, `''` and `'0x10'` for an integer), on both legs (`docs/13` §10.8). Over the fixture's own Postgres tables, each legacy column of its field's own type, every value converts | `BF-01`, `BF-04`, `BF-08`, `BF-09`, `BF-10`, `BF-27`, `BF-65`, `BF-68`, `§7.4: a value the serving index refuses`, `#420`, `#435`, `#456` |
| `resume`, `abandon`, kills and two processes (BF-02, BF-03, BF-05, BF-06, BF-07, BF-18, BF-19, BF-32) | ✅ a run killed between batches resumes from its cursor with the converted rows' bytes unchanged; a kill inside a batch moves nothing; a resume under a changed member, or under another procedure version, is refused, naming it; a second process resuming a run exits at the claim; an application write to a selected row waits for the batch and is not lost; two starts at once leave one run row, and a start during another's comparison is refused naming it. On Postgres the batch's `SELECT … FOR UPDATE` holds a selected row against a second connection's `UPDATE` until it commits | `BF-02`, `BF-03`, `BF-05`, `BF-06`, `BF-07`, `BF-18`, `BF-19`, `BF-32`, `a second connection's UPDATE of a row the batch selected waits until the batch commits` |
| The configuration, its hash and the comparison with earlier runs (PROCEDURE §4; BF-17, BF-21, BF-22, BF-24, BF-25, BF-28 to BF-31, BF-40, BF-43, BF-53, BF-57) | ✅ the three worked examples are reproduced byte for byte; a changed index declaration, write suite, tenant column or `index_key_version` is refused on resume and on a new run after one that wrote values, naming the run and the member, with no run row left; a column a run covered and never wrote is not held; per-column counts sum to the run's at every commit; a version-2 run is compared per run; an added index is noted or refused, and a removed and re-declared one warned of. The `clear` runs BF-40, BF-43, BF-53 and BF-57 name are planted as state, not run (`docs/13` §10.8); the `reindex` ones are run, or planted where a member must differ | `BF-17`, `BF-21`, `BF-22`, `BF-24`, `BF-25`, `BF-28`, `BF-29`, `BF-30`, `BF-31`, `BF-40`, `BF-43`, `BF-53`, `BF-57` |
| Tenant-bound columns, `--tenant` (PROCEDURE §5.5; BF-23, BF-26) | ✅ each value written under its own row's tenant, from a text, binary, integer or (on Postgres) uuid column, and unreadable under another's; a NULL or empty tenant is a `CONTEXT_UNAVAILABLE` failure with the bytes unchanged; a tenant-bound column with no tenant column, a tenant column with none bound, an unknown one and one the adapter encrypts are refused at start. The frontend's own client has no `tenant` callback and `strictRaw: false`, and prints both | `BF-23`, `BF-26`, `removes the user's tenant callback and overrides strictRaw, and prints both` |
| Sizing, cutoff, rate, yield, the retry and `--max-failures` (PROCEDURE §5.2 to §5.4, §7.4; BF-14, BF-20, BF-58, BF-64) | ✅ the first batch is one row and none selects more than twice the one before; a batch stops at `batch_seconds` and one row's cost, its cursor at the last row processed, and the next takes the rest; a batch cut off does not complete the run, even when its select ran short; batches grow over a mostly converted table; a rate that binds is not exceeded beyond a batch; a batch rolled back on a database error is retried with half the rows after a back-off, eight in a row end the run, left `running`; a stop at `--max-failures` leaves the failing batch committed and the resume starts beyond it; on SQLite a writer in another process waits about one batch, not the run | `BF-14`, `BF-20`, `BF-58`, `BF-64`, `§5.4 gives up after eight consecutive database errors` |
| The SQLite write lock across processes, in both journal modes (`docs/13` §10.4) | ✅ a batch begun while another process holds the lock waits and commits; a write from another process waits for a batch and succeeds; past the busy timeout the batch fails with `SQLITE_BUSY`, recognised by the driver's `originalCode` for a raw statement (`P2010`) and a model operation (`P1008`), and the §5.4 retry runs and the run completes. Every transaction that writes begins with a write, seen at the driver's `BEGIN`, and on Postgres at READ COMMITTED; the sample check's transactions write nothing and are read-only | `(a) another process holds the write lock`, `(b) a batch holds the lock`, `(c) the other process holds the lock past the busy timeout`, `(c) the error the busy timeout raises`, `the transaction a batch runs in`, `BF-32 every transaction begins with a write` |
| Primary keys and the catalog check (PROCEDURE §5.1; `docs/13` §10.3 item 1, §10.4) | ✅ a text, an int, a BigInt (past 2^53) and, on Postgres, a uuid key are walked in the database's order and recorded as the cursor; a key the database does not have, a table with none and a missing column are refused naming both sides; a TEXT value in a BLOB column is not an envelope. 🛑 a composite key, which §5.1 allows, is refused with its message. BF-67 is not applicable ([#418](https://github.com/fieldseal-dev/fieldseal-spec/issues/418)): a composite key is refused, so a key has no column order to get wrong, and `config` records each column's field-map name (its `@map`), which Prisma quotes in its SQL and which on Postgres must be the catalog's exactly for Prisma's own queries to work (on SQLite, which matches names without regard to case, an `@map` that differs from the catalog only in case is recorded as written: PROCEDURE §4's flag); the composite-key refusal test cites it | `a text key, an int key and a BigInt key are each walked`, `a uuid key is walked`, `BF-67 is not applicable: a composite primary key is refused`, `the catalog check`, `a key above 2^53 is the row it is`, `a TEXT value in a BLOB column is plaintext` |
| The bin and the user's configuration module (`docs/13` §10.2) | ✅ a `.ts` module loads through Node's type stripping, and `init` and `encrypt` run from it; a client generated with `importFileExtension = "ts"` and `moduleFormat = "esm"` by the installed `prisma` CLI loads and its rows convert; one generated under `moduleResolution: "bundler"`, whose imports have no extension, makes the bin print the second-client recipe; a module that exports no definition and an unknown subcommand are refused, and the help lists every job; `rotate` and `clear` take no `--source`. The tests that run the bin are on the SQLite leg only, since the module names its database | `takes no --source on the jobs that read no legacy column`, `runs init and encrypt from a .ts configuration module`, `defaults --config`, `prints the second-client recipe`, `refuses a module that does not export a definition`, `the client generated with importFileExtension`, `a client generated under moduleResolution bundler` |
| Output and state hold nothing sensitive (PROCEDURE §9; BF-16) | ✅ no value, envelope or index value appears in any output or state table, a database error included, which is reported by type only, and a legacy value the client cannot read, whose own error quotes it, is never printed (#420) | `BF-16`, `#420, BF-16` |
| `verify` (PROCEDURE §8; BF-15, BF-15k, BF-16, BF-59 to BF-63, BF-68) | ✅ runs under a `readonly` client and writes nothing, a state table included. The census classifies every row of each encrypted column as §6.2 does for `encrypt` and counts envelopes by (suite, key) through the core's `readHeader`; a reserved-version value is pending in place and anomalous in two columns, under no key. The sample draws N rows (default 1000) uniformly by reservoir, then reads each in a read-only transaction of its own: the row again, its legacy value and its decrypted value under the row's own tenant, compared byte for byte after rendering; a row gone since the pass is counted, not compared; a value the conversion refuses, a legacy value the client cannot read (#420), or one it would read as another value (#435, BF-68), a value of a legacy column of another type than its field's, a `DateTime` with a digit past the millisecond, and a text the strict conversion of a `String` legacy field refuses (#456, BF-68), is a failure with its code. By default the exit is non-zero only on a sample mismatch or failure; under `--gate strict` it is zero only when every census is clean, the sample is clean and every column's shape is known. A column's shape is stated by `--source` or `--in-place`; otherwise it is read from the latest `encrypt` runs covering it, and a recorded source or a tie that disagrees makes it not determinable; with no state tables it says so and compares nothing. 🛑 a client that is not `readonly`, `--sample` below 1 or not decimal digits, a `--gate` other than `strict`, `--batch-seconds`, and a tenant-bound column with no `--tenant` | `BF-15`, `BF-15k`, `BF-59`, `BF-60`, `BF-61`, `BF-62`, `BF-63`, `refuses a client that is not readonly`, `counts a sampled row deleted after the pass as gone`, `samples N rows uniformly, each read again in a transaction of its own`, `#420: a sampled row whose legacy value the client cannot read`, `BF-68 (#435, #447): a sampled legacy value the client would read as another value`, `BF-68 (#456): verify's sample counts` |
| Re-encrypting under the write key: `rotate` (PROCEDURE §7; BF-11 to BF-13, BF-16) | ✅ `rotate MODEL [--columns …] [--tenant FIELD]` classifies each value from its stored bytes: NULL, not an envelope (`anomalous`, left), `current` when its header names the write suite and the write key id of its context, otherwise rotated through the core's `rotate` under its row's own tenant and written to that column alone with one raw `UPDATE`, in its storage form (§7.3's direct write, as D-2 in PROCEDURE §11 decided, [#443](https://github.com/fieldseal-dev/fieldseal-spec/pull/443)). The write key id is the probe's, once per batch per column and tenant, so a version activated during a run is taken at the next batch. A rotated envelope whose key id is not the probe's stops the process with the batch rolled back. An envelope that cannot be decrypted, or is under a destroyed key, fails alone and keeps its bytes; a tenant-bound value whose row has no tenant is `CONTEXT_UNAVAILABLE`. A `KEY_UNAVAILABLE` is retried once after the provider's `warm`. The index columns are never touched; the config records the write suite and no index, and no earlier run is compared. §9 item 2's text is printed verbatim. 🛑 under a `readonly` client, and with no `--tenant` for a tenant-bound column. A stale-suite envelope under the write key is not current and is attempted (a rotation across suites needs a second suite, which no core builds yet), and a reserved-version value is `anomalous`. Rotating the tenant index key is a `reindex` to a new index id, not a `rotate`, and is not reachable here (`index_key_version` is always 1, `docs/13` §10.4) | `rotate prints §9 item 2's text verbatim`, `BF-11`, `records the write suite and no index`, `takes the write key id once per batch`, `stops the process when a rotated envelope's key id`, `BF-12`, `BF-13`, `warms the provider and tries once more`, `fails a tenant-bound value whose row has no tenant`, `is refused under a readonly client` |
| Ending one scope's lookups: `clear` and `clear --check` (PROCEDURE §14; BF-46 to BF-52, BF-54 to BF-56) | ✅ `clear MODEL --tenant FIELD --scope VALUE` (or `--scope-hex` for a binary tenant), or `--all-rows` where no column is tenant-bound, sets every declared index column of each row in the scope to NULL in one raw `UPDATE`, and leaves the envelopes; two columns killed and resumed keep their per-column sums. §9 item 8's text is printed and the run refused without `--acknowledge-lookups-end`; item 9's is printed at the end. The tenant is recorded as its SHA-256 only, and a resume of a tenant clear must name it again (another tenant, or none, is refused; an all-rows resume naming one is refused). The select's equality on the tenant column is a speed-up, and each row's membership is a byte comparison: with the prefilter replaced by one that lets another tenant through (BF-50) or misses a row of the scope (BF-51), the other tenant's rows are passed untouched and the missed row keeps its value, which the check then counts. `clear --check` reads only, takes no prefilter, and exits non-zero unless the scope's rows hold no index value and nothing that is not an envelope; it says when there are no state tables to compare and when no row is in the scope. 🛑 columns that mix tenant-bound and not, `--all-rows` on a tenant-bound column, a tenant on a table with none, no scope, both scope flags, a tenant not in its column's canonical form, a binary tenant given as text or as bad hex, a `readonly` client (the check is allowed), and a tenant column other than the one an earlier run bound its values to (§14.6), one state table missing (naming `init`), and a run whose int tenant is outside the 64-bit range, before any run row (the check reports that no row is in that scope). Not applicable: BF-49's two tenant columns (one `--tenant`) | `clear prints §9 items 8 and 9 verbatim`, `BF-46`, `says when a run found no value of its scope`, `BF-47`, `BF-49`, `refuses a run whose int scope no 64-bit column can hold`, `BF-50`, `BF-51`, `clears a binary tenant named in hex`, `BF-48`, `BF-54`, `BF-52`, `BF-55, BF-56`, `BF-55`, `BF-56` |
| Filling a building index for rows written before it: `reindex` (`tools/backfill/PROCEDURE.md` §13; BF-33 to BF-39, BF-41, BF-42, BF-44) | ✅ `reindex MODEL --target FIELD=INDEX_ID` fills the building index over every envelope, one raw `UPDATE` of that index column per row, the value read through the adapter under the row's tenant and derived by the write path's own derivation; envelopes and every other index keep their bytes, and after the switch a lookup through the new index finds each row. A NULL value is `null`, a non-envelope `anomalous`, a NULL value whose index is not NULL a `STALE_INDEX` failure, a value the index refuses an `INVALID_ARGUMENT` failure, a NULL tenant a `CONTEXT_UNAVAILABLE` failure; the report says whether the index is complete and ends with §9 item 7. Kills, resumes and the per-column sums are as for `encrypt`, over written, current, null and failed values, the sums checked inside each batch's transaction before its commit and after each commit; a resume builds the client for the `reindex` job; an application write to a selected row waits for the batch and keeps its value and both indexes. 🛑 a serving target, an undeclared one, two on one column, none, and a resume after the target was made to serve | `BF-33`, `BF-34`, `BF-35`, `BF-36`, `BF-37`, `BF-38`, `BF-39`, `BF-41`, `BF-42`, `BF-44`, `records write_suite null and the target index alone`, `a resume builds the client for the run's own job` |
| The sample check, `reindex --check [--sample N]` (PROCEDURE §13.5; BF-45, BF-66) | ✅ reads only: no write, no run row, no state table needed. Draws N rows (default 1000) uniformly from those whose value is an envelope and whose target index is not NULL, and counts the envelopes it sees; reads each sampled row again in its own transaction, derives it under its row's tenant and compares bytes; a mismatch or failure exits 1. A serving index may be checked. A row changed or deleted between the pass and its read is counted as gone, not compared and not replaced, as §13.5 allows since #411. A check that compared nothing over a column that holds envelopes says it proves nothing and exits non-zero, saying to run `reindex` first where no envelope has a target index value and to run the check again where every sampled row was gone; a column with no envelope exits 0. 🛑 `--sample` without `--check`, N below 1, and an N that is not decimal digits | `BF-45`, `BF-66`, `refuses --sample without --check`, `says a check proves nothing`, `a check that compared nothing over envelopes exits non-zero` |
| `row_id` binding (L3-row) | ❌ not in v0 | — |
| **L4** — `KEY_UNAVAILABLE` → `await warm()` → retry the pass | ✅ on by default when the provider can warm; `warmOnKeyMiss: false` opts out; warm accounting is per pass, so an eviction between the write and read passes is retried rather than misread as an unproductive warm | `is the difference between a cold deployment…`, `warms once per cold operation…`, `warms the index key too…`, `warms again for the read pass…` |
| Warm cycles beyond the first | ✅ a cycle runs whenever the next attempt needs a context no earlier cycle warmed — strict progress, bounded by the contexts one pass can build | `runs a second warm cycle when the next attempt needs a context the first never reached` |
| The key service is unreachable when L4 tries to warm | 🛑 the warm failure propagates, and the pass is not retried around a warm that did not happen — spec §8.1's "hard dependency in the read path", surfaced as the actionable cause rather than as the `KEY_UNAVAILABLE` that triggered it | `propagates a warm() that fails rather than retrying around it` |
| The core's value path still does no I/O under L4 | ✅ asserted by instrumentation, not by review | `never unwraps from inside a synchronous core call…` |
| A pass that throws leaves the argument and result trees as it found them | ✅ journalled and rolled back, which is what makes the retry safe | `writes each column exactly once when the write pass is retried`, `decrypts each column exactly once…` |

Legend: ✅ intercepted correctly · ⚠️ works with a documented caveat ·
🛑 refuses rather than degrading · ❌ not implemented.

### Why refusals, and not best effort

`docs/04` §3 records what the existing `prisma-field-encryption` library does
with these shapes, verified against its source: only `where.field`,
`.equals`, `.not`, `connect.field` and `cursor.field` are rewritten. Everything
else — `in`, `contains`, `startsWith` — gets **the operand encrypted instead**,
and the query returns **zero rows, silently, with no error**. `orderBy` on an
encrypted field is deleted with a `console.error`.

Spec §10.2 requires an adapter to throw on all of it, and that is the single
most important behavioural difference between this adapter and that one.

The G20 family is worth separating out, because those shapes *do* return an
answer. The test suite measures them rather than asserting them from the spec:
`distinct` over two rows holding one value returns **two** rows; `groupBy`
returns **two groups of one** where the truth is one group of two. And on a
`storage: "base64"` column, `_min` returns the byte-wise minimum **envelope**,
handed back as the minimum value with nothing raised — silent and plausible,
which is what makes it the dangerous one.

One honest narrowing: on a `Bytes` column, Prisma's own deserializer throws on
an aggregate result, so that particular hazard is not silently reachable there
even without this adapter. The refusal is still right — it names the reason and
does not depend on a Prisma implementation detail — but the base64 case is where
it bites.

## Cross-language: what this adapter stores, read by another language

The project's central claim is that a value encrypted by one implementation is
decryptable by another. The core-level harness proves that for the cores. What
it cannot prove is that the bytes an *adapter* puts in a column are those bytes,
because the decisions between an application value and the stored column belong
to the adapter and to nothing the cores test — the codec's rendering, the
storage form, and how the context is assembled.

So `tests/cross/produce.ts` writes rows through the **real extension** (real
`create()`, runtime CSPRNG, no test-mode injection), reads the raw columns back
through `$queryRawUnsafe`, and emits the standard cross document (`fieldseal-vectors/cross/v3` since #213, whose
index cases' `declaration.suite_id` is read from the core client's validated
declaration, never from a constant or the write suite) that every existing
consumer already reads:

```
npm run cross:produce -- --out ../../cross-prisma.json
```

CI adds it to the N×N matrix as one more producer, and the Python core decrypts
it. Prisma carries one decision the other adapters do not: its schema type is
the **storage** type, so the logical type is an `as:` declaration and its
rendering is an adapter choice — the producer exercises all six, plus the base64
storage form, and the test asserts the expected plaintext rather than merely
round-tripping it. A consumer that expected a platform integer encoding or a
locale-aware date would decrypt successfully and read the wrong value, which is
exactly the failure no round trip catches.

## `Bytes` columns and the `as never` cast

An encrypted `Bytes` column makes Prisma generate `Uint8Array` for it, while the
value written is whatever `as:` declares, so the README's write examples cast.
`as never` rather than `as unknown as Uint8Array`, so the cast reads as "the
generated type is wrong here" and nothing downstream believes the value is
bytes. A generator-emitted typed surface that fixes this properly is a
follow-up, recorded rather than pretended away.

## Argon2id and the event loop

**Argon2id blind indexes cost ~44–70 ms per query term and `blindIndex` is
synchronous, so on Node they stall the whole process** — not just the query
that asked for one. Measured through this extension on 2026-08-31: a
`findMany` on a table with **no encrypted column at all** went from p99
0.8 ms to **352 ms** under eight concurrent Argon2id-indexed lookups. The
event loop took **1 turn** during twenty derivations — measured on two
machines, an x86-64 desktop (871 ms) and an arm64 Mac (1373 ms). The
per-call cost is hardware-dependent; the total stall is not.

Prefer `hmac-sha512` wherever the §7.3 domain table permits — microseconds
rather than milliseconds. Where the domain requires Argon2id, the core ships
an async companion on the strength of that benchmark (`docs/11` §2, shipped
2026-09-04) and **this adapter does not use it yet** — every derivation on
this page's paths is still synchronous. A deployment that does use it must
also size `UV_THREADPOOL_SIZE` at or above its concurrent-derivation
count, because the async form moves the cost to the libuv threadpool rather
than removing it — measured on two machines, four concurrent derivations
take an unrelated file read from ~0.28 ms to 67 ms (x86-64) or 402 ms
(arm64). This is a product constraint, not tuning.

## Development

```bash
npm ci
npm run build                    # dist/, and the generator bin
node tests/fixture/build.ts      # the fixture's field map
npx prisma generate              # the fixture's Prisma client
npx prisma db push               # the fixture database
npm test                         # 268 tests
npm run typecheck

# The same suite against Postgres. `build.ts` derives schema.postgres.prisma
# from schema.prisma, so re-run it (and `prisma generate`) when switching.
export FIELDSEAL_TEST_DB=postgres
export DATABASE_URL=postgresql://postgres:postgres@localhost:5432/fieldseal_test
node tests/fixture/build.ts && npx prisma generate && npx prisma db push && npm test
npm run cross:produce -- --out ../../cross-prisma.json   # the cross-language artifact
npm run --silent report > conformance-prisma-adapter.json  # the docs/14 §4 report
```

`@fieldseal/core` is a `file:` dependency on this repository's own core, so the
adapter is verified against the core it ships beside, not against a release.
`core/typescript` must be built first — its `dist/` is gitignored.

**Both backends run in CI as separate legs.** This adapter builds no SQL, so
the backend-sensitive surface is narrow — an encrypted column is a `Bytes`
column, which is a SQLite `BLOB` and a Postgres `bytea` — but that is exactly
the round trip the whole design rests on, and "never treat one database backend
as representative" is a house rule. A datasource `provider` must be a string
literal, so the Postgres leg needs its own schema file;
`tests/fixture/build.ts` derives it from `schema.prisma` and it is gitignored,
because a second *committed* schema would drift apart precisely where the
second backend was supposed to catch something.

### The conformance report

`npm run report` runs the suite and emits the `docs/14` §4 conformance report.
An adapter's report claims no `L0` — this package runs no vector families,
because it contains no cryptography — and carries instead a `coverage_matrix`
block that `docs/14` §4 requires to mirror this file's coverage-matrix table.

It is **generated from the table above**, not written to match it: the
generator parses the rows, resolves each row's cited test names against the
run, and takes the row's status from those tests. A row that names a test which
no longer exists, or that claims behaviour and cites no test at all, fails the
report and turns CI red. That is what "the claim and the docs cannot drift
apart" has to mean to mean anything — and on its first run it found a row
claiming a refusal and pointing at a fixture instead of a test.

`pinned_decisions` is this adapter's own list. `index-declared-suite` (#213) states
that an index names its own suite, required with no default, never the write suite.
The first entry is the one
no core report can carry: **the codec's renderings**. `as: "int"` becoming
`b"45"` was a decision this package made until spec §3.6 pinned it (G25,
#123); the `codec/` vectors now pin every rendering, and
`tests/codec-vectors.test.ts` runs them. A consumer in another language that
decoded one differently would decrypt successfully and read the wrong value.
