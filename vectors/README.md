# Test Vectors

**The cross-implementation vectors are the point of this project.** If a value encrypted by the Python core cannot be decrypted by the Go core, the central claim — that this is a portable format and not another library — is false, and nothing else in the repository matters.

Every implementation MUST run every vector for every conformance level it claims, in CI, and CI MUST fail on any divergence.

## Layout

*Status 2026-12-18, suite `0.13.0-provisional`.* **New in 0.13.0 ([#481](https://github.com/fieldseal-dev/fieldseal-spec/issues/481)):** spec §3.6 bounds `decimal` at 131,072 integer and 16,383 fractional digits, and `codec/logical-types.json` gains nine vectors on both sides of it (124 to 133; `docs/08`, status of 2026-12-18). The ten core files change only their version string. *As of 0.12.0 (2026-12-01):* `envelope/`, `kdf/`, `context/`, `blind-index/`, `commitment/` and `errors/` (`format.json`, `policy.json`, `crypto.json`) are emitted by `tools/vector-gen` and pinned by hash in `MANIFEST.json` — 180 vectors in ten files (`MANIFEST.files`), plus one adapter file and two support files. A core running it should report 214 results (`envelope/` vectors carry a `#decrypt` direction and some `blind-index/` vectors a `#pipeline` run, per `docs/14` §4): 0.11.0's 199, the 14 new vectors, and the new envelope vector's `#decrypt` direction. The Python, TypeScript and Java cores each pass 0.12.0 as 214 results with identical result ids (the TypeScript core 428, with its asynchronous pass). **New in 0.12.0 (G14, #43):** `tenant_id` and `row_id` are bounded at 4,096 bytes each, and fourteen vectors, all `provisional_on: ["G14"]`, pin the bound from both sides. Four sit at it: `context/canonical/max-context-4096b` (both fields at 4,096 bytes with a 32-character index-id, the 8,313-byte maximum `canonical_context` — an encoding, not a KDF `info`, which is at most 8,282 bytes on the record path and 4,209 on the index path), `kdf/record-key/max-context-4096b`, `kdf/index-key/max-context-4096b` and `envelope/ff01/max-context-4096b`. Nine in `errors/policy.json` refuse a field of 4,097 bytes with `CONTEXT_LENGTH_EXCEEDED`, through `encrypt`, `decrypt`, `rotate` and `blind_index`, once per field, plus `decrypt-sealed-under-over-bound-context`; and `decrypt-pass-through-row-id-4097b-permissive` pins that `decrypt` in `permissive` still passes non-envelope input through under a 4,097-byte `row_id`, since nothing is derived from it (`docs/08` §4.6). `cross/corpus.json` gains `shape-max-context-4096b` (17 envelope cases; 12 index cases, unchanged). The 2000-byte vectors stay — the tier that catches Node's 1024-byte HKDF `info` cap — as do the 255-byte ones (`docs/08` §4.3). No existing expected value changed. As of 0.11.0, the three cores each ran 166 vectors as 199 results (locally, on the #213 branch). **New in 0.11.0 (#213):** an index's declared suite is part of every blind-index vector (`suite_id` in a `blind-index/` or `kdf/index-key.json` vector is the declared suite, never the write suite), the `declaration` shape carries it as `inputs.declaration.suite_id`, and five vectors pin it: `kdf/index-key/email-eq-suite-ff02`, `blind-index/hmac-sha512/ascii-email-suite-ff02-b15` and three `declared-suite-*` declaration vectors (`docs/08` §3, §4.4). The cross document format is `cross/v3`, whose `declaration` carries `suite_id` (`docs/08` §4.7). No existing expected value changed. As of 0.10.0, the cores ran 161 vectors as 193 results. **Nothing is held out**: `blind-index/argon2id.json` was the last held-out family and was pinned on 2026-08-31 (`docs/07` §7). The 199 results of 0.11.0 are what a core reports per pass; the TypeScript core runs a second pass through its spec §11.1 asynchronous companions and so reports 398 (`docs/08` §5 item 10). **New in 0.10.0 (#210, #211):** eleven vectors of a new `declaration` shape, which pin an index declaration as refused or accepted at construction and name no §9 code (`docs/08` §4). Five are in `context/`: the four spec §12 `index-id` grammar refusals plus an accepted 32-byte twin. Six are in `blind-index/hmac-sha512.json`: the spec §7.6 cardinality gate (low cardinality, declared skewed, an incomplete override) and the accepted twins that bound it. **New in 0.9.0 (#191):** `kdf/index-key/row-id-dropped` carries the caller's `row_id`, which §7.2 drops; until 0.9.0 it carried none and so tested nothing. **New in 0.8.0 (G26, #176):** four `blind-index/` vectors of the `refuse` shape, two per IDF, pinning that bytes carrying the generalized-UTF-8 form of a lone surrogate are refused with `INVALID_ARGUMENT` (`docs/08` §4.4). **`codec/logical-types.json` (since 0.7.0) binds adapters, not cores:** 133 vectors (124 until 0.13.0) pinning spec §3.6's logical-type rendering in both directions, refusals included, listed under `MANIFEST.adapter_files` so that no core's conformance run iterates it (`docs/08` §4.8). Both adapters run it. `keys/test-keys.json` is the shared public key material for `cross/`, and `cross/corpus.json` is the input corpus every cross producer encrypts (17 envelope cases, 12 index cases) — both under `MANIFEST.support`, never run by a harness. The *dynamic* cross exchange runs in CI (`docs/14` §3: each core produces through its production path, every core decrypts every producer, self-pairs included); `cross/static/` — per-release checked-in envelopes — waits for a first release to pin. `schema/` is empty; each harness records that in its report's `harness_notes`. Vectors whose expected value depends on an open gap carry `provisional_on` (docs/08 §3).


```
vectors/
  envelope/          encrypt/decrypt round trips per suite, fixed key + seed + nonce + context
  kdf/               tenant DEK + key_id + msg_seed + context → expected record key;
                     tenant index key + context → expected per-index key
  context/           byte-exact canonical_context encoding, row_id present and absent
  blind-index/       key + plaintext + normalization + truncation → expected index
                     (both Argon2id and HMAC index derivation functions)
  commitment/        key-commitment values
  errors/            every error case in spec §9, including malformed envelopes
  codec/             spec §3.6 logical type ↔ plaintext bytes, both directions and
                     the refusals (MANIFEST.adapter_files: binds adapters, not cores)
  cross/             manifest of values produced by each implementation,
                     to be decrypted by every other implementation
```

## Format

JSON, one file per vector group. Every binary value hex-encoded. Every vector carries a stable `id`, the full input state (no implicit defaults), the expected output, and a `spec_ref` pointing at the section it exercises.

```json
{
  "id": "envelope/ff01/basic-roundtrip",
  "spec_ref": "§3.1, §4.2",
  "suite_id": "0xFF01",
  "tenant_dek": "hex...",
  "key_id": "hex...",
  "msg_seed": "hex...",
  "nonce": "hex...",
  "context": {
    "table_uuid": "hex...",
    "column_uuid": "hex...",
    "tenant_id": "hex...",
    "row_id": null,
    "purpose": "encrypt"
  },
  "plaintext": "hex...",
  "expected_ciphertext": "hex...",
  "expected_canonical_context": "hex..."
}
```

Nonces and derivation seeds are fixed in vectors so outputs are deterministic and comparable. **This is a testing affordance only.** Spec §3.1 and §4.4 require a fresh CSPRNG seed and nonce on every real encryption, including UPDATEs; an implementation that accepts a caller-supplied nonce or seed outside of vector-test mode is non-conformant.

## Negative vectors matter as much as positive ones

Include, at minimum: unknown `fmt_ver`; a `suite_id` not on the allow-list; a truncated envelope; a valid envelope with one AAD component altered; a valid envelope with a flipped ciphertext bit; a valid envelope with a flipped tag bit; a ciphertext crafted to decrypt under two keys (the key-commitment case); and plaintext presented to a core in `strict` read mode.

Each must produce the specific error type from spec §9 — not a generic failure. An implementation that collapses `AAD_MISMATCH` and `TAG_INVALID` into one error is non-conformant, because operators need to distinguish a data-migration bug from tampering.

## Held-out families

A family may be generated, reviewable, and deliberately **not part of the
suite**. `MANIFEST.json` lists these under `held_out` rather than omitting them
— a missing file reads as an oversight, a listed one with a reason reads as a
decision — and each such file carries `"status": "held-out"` itself, so a
harness that loads the file directly still sees it.

A conformance run MUST iterate `MANIFEST.files` and MUST NOT iterate
`held_out`. An implementation MAY exercise a held-out family in its own
development and MUST NOT count it toward any conformance claim.

**Currently held out: nothing.** The mechanism is kept described because the
next family that needs it should be listed with a reason rather than quietly
omitted.

`blind-index/argon2id.json` was the only entry and was **pinned on 2026-08-31**
(`docs/07` §7). It had been held because the Argon2id primitive had never been
checked against an external known-answer source, and the source
`docs/08-test-vector-spec.md` §7 named for that — RFC 9106 §5.3's test vector —
cannot serve: it supplies a nonzero secret (`K`) and associated data (`X`),
both forbidden by spec §7.3 and unsuppliable from Python. Without an external
check, two implementations would have inherited the same unverified assumption
from one generator, agreed with each other, and proved nothing.

The check now exists, and libsodium's `crypto_pwhash` answers are the right
one *because* they share that limitation — libsodium cannot supply `K` or `X`
either, so its seven published answers cover exactly the empty-`K`/`X` case
§7.3 uses. The generator verifies them on every run
(`tools/vector-gen/fieldseal_vectorgen/kat_argon2id.py`), and the TypeScript
core reproduces the family through `node:crypto`, a backend sharing no code
with the generator's.

**What the hold-out cost, recorded because it is the argument against holding
families out casually:** eight of the family's nineteen vectors declared
`idf: argon2id` and carried no `idf_params`. Both cores reject a missing cost
as a malformed vector rather than assuming the minimum (`docs/08` §4.4) — but
not in the same way: the review of the promotion tested it and found the
TypeScript harness recording eight failures where the Python harness aborted
with no report at all (`docs/07` §7, 2026-09-01; both record now). Neither
could have said so earlier, because nothing ran them. A held-out family is
unreviewed by machine no matter how reviewable it looks. The same review found
the TypeScript harness deriving the reserved marker at its own default cost
rather than the vector's, invisible while every vector sat at the minima;
`raised-cost-t4-b15` and `unindexable-marker-t4-b15` are the two vectors that
now sit off them.

## Licensing

**CC0 1.0** ([`../LICENSE-VECTORS`](../LICENSE-VECTORS)), so that a competing or independent implementation can run these with zero attribution friction. Their value comes from being run, not from being credited. This file, being documentation about the vectors rather than a vector, is CC BY 4.0 like the rest of the docs — see [`../LICENSES.md`](../LICENSES.md).
