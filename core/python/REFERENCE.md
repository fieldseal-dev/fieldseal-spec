# fieldseal (Python core) reference

The detail behind [`README.md`](README.md): the conformance status of this core,
the behaviours it pins where the specification leaves a choice open, and what
its tests do and do not prove. The README is the place to start; this file is
for reviewers and contributors. The design it implements is
[`docs/10-core-python.md`](../../docs/10-core-python.md).

Everything here describes an experimental, unreviewed pre-1.0 release; the
README's warning applies to all of it.

## Status

| | |
|---|---|
| Vector suite | **193/193** pinned results pass on suite `0.10.0-provisional` (161 vectors; `envelope/` counted in both directions, some `blind-index/` vectors also end to end — see `harness_notes` in the report); **no family held out**; both §3.5 out-of-band checks pass |
| Gate, parity and totality tests | 131 pass (`tests/test_gates.py`, `tests/test_parity.py`) |
| Suites | `0xFF01` (AES-256-GCM). `0xFF02` is registered and refused at construction — it needs an XChaCha backend, blocked on gap G7 |
| Conformance report | `tests/run_vectors.py` writes the [`docs/14`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/14-conformance-ci.md) §4 JSON to stdout, including `pinned_decisions` and `harness_notes`; the TypeScript core's report has the same shape and the same result ids, so the two diff cleanly |
| Milestone | **M1 met** for the families in the pinned suite. M2 (the independent TypeScript reproduction, [`docs/18`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/18-m2-report.md)) is what makes these values trustworthy |

## What the vectors do not reach, and what this core pins

Spec §9 leaves the precedence among its error codes open (gap G5) and obliges a
Gate 0a implementation to pin an order and declare it. This core follows
[`docs/09`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/09-core-architecture.md) §3.2 step for step and declares
every pin under `pinned_decisions` in its report, under the keys `docs/14` §4
reserves. The ones an operator will meet:

- **Read modes (spec §10.3).** `strict` raises `NOT_CIPHERTEXT` on non-envelope
  input; `permissive` and `readonly` return it as-is, warn at construction
  (`FieldsealWarning`) and count it in `Fieldseal.plaintext_reads`. `readonly`
  refuses `encrypt()` and `rotate()` with `MODE_VIOLATION` before reading
  anything. `rotate()` in `permissive` mode is literally decrypt-then-encrypt,
  so it *encrypts* unmigrated plaintext (D-13).
- **Recognition before policy (spec §3.4).** An unregistered suite, an
  unrecognized version byte or an implausible length is "not one of ours" —
  never `SUITE_NOT_ALLOWED`. Only a registered suite that the allow-list
  excludes is `SUITE_NOT_ALLOWED`. One exception: `fmt_ver = 0x02` at a
  plausible length raises `UNKNOWN_FORMAT_VERSION` in every mode (D-03).
- **Every currently-valid key version is tried (spec §8).**
  `KeyProvider.decryption_keys(header)` returns the candidates in preference
  order; the core verifies each one's commitment constant-time before any AEAD
  open. No candidate → `KEY_UNAVAILABLE`; none commits → `COMMITMENT_INVALID`;
  an open that fails after a verified commitment → `TAG_INVALID`.
  **`AAD_MISMATCH` is never raised**: under dual-layer binding a wrong context
  derives a wrong record key and is indistinguishable from key confusion (G5).
- **Blind indexes are bytes-in/bytes-out.** `nfc-casefold-v1` over bytes
  decodes strict UTF-8 first and refuses invalid input with `INVALID_ARGUMENT`
  rather than folding through replacement characters; `identity` and
  `digits-only-v1` never decode. An unknown IDF or normalizer is a
  `CONFIGURATION_ERROR`, never a default. `nfc-casefold-v1` uses
  vendored Unicode 17.0.0 tables (`fieldseal.UNICODE_VERSION`) for both NFC and
  case folding, byte-identical to the TypeScript core's, so an index value does
  not depend on the interpreter's `unicodedata`. That closed D-10, which this
  file used to describe as open: CPython 3.14 ships Unicode 16.0, so folding
  with the interpreter's tables was a cross-core risk for shared indexes.
- **An index derivation asks `index_key(ctx, version)` (spec §5.6, §8; #332).**
  The version is the declaration's `index_key_version`, 1 where it names none,
  and is not part of `canonical_context`, so version 1 derives the bytes every
  pinned vector holds. The core never asks `encryption_key` for an index
  purpose, and the shipped providers refuse one with `KEY_UNAVAILABLE`.
  `EnvelopeKeyProvider` keeps index-key versions apart from DEK versions and
  serves exactly the one asked for, so promoting a DEK version changes no index
  (`tests/test_index_key_versions.py`). A version that is not an integer from 1
  to 2<sup>31</sup> − 1 is a `CONFIGURATION_ERROR` when the client is built.
- **The index role has no use budget (docs/09 §8.3).** `max_uses` counts
  DEK-role key returns only; index keys are still retired by `max_age` and
  the capacity LRU. `pinned_decisions.index-role-use-budget` says so, and
  `tests/run_vectors.py` runs the tests that prove it: if one is missing or
  red, the report claims no level and exits 1 (docs/14 §4; #225).

- **The header accessor answers where `is_ciphertext` does (docs/09 §4; #241).**
  `fieldseal.read_header(value)` returns `HeaderFields(suite_id, key_id)`
  exactly when `is_ciphertext(value)` is true and `None` otherwise, for every
  operand, and never raises. So `fmt_ver = 0x02` at a plausible length is
  `None` here, where `decrypt` raises `UNKNOWN_FORMAT_VERSION` (D-03 above):
  the accessor has no key and no authorization step to borrow that answer
  from. It wraps the recognizer `decrypt` runs, so there is no second parser;
  `key_id` is a `bytes` copy. The result is unauthenticated until a `decrypt`
  of the same bytes succeeds. `HeaderFields` is a plain `NamedTuple` and
  does not validate what it is given, so `HeaderFields(70000, b"x")`
  constructs (the Java core's record refuses both values). That is harmless as
  long as only `read_header` builds one, which reads a 16-bit `suite_id` and a
  16-byte `key_id` from the envelope; a caller building its own gets no check.
  The tests are `tests/test_read_header.py`, docs/10 §6 item 6's ten items.

`fieldseal.testing.encrypt_with_materials` runs the same API boundary as
`encrypt()` — mode, arming and length gates included — and replaces only the two
entropy draws (docs/08 §6).

## What is deliberately not proven yet

**Passing these vectors is weak evidence on its own.** The generator that
produced them is not an oracle ([`docs/08`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/08-test-vector-spec.md)
§7); what makes an expected value trustworthy is two independently written
implementations agreeing on it. This core is one. The TypeScript core, written
from the specification without reading this source, is the other, and that is
M2. The behaviours listed above are *not* covered by any vector; they are
covered by `tests/test_parity.py` against this core's own pins, and the
`errors/` vector family that would make them a shared check does not exist yet.

This core was written without importing anything from `tools/vector-gen/`, and
takes HKDF from pyca/cryptography where the generator hand-rolls it from `hmac`.
That is a deliberate divergence from `docs/10` §7, which anticipated the
generator importing `fieldseal.testing`. Had it done so, M1 would have been
close to tautological — the same code checking itself. The cross-check is
narrower than "independent", though: the two share the `canonical_context`
layout by construction, so the independence is in HKDF only. See the
divergence note in [`docs/07`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/07-implementation-plan.md) §7.

**`blind-index/argon2id.json` is pinned**, and has been since suite `0.6.0-provisional` (2026-08-31, `docs/07` §7), and this core runs it like any other family. It was held out while the primitive had no external known-answer source: RFC 9106 §5.3's vector supplies a nonzero secret (`K`) and associated data (`X`), both forbidden by spec §7.3 and unsuppliable from Python, so passing the project's own vectors would have proved only that two implementations copied one unverified assumption. That is answered — the generator checks argon2-cffi against libsodium's seven published `crypto_pwhash` answers on every run (libsodium cannot supply `K` or `X` either, which makes it the right source for the case §7.3 uses), and the TypeScript core reproduces the same values through `node:crypto`.

Promoting it also found what the hold-out had been hiding: eight of the family's nineteen vectors declared `idf: argon2id` with no `idf_params`, and both cores reject a missing cost as malformed rather than assuming the minimum (`docs/08` §4.4). Nothing had run them, so nothing had said so. The #108 review then found that this harness's rejection was an abort with no report where the TypeScript harness's was eight recorded failures; `run_blind_index` now has the per-vector boundary the other runners had, and a vector it cannot derive — malformed `idf_params`, or the `argon2` extra not installed — is a recorded failure with a reason. The same round added two vectors at a raised cost (`t = 4`), the only ones that can tell a harness deriving at the declared cost from one deriving at its default (`docs/07` §7, 2026-09-01).

## Development

```sh
py -3 -m venv .venv
.venv/Scripts/python -m pip install -e ".[argon2,dev]"
.venv/Scripts/python -m pytest tests -q
.venv/Scripts/python tests/run_vectors.py > conformance-python.json   # report on stdout, prose on stderr
.venv/Scripts/python -m mypy --strict src
```
