"""The seeded data set every adapter-overhead harness loads (docs/30 §3.2).

docs/30 §3.2 fixes the data set so that the workloads can be compared across
adapters and repeated: 10^5 distinct ASCII email addresses of a fixed shape,
about 30 bytes, from one seeded generator committed with the scripts, and W4's
lookup terms drawn from the same seed, 90% present uniformly and 10% absent.

The generator is defined here in terms a TypeScript or Java harness can port
in a few lines, so that every adapter loads the same bytes: SplitMix64's
finalizer over unsigned 64-bit integers, nothing language-specific. Porting
it, check the port against `GOLDEN` below.

    mix(z)    = SplitMix64 finalizer of z (mod 2^64):
                z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
                z = (z ^ (z >> 27)) * 0x94D049BB133111EB
                z =  z ^ (z >> 31)
    value(i)  = token(i) + "." + i as 7 decimal digits + "@example.org"
    token(i)  = 10 characters; character j (0..9) is
                ALPHABET[mix(SEED ^ mix(16 * i + j)) % 36]

`value(i)` is 30 bytes for every i below 10^7, and distinct for distinct i,
because the digits are i itself. Row i of a loaded table (0-based, stored in
the plaintext `seq` column) holds `value(i)`.

    term(k, rows):   r = mix(TERM_SEED ^ mix(k))
                     absent  when r % 10 == 0:  value(rows + mix(r) % rows)
                     present otherwise:         value(mix(r ^ PRESENT) % rows)

An absent term is `value(i)` for some i at or above `rows`, so it has the
data set's shape and is in no row. The split is 90/10 in expectation, not
exactly; each run records the counts it drew. The modulo bias of reducing a
64-bit integer by 10^5 is below 10^-14 and ignored.
"""

from __future__ import annotations

MASK = (1 << 64) - 1
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

#: Bump when the definition above changes: a loaded template records it, and
#: a harness refuses a template loaded under another version.
GENERATOR_VERSION = 1
SEED = 0x4653_4245_4E43_4831  # "FSBENCH1"
TERM_SEED = SEED ^ 0x7465_726D  # "term"
PRESENT = 0x7072_6573  # "pres"

#: value(0), value(1) and value(99_999), and the first three terms over
#: 10^5 rows as (kind, i): a port that reproduces these reproduces the set.
GOLDEN = {
    "values": {0: "ppg5eishng.0000000@example.org",
               1: "deovnafvhy.0000001@example.org",
               99_999: "vtl4tmzwsi.0099999@example.org"},
    "terms_100000": [(True, 46984), (True, 63466), (True, 33938)],
}


def mix(z: int) -> int:
    z &= MASK
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
    return z ^ (z >> 31)


def token(i: int) -> str:
    return "".join(ALPHABET[mix(SEED ^ mix(16 * i + j)) % 36]
                   for j in range(10))


def value(i: int) -> str:
    if not 0 <= i < 10**7:
        raise ValueError(f"value({i}): i must be in 0..10^7 - 1")
    return f"{token(i)}.{i:07d}@example.org"


def term(k: int, rows: int) -> tuple[bool, int]:
    """(present, i): the k-th lookup term over a table of `rows` rows is
    `value(i)`, which is in the table exactly when `present`."""
    if rows < 1:
        raise ValueError("rows must be at least 1")
    r = mix(TERM_SEED ^ mix(k))
    if r % 10 == 0:
        return False, rows + mix(r) % rows
    return True, mix(r ^ PRESENT) % rows


def describe() -> dict[str, object]:
    """What a results file records about the data set."""
    return {"generator": "bench/tools/corpus.py",
            "generator_version": GENERATOR_VERSION, "seed": hex(SEED),
            "term_seed": hex(TERM_SEED), "value_bytes": len(value(0))}
