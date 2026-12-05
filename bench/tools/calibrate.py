"""The calibration control that brackets every session (docs/30 §5.1).

The Argon2id primitive at the spec §7.3 minima (t = 3, m = 32 MiB, p = 1)
and HMAC-SHA-512 over 64 bytes, through the runtime's own backend, timed at
the start of a session and at its end. A session whose end median differs
from its start median by more than `DRIFT_LIMIT` of the start, for either
control, is marked `drifted` and is a draft.

This is the Python runtime's control: `argon2-cffi` and the standard
library's `hmac`, the backends the Python core and so the Django adapter
use. A harness in another runtime brings its own (docs/30 §5.1 says
"through the runtime's own backend"); the orchestrator runs whichever the
plan names.

HMAC-SHA-512 over 64 bytes is well under docs/30 §6's 10 µs threshold, so it
is timed in batches and reported as a batched mean; Argon2id is timed one
call at a time.

Run as a script it prints one control reading as JSON, which is how the
orchestrator takes it: in a fresh process, as every run is.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import statistics
import sys
import time
from typing import Any

#: docs/30 §5.1's starting value, revised by the first sessions of each
#: machine class from their own start and end controls.
DRIFT_LIMIT = 0.10

ARGON2 = {"t": 3, "m_kib": 32768, "p": 1, "hash_len": 64}


def argon2id(samples: int) -> dict[str, Any]:
    from argon2.low_level import Type, hash_secret_raw

    # One discarded call: the first allocates the 32 MiB the rest reuse.
    hash_secret_raw(b"warm-up", bytes(16), time_cost=ARGON2["t"],
                    memory_cost=ARGON2["m_kib"], parallelism=ARGON2["p"],
                    hash_len=ARGON2["hash_len"], type=Type.ID)
    times = []
    for i in range(samples):
        t0 = time.perf_counter_ns()
        hash_secret_raw(f"control-{i:07d}@example.org".encode(), bytes(16),
                        time_cost=ARGON2["t"], memory_cost=ARGON2["m_kib"],
                        parallelism=ARGON2["p"], hash_len=ARGON2["hash_len"],
                        type=Type.ID)
        times.append(time.perf_counter_ns() - t0)
    return {"kind": "per-call", "unit": "ns", "warmup": 1, **ARGON2,
            "samples": times, "median": statistics.median(times)}


def hmac_sha512(batches: int, calls: int) -> dict[str, Any]:
    key, msg = bytes(range(64)), bytes(range(64, 128))
    sink = 0
    for _ in range(calls):  # warm-up batch, discarded
        sink ^= hmac.new(key, msg, hashlib.sha512).digest()[0]
    means = []
    for _ in range(batches):
        t0 = time.perf_counter_ns()
        for _ in range(calls):
            sink ^= hmac.new(key, msg, hashlib.sha512).digest()[0]
        means.append((time.perf_counter_ns() - t0) / calls)
    return {"kind": "batched-mean", "unit": "ns", "message_bytes": 64,
            "warmup_batches": 1, "calls_per_batch": calls,
            "batch_means": means, "median": statistics.median(means),
            "sink": sink}


def control(argon_samples: int = 30, hmac_batches: int = 20,
            hmac_calls: int = 2000) -> dict[str, Any]:
    import platform
    from importlib.metadata import version
    return {"runtime": f"CPython {platform.python_version()}",
            "backend": {"argon2-cffi": version("argon2-cffi"),
                        "hmac": f"stdlib hmac over {hashlib.sha512().name}"},
            "argon2id": argon2id(argon_samples),
            "hmac_sha512": hmac_sha512(hmac_batches, hmac_calls)}


def drift(start: dict[str, Any], end: dict[str, Any]) -> dict[str, Any]:
    """Each control's end median against its start median, as a fraction of
    the start; `drifted` when either exceeds `DRIFT_LIMIT`."""
    out: dict[str, Any] = {"limit": DRIFT_LIMIT}
    drifted = False
    for name in ("argon2id", "hmac_sha512"):
        a, b = start[name]["median"], end[name]["median"]
        frac = abs(b - a) / a
        out[name] = round(frac, 4)
        drifted = drifted or frac > DRIFT_LIMIT
    out["drifted"] = drifted
    return out


if __name__ == "__main__":
    args = [int(a) for a in sys.argv[1:]]
    print(json.dumps(control(*args)))
