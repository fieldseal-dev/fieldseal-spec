"""In-memory DEK cache (spec §5.5; docs/09 §8.3).

Eviction on max-age AND max-uses (≤ 2³²) AND capacity (LRU). Evicted material
is overwritten with zeros. Max-age is enforced on every read (`get`, `peek`,
`has`) and swept on every `put`, so expired material does not linger until its
exact key happens to be read again. The sweep walks a second, insertion-time
ordered index from its oldest end and stops at the first live entry, so a put
costs amortized O(1) rather than a walk of the whole cache (#478).

Use counting is per cached entry, incremented per **DEK-role** `encryption_key`
return (docs/09 §8.3) -- `get`. The index role has no use budget: an index key
is never AEAD key material and draws no nonce, so the SP 800-38D ceiling
`max_uses` exists for does not reach it, and `max_uses` is configurable as low
as 1. Whether an entry has a budget is therefore decided once, in `put`, where
the role is known -- not on each read, where a caller that forgot the role would
quietly bring the bug back. `max_age` plus the capacity LRU apply to every
entry, counted or not. Decrypt-path candidate reads go through `peek` and
likewise do not count: charging them would advance a version's counter with the
tenant's total decrypt traffic, a per-provider count wearing a per-key-version
name, and would evict old-but-valid versions at a rate unrelated to their actual
use. That bug was fixed in the TypeScript core in PR #55; docs/10 §6 pins the
regression test so this port cannot reintroduce it.

Zeroization honesty (docs/10 §5): entries are held as `bytearray` and
overwritten with zeros on eviction. CPython cannot erase immutable `bytes`;
copies taken inside dependencies or by the allocator are outside our control,
and there is no `mlock` (docs/09 §8.3 deviation, documented). This narrows the
window exposed to memory dumps, core files and swap; it does not close it.
TTL is a security parameter (spec §5.5), not a tuning knob.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Literal

from .errors import ConfigurationError

EvictionCause = Literal["max-age", "max-uses", "capacity", "explicit", "clear"]

MAX_USES_CEILING = 2**32  # spec §5.5


@dataclass(frozen=True)
class CachePolicy:
    """The §5.5 thresholds. All three are required -- there is no default that
    could silently weaken either security threshold."""

    max_age: timedelta
    max_uses: int
    capacity: int

    def __post_init__(self) -> None:
        if not isinstance(self.max_age, timedelta) \
                or self.max_age.total_seconds() <= 0:
            raise ConfigurationError(
                "cache.max_age must be a positive timedelta (spec §5.5)")
        if isinstance(self.max_uses, bool) or not isinstance(self.max_uses, int) \
                or not 1 <= self.max_uses <= MAX_USES_CEILING:
            raise ConfigurationError(
                f"cache.max_uses must be an integer in 1..2^32 (spec §5.5); "
                f"got {self.max_uses!r}")
        if isinstance(self.capacity, bool) or not isinstance(self.capacity, int) \
                or self.capacity < 1:
            raise ConfigurationError(
                "cache.capacity must be an integer >= 1")


@dataclass
class CacheMetrics:
    hits: int = 0
    misses: int = 0
    evictions: dict[str, int] = field(
        default_factory=lambda: {"max-age": 0, "max-uses": 0, "capacity": 0,
                                 "explicit": 0, "clear": 0})


@dataclass(slots=True)
class _Entry:
    material: bytearray
    inserted_at: float
    uses: int
    # Whether this entry has a §5.5 use budget at all (docs/09 §8.3: the DEK
    # role only). Decided once, where the role is known -- `put` -- so no
    # reader can forget it and quietly spend a budget the entry does not have.
    counted: bool = True


class DekCache:
    """Thread-safe DEK cache: one lock around metadata (docs/10 §5). The value
    path never blocks on another entry's refresh -- refresh lives in the
    provider's `warm`, not here.

    The lock is non-reentrant, so `on_evict` hooks fire AFTER it is released
    (a hook may safely read the cache; it observes post-operation state). The
    injected `now` clock runs UNDER the lock and must not touch the cache."""

    def __init__(
        self,
        policy: CachePolicy,
        *,
        now: Callable[[], float] | None = None,
        on_evict: Callable[[str, EvictionCause], None] | None = None,
    ) -> None:
        # CachePolicy validates itself in __post_init__; construction of an
        # invalid one raises before we get here.
        self._policy = policy
        # Mutated only under the lock; read lock-free (safe for ints under
        # the GIL -- do not "fix" reads into lock acquisitions, PR #57
        # review, item 7).
        self.metrics = CacheMetrics()
        # LRU order, least recently used first: `get` moves a hit to the end,
        # and capacity eviction takes the front. An OrderedDict, not a plain
        # dict, for the reason `_by_age` gives below: a full cache evicts from
        # the front on every put, and a plain dict rescans its deleted slots
        # on each `next(iter())`, so a put's cost grew with the cache (#478).
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        # The same keys in `inserted_at` order, oldest first (#478). `put` is
        # the only writer of `inserted_at`, so put order is age order; `get`
        # never reorders this one, so the max-age sweep can walk it from the
        # front and stop at the first live entry instead of walking the whole
        # cache on every put. An OrderedDict, not a dict: draining a plain
        # dict from the front rescans the deleted slots on every `next(iter())`
        # and is quadratic again. Mutated only under the lock, in step with
        # `_entries` (`put` adds, `_drop` removes).
        self._by_age: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()
        self._now: Callable[[], float] = now if now is not None else time.monotonic
        self._on_evict = on_evict

    @property
    def policy(self) -> CachePolicy:
        # Read-only: rebinding the policy mid-flight would quietly fork the
        # §5.5 security thresholds (PR #57 review, item 6).
        return self._policy

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def put(self, key: str, material: bytes | bytearray, *,
            counted: bool = True) -> None:
        """Stores a private copy of `material`; the caller's buffer is never
        aliased.

        `counted=False` gives the entry no §5.5 use budget (docs/09 §8.3's
        index role: an index key is never AEAD key material and draws no
        nonce, so the ceiling `max_uses` bounds is not reached by using it).
        Max-age and the capacity LRU still apply. It is set here, where the
        caller knows the role, rather than on every read, so the rule cannot
        be forgotten on the path that would break it.
        """
        deferred: list[tuple[str, EvictionCause]] = []
        with self._lock:
            # TTL is a security parameter: expired material must not sit in
            # memory until someone happens to `get` its exact key, and it must
            # not consume capacity evictions owed to live entries. Sweeping
            # here keeps eviction off the value path (put runs from warm()).
            self._sweep_expired(deferred)
            existing = self._entries.get(key)
            if existing is not None:
                self._drop(key, existing, "explicit", count=False,
                           deferred=deferred)
            while len(self._entries) >= self.policy.capacity:
                oldest = next(iter(self._entries))
                self._drop(oldest, self._entries[oldest], "capacity",
                           count=True, deferred=deferred)
            inserted_at = self._now()
            self._entries[key] = _Entry(material=bytearray(material),
                                        inserted_at=inserted_at, uses=0,
                                        counted=counted)
            self._link_by_age(key, inserted_at)
        self._fire(deferred)

    def get(self, key: str) -> bytes | None:
        """Returns a copy of the cached material, or None. Counts one use
        against the entry's budget -- an entry put with `counted=False` has no
        budget, so an index-role lookup is a hit that never spends one. An
        entry reaching max_uses is returned this last time and then evicted, so
        the threshold is an exact count of returns.
        """
        deferred: list[tuple[str, EvictionCause]] = []
        try:
            with self._lock:
                e = self._entries.get(key)
                if e is None:
                    self.metrics.misses += 1
                    return None
                if self._expired(e):
                    self._drop(key, e, "max-age", count=True,
                               deferred=deferred)
                    self.metrics.misses += 1
                    return None
                self.metrics.hits += 1
                out = bytes(e.material)
                if e.counted:
                    e.uses += 1
                    if e.uses >= self.policy.max_uses:
                        self._drop(key, e, "max-uses", count=True,
                                   deferred=deferred)
                        return out
                # LRU touch.
                self._entries.move_to_end(key)
                return out
        finally:
            self._fire(deferred)

    def peek(self, key: str) -> bytes | None:
        """Returns a copy without counting a §5.5 use. docs/09 §8.3: use
        counting increments per **DEK-role** `encryption_key` return; a
        decrypt-path candidate read is a read of a DEK entry and is not a use
        of it. Max-age is still enforced -- an expired key must never be
        served, counted or not -- and there is no LRU touch, so peeks do not
        keep an otherwise-idle entry alive past capacity pressure."""
        deferred: list[tuple[str, EvictionCause]] = []
        try:
            with self._lock:
                e = self._entries.get(key)
                if e is None:
                    self.metrics.misses += 1
                    return None
                if self._expired(e):
                    self._drop(key, e, "max-age", count=True,
                               deferred=deferred)
                    self.metrics.misses += 1
                    return None
                self.metrics.hits += 1
                return bytes(e.material)
        finally:
            self._fire(deferred)

    def has(self, key: str) -> bool:
        deferred: list[tuple[str, EvictionCause]] = []
        try:
            with self._lock:
                e = self._entries.get(key)
                if e is None:
                    return False
                if self._expired(e):
                    # An expired entry is not "had"; saying otherwise would
                    # let a caller act on key material the TTL already
                    # retired.
                    self._drop(key, e, "max-age", count=True,
                               deferred=deferred)
                    return False
                return True
        finally:
            self._fire(deferred)

    def evict(self, key: str) -> None:
        deferred: list[tuple[str, EvictionCause]] = []
        with self._lock:
            e = self._entries.get(key)
            if e is not None:
                self._drop(key, e, "explicit", count=True, deferred=deferred)
        self._fire(deferred)

    def clear(self) -> None:
        """Evicts and zeroizes everything (e.g. before a fork, docs/09 §10)."""
        deferred: list[tuple[str, EvictionCause]] = []
        with self._lock:
            for key, e in list(self._entries.items()):
                self._drop(key, e, "clear", count=True, deferred=deferred)
        self._fire(deferred)

    # -- internals ---------------------------------------------------------

    def _expired(self, e: _Entry) -> bool:
        return self._now() - e.inserted_at >= self.policy.max_age.total_seconds()

    def _link_by_age(self, key: str, inserted_at: float) -> None:
        # Appends `key` as the newest entry, then moves back behind it any
        # entry stamped later. With a clock that never steps back there is
        # none, and this is one append. An injected clock that steps back
        # would otherwise break "put order is age order", and the sweep's
        # early stop would leave an expired entry holding a slot. Ties keep
        # put order. The default clock, `time.monotonic`, never steps back.
        self._by_age[key] = None
        later: list[str] = []
        for k in reversed(self._by_age):
            if k == key:
                continue
            if self._entries[k].inserted_at <= inserted_at:
                break
            later.append(k)
        for k in reversed(later):
            self._by_age.move_to_end(k)

    def _sweep_expired(
            self, deferred: list[tuple[str, EvictionCause]]) -> None:
        # `_entries` is in LRU order (get moves a hit to the end), but
        # `_by_age` is in insertion-time order, so every expired entry is at
        # its front and the walk stops at the first live one: amortized O(1)
        # per put, with the same result as walking every entry (#478). Each
        # entry is dropped at most once, so a put that finds k expired
        # entries does k steps, and those k were paid for by the k puts that
        # made them.
        now = self._now()
        max_age = self.policy.max_age.total_seconds()
        while self._by_age:
            key = next(iter(self._by_age))
            e = self._entries[key]
            if now - e.inserted_at < max_age:
                break
            self._drop(key, e, "max-age", count=True, deferred=deferred)

    def _drop(self, key: str, e: _Entry, cause: EvictionCause, *, count: bool,
              deferred: list[tuple[str, EvictionCause]]) -> None:
        # Best-effort zeroization (docs/10 §5): overwrite the visible
        # allocation; nothing more is promiseable in CPython.
        e.material[:] = bytes(len(e.material))
        del self._entries[key]
        del self._by_age[key]
        if count:
            self.metrics.evictions[cause] += 1
            if self._on_evict is not None:
                deferred.append((key, cause))

    def _fire(self, deferred: list[tuple[str, EvictionCause]]) -> None:
        # Hooks fire OUTSIDE the non-reentrant lock (PR #57 review, defect
        # 2): a hook that reads the cache -- `size`, `get`, even logging that
        # touches metrics -- while `_drop` held the lock would deadlock the
        # value path. Deferral also means a hook observes the cache after the
        # operation that evicted the entry has completed.
        hook = self._on_evict
        if hook is None:
            return
        for key, cause in deferred:
            hook(key, cause)
