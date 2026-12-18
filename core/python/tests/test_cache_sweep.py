"""The max-age sweep on `put` (#478; spec §5.5; docs/09 §8.3).

Every `put` sweeps expired entries before it evicts anything for capacity, so
an expired entry never takes a capacity eviction owed to a live one. Before
#478 the sweep walked the whole cache on every put, under the lock every read
takes: filling a cache of 20,000 entries took about a minute. It now walks an
insertion-time index from its oldest end and stops at the first live entry.

These tests pin both halves: the cost no longer grows with the cache, and the
result is still exactly what a walk of every entry gives, including the cases
a cheaper sweep gets wrong (an LRU-ordered early stop, a throttled sweep, an
injected clock that steps back).
"""

from __future__ import annotations

import statistics
import sys
import time
from datetime import timedelta
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from fieldseal.cache import CachePolicy, DekCache  # noqa: E402

MAX_AGE = 100.0


def _cache(capacity: int, now: list[float], evicted: list[str],
           cls: type[DekCache] = DekCache) -> DekCache:
    return cls(CachePolicy(max_age=timedelta(seconds=MAX_AGE),
                           max_uses=3, capacity=capacity),
               now=lambda: now[0],
               on_evict=lambda k, cause: evicted.append(f"{k}:{cause}"))


class _FullWalkCache(DekCache):
    """The reference: the sweep as it was before #478, a walk of every entry.
    Everything else is the class under test, so the two can differ only in
    which entries the sweep drops."""

    def _sweep_expired(self, deferred):
        now = self._now()
        for key, e in list(self._entries.items()):
            if now - e.inserted_at >= self.policy.max_age.total_seconds():
                self._drop(key, e, "max-age", count=True, deferred=deferred)


def _not_swept(evicted: list[str]) -> list[str]:
    return [e for e in evicted if not e.endswith(":max-age")]


class TestSweepResult:
    def test_an_expired_entry_behind_a_live_one_in_lru_order_is_swept(self):
        """The case an early stop in LRU order gets wrong: `a` is the oldest
        entry but the most recently used, so the LRU front is `b`, which is
        still live. The sweep must still drop `a`, and nothing live may be
        evicted for capacity while `a` holds a slot."""
        now, evicted = [0.0], []
        c = _cache(2, now, evicted)
        c.put("a", bytes(32))
        now[0] = 10.0
        c.put("b", bytes(32))
        assert c.get("a") is not None  # a moves to the LRU back
        now[0] = MAX_AGE  # a is expired (age 100); b is not (age 90)
        c.put("c", bytes(32))
        assert evicted == ["a:max-age"]
        assert c.has("b") and c.has("c")
        assert c.metrics.evictions["capacity"] == 0

    def test_every_put_sweeps_so_no_live_key_is_evicted_for_capacity(self):
        """The audit's first proposal, sweeping at most once a second, lets
        an expired entry keep its slot until the next sweep, and a live key
        is evicted for capacity in its place (#478). Here each put lands
        within the same second, and the expired entry must still go first."""
        now, evicted = [0.0], []
        c = _cache(2, now, evicted)
        c.put("old", bytes(32))
        now[0] = MAX_AGE - 0.5
        c.put("live", bytes(32))
        now[0] = MAX_AGE  # half a second later: "old" just expired
        c.put("new", bytes(32))
        assert evicted == ["old:max-age"]
        assert c.has("live") and c.has("new")
        assert c.metrics.evictions["capacity"] == 0

    def test_an_injected_clock_that_steps_back_keeps_the_sweep_exact(self):
        """Put order is age order only while the clock never steps back. The
        default clock is monotonic; an injected one need not be. `b` is put
        after `a` but stamped earlier, so it expires first."""
        now, evicted = [MAX_AGE], []
        c = _cache(2, now, evicted)
        c.put("a", bytes(32))   # inserted at 100
        now[0] = 0.0
        c.put("b", bytes(32))   # inserted at 0: the clock stepped back
        now[0] = MAX_AGE        # b is expired (age 100); a is not (age 0)
        c.put("c", bytes(32))
        assert evicted == ["b:max-age"]
        assert c.has("a") and c.has("c")
        assert c.metrics.evictions["capacity"] == 0

    def test_replacing_a_key_restarts_its_age(self):
        now, evicted = [0.0], []
        c = _cache(3, now, evicted)
        c.put("a", bytes(32))
        c.put("b", bytes(32))
        now[0] = 50.0
        c.put("a", bytes([1] * 32))  # a is re-put: its age starts again
        now[0] = MAX_AGE             # b is expired; the new a is 50 old
        c.put("c", bytes(32))
        assert evicted == ["b:max-age"]
        assert c.get("a") == bytes([1] * 32)

    _ops = st.lists(
        st.one_of(
            st.tuples(st.just("put"), st.integers(0, 7), st.booleans()),
            st.tuples(st.just("get"), st.integers(0, 7)),
            st.tuples(st.just("peek"), st.integers(0, 7)),
            st.tuples(st.just("has"), st.integers(0, 7)),
            st.tuples(st.just("evict"), st.integers(0, 7)),
            st.tuples(st.just("tick"), st.integers(-30, 80)),
            st.tuples(st.just("clear"),),
        ),
        max_size=60,
    )

    @settings(max_examples=300, deadline=None)
    @given(capacity=st.integers(1, 5), ops=_ops)
    def test_matches_a_walk_of_every_entry(self, capacity, ops):
        """Any sequence of operations, the clock stepping back included,
        leaves the cache in the state the pre-#478 full walk leaves it in,
        with the same return values and the same evictions. The order of the
        evictions within one sweep is not compared: the old walk went in LRU
        order, the new one goes oldest first. Every other eviction is
        compared in order."""
        now_a, ev_a = [1000.0], []
        now_b, ev_b = [1000.0], []
        a = _cache(capacity, now_a, ev_a)
        b = _cache(capacity, now_b, ev_b, cls=_FullWalkCache)
        for op in ops:
            if op[0] == "tick":
                now_a[0] += op[1]
                now_b[0] += op[1]
                continue
            ev_a.clear()
            ev_b.clear()
            if op[0] == "put":
                key = f"k{op[1]}"
                a.put(key, bytes([op[1]] * 32), counted=op[2])
                b.put(key, bytes([op[1]] * 32), counted=op[2])
            elif op[0] == "clear":
                a.clear()
                b.clear()
            else:
                key = f"k{op[1]}"
                assert getattr(a, op[0])(key) == getattr(b, op[0])(key), op
            assert sorted(ev_a) == sorted(ev_b), op
            # Outside a sweep the order is LRU order in both: the capacity
            # victim and the order `clear` drops in.
            assert _not_swept(ev_a) == _not_swept(ev_b), op
            assert list(a._entries) == list(b._entries), op
            assert set(a._by_age) == set(a._entries), op
            assert a.metrics == b.metrics, op


class TestSweepCost:
    @staticmethod
    def _put_cost_at_full(capacity: int) -> float:
        """Median seconds per put on a full cache of live entries: each put
        sweeps (finding nothing expired) and evicts one entry for capacity."""
        c = DekCache(CachePolicy(max_age=timedelta(days=1), max_uses=3,
                                 capacity=capacity))
        material = bytes(32)
        for i in range(capacity):
            c.put(f"fill{i}", material)
        batches = []
        for b in range(5):
            start = time.perf_counter()
            for i in range(2000):
                c.put(f"b{b}-{i}", material)
            batches.append((time.perf_counter() - start) / 2000)
        return statistics.median(batches)

    def test_a_put_costs_the_same_in_a_large_cache(self):
        """A full walk makes a put's cost grow with the cache: 32 times the
        entries cost about 32 times as much per put, and filling 20,000
        entries took a minute (#478). With the age index the two sizes cost
        about the same. The bound is a ratio, not a time, and is a quarter of
        what the full walk gives, so a slow or busy machine does not trip
        it."""
        small = self._put_cost_at_full(256)
        large = self._put_cost_at_full(256 * 32)
        assert large / small < 8, (small, large)

    @staticmethod
    def _churn_cost(capacity: int) -> float:
        """Median seconds per put on a full cache that has already turned
        over once, so every put evicts the least recently used entry and the
        evictions have piled up behind the front of the LRU order."""
        c = DekCache(CachePolicy(max_age=timedelta(days=1), max_uses=3,
                                 capacity=capacity))
        material = bytes(32)
        start = time.perf_counter()
        for i in range(2 * capacity):
            c.put(f"fill{i}", material)
            # A full walk on every put would take hours here; fail instead.
            if i % 4096 == 0:
                assert time.perf_counter() - start < 60, (capacity, i)
        batches = []
        for b in range(5):
            start = time.perf_counter()
            for i in range(2000):
                c.put(f"b{b}-{i}", material)
            batches.append((time.perf_counter() - start) / 2000)
        return statistics.median(batches)

    def test_evicting_for_capacity_costs_the_same_in_a_large_cache(self):
        """With a plain dict as the LRU, each capacity eviction took the
        dict's first key, and `next(iter())` skips every slot deleted since
        the dict last resized, so a put's cost grew with the cache: about 8
        times as much at 65,536 entries as at 256. An OrderedDict takes its
        first key in constant time. The bound is half of what the plain dict
        gives."""
        small = self._churn_cost(256)
        large = self._churn_cost(256 * 256)
        assert large / small < 4, (small, large)
