"""Providers and the DEK cache (spec §5.5, §8; docs/09 §8; docs/10 §6 item 2).

The use-counting test below is the one docs/10 §6 pinned in writing *before*
`cache.py` and `EnvelopeKeyProvider` existed (commit e0d7d63), so that the bug
fixed in TypeScript PR #55 -- decrypt-path candidate reads depleting §5.5
max-uses -- is not re-introduced when the Python modules land. Everything else
here mirrors `core/typescript/tests/providers.test.ts` contract for contract.
Out of scope for the vector suite by design (docs/08 §8).
"""

from __future__ import annotations

import asyncio
import sys
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Callable

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from fieldseal import FieldContext, Fieldseal  # noqa: E402
from fieldseal.blindindex import IndexDeclaration  # noqa: E402
from fieldseal.cache import CachePolicy, DekCache  # noqa: E402
from fieldseal.envelope import EnvelopeHeader  # noqa: E402
from fieldseal.errors import (  # noqa: E402
    ConfigurationError,
    FieldsealError,
    KeyUnavailable,
)
from fieldseal.keyprovider import (  # noqa: E402
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    StaticKeyProvider,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)

KEY_ID = bytes(range(16))
DEK = bytes(range(32))
INDEX_KEY = bytes(range(32, 64))
PT = b"123456789"
SCOPE = b"tenant-0001"
CTX = FieldContext(table_uuid=bytes(16), column_uuid=bytes(range(16)),
                   purpose="encrypt", tenant_id=SCOPE)

# A second tenant, for the one-capacity test (#215). Its key id must differ
# from KEY_ID: InMemoryKeyDirectory refuses a duplicate.
SCOPE_B = b"tenant-0002"
KEY_ID_B = bytes(range(16, 32))
DEK_B = bytes(range(64, 96))
INDEX_KEY_B = bytes(range(96, 128))
CTX_B = replace(CTX, tenant_id=SCOPE_B)

def _client(provider: object, **kw: object) -> Fieldseal:
    return Fieldseal(key_provider=provider,  # type: ignore[arg-type]
                     allowed_suites={0xFF01}, write_suite=0xFF01,
                     arm_provisional_suites=True, **kw)


def _run(coro: Callable[..., object]) -> object:
    return asyncio.run(coro)  # type: ignore[arg-type]


def _code_of(fn: Callable[[], object]) -> str:
    """The error code a call raises, or "NO_ERROR" -- the same shape as the
    TypeScript suite's `codeOf`, so these cases assert codes, not messages."""
    try:
        fn()
    except FieldsealError as e:
        return e.code
    return "NO_ERROR"


# -- DekCache (spec §5.5) ------------------------------------------------------

class TestDekCache:
    def test_validates_thresholds(self):
        def p(max_age=timedelta(seconds=1), max_uses=1, capacity=1):
            return CachePolicy(max_age=max_age, max_uses=max_uses,
                               capacity=capacity)

        with pytest.raises(ConfigurationError, match="max_age"):
            p(max_age=timedelta(0))
        with pytest.raises(ConfigurationError, match="max_age"):
            p(max_age=-timedelta(seconds=1))
        with pytest.raises(ConfigurationError, match="max_age"):
            p(max_age=100)
        with pytest.raises(ConfigurationError, match="max_uses"):
            p(max_uses=0)
        with pytest.raises(ConfigurationError, match="max_uses"):
            p(max_uses=2**32 + 1)
        assert p(max_uses=2**32).max_uses == 2**32  # the ceiling is allowed
        with pytest.raises(ConfigurationError, match="capacity"):
            p(capacity=0)

    def test_evicts_on_max_age_and_holds_its_own_copy(self):
        now = [1000.0]
        evicted = []
        c = DekCache(CachePolicy(max_age=timedelta(seconds=100),
                                 max_uses=1000, capacity=10),
                     now=lambda: now[0],
                     on_evict=lambda k, cause: evicted.append(f"{k}:{cause}"))
        material = bytearray([9] * 32)
        c.put("k", material)
        material[0] = 0xFF  # the caller mutates its own copy afterwards
        assert c.get("k") == bytes([9] * 32)  # the cache held its own
        now[0] = 1099.0
        assert c.get("k") is not None
        now[0] = 1100.0
        assert c.get("k") is None
        assert evicted == ["k:max-age"]

    def test_sweeps_expired_entries_on_put(self):
        """Expired material must not sit in memory until its exact key is read
        again (TTL is a security parameter, spec §5.5)."""
        now = [0.0]
        evicted = []
        c = DekCache(CachePolicy(max_age=timedelta(seconds=100),
                                 max_uses=1000, capacity=10),
                     now=lambda: now[0],
                     on_evict=lambda k, cause: evicted.append(f"{k}:{cause}"))
        c.put("a", bytes([1] * 32))
        c.put("b", bytes([2] * 32))
        now[0] = 100.0  # both expired; neither is ever get()
        c.put("c", bytes([3] * 32))
        assert c.size == 1
        assert sorted(evicted) == ["a:max-age", "b:max-age"]

    def test_has_does_not_claim_an_expired_entry(self):
        now = [0.0]
        c = DekCache(CachePolicy(max_age=timedelta(seconds=100),
                                 max_uses=1000, capacity=10),
                     now=lambda: now[0])
        c.put("k", bytes(32))
        assert c.has("k")
        now[0] = 100.0
        assert not c.has("k")
        assert c.size == 0
        assert c.metrics.evictions["max-age"] == 1

    def test_peek_returns_copies_and_never_counts_a_use(self):
        now = [0.0]
        c = DekCache(CachePolicy(max_age=timedelta(seconds=100),
                                 max_uses=2, capacity=10),
                     now=lambda: now[0])
        c.put("k", bytes([7] * 32))
        for _ in range(50):
            assert c.peek("k") == bytes([7] * 32)  # never depletes max_uses
        assert c.get("k") is not None   # use 1
        assert c.get("k") is not None   # use 2 → evicted on return
        assert c.peek("k") is None
        c.put("k2", bytes(32))
        now[0] = 100.0
        assert c.peek("k2") is None     # peek still enforces max-age
        assert c.metrics.evictions["max-age"] == 1

    def test_evicts_on_max_uses_exactly(self):
        c = DekCache(CachePolicy(max_age=timedelta(days=36500),
                                 max_uses=3, capacity=10))
        c.put("k", bytes([1] * 32))
        assert c.get("k") == bytes([1] * 32)    # use 1
        assert c.get("k") == bytes([1] * 32)    # use 2
        assert c.get("k") is not None           # use 3 → evicted on return
        assert c.get("k") is None
        assert c.metrics.evictions["max-uses"] == 1

    def test_evicts_least_recently_used_beyond_capacity(self):
        c = DekCache(CachePolicy(max_age=timedelta(days=36500),
                                 max_uses=1_000_000, capacity=2))
        c.put("a", bytes(32))
        c.put("b", bytes(32))
        c.get("a")  # a is now most recent
        c.put("c", bytes(32))
        assert c.has("a")
        assert not c.has("b")
        assert c.has("c")
        assert c.metrics.evictions["capacity"] == 1

    def test_clear_zeroizes_everything(self):
        c = DekCache(CachePolicy(max_age=timedelta(days=36500),
                                 max_uses=1_000_000, capacity=5))
        c.put("a", bytes([1] * 32))
        c.clear()
        assert c.size == 0
        assert c.metrics.evictions["clear"] == 1

    def test_on_evict_fires_outside_the_lock_and_may_read_the_cache(self):
        """The lock is non-reentrant: a hook that fired while `_drop` held it
        could not touch the cache at all -- even `size` or `has` would
        deadlock the value path (PR #57 review, defect 2). Hooks fire after
        the lock is released and observe post-operation state."""
        seen: list[tuple[str, str, int, bool]] = []
        c = DekCache(CachePolicy(max_age=timedelta(days=36500),
                                 max_uses=2, capacity=10),
                     on_evict=lambda k, cause: seen.append(
                         (k, cause, c.size, c.has(k))))
        c.put("k", bytes([1] * 32))
        assert c.get("k") is not None   # use 1
        assert c.get("k") is not None   # use 2 -> evicted on return
        assert seen == [("k", "max-uses", 0, False)]


# -- EnvelopeKeyProvider (docs/09 §8.2) ----------------------------------------

class CountingXorWrapper:
    """A toy wrapper: "unwrapping" is XOR with 0x55, every call counted."""

    def __init__(self) -> None:
        self.calls = 0

    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        self.calls += 1
        return bytes(b ^ 0x55 for b in wrapped)


def wrap(k: bytes) -> bytes:
    return bytes(b ^ 0x55 for b in k)


DIRECTORY = InMemoryKeyDirectory([
    WrappedKeySet(
        scope=SCOPE, active_version=1,
        versions=[WrappedKeyVersion(version=1, key_id=KEY_ID,
                                    wrapped_dek=wrap(DEK))],
        index_keys=[WrappedIndexKey(version=1, wrapped=wrap(INDEX_KEY))]),
])


def _provider(max_uses: int = 1000,
              max_age: timedelta = timedelta(seconds=60)
              ) -> tuple[EnvelopeKeyProvider, CountingXorWrapper]:
    wrapper = CountingXorWrapper()
    provider = EnvelopeKeyProvider(
        wrapper=wrapper, directory=DIRECTORY,
        cache=CachePolicy(max_age=max_age, max_uses=max_uses, capacity=16))
    return provider, wrapper


def _two_tenant_provider(
        capacity: int, max_uses: int = 1000
) -> tuple[EnvelopeKeyProvider, CountingXorWrapper]:
    """One provider serving two unrelated tenants, so the #215 capacity case
    can watch one client's warms evict the other's key."""
    wrapper = CountingXorWrapper()
    directory = InMemoryKeyDirectory([
        WrappedKeySet(
            scope=SCOPE, active_version=1,
            versions=[WrappedKeyVersion(version=1, key_id=KEY_ID,
                                        wrapped_dek=wrap(DEK))],
            index_keys=[WrappedIndexKey(version=1,
                                        wrapped=wrap(INDEX_KEY))]),
        WrappedKeySet(
            scope=SCOPE_B, active_version=1,
            versions=[WrappedKeyVersion(version=1, key_id=KEY_ID_B,
                                        wrapped_dek=wrap(DEK_B))],
            index_keys=[WrappedIndexKey(version=1,
                                        wrapped=wrap(INDEX_KEY_B))]),
    ])
    provider = EnvelopeKeyProvider(
        wrapper=wrapper, directory=directory,
        cache=CachePolicy(max_age=timedelta(seconds=60),
                          max_uses=max_uses, capacity=capacity))
    return provider, wrapper


def _index_decl() -> IndexDeclaration:
    """An `hmac-sha512` equality index on CTX's column: cheap enough that the
    index-role tests stay fast, and identity normalization keeps the derived
    value a function of the index key alone."""
    return IndexDeclaration(
        table_uuid=CTX.table_uuid, column_uuid=CTX.column_uuid,
        suite_id=0xFF01,
        index_id="exact", idf="hmac-sha512", normalize="identity",
        truncate_bits=15, projected_population=65536)


class TestEnvelopeKeyProvider:
    def test_value_path_is_cache_only(self):
        """KEY_UNAVAILABLE before warm(), works after, and never unwraps on
        the value path (spec §11.1; docs/09 §8.2)."""
        p, w = _provider()
        c = _client(p)
        w.calls = 0
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, CTX)
        assert w.calls == 0
        _run(c.warm([CTX, CTX]))  # duplicate context: single-flight dedupes
        assert w.calls == 2       # dek + index key, once each
        env = c.encrypt(PT, CTX)
        assert c.decrypt(env, CTX) == PT
        assert w.calls == 2
        assert p.cache.metrics.hits > 0

    def test_unknown_scope_is_key_unavailable_and_warm_reports_it(self):
        p, _ = _provider()
        c = _client(p)
        other = replace(CTX, tenant_id=b"nobody")
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, other)
        with pytest.raises(KeyUnavailable, match="scope"):
            _run(c.warm([other]))

    def test_failed_unwrap_never_poisons_the_cache(self):
        class Failing:
            async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
                raise RuntimeError("KMS unreachable")

        p = EnvelopeKeyProvider(wrapper=Failing(), directory=DIRECTORY,
                                cache=CachePolicy(max_age=timedelta(minutes=1),
                                                  max_uses=1000, capacity=16))
        c = _client(p)
        with pytest.raises(RuntimeError, match="KMS"):
            _run(c.warm([CTX]))
        assert p.cache.size == 0
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, CTX)

    def test_max_uses_eviction_takes_effect_on_the_value_path(self):
        p, _ = _provider(max_uses=2)
        c = _client(p)
        _run(c.warm([CTX]))
        c.encrypt(PT, CTX)
        c.encrypt(PT, CTX)
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, CTX)

    def test_decrypt_candidate_reads_do_not_deplete_max_uses(self):
        """THE PINNED TEST (docs/10 §6 item 2, written before this module
        existed): use counting is per `encryption_key` return (docs/09 §8.3);
        `decryption_keys` candidate reads go through `peek` and must not touch
        the counter. Mirrors core/typescript providers.test.ts, the case fixed
        by PR #55."""
        p, _ = _provider(max_uses=3)
        c = _client(p)
        _run(c.warm([CTX]))
        env = c.encrypt(PT, CTX)                    # use 1
        for _ in range(20):
            assert c.decrypt(env, CTX) == PT        # candidate reads: no use
        c.encrypt(PT, CTX)                          # use 2
        c.encrypt(PT, CTX)                          # use 3 → evicted on return
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, CTX)

    def test_index_key_returns_do_not_deplete_max_uses(self):
        """docs/09 §8.3 (#212): use counting is per **DEK-role**
        `encryption_key` return, so the index role has no use budget at all.
        An index key is never AEAD key material (spec §8) and draws no nonce,
        which is the whole reason spec §5.5 sets max_uses. The assertion is
        the negative one — fetched well past max_uses and still served —
        because "does not count" and "counts" differ only there."""
        p, _ = _provider(max_uses=2)
        c = _client(p, indexes=(_index_decl(),))
        _run(c.warm([CTX]))
        ictx = CTX.for_index("exact")
        first = c.blind_index(PT, ictx)
        for _ in range(10):
            assert c.blind_index(PT, ictx) == first
        assert p.cache.metrics.evictions["max-uses"] == 0

    def test_index_key_is_still_evicted_on_max_age(self):
        """max_age applies to both roles (docs/09 §8.3), so dropping the index
        role's use counter must not drop the TTL check with it. The clock is
        injected on the cache the provider owns because
        EnvelopeKeyProvider takes no DekCache hooks.

        The clock starts at an exactly representable value, like the DekCache
        tests above. It used to start at time.monotonic(), and for some starts
        (x + 100.0) - x rounds to just under 100, so the key was still inside
        its age and the test failed on some CI runs, never the core (#227)."""
        p, _ = _provider(max_uses=2, max_age=timedelta(seconds=100))
        c = _client(p, indexes=(_index_decl(),))
        clock = [1000.0]
        p.cache._now = lambda: clock[0]
        _run(c.warm([CTX]))
        ictx = CTX.for_index("exact")
        for _ in range(10):
            c.blind_index(PT, ictx)   # past max_uses; TTL is now the cause
        clock[0] = 1099.0
        c.blind_index(PT, ictx)       # one second inside max_age: served
        clock[0] = 1100.0
        with pytest.raises(KeyUnavailable):
            c.blind_index(PT, ictx)
        assert p.cache.metrics.evictions["max-age"] == 1
        assert p.cache.metrics.evictions["max-uses"] == 0

    def test_index_traffic_does_not_spend_the_dek_budget(self):
        """The two roles are separate entries, so index derivations cannot
        spend a DEK's budget (docs/09 §8.3).

        **This case is green on the unfixed code, deliberately.** The role has
        always been part of the cache key, so the entries were always separate
        and index traffic never touched the DEK's counter; what #212 changed
        is the index entry's own counter, which the two cases above pin. This
        one is here to bite the mutation its name is about — a cache key that
        dropped the role, where `warm` would put the index key over the DEK and
        `size` would read 1 — so its content is the two-entry assertion plus
        the DEK's budget spent exactly, with index traffic at the size of that
        budget in between.
        """
        p, _ = _provider(max_uses=3)
        c = _client(p, indexes=(_index_decl(),))
        _run(c.warm([CTX]))
        assert p.cache.size == 2       # one entry per role
        ictx = CTX.for_index("exact")
        for _ in range(3):             # three of the DEK's three, unspent
            assert c.blind_index(PT, ictx)
        assert c.encrypt(PT, CTX)      # DEK use 1
        assert c.encrypt(PT, CTX)      # DEK use 2
        assert c.encrypt(PT, CTX)      # DEK use 3 → evicted on return
        with pytest.raises(KeyUnavailable):
            c.encrypt(PT, CTX)

    # -- clients sharing one provider (docs/09 §8.3, "What sharing one
    # provider means"; #215). Written from that text alone.

    def test_clients_sharing_a_provider_share_its_cache(self):
        """docs/09 §8.3: a key is unwrapped once per residency, whichever
        client first needs it. The second client is not warmed: it is served
        from the cache the first client's warm filled, with no unwrap."""
        p, w = _provider()
        a = _client(p)
        b = _client(p)
        _run(a.warm([CTX]))
        assert w.calls == 2                       # dek + index key, once each
        env_b = b.encrypt(PT, CTX)                # b never warmed
        assert a.decrypt(env_b, CTX) == PT
        assert b.decrypt(a.encrypt(PT, CTX), CTX) == PT
        assert w.calls == 2                       # no client unwrapped again
        assert p.cache.size == 2                  # one entry per role, not per client

    def test_clients_sharing_a_provider_share_one_max_uses_budget(self):
        """docs/09 §8.3: a DEK entry's max_uses budget is shared -- every
        client's returns of that key spend one budget, not one each. So N
        encryptions spread over two clients use up max_uses = N."""
        n = 4
        p, _ = _provider(max_uses=n)
        a = _client(p)
        b = _client(p)
        _run(a.warm([CTX]))
        for i in range(n):                        # a, b, a, b
            assert (a if i % 2 == 0 else b).encrypt(PT, CTX)
        assert _code_of(lambda: a.encrypt(PT, CTX)) == "KEY_UNAVAILABLE"
        assert _code_of(lambda: b.encrypt(PT, CTX)) == "KEY_UNAVAILABLE"
        assert p.cache.metrics.evictions["max-uses"] == 1   # one budget, spent once

    def test_one_clients_warms_evict_the_other_clients_key_which_fails_closed(self):
        """docs/09 §8.3: capacity is one budget covering every tenant the
        sharing clients serve, so one client's warms can evict a key another
        client relies on; that key then fails closed with KEY_UNAVAILABLE
        until it is warmed again.

        capacity=2 and a warm puts two entries (dek + index key), so B's warm
        must evict both of A's whatever their LRU order."""
        p, _ = _two_tenant_provider(capacity=2)
        a = _client(p)                            # serves tenant A (CTX)
        b = _client(p)                            # serves tenant B (CTX_B)
        _run(a.warm([CTX]))
        assert a.encrypt(PT, CTX)
        _run(b.warm([CTX_B]))
        assert b.encrypt(PT, CTX_B)
        assert p.cache.metrics.evictions["capacity"] == 2
        assert p.cache.size == 2
        assert _code_of(lambda: a.encrypt(PT, CTX)) == "KEY_UNAVAILABLE"
        # "until it is warmed again": re-warming A restores it, and evicts B.
        _run(a.warm([CTX]))
        assert a.encrypt(PT, CTX)
        assert _code_of(lambda: b.encrypt(PT, CTX_B)) == "KEY_UNAVAILABLE"

    @pytest.mark.parametrize("missing", ["by_scope", "by_key_id"])
    def test_a_directory_missing_either_lookup_is_refused_at_construction(
            self, missing: str) -> None:
        """#484: only `by_scope` was checked, so a directory without
        `by_key_id` built a provider whose first decrypt raised a raw
        AttributeError instead of failing at startup."""
        class Partial:
            pass
        partial = Partial()
        for name in ("by_scope", "by_key_id"):
            if name != missing:
                setattr(partial, name, getattr(DIRECTORY, name))
        with pytest.raises(ConfigurationError, match=f"directory.{missing}"):
            EnvelopeKeyProvider(
                wrapper=CountingXorWrapper(), directory=partial,  # type: ignore[arg-type]
                cache=CachePolicy(max_age=timedelta(seconds=60),
                                  max_uses=10, capacity=16))

    def test_decryption_keys_for_an_unknown_key_id_is_empty(self):
        p, _ = _provider()
        _run(p.warm([CTX]))
        header = EnvelopeHeader(fmt_ver=1, suite_id=0xFF01,
                                key_id=bytes(16), msg_seed=bytes(32))
        assert list(p.decryption_keys(header)) == []

    def test_missing_index_key_is_not_reported_as_a_cache_miss(self):
        """When the scope lists no such index-key version, no warm() can
        ever fill the cache slot (`_unwrap_scope` unwraps listed versions
        only), so the error must name the configuration instead of
        prescribing "call warm() first" (PR #57 review; cf.
        StaticKeyProvider's message in the TS core)."""
        d = InMemoryKeyDirectory([WrappedKeySet(
            scope=SCOPE, active_version=1,
            versions=[WrappedKeyVersion(version=1, key_id=KEY_ID,
                                        wrapped_dek=wrap(DEK))])])
        p = EnvelopeKeyProvider(
            wrapper=CountingXorWrapper(), directory=d,
            cache=CachePolicy(max_age=timedelta(seconds=60),
                              max_uses=1000, capacity=16))
        _run(p.warm([CTX]))
        with pytest.raises(KeyUnavailable,
                           match="no index key version 1 is registered"):
            p.index_key(CTX.for_index("email"), 1)
        p.encryption_key(CTX)  # the DEK role is warmed and unaffected

    def test_cancelled_warm_caller_does_not_break_the_single_flight(self):
        """A caller cancelled while awaiting warm() (an asyncio.wait_for
        timeout) must not remove the in-flight entry while the unwrap task is
        still running: the next warm() joins that task instead of stampeding
        the KMS with a second concurrent unwrap (docs/09 §8.3; PR #57
        review, defect 1)."""
        async def scenario() -> tuple[int, bytes]:
            gate = asyncio.Event()
            calls = [0]

            class GatedWrapper:
                async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
                    calls[0] += 1
                    await gate.wait()
                    return bytes(b ^ 0x55 for b in wrapped)

            p = EnvelopeKeyProvider(
                wrapper=GatedWrapper(), directory=DIRECTORY,
                cache=CachePolicy(max_age=timedelta(seconds=60),
                                  max_uses=1000, capacity=16))
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(p.warm([CTX]), 0.01)
            second = asyncio.create_task(p.warm([CTX]))
            await asyncio.sleep(0)  # the second warm reaches its join point
            gate.set()
            await second
            return calls[0], p.encryption_key(CTX)[0]

        calls, dek = asyncio.run(scenario())
        assert calls == 2  # ONE unwrap task ran: dek + index key; no stampede
        assert dek == DEK


    def test_concurrent_warm_blocking_from_threads_all_succeed(self):
        """#472: `warm_blocking` runs `asyncio.run`, so each calling thread
        warms on its own event loop. Eight threads warming one tenant
        together, as request threads re-warming after KEY_UNAVAILABLE do,
        must all succeed. Before the fix the single-flight map was keyed by
        scope alone, and seven threads awaited a task attached to another
        thread's loop: a RuntimeError, not a FieldsealError.

        Single-flight holds per event loop (docs/09 §8.3), so each thread
        unwraps for itself: 8 threads, 8 x (dek + index key) unwraps."""
        import threading

        n = 8
        barrier = threading.Barrier(n)
        counter_lock = threading.Lock()
        calls = [0]

        class SlowXorWrapper:
            async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
                with counter_lock:
                    calls[0] += 1
                # Long enough that every thread is inside warm() before
                # the first one finishes.
                await asyncio.sleep(0.2)
                return bytes(b ^ 0x55 for b in wrapped)

        p = EnvelopeKeyProvider(
            wrapper=SlowXorWrapper(), directory=DIRECTORY,
            cache=CachePolicy(max_age=timedelta(seconds=60),
                              max_uses=1000, capacity=16))
        fs = _client(p)
        errors: list[BaseException] = []

        def worker() -> None:
            barrier.wait()
            try:
                fs.warm_blocking([CTX])
            except BaseException as e:  # noqa: BLE001 -- recorded, asserted
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert calls[0] == 2 * n  # dek + index key, once per thread's loop
        assert p.encryption_key(CTX)[0] == DEK

    def test_concurrent_warms_on_one_loop_still_share_one_unwrap(self):
        """#472's fix keys the single-flight by (loop, scope); within one
        loop it still dedupes (docs/09 §8.3)."""
        async def scenario() -> int:
            gate = asyncio.Event()
            calls = [0]

            class GatedWrapper:
                async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
                    calls[0] += 1
                    await gate.wait()
                    return bytes(b ^ 0x55 for b in wrapped)

            p = EnvelopeKeyProvider(
                wrapper=GatedWrapper(), directory=DIRECTORY,
                cache=CachePolicy(max_age=timedelta(seconds=60),
                                  max_uses=1000, capacity=16))
            warms = [asyncio.create_task(p.warm([CTX])) for _ in range(8)]
            await asyncio.sleep(0)
            gate.set()
            await asyncio.gather(*warms)
            return calls[0]

        assert asyncio.run(scenario()) == 2  # dek + index key, once


# -- #471's race, checked in this core -------------------------------------------
#
# In the Java core two concurrent warms of one tenant across a rotation could
# leave writes on an older key, or on a revoked one (#471), because a warm
# there commits the list it read to provider state. This provider keeps no such
# state -- the value path reads the directory on every call and a warm only
# puts what it read -- so a stale warm finishing last changes nothing. These
# cases pin that, with warm A parked between reading the directory and putting
# its keys until warm B has finished. A and B warm on separate threads, each on
# its own loop, as `warm_blocking` does. The one-loop variant, where B would
# have joined A's task, is #498's test below.

KEY_ID_2 = bytes(range(200, 216))
DEK_2 = bytes(range(128, 160))
INDEX_KEY_2 = bytes(range(160, 192))


class _RotatingDirectory:
    def __init__(self, s: WrappedKeySet) -> None:
        self.set = s

    def by_scope(self, scope: bytes) -> WrappedKeySet | None:
        return self.set if scope == self.set.scope else None

    def by_key_id(self, key_id: bytes) -> tuple[bytes, int] | None:
        for v in self.set.versions:
            if v.key_id == key_id:
                return self.set.scope, v.version
        return None


_V1 = WrappedKeyVersion(version=1, key_id=KEY_ID, wrapped_dek=wrap(DEK))
_V2 = WrappedKeyVersion(version=2, key_id=KEY_ID_2, wrapped_dek=wrap(DEK_2))
_IK1 = WrappedIndexKey(version=1, wrapped=wrap(INDEX_KEY))
_IK2 = WrappedIndexKey(version=2, wrapped=wrap(INDEX_KEY_2))

_ROTATIONS = {
    "dek-added": (
        WrappedKeySet(scope=SCOPE, versions=(_V1,), active_version=1,
                      index_keys=(_IK1,)),
        WrappedKeySet(scope=SCOPE, versions=(_V2, _V1), active_version=2,
                      index_keys=(_IK1,))),
    "dek-revoked": (
        WrappedKeySet(scope=SCOPE, versions=(_V1,), active_version=1,
                      index_keys=(_IK1,)),
        WrappedKeySet(scope=SCOPE, versions=(_V2,), active_version=2,
                      index_keys=(_IK1,))),
    "index-key-added": (
        WrappedKeySet(scope=SCOPE, versions=(_V1,), active_version=1,
                      index_keys=(_IK1,)),
        WrappedKeySet(scope=SCOPE, versions=(_V1,), active_version=1,
                      index_keys=(_IK1, _IK2))),
}


@pytest.mark.parametrize("case", sorted(_ROTATIONS))
def test_a_stale_warm_finishing_last_rolls_nothing_back(case: str) -> None:
    import threading

    before, after = _ROTATIONS[case]
    directory = _RotatingDirectory(before)
    a_has_read = threading.Event()
    release_a = threading.Event()
    a_thread: list[threading.Thread] = []

    class ParkingWrapper:
        async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
            if threading.current_thread() in a_thread:
                # Warm A has read the directory: park it until B is done.
                a_has_read.set()
                await asyncio.to_thread(release_a.wait, 5)
            return bytes(b ^ 0x55 for b in wrapped)

    p = EnvelopeKeyProvider(
        wrapper=ParkingWrapper(), directory=directory,
        cache=CachePolicy(max_age=timedelta(seconds=60),
                          max_uses=1000, capacity=16))
    fs = _client(p)
    errors: list[BaseException] = []

    def warm_a() -> None:
        try:
            fs.warm_blocking([CTX])
        except BaseException as e:  # noqa: BLE001 -- recorded, asserted
            errors.append(e)

    a = threading.Thread(target=warm_a)
    a_thread.append(a)
    a.start()
    assert a_has_read.wait(5)
    directory.set = after   # the rotation lands between A's read and A's puts
    fs.warm_blocking([CTX])  # warm B reads the new list and finishes first
    release_a.set()
    a.join(5)
    assert not a.is_alive()
    assert errors == []

    if case == "index-key-added":
        assert p.index_key(CTX.for_index("exact"), 2) == INDEX_KEY_2
        assert p.encryption_key(CTX) == (DEK, KEY_ID)
        return
    # Writes go out under the newest version, and a value written under it
    # decrypts.
    assert p.encryption_key(CTX) == (DEK_2, KEY_ID_2)
    assert fs.decrypt(fs.encrypt(PT, CTX), CTX) == PT
    old = _client(StaticKeyProvider(KEY_ID, DEK, INDEX_KEY)).encrypt(PT, CTX)
    if case == "dek-added":
        assert fs.decrypt(old, CTX) == PT  # v1 is still listed
    else:
        # v1's key_id is no longer listed, so a v1 envelope is
        # KEY_UNAVAILABLE (and A no longer puts v1 back into the cache).
        assert _code_of(lambda: fs.decrypt(old, CTX)) == "KEY_UNAVAILABLE"


@pytest.mark.parametrize("case", sorted(_ROTATIONS))
def test_a_warm_after_a_rotation_does_not_join_a_stale_warm(case: str) -> None:
    """#498: a warm called after a rotation, while a warm that read the old
    list is still unwrapping on the same loop, used to join that warm and
    return without the new version (KEY_UNAVAILABLE until the next warm). It
    joins only a warm that read the set the directory returns now; otherwise
    it starts its own."""
    before, after = _ROTATIONS[case]
    directory = _RotatingDirectory(before)

    async def scenario() -> EnvelopeKeyProvider:
        gate = asyncio.Event()
        a_unwrapping = asyncio.Event()

        class GatedWrapper:
            async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
                if not gate.is_set() and directory.set is before:
                    a_unwrapping.set()
                    await gate.wait()  # holds warm A until B is called
                return bytes(b ^ 0x55 for b in wrapped)

        p = EnvelopeKeyProvider(
            wrapper=GatedWrapper(), directory=directory,
            cache=CachePolicy(max_age=timedelta(seconds=60),
                              max_uses=1000, capacity=16))
        a = asyncio.create_task(p.warm([CTX]))
        await a_unwrapping.wait()  # A has read `before` and is unwrapping
        directory.set = after
        b = asyncio.create_task(p.warm([CTX]))  # B, after the rotation
        # Before the fix B joined A and could not finish until A did; give a
        # fresh B time to finish on its own, then release A.
        await asyncio.wait({b}, timeout=0.2)
        gate.set()
        await asyncio.gather(a, b)
        return p

    p = asyncio.run(scenario())
    if case == "index-key-added":
        assert p.index_key(CTX.for_index("exact"), 2) == INDEX_KEY_2
    else:
        assert p.encryption_key(CTX) == (DEK_2, KEY_ID_2)


@pytest.mark.parametrize("where", ["same-loop", "other-thread"])
def test_a_stale_warm_does_not_evict_the_new_key_from_a_full_cache(
        where: str) -> None:
    """#498 review: a warm that read the set before v1 was revoked and
    finishes after the new warm used to put v1 anyway. With the cache full
    (capacity 2: v2 and the index key) that put evicted v2 by LRU, and
    writes were KEY_UNAVAILABLE until the next warm. A warm now skips a
    version the directory no longer lists. Run on one loop (the slot moved
    to the new warm) and from another thread (a slot of its own)."""
    import threading

    before, after = _ROTATIONS["dek-revoked"]
    directory = _RotatingDirectory(before)
    a_has_read = threading.Event()
    release_a = threading.Event()
    calls: list[bytes] = []

    class ParkingWrapper:
        async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
            calls.append(wrapped)
            if wrapped == _V1.wrapped_dek and not release_a.is_set():
                a_has_read.set()  # A is unwrapping v1: park it
                await asyncio.to_thread(release_a.wait, 5)
            return bytes(b ^ 0x55 for b in wrapped)

    p = EnvelopeKeyProvider(
        wrapper=ParkingWrapper(), directory=directory,
        cache=CachePolicy(max_age=timedelta(seconds=60),
                          max_uses=1000, capacity=2))

    if where == "same-loop":
        async def scenario() -> None:
            a = asyncio.create_task(p.warm([CTX]))
            await asyncio.to_thread(a_has_read.wait, 5)
            directory.set = after
            await p.warm([CTX])  # B: puts v2 and the index key; cache full
            release_a.set()
            await a
        asyncio.run(scenario())
    else:
        fs = _client(p)
        errors: list[BaseException] = []

        def warm_a() -> None:
            try:
                fs.warm_blocking([CTX])
            except BaseException as e:  # noqa: BLE001 -- recorded, asserted
                errors.append(e)

        t = threading.Thread(target=warm_a)
        t.start()
        assert a_has_read.wait(5)
        directory.set = after
        fs.warm_blocking([CTX])
        release_a.set()
        t.join(5)
        assert not t.is_alive()
        assert errors == []

    assert _V1.wrapped_dek in calls  # A did reach v1, so the put was skipped
    assert p.encryption_key(CTX) == (DEK_2, KEY_ID_2)
    assert p.index_key(CTX.for_index("exact"), 1) == INDEX_KEY


# -- construction-time refusals --------------------------------------------------

def test_static_provider_still_enforces_the_sibling_rule():
    with pytest.raises(ConfigurationError):
        StaticKeyProvider(KEY_ID, DEK, DEK)

# -- key-material ownership (docs/09 §8.1; G17, issue #67) ---------------------

class TestKeyMaterialOwnership:
    """docs/09 §8.1: material a provider returns is the provider's. The core
    may not mutate or erase it, and copies first if it wants something to
    erase.

    The Python core cannot violate this on the shipped path -- `bytes` is
    immutable -- but the interface does not require `bytes`, and a provider is
    free to hand back a `bytearray` precisely so that it *could* be erased.
    These tests drive exactly that provider, so the rule is pinned against the
    one shape in which this binding could break it. They mirror
    `providers.test.ts` ("key-material ownership"), where the corresponding
    risk is real because every key is a mutable `Uint8Array`.
    """

    class Borrowing:
        """Hands out references to its own mutable buffers, never copies."""

        def __init__(self) -> None:
            self.dek = bytearray(DEK)
            self.index_material = bytearray(INDEX_KEY)
            self.key_id = bytes(KEY_ID)

        def encryption_key(self, ctx):
            # The bytearray itself, not a copy -- otherwise this provider
            # could not detect the core mutating what it was handed, which is
            # the only thing these tests are for.
            return self.dek, self.key_id

        def decryption_keys(self, header):
            return [self.dek]

        def index_key(self, ctx, version):
            # Spec §8 (#332): the index key's own method, same ownership rule.
            return self.index_material

    def test_encrypt_leaves_the_provider_material_intact(self):
        p = self.Borrowing()
        _client(p).encrypt(PT, CTX)
        assert bytes(p.dek) == DEK
        assert p.key_id == KEY_ID

    def test_a_second_write_still_round_trips(self):
        # The damage would not be visible on the write that caused it.
        p = self.Borrowing()
        c = _client(p)
        c.encrypt(PT, CTX)
        assert c.decrypt(c.encrypt(PT, CTX), CTX) == PT

    def test_decrypt_leaves_the_candidates_intact(self):
        p = self.Borrowing()
        c = _client(p)
        blob = c.encrypt(PT, CTX)
        assert c.decrypt(blob, CTX) == PT
        assert bytes(p.dek) == DEK
        # ... and the same envelope reads again, which it could not if the
        # first read had consumed the key it borrowed.
        assert c.decrypt(blob, CTX) == PT

    def test_blind_index_leaves_the_index_key_intact(self):
        p = self.Borrowing()
        decl = IndexDeclaration(
            table_uuid=CTX.table_uuid, column_uuid=CTX.column_uuid,
            suite_id=0xFF01,
            index_id="exact", idf="hmac-sha512", normalize="identity",
            truncate_bits=15, projected_population=65536)
        c = _client(p, indexes=(decl,))
        ictx = CTX.for_index("exact")
        first = c.blind_index(PT, ictx)
        assert bytes(p.index_material) == INDEX_KEY
        assert c.blind_index(PT, ictx) == first

    def test_record_key_erasure_is_a_no_op_here_and_is_declared(self):
        """docs/09 §3 preamble: a binding whose type is immutable cannot
        perform the erasure steps, MUST say so in its language document, and
        declares it in the report. This asserts the declaration rather than
        the (unobservable) erasure, which is the whole point of G17."""
        from run_vectors import PINNED_DECISIONS
        decl = PINNED_DECISIONS["key-material-ownership"]
        assert "provider-owned" in decl
        assert "Not performed" in decl
        assert "record_key" in decl


# -- docs/10 section 4: warm_blocking (added 2026-08-26) ----------------------
#
# The binding document had specified this method since it was written and the
# implementation did not have it -- the same drift PR #61 found in the
# declaration-time gates. It matters because an EnvelopeKeyProvider deployment
# cannot serve one read until its cache is warm (docs/09 section 8.2 confines
# unwrapping to warm and forbids the value path from blocking on network), and
# WSGI apps and management commands have no loop to await in.

class _CountingWarmProvider(StaticKeyProvider):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.warmed: list[FieldContext] = []

    async def warm(self, contexts):
        self.warmed.extend(contexts)


def _warm_client(provider):
    return Fieldseal(key_provider=provider, allowed_suites={0xFF01},
                     write_suite=0xFF01, arm_provisional_suites=True)


def test_warm_blocking_reaches_the_provider_from_sync_code():
    provider = _CountingWarmProvider(KEY_ID, DEK, INDEX_KEY)
    fs = _warm_client(provider)
    fs.warm_blocking([CTX])
    assert provider.warmed == [CTX]


def test_warm_blocking_is_a_no_op_without_a_provider_warm():
    """docs/09 section 8: warming is never required for correctness, so a
    provider that offers none must not make the call an error."""
    fs = _warm_client(StaticKeyProvider(KEY_ID, DEK, INDEX_KEY))
    fs.warm_blocking([CTX])


def test_warm_blocking_refuses_inside_a_running_loop_rather_than_hanging():
    """Blocking on a coroutine from within the loop that would run it is a
    hang, not a slow call -- and a hang at startup is diagnosed by guesswork.
    """
    fs = _warm_client(_CountingWarmProvider(KEY_ID, DEK, INDEX_KEY))

    async def inside():
        with pytest.raises(ConfigurationError) as e:
            fs.warm_blocking([CTX])
        assert "deadlock" in str(e.value)
        assert "Await warm()" in str(e.value)

    asyncio.run(inside())
