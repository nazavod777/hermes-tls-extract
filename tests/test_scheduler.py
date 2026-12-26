"""Deterministic tests for tls_extract.scheduler."""

from __future__ import annotations

import asyncio
import contextvars
import gc
import random
import weakref
from typing import Any

import pytest

from tls_extract.models import ExtractConfig, FetchResponse
from tls_extract.scheduler import (
    ConditionalCache,
    FetchScheduler,
    SchedulerCancelledError,
    resolve_active_cancel_check,
)


def _make_response(
    url: str = "https://example.com/page",
    *,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    raw_headers: list[tuple[str, str]] | None = None,
    body: bytes = b"hello world",
    etag: str | None = None,
    last_modified: str | None = None,
    elapsed_ms: float = 12.0,
    redirect_chain: list[str] | None = None,
) -> FetchResponse:
    return FetchResponse(
        requested_url=url,
        final_url=url,
        status_code=status_code,
        headers=dict(headers or {}),
        raw_headers=list(raw_headers or []),
        body=body,
        content_type="text/html; charset=utf-8",
        elapsed_ms=elapsed_ms,
        redirect_chain=list(redirect_chain or []),
        etag=etag,
        last_modified=last_modified,
    )


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def test_global_max_concurrency_cap() -> None:
    config = ExtractConfig(max_concurrency=3, max_per_host=5, jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)

    active = 0
    peak = 0
    started = asyncio.Event()
    release = asyncio.Event()

    async def worker(idx: int) -> FetchResponse:
        url = f"https://host-{idx}.example.com/resource"

        async def fetcher(_: dict[str, str]) -> FetchResponse:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            if peak == 3:
                started.set()
            await release.wait()
            active -= 1
            return _make_response(url)

        return await scheduler.schedule(url, fetcher)

    tasks = [asyncio.create_task(worker(i)) for i in range(9)]
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await asyncio.sleep(0.02)
    assert peak == 3
    assert active == 3
    release.set()
    responses = await asyncio.gather(*tasks)
    assert len(responses) == 9
    assert active == 0
    assert peak == 3


async def test_per_host_cap_and_cross_host_parallelism() -> None:
    config = ExtractConfig(max_concurrency=6, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)

    active_by_host: dict[str, int] = {"a.example.com": 0, "b.example.com": 0}
    peak_by_host: dict[str, int] = {"a.example.com": 0, "b.example.com": 0}
    both_hosts_saturated = asyncio.Event()
    release = asyncio.Event()

    async def fetch_host(host: str, idx: int) -> FetchResponse:
        url = f"https://{host}/item-{idx}"

        async def fetcher(_: dict[str, str]) -> FetchResponse:
            active_by_host[host] += 1
            peak_by_host[host] = max(peak_by_host[host], active_by_host[host])
            if (
                active_by_host["a.example.com"] == 2
                and active_by_host["b.example.com"] == 2
            ):
                both_hosts_saturated.set()
            await release.wait()
            active_by_host[host] -= 1
            return _make_response(url)

        return await scheduler.schedule(url, fetcher)

    tasks = [
        *[asyncio.create_task(fetch_host("a.example.com", i)) for i in range(4)],
        *[asyncio.create_task(fetch_host("b.example.com", i)) for i in range(4)],
    ]
    await asyncio.wait_for(both_hosts_saturated.wait(), timeout=2.0)
    await asyncio.sleep(0.02)
    assert peak_by_host == {"a.example.com": 2, "b.example.com": 2}
    release.set()
    await asyncio.gather(*tasks)
    assert active_by_host == {"a.example.com": 0, "b.example.com": 0}


async def test_first_host_request_has_zero_jitter_and_subsequent_jitter() -> None:
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    config = ExtractConfig(
        max_concurrency=2,
        max_per_host=2,
        jitter_min_s=0.1,
        jitter_max_s=0.3,
        cache_ttl_s=0.0,
    )
    scheduler = FetchScheduler(config, rng=random.Random(42), sleep_fn=fake_sleep)

    async def ok_fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://alpha.example.com/1")

    await scheduler.schedule("https://alpha.example.com/1", ok_fetcher)
    assert sleeps == []

    # Different host is also first-time -> zero jitter.
    await scheduler.schedule("https://beta.example.com/1", ok_fetcher)
    assert sleeps == []

    # Subsequent request to alpha (different URL path, normalized uppercase host) -> jittered.
    await scheduler.schedule("https://ALPHA.EXAMPLE.COM/2", ok_fetcher)
    assert len(sleeps) == 1
    assert 0.1 <= sleeps[0] <= 0.3

    await scheduler.schedule("https://alpha.example.com/3", ok_fetcher)
    assert len(sleeps) == 2
    assert 0.1 <= sleeps[1] <= 0.3


async def test_single_flight_five_concurrent_waiters_trigger_one_fetch() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    calls = 0
    entered = asyncio.Event()
    release = asyncio.Event()

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        return _make_response(
            "https://example.com/shared",
            headers={"X-Origin": "live"},
            raw_headers=[("X-Origin", "live")],
            redirect_chain=["https://example.com/start"],
        )

    tasks = [
        asyncio.create_task(scheduler.schedule("https://example.com/shared", fetcher))
        for _ in range(5)
    ]
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    release.set()
    results = await asyncio.gather(*tasks)

    assert calls == 1
    assert len(results) == 5
    # Verify sibling responses and cached entry are isolated copies.
    results[0].headers["X-Origin"] = "mutated"
    results[0].raw_headers.append(("X-Mutated", "1"))
    results[0].redirect_chain.append("https://evil.example")

    assert results[1].headers["X-Origin"] == "live"
    assert results[1].raw_headers == [("X-Origin", "live")]
    assert results[1].redirect_chain == ["https://example.com/start"]

    cached = await scheduler.schedule("https://example.com/shared", fetcher)
    assert calls == 1
    assert cached.from_cache is True
    assert cached.headers["X-Origin"] == "live"
    assert cached.raw_headers == [("X-Origin", "live")]
    assert cached.redirect_chain == ["https://example.com/start"]


async def test_single_flight_cancel_one_waiter_keeps_shared_fetch_alive() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    entered = asyncio.Event()
    release = asyncio.Event()
    shared_cancelled = False
    calls = 0

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls, shared_cancelled
        calls += 1
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            shared_cancelled = True
            raise
        return _make_response("https://example.com/ref", body=b"survivor")

    waiter_1 = asyncio.create_task(scheduler.schedule("https://example.com/ref", fetcher))
    waiter_2 = asyncio.create_task(scheduler.schedule("https://example.com/ref", fetcher))
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    waiter_1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter_1

    assert shared_cancelled is False
    release.set()
    res_2 = await waiter_2
    assert calls == 1
    assert res_2.body == b"survivor"
    assert shared_cancelled is False


async def test_single_flight_cancel_all_waiters_cancels_underlying_fetch() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    entered = asyncio.Event()
    release = asyncio.Event()
    underlying_cancelled = asyncio.Event()

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            underlying_cancelled.set()
            raise
        return _make_response("https://example.com/abort")

    waiter_1 = asyncio.create_task(scheduler.schedule("https://example.com/abort", fetcher))
    waiter_2 = asyncio.create_task(scheduler.schedule("https://example.com/abort", fetcher))
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    waiter_1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter_1
    assert underlying_cancelled.is_set() is False

    waiter_2.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter_2
    await asyncio.wait_for(underlying_cancelled.wait(), timeout=2.0)

    # Subsequent call after cancellation starts cleanly and succeeds.
    async def ok_fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://example.com/abort", body=b"fresh")

    res = await scheduler.schedule("https://example.com/abort", ok_fetcher)
    assert res.body == b"fresh"


async def test_sensitive_and_bypass_requests_never_coalesce_or_cache() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    calls = 0
    both_entered = asyncio.Event()
    release = asyncio.Event()

    async def fetcher(label: str, cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls
        assert cond_headers == {}
        calls += 1
        if calls == 2:
            both_entered.set()
        await release.wait()
        return _make_response("https://example.com/secret", body=label.encode(), etag='"s1"')

    t_auth = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/secret",
            lambda h: fetcher("auth", h),
            had_sensitive_headers=True,
        )
    )
    t_anon = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/secret",
            lambda h: fetcher("anon", h),
            had_sensitive_headers=False,
        )
    )
    await asyncio.wait_for(both_entered.wait(), timeout=2.0)
    release.set()
    r_auth, r_anon = await asyncio.gather(t_auth, t_anon)
    assert calls == 2
    assert r_auth.body == b"auth"
    assert r_anon.body == b"anon"

    # A second sensitive request bypasses the anon cached entry and does not cache.
    async def sensitive_only(cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls
        assert cond_headers == {}
        calls += 1
        return _make_response("https://example.com/private-only", body=b"tok")

    r_priv = await scheduler.schedule(
        "https://example.com/private-only",
        sensitive_only,
        had_sensitive_headers=True,
    )
    assert r_priv.body == b"tok"
    assert scheduler.cache.get_fresh(ConditionalCache.make_key("https://example.com/private-only")) is None

    # bypass_cache also skips cache read/write and single-flight.
    bypass_calls = 0

    async def bypass_fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal bypass_calls
        bypass_calls += 1
        return _make_response("https://example.com/secret", body=b"bypassed")

    r_bypass = await scheduler.schedule(
        "https://example.com/secret",
        bypass_fetcher,
        bypass_cache=True,
    )
    assert bypass_calls == 1
    assert r_bypass.from_cache is False
    assert r_bypass.body == b"bypassed"


def test_conditional_cache_policies_and_lru_eviction() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=2, clock=clock)

    key_a = ConditionalCache.make_key("https://Example.COM:443/a#frag", profile="chrome", proxy_key="p1")
    key_b = ConditionalCache.make_key("https://example.com/b")
    key_c = ConditionalCache.make_key("https://example.com/c")
    assert key_a == ConditionalCache.make_key("https://example.com/a", profile="CHROME", proxy_key="p1")
    assert "p1" not in key_a
    assert len(key_a) == 64

    # Sensitive request headers, non-200, no-store, private, no-cache/max-age=0 without validator rejected.
    assert cache.put("k1", _make_response(), had_sensitive_request_headers=True) is False
    assert cache.put("k2", _make_response(status_code=404)) is False
    assert cache.put("k3", _make_response(headers={"Cache-Control": "no-store"})) is False
    assert cache.put("k4", _make_response(headers={"Cache-Control": "private, max-age=30"})) is False
    assert cache.put("k5", _make_response(headers={"Cache-Control": "no-cache"})) is False
    assert cache.put("k6", _make_response(headers={"Cache-Control": "max-age=0"})) is False
    assert len(cache) == 0

    # Zero-capacity or zero-TTL cache never stores.
    assert ConditionalCache(ttl_s=0.0, max_entries=10, clock=clock).put("x", _make_response()) is False
    assert ConditionalCache(ttl_s=10.0, max_entries=0, clock=clock).put("x", _make_response()) is False

    # no-cache with validator is stored with expires_at == now (immediately requires revalidation).
    assert cache.put(
        key_a,
        _make_response(headers={"Cache-Control": "no-cache", "ETag": '"v1"'}, body=b"A"),
    )
    assert cache.get_fresh(key_a) is None
    reval_a = cache.get_revalidator(key_a)
    assert reval_a is not None
    assert ConditionalCache.build_conditional_headers(reval_a) == {"If-None-Match": '"v1"'}

    # Multi-header raw_headers catches restrictive directives even if headers dict only kept one.
    assert (
        cache.put(
            "raw-private",
            _make_response(
                headers={"Cache-Control": "max-age=60"},
                raw_headers=[("Cache-Control", "private"), ("Cache-Control", "max-age=60")],
            ),
        )
        is False
    )

    # max-age caps TTL below default ttl_s.
    assert cache.put(key_b, _make_response(headers={"Cache-Control": "max-age=10"}, body=b"B"))
    assert len(cache) == 2

    # Touch key_a via revalidator so key_b becomes LRU and gets evicted when key_c is inserted.
    assert cache.get_revalidator(key_a) is not None
    assert cache.put(key_c, _make_response(headers={"Cache-Control": "max-age=300"}, body=b"C"))
    assert len(cache) == 2
    assert cache.get_fresh(key_b) is None
    assert cache.get_revalidator(key_a) is not None
    fresh_c = cache.get_fresh(key_c)
    assert fresh_c is not None
    assert fresh_c.response.from_cache is True
    assert fresh_c.expires_at == clock.now + 60.0

    # Mutating returned cache hit does not corrupt cached entry.
    fresh_c.response.headers["X-Test"] = "dirty"
    fresh_c2 = cache.get_fresh(key_c)
    assert fresh_c2 is not None
    assert "X-Test" not in fresh_c2.response.headers

    # Stale entry without validator is removed by get_revalidator.
    clock.advance(61.0)
    assert cache.get_revalidator(key_c) is None
    assert len(cache) == 1

    cache.clear()
    assert len(cache) == 0


async def test_stale_revalidation_304_refreshes_cache_and_handles_no_store_304() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=16, clock=clock)
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config, cache=cache, clock=clock)

    url = "https://example.com/article"
    seen_cond_headers: list[dict[str, str]] = []
    mode = "initial"

    async def fetcher(cond_headers: dict[str, str]) -> FetchResponse:
        seen_cond_headers.append(dict(cond_headers))
        if mode == "initial":
            return _make_response(
                url,
                body=b"original body",
                headers={
                    "Cache-Control": "max-age=5",
                    "ETag": '"v1"',
                    "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
                },
                elapsed_ms=100.0,
            )
        if mode == "304_ok":
            return _make_response(
                url,
                status_code=304,
                body=b"",
                headers={"Cache-Control": "max-age=20", "ETag": '"v2"'},
                elapsed_ms=7.5,
            )
        return _make_response(
            url,
            status_code=304,
            body=b"",
            headers={"Cache-Control": "no-store"},
            elapsed_ms=4.0,
        )

    r1 = await scheduler.schedule(url, fetcher)
    assert r1.body == b"original body"
    assert r1.from_cache is False
    assert r1.not_modified is False
    assert seen_cond_headers[-1] == {}

    # Advance past max-age=5 so entry becomes stale and sends conditional headers.
    clock.advance(6.0)
    mode = "304_ok"
    r2 = await scheduler.schedule(url, fetcher)
    assert seen_cond_headers[-1] == {
        "If-None-Match": '"v1"',
        "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT",
    }
    assert r2.status_code == 200
    assert r2.body == b"original body"
    assert r2.from_cache is True
    assert r2.not_modified is True
    assert r2.elapsed_ms == 7.5
    assert r2.etag == '"v2"'

    # Now fresh for 20s -> served straight from cache with zero fetcher calls.
    clock.advance(10.0)
    count_before = len(seen_cond_headers)
    r3 = await scheduler.schedule(url, fetcher)
    assert len(seen_cond_headers) == count_before
    assert r3.from_cache is True
    assert r3.body == b"original body"

    # Advance past refreshed TTL; 304 with no-store evicts cached entry while reconstructing 200 body.
    clock.advance(11.0)
    mode = "304_no_store"
    r4 = await scheduler.schedule(url, fetcher)
    assert r4.status_code == 200
    assert r4.body == b"original body"
    assert r4.from_cache is True
    assert r4.not_modified is True
    assert r4.elapsed_ms == 4.0
    assert r4.headers["Cache-Control"] == "no-store"
    assert len(cache) == 0


async def test_cooperative_cancellation_and_jitter_cancel() -> None:
    cancelled = True
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    config = ExtractConfig(jitter_min_s=0.1, jitter_max_s=0.2, cache_ttl_s=0.0)
    scheduler = FetchScheduler(config, sleep_fn=fake_sleep)

    async def never_called(_: dict[str, str]) -> FetchResponse:
        raise AssertionError("fetcher must not be called when cancelled")

    with pytest.raises(SchedulerCancelledError):
        await scheduler.schedule(
            "https://example.com/cancel",
            never_called,
            is_cancelled=lambda: cancelled,
        )

    # First non-cancelled call marks host seen; second cancels during jitter before fetcher runs.
    cancelled = False

    async def ok_fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://example.com/cancel")

    await scheduler.schedule("https://example.com/cancel", ok_fetcher)

    async def cancelling_sleep(delay: float) -> None:
        nonlocal cancelled
        sleeps.append(delay)
        cancelled = True

    scheduler_2 = FetchScheduler(config, sleep_fn=cancelling_sleep)
    await scheduler_2.schedule("https://example.com/cancel", ok_fetcher)
    with pytest.raises(SchedulerCancelledError):
        await scheduler_2.schedule(
            "https://example.com/cancel",
            never_called,
            is_cancelled=lambda: cancelled,
        )
    assert len(sleeps) == 1


def test_cross_event_loop_reuse() -> None:
    config = ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)

    async def run_once(path: str) -> FetchResponse:
        url = f"https://example.com/{path}"
        return await scheduler.schedule(url, lambda _: _return_async(_make_response(url, body=path.encode())))

    async def _return_async(resp: FetchResponse) -> FetchResponse:
        await asyncio.sleep(0)
        return resp

    res1 = asyncio.run(run_once("first"))
    res2 = asyncio.run(run_once("second"))
    res1_cached = asyncio.run(run_once("first"))

    assert res1.body == b"first"
    assert res2.body == b"second"
    assert res1_cached.from_cache is True
    assert res1_cached.body == b"first"


async def test_run_batch_preserves_order_and_respects_cancellation() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)

    async def worker(val: int) -> int | None:
        # Finish out of order deliberately.
        await asyncio.sleep((4 - val) * 0.005)
        if val == 2:
            raise ValueError("boom")
        return val * 10

    results = await scheduler.run_batch([0, 1, 2, 3], worker, return_exceptions=True)
    assert results[0] == 0
    assert results[1] == 10
    assert isinstance(results[2], ValueError)
    assert results[3] == 30

    # Verify SchedulerCancelledError is a regular Exception (not BaseException-only).
    assert issubclass(SchedulerCancelledError, Exception)

    # Stop spawning new items once is_cancelled flips True.
    async def tracking_worker(val: int) -> int:
        return val * 2

    checks = 0

    def cancel_on_third() -> bool:
        nonlocal checks
        checks += 1
        return checks >= 3

    partial = await scheduler.run_batch(
        [1, 2, 3, 4],
        tracking_worker,
        return_exceptions=True,
        is_cancelled=cancel_on_third,
    )
    assert partial[0] == 2
    assert partial[1] == 4
    assert isinstance(partial[2], SchedulerCancelledError)
    assert isinstance(partial[3], SchedulerCancelledError)

    with pytest.raises(SchedulerCancelledError):
        await scheduler.run_batch(
            [1, 2, 3],
            tracking_worker,
            return_exceptions=False,
            is_cancelled=lambda: True,
        )

    ordered = await scheduler.run_batch([1, 2, 3], tracking_worker, return_exceptions=False)
    assert ordered == [2, 4, 6]

    assert await scheduler.run_batch([], tracking_worker) == []


def test_conditional_cache_quoted_and_edge_cache_control() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=8, clock=clock)

    assert cache.put(
        "quoted-no-cache",
        _make_response(
            headers={
                "Cache-Control": 'no-cache="Set-Cookie, X-Foo", max-age=30',
                "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
            }
        ),
    )
    assert cache.get_fresh("quoted-no-cache") is None
    reval = cache.get_revalidator("quoted-no-cache")
    assert reval is not None
    assert ConditionalCache.build_conditional_headers(reval) == {
        "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT"
    }

    assert cache.put(
        "quoted-max-age",
        _make_response(headers={"Cache-Control": 'public, max-age="15"'}),
    )
    fresh = cache.get_fresh("quoted-max-age")
    assert fresh is not None
    assert fresh.expires_at == clock.now + 15.0

    assert cache.put("neg-age-no-val", _make_response(headers={"Cache-Control": "max-age=-5"})) is False
    assert cache.put(
        "neg-age-with-val",
        _make_response(headers={"Cache-Control": "max-age=-5", "ETag": '"n1"'}),
    )
    assert cache.get_fresh("neg-age-with-val") is None
    assert cache.get_revalidator("neg-age-with-val") is not None

    # 304 with no-cache keeps entry for revalidation with expires_at == now and preserves body.
    refreshed = cache.refresh_not_modified(
        "neg-age-with-val",
        _make_response(status_code=304, body=b"", headers={"Cache-Control": "no-cache"}, elapsed_ms=3.5),
    )
    assert refreshed is not None
    assert refreshed.from_cache is True
    assert refreshed.not_modified is True
    assert refreshed.elapsed_ms == 3.5
    assert refreshed.body == b"hello world"
    assert cache.get_fresh("neg-age-with-val") is None
    assert cache.get_revalidator("neg-age-with-val") is not None


async def test_single_flight_waiter_cancellation_does_not_trip_shared_cancel_check() -> None:
    jitter_entered = asyncio.Event()
    jitter_release = asyncio.Event()

    async def gated_sleep(_: float) -> None:
        jitter_entered.set()
        await jitter_release.wait()

    config = ExtractConfig(jitter_min_s=0.1, jitter_max_s=0.1, cache_ttl_s=0.0)
    scheduler = FetchScheduler(config, sleep_fn=gated_sleep)
    # Prime host so next request enters jitter sleep.
    await scheduler.schedule(
        "https://example.com/prime",
        lambda _: asyncio.sleep(0, result=_make_response("https://example.com/prime")),
    )

    w1_cancelled = False

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://example.com/coop", body=b"ok")

    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/coop",
            fetcher,
            dedup_key="shared-coop-key",
            is_cancelled=lambda: w1_cancelled,
        )
    )
    t2 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/coop",
            fetcher,
            dedup_key="shared-coop-key",
            is_cancelled=None,
        )
    )
    await asyncio.wait_for(jitter_entered.wait(), timeout=2.0)
    w1_cancelled = True
    jitter_release.set()
    with pytest.raises(SchedulerCancelledError):
        await t1
    r2 = await t2
    assert r2.body == b"ok"


async def test_jitter_does_not_hold_global_concurrency_slot() -> None:
    jitter_entered = asyncio.Event()
    jitter_release = asyncio.Event()

    async def gated_sleep(_: float) -> None:
        jitter_entered.set()
        await jitter_release.wait()

    config = ExtractConfig(
        max_concurrency=1,
        max_per_host=1,
        jitter_min_s=0.1,
        jitter_max_s=0.1,
        cache_ttl_s=0.0,
    )
    scheduler = FetchScheduler(config, sleep_fn=gated_sleep)

    # Prime host A so its second request enters jitter sleep.
    await scheduler.schedule(
        "https://alpha.example.com/1",
        lambda _: asyncio.sleep(0, result=_make_response("https://alpha.example.com/1")),
    )

    task_a = asyncio.create_task(
        scheduler.schedule(
            "https://alpha.example.com/2",
            lambda _: asyncio.sleep(0, result=_make_response("https://alpha.example.com/2", body=b"A2")),
        )
    )
    await asyncio.wait_for(jitter_entered.wait(), timeout=2.0)

    # Host B must acquire the sole global_sem slot and finish while host A is sleeping jitter.
    res_b = await asyncio.wait_for(
        scheduler.schedule(
            "https://beta.example.com/1",
            lambda _: asyncio.sleep(0, result=_make_response("https://beta.example.com/1", body=b"B1")),
        ),
        timeout=1.0,
    )
    assert res_b.body == b"B1"

    jitter_release.set()
    res_a = await task_a
    assert res_a.body == b"A2"


async def test_host_semaphores_evicted_when_idle_and_seen_hosts_bounded() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0)
    scheduler = FetchScheduler(config)

    async def ok_fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://example.com/ok")

    for idx in range(2100):
        await scheduler.schedule(f"https://h{idx}.example.com/x", ok_fetcher)

    loop = asyncio.get_running_loop()
    assert loop not in scheduler._loop_states
    assert len(scheduler._seen_hosts) == 2048
    assert "h0.example.com" not in scheduler._seen_hosts
    assert "h2099.example.com" in scheduler._seen_hosts


async def test_304_cache_control_merge_preserves_and_replaces() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=8, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)

    url_keep = "https://example.com/keep-no-cache"
    calls_keep = 0

    async def fetcher_keep(cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls_keep
        calls_keep += 1
        if calls_keep == 1:
            return _make_response(
                url_keep,
                body=b"v1-body",
                headers={"Cache-Control": "no-cache", "ETag": '"e1"'},
                raw_headers=[("Cache-Control", "no-cache"), ("ETag", '"e1"')],
            )
        assert cond_headers == {"If-None-Match": '"e1"'}
        return _make_response(url_keep, status_code=304, body=b"", headers={}, elapsed_ms=2.0)

    r1 = await scheduler.schedule(url_keep, fetcher_keep)
    r2 = await scheduler.schedule(url_keep, fetcher_keep)
    r3 = await scheduler.schedule(url_keep, fetcher_keep)
    assert calls_keep == 3
    assert [r1.body, r2.body, r3.body] == [b"v1-body", b"v1-body", b"v1-body"]
    assert r2.from_cache is True and r2.not_modified is True
    assert r3.from_cache is True and r3.not_modified is True

    # 304 WITH Cache-Control: max-age=12 replaces stored headers AND raw_headers and caches for 12s.
    url_replace = "https://example.com/replace-cc"
    calls_replace = 0

    async def fetcher_replace(cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls_replace
        calls_replace += 1
        if calls_replace == 1:
            return _make_response(
                url_replace,
                body=b"rep-body",
                headers={"Cache-Control": "no-cache", "ETag": '"r1"'},
                raw_headers=[("Cache-Control", "no-cache"), ("ETag", '"r1"')],
            )
        assert cond_headers == {"If-None-Match": '"r1"'}
        return _make_response(
            url_replace,
            status_code=304,
            body=b"",
            headers={"Cache-Control": "max-age=12", "ETag": '"r2"'},
            raw_headers=[("Cache-Control", "max-age=12"), ("ETag", '"r2"')],
            elapsed_ms=3.0,
        )

    await scheduler.schedule(url_replace, fetcher_replace)
    refreshed = await scheduler.schedule(url_replace, fetcher_replace)
    assert calls_replace == 2
    assert refreshed.status_code == 200
    assert refreshed.body == b"rep-body"
    assert refreshed.headers["Cache-Control"] == "max-age=12"
    assert ("Cache-Control", "max-age=12") in refreshed.raw_headers
    assert ("Cache-Control", "no-cache") not in refreshed.raw_headers
    assert refreshed.headers["ETag"] == '"r2"'
    assert ("ETag", '"r2"') in refreshed.raw_headers

    clock.advance(11.0)
    hit = await scheduler.schedule(url_replace, fetcher_replace)
    assert calls_replace == 2
    assert hit.from_cache is True
    assert hit.body == b"rep-body"

    clock.advance(2.0)
    assert cache.get_fresh(ConditionalCache.make_key(url_replace)) is None


async def test_304_evicted_during_revalidation_still_returns_200_body() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=1, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)

    url_a = "https://example.com/a"
    url_b = "https://example.com/b"
    reval_entered = asyncio.Event()
    release_reval = asyncio.Event()

    async def fetch_a_initial(_: dict[str, str]) -> FetchResponse:
        return _make_response(
            url_a,
            body=b"full-body-a",
            headers={"Cache-Control": "no-cache", "ETag": '"a1"'},
        )

    async def fetch_a_304(cond_headers: dict[str, str]) -> FetchResponse:
        assert cond_headers == {"If-None-Match": '"a1"'}
        reval_entered.set()
        await release_reval.wait()
        return _make_response(
            url_a,
            status_code=304,
            body=b"",
            headers={"Cache-Control": "max-age=30"},
            elapsed_ms=6.0,
        )

    async def fetch_b(_: dict[str, str]) -> FetchResponse:
        return _make_response(url_b, body=b"body-b")

    await scheduler.schedule(url_a, fetch_a_initial)
    task_a = asyncio.create_task(scheduler.schedule(url_a, fetch_a_304))
    await asyncio.wait_for(reval_entered.wait(), timeout=2.0)

    # Evict url_a from max_entries=1 cache while its 304 revalidation is in-flight.
    await scheduler.schedule(url_b, fetch_b)
    assert cache.get_fresh(ConditionalCache.make_key(url_b)) is not None

    release_reval.set()
    res_a = await task_a
    assert res_a.status_code == 200
    assert res_a.body == b"full-body-a"
    assert res_a.from_cache is True
    assert res_a.not_modified is True
    assert res_a.elapsed_ms == 6.0
    assert res_a.headers["Cache-Control"] == "max-age=30"
    assert len(cache) == 1
    assert cache.get_fresh(ConditionalCache.make_key(url_a)) is not None


async def test_304_no_store_evicts_cache_and_reconstructs_200_body() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=4, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)
    url = "https://example.com/no-store-304"

    await scheduler.schedule(
        url,
        lambda _: asyncio.sleep(
            0,
            result=_make_response(
                url,
                body=b"keep-for-caller",
                headers={"Cache-Control": "no-cache", "ETag": '"ns1"'},
            ),
        ),
    )
    res = await scheduler.schedule(
        url,
        lambda _: asyncio.sleep(
            0,
            result=_make_response(
                url,
                status_code=304,
                body=b"",
                headers={"Cache-Control": "no-store"},
                elapsed_ms=2.5,
            ),
        ),
    )
    assert res.status_code == 200
    assert res.body == b"keep-for-caller"
    assert res.from_cache is True
    assert res.not_modified is True
    assert res.elapsed_ms == 2.5
    assert res.headers["Cache-Control"] == "no-store"
    assert len(cache) == 0


def test_closed_event_loops_not_retained_under_contention() -> None:
    config = ExtractConfig(max_concurrency=1, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    loop_refs: list[weakref.ReferenceType[asyncio.AbstractEventLoop]] = []

    async def contended_round(round_idx: int) -> None:
        loop_refs.append(weakref.ref(asyncio.get_running_loop()))

        async def work(item: int) -> FetchResponse:
            url = f"https://r{round_idx}-{item}.example.com/page"

            async def fetcher(_: dict[str, str]) -> FetchResponse:
                await asyncio.sleep(0.002)
                return _make_response(url)

            return await scheduler.schedule(url, fetcher)

        await asyncio.gather(*(work(i) for i in range(3)))

    for idx in range(4):
        asyncio.run(contended_round(idx))

    gc.collect()
    assert len(scheduler._loop_states) == 0
    assert sum(1 for ref in loop_refs if ref() is not None) == 0


async def test_run_batch_bounds_concurrency_to_max_concurrency() -> None:
    config = ExtractConfig(max_concurrency=2, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    active = 0
    peak = 0

    async def worker(val: int) -> int:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.005)
        active -= 1
        return val * 3

    results = await scheduler.run_batch(list(range(20)), worker, return_exceptions=False)
    assert results == [i * 3 for i in range(20)]
    assert peak == 2


async def test_post_fetcher_cancellation_across_all_modes() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)

    # 1. Regular single-waiter cancelled during fetcher -> nothing cached.
    s1 = FetchScheduler(config)
    c1 = False

    async def f1(_: dict[str, str]) -> FetchResponse:
        nonlocal c1
        c1 = True
        return _make_response("https://example.com/m1", body=b"should-not-cache")

    with pytest.raises(SchedulerCancelledError):
        await s1.schedule("https://example.com/m1", f1, is_cancelled=lambda: c1)
    assert len(s1.cache) == 0

    # 2. Regular two-waiters: W1 cancels during fetcher, W2 survives and gets cached response.
    s2 = FetchScheduler(config)
    w1_cancel = False
    entered = asyncio.Event()
    release = asyncio.Event()

    async def f2(_: dict[str, str]) -> FetchResponse:
        entered.set()
        await release.wait()
        return _make_response("https://example.com/m2", body=b"shared-ok")

    t1 = asyncio.create_task(
        s2.schedule("https://example.com/m2", f2, is_cancelled=lambda: w1_cancel)
    )
    t2 = asyncio.create_task(s2.schedule("https://example.com/m2", f2, is_cancelled=None))
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    w1_cancel = True
    release.set()
    with pytest.raises(SchedulerCancelledError):
        await t1
    r2 = await t2
    assert r2.body == b"shared-ok"
    assert s2.cache.get_fresh(ConditionalCache.make_key("https://example.com/m2")) is not None

    # 3. bypass_cache=True cancelled during fetcher -> raises SchedulerCancelledError.
    s3 = FetchScheduler(config)
    c3 = False

    async def f3(_: dict[str, str]) -> FetchResponse:
        nonlocal c3
        c3 = True
        return _make_response("https://example.com/m3")

    with pytest.raises(SchedulerCancelledError):
        await s3.schedule("https://example.com/m3", f3, bypass_cache=True, is_cancelled=lambda: c3)
    assert len(s3.cache) == 0

    # 4. had_sensitive_headers=True cancelled during fetcher -> raises SchedulerCancelledError.
    s4 = FetchScheduler(config)
    c4 = False

    async def f4(_: dict[str, str]) -> FetchResponse:
        nonlocal c4
        c4 = True
        return _make_response("https://example.com/m4")

    with pytest.raises(SchedulerCancelledError):
        await s4.schedule(
            "https://example.com/m4",
            f4,
            had_sensitive_headers=True,
            is_cancelled=lambda: c4,
        )
    assert len(s4.cache) == 0


def test_eager_task_factory_compatibility() -> None:
    def _custom_eager_factory(
        loop: asyncio.AbstractEventLoop,
        coro: object,
        **kwargs: Any,
    ) -> asyncio.Future[object]:
        # Eagerly step the coroutine synchronously with a per-task Context like Python 3.12's eager_task_factory.
        class _EagerFuture(asyncio.Future[object]):
            def __init__(self) -> None:
                super().__init__(loop=loop)
                self._name = "eager"

            def get_name(self) -> str:
                return self._name

            def set_name(self, value: Any) -> None:
                self._name = str(value)

        fut: asyncio.Future[object] = _EagerFuture()
        raw_ctx = kwargs.get("context")
        ctx = raw_ctx if raw_ctx is not None else contextvars.copy_context()

        def _step(val: object = None, exc: BaseException | None = None) -> None:
            try:
                nxt = coro.throw(exc) if exc is not None else coro.send(val)  # type: ignore[attr-defined]
            except StopIteration as stop:
                if not fut.done():
                    fut.set_result(stop.value)
            except (Exception, asyncio.CancelledError) as err:  # noqa: BLE001
                if not fut.done():
                    fut.set_exception(err)
            else:
                if isinstance(nxt, asyncio.Future):
                    def _on_next(done: asyncio.Future[object]) -> None:
                        if done.cancelled():
                            _step(exc=asyncio.CancelledError())
                        elif done.exception() is not None:
                            _step(exc=done.exception())
                        else:
                            _step(done.result())

                    nxt.add_done_callback(_on_next, context=ctx)
                else:
                    loop.call_soon(_step, context=ctx)

        ctx.run(_step)
        return fut

    factories = [_custom_eager_factory]
    if hasattr(asyncio, "eager_task_factory"):
        factories.append(asyncio.eager_task_factory)

    for factory in factories:
        async def _run(task_factory: object = factory) -> None:
            loop = asyncio.get_running_loop()
            loop.set_task_factory(task_factory)  # type: ignore[arg-type]
            try:
                scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0))
                calls = 0

                async def sync_fetcher(_: dict[str, str]) -> FetchResponse:
                    nonlocal calls
                    calls += 1
                    return _make_response("https://example.com/eager", body=b"eager-ok")

                res = await scheduler.schedule("https://example.com/eager", sync_fetcher)
                assert res.body == b"eager-ok"
                assert calls == 1
                assert len(scheduler._loop_states) == 0

                # Also exercise eager start that suspends mid-flight and coalesces a second waiter.
                entered = asyncio.Event()
                release = asyncio.Event()
                slow_calls = 0

                async def slow_fetcher(_: dict[str, str]) -> FetchResponse:
                    nonlocal slow_calls
                    slow_calls += 1
                    entered.set()
                    await release.wait()
                    return _make_response("https://example.com/eager-slow", body=b"slow-ok")

                t1 = asyncio.create_task(scheduler.schedule("https://example.com/eager-slow", slow_fetcher))
                # Pre-registration start gate holds slow_fetcher until after task registration.
                assert entered.is_set() is False
                await asyncio.wait_for(entered.wait(), timeout=2.0)
                t2 = asyncio.create_task(scheduler.schedule("https://example.com/eager-slow", slow_fetcher))
                release.set()
                r1, r2 = await asyncio.gather(t1, t2)
                assert slow_calls == 1
                assert r1.body == b"slow-ok"
                assert r2.body == b"slow-ok"
                assert len(scheduler._loop_states) == 0
            finally:
                loop.set_task_factory(None)

        asyncio.run(_run())


async def test_redirected_response_never_revalidates_against_origin_url() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=8, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)

    req_url = "https://origin.example.com/go"
    final_url = "https://target.example.com/dest"

    # no-cache / max-age=0 redirected responses are NOT cached even if they carry ETag/Last-Modified.
    assert (
        cache.put(
            "redir-no-cache",
            FetchResponse(
                requested_url=req_url,
                final_url=final_url,
                status_code=200,
                headers={"Cache-Control": "no-cache", "ETag": '"final"'},
                body=b"dest",
                redirect_chain=[req_url],
                etag='"final"',
            ),
        )
        is False
    )

    # Normal TTL-cacheable redirected response serves fresh hits, but drops validators on expiry.
    seen_cond_headers: list[dict[str, str]] = []
    calls = 0

    async def fetcher(cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        seen_cond_headers.append(dict(cond_headers))
        if calls == 1:
            return FetchResponse(
                requested_url=req_url,
                final_url=final_url,
                status_code=200,
                headers={
                    "Cache-Control": "max-age=5",
                    "ETag": '"final"',
                    "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
                },
                body=b"target-body",
                redirect_chain=[req_url],
                etag='"final"',
                last_modified="Wed, 21 Oct 2015 07:28:00 GMT",
            )
        # Origin returns 304 (must NOT be treated as a valid match for target-body).
        return FetchResponse(
            requested_url=req_url,
            final_url=req_url,
            status_code=304,
            body=b"",
        )

    r1 = await scheduler.schedule(req_url, fetcher)
    assert r1.body == b"target-body"
    # Fresh hit succeeds without hitting fetcher.
    r_fresh = await scheduler.schedule(req_url, fetcher)
    assert calls == 1
    assert r_fresh.from_cache is True
    assert r_fresh.body == b"target-body"

    # Once stale, entry is dropped rather than sending target's ETag/Last-Modified to origin.
    clock.advance(6.0)
    r2 = await scheduler.schedule(req_url, fetcher)
    assert calls == 2
    assert seen_cond_headers == [{}, {}]
    assert r2.status_code == 304
    assert r2.body == b""
    assert len(cache) == 0


async def test_redirected_entry_defensively_dropped_by_get_revalidator_and_build_headers() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=4, clock=clock)
    redir_resp = FetchResponse(
        requested_url="https://origin.example.com/start",
        final_url="https://other.example.com/end",
        status_code=200,
        body=b"other",
        etag='"e-other"',
    )
    from tls_extract.scheduler import CacheEntry

    entry = CacheEntry(
        key="manual",
        url=redir_resp.final_url,
        response=redir_resp,
        stored_at=clock.now,
        expires_at=clock.now - 1.0,
        etag='"e-other"',
    )
    assert ConditionalCache.build_conditional_headers(entry) == {}
    cache._entries["manual"] = entry
    assert cache.get_revalidator("manual") is None
    assert "manual" not in cache._entries


async def test_304_multi_header_cache_control_not_duplicated() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=8, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)
    url = "https://example.com/multi-cc"

    await scheduler.schedule(
        url,
        lambda _: asyncio.sleep(
            0,
            result=_make_response(
                url,
                body=b"multi-body",
                headers={"Cache-Control": "no-cache", "ETag": '"m1"'},
                raw_headers=[("Cache-Control", "no-cache"), ("ETag", '"m1"')],
            ),
        ),
    )
    refreshed = await scheduler.schedule(
        url,
        lambda _: asyncio.sleep(
            0,
            result=_make_response(
                url,
                status_code=304,
                body=b"",
                headers={"cache-control": "public, max-age=12"},
                raw_headers=[("Cache-Control", "public"), ("Cache-Control", "max-age=12")],
                elapsed_ms=2.0,
            ),
        ),
    )
    assert refreshed.status_code == 200
    assert refreshed.body == b"multi-body"
    assert refreshed.headers["Cache-Control"] == "public, max-age=12"
    assert refreshed.raw_headers == [
        ("ETag", '"m1"'),
        ("Cache-Control", "public"),
        ("Cache-Control", "max-age=12"),
    ]
    clock.advance(11.0)
    hit = await scheduler.schedule(url, lambda _: asyncio.sleep(0, result=_make_response(url)))
    assert hit.from_cache is True
    assert hit.body == b"multi-body"


async def test_redirected_304_does_not_merge_or_transfer_etag_to_origin() -> None:
    clock = _FakeClock()
    cache = ConditionalCache(ttl_s=60.0, max_entries=8, clock=clock)
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0), cache=cache, clock=clock)

    url_a = "https://origin-a.example.com/resource"
    url_b = "https://target-b.example.com/resource"
    seen_cond_headers: list[dict[str, str]] = []
    calls = 0

    async def fetcher(cond_headers: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        seen_cond_headers.append(dict(cond_headers))
        if calls == 1:
            return FetchResponse(
                requested_url=url_a,
                final_url=url_a,
                status_code=200,
                headers={"Cache-Control": "no-cache", "ETag": '"a"'},
                body=b"body-A",
                etag='"a"',
            )
        if calls == 2:
            return FetchResponse(
                requested_url=url_a,
                final_url=url_b,
                status_code=304,
                headers={"ETag": '"b"'},
                body=b"",
                redirect_chain=[url_b],
                etag='"b"',
            )
        return FetchResponse(
            requested_url=url_a,
            final_url=url_a,
            status_code=200,
            body=b"body-A-fresh",
        )

    r1 = await scheduler.schedule(url_a, fetcher)
    assert r1.status_code == 200
    assert r1.body == b"body-A"

    r2 = await scheduler.schedule(url_a, fetcher)
    assert r2.status_code == 304
    assert r2.body == b""
    assert r2.not_modified is False
    assert r2.from_cache is False
    assert len(cache) == 0

    r3 = await scheduler.schedule(url_a, fetcher)
    assert r3.status_code == 200
    assert r3.body == b"body-A-fresh"
    assert seen_cond_headers == [{}, {'If-None-Match': '"a"'}, {}]

    # Direct ConditionalCache.refresh_not_modified also evicts and returns None on redirected 304.
    key_a = ConditionalCache.make_key(url_a)
    assert cache.put(
        key_a,
        FetchResponse(
            requested_url=url_a,
            final_url=url_a,
            status_code=200,
            headers={"Cache-Control": "no-cache", "ETag": '"a"'},
            body=b"body-A",
            etag='"a"',
        ),
    )
    assert (
        cache.refresh_not_modified(
            key_a,
            FetchResponse(
                requested_url=url_a,
                final_url=url_b,
                status_code=304,
                headers={"ETag": '"b"'},
                redirect_chain=[url_b],
                etag='"b"',
            ),
        )
        is None
    )
    assert len(cache) == 0


async def test_run_batch_cancels_siblings_on_error_when_not_returning_exceptions() -> None:
    config = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0)
    scheduler = FetchScheduler(config)
    sibling_cancelled = asyncio.Event()

    async def worker(val: int) -> int:
        if val == 0:
            await asyncio.sleep(0.01)
            raise RuntimeError("fail fast")
        try:
            await asyncio.sleep(10.0)
        except asyncio.CancelledError:
            sibling_cancelled.set()
            raise
        return val

    with pytest.raises(RuntimeError, match="fail fast"):
        await scheduler.run_batch([0, 1, 2], worker, return_exceptions=False)
    assert sibling_cancelled.is_set() is True


async def test_resolve_active_cancel_check_scopes_single_flight_and_resets() -> None:
    def fallback() -> bool:
        return True

    assert resolve_active_cancel_check(fallback) is fallback
    assert resolve_active_cancel_check(None) is None

    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    entered = asyncio.Event()
    release = asyncio.Event()
    seen_predicates: list[object] = []

    async def shared_fetcher(_: dict[str, str]) -> FetchResponse:
        active = resolve_active_cancel_check(fallback)
        seen_predicates.append(active)
        entered.set()
        await release.wait()
        assert active is not None
        assert active() is False
        return _make_response("https://example.com/sf-cancel", body=b"ok")

    w1_cancelled = False
    w2_cancelled = False
    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/sf-cancel",
            shared_fetcher,
            is_cancelled=lambda: w1_cancelled,
        )
    )
    t2 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/sf-cancel",
            shared_fetcher,
            is_cancelled=lambda: w2_cancelled,
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    w1_cancelled = True
    release.set()

    with pytest.raises(SchedulerCancelledError):
        await t1
    r2 = await t2
    assert r2.body == b"ok"
    assert len(seen_predicates) == 1
    assert seen_predicates[0] is not fallback
    assert resolve_active_cancel_check(fallback) is fallback

    # Verify same-task ContextVar reset via schedule(..., bypass_cache=True) on both
    # successful completion and exception raised by fetcher.
    from tls_extract import scheduler as scheduler_mod

    def outer_cancel() -> bool:
        return False

    def inner_ok_cancel() -> bool:
        return False

    def inner_err_cancel() -> bool:
        return False

    outer_token = scheduler_mod._ACTIVE_CANCEL_CHECK.set(outer_cancel)
    try:
        seen_bypass: list[object] = []

        async def ok_fetcher(_: dict[str, str]) -> FetchResponse:
            seen_bypass.append(resolve_active_cancel_check(fallback))
            return _make_response("https://example.com/bypass-ok", body=b"ok")

        async def err_fetcher(_: dict[str, str]) -> FetchResponse:
            seen_bypass.append(resolve_active_cancel_check(fallback))
            raise RuntimeError("boom")

        await scheduler.schedule(
            "https://example.com/bypass-ok",
            ok_fetcher,
            bypass_cache=True,
            is_cancelled=inner_ok_cancel,
        )
        assert seen_bypass[-1] is inner_ok_cancel
        assert resolve_active_cancel_check(fallback) is outer_cancel

        with pytest.raises(RuntimeError, match="boom"):
            await scheduler.schedule(
                "https://example.com/bypass-err",
                err_fetcher,
                bypass_cache=True,
                is_cancelled=inner_err_cancel,
            )
        assert seen_bypass[-1] is inner_err_cancel
        assert resolve_active_cancel_check(fallback) is outer_cancel
    finally:
        scheduler_mod._ACTIVE_CANCEL_CHECK.reset(outer_token)


async def test_single_flight_cancelled_waiter_gets_cancelled_even_when_fetch_raises() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def failing_fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        raise OSError("synthetic read failure")

    w1_cancelled = False
    w2_cancelled = False
    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/sf-fail",
            failing_fetcher,
            is_cancelled=lambda: w1_cancelled,
        )
    )
    t2 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/sf-fail",
            failing_fetcher,
            is_cancelled=lambda: w2_cancelled,
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    w1_cancelled = True
    release.set()

    with pytest.raises(SchedulerCancelledError):
        await t1
    with pytest.raises(OSError, match="synthetic read failure"):
        await t2
    assert calls == 1


async def test_new_caller_does_not_coalesce_onto_cancelling_inflight_after_poll() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    first_entered = asyncio.Event()
    proceed_to_poll = asyncio.Event()
    poll_observed_cancel = asyncio.Event()
    release_first = asyncio.Event()
    second_entered = asyncio.Event()
    calls = 0

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        call_num = calls
        if call_num == 1:
            first_entered.set()
            await proceed_to_poll.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None and active_cancel() is True
            poll_observed_cancel.set()
            await release_first.wait()
            raise SchedulerCancelledError("first cancelled")
        second_entered.set()
        return _make_response("https://example.com/r91-h1-a", body=b"OK")

    c1_cancelled = False
    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/r91-h1-a",
            fetcher,
            is_cancelled=lambda: c1_cancelled,
        )
    )
    await asyncio.wait_for(first_entered.wait(), timeout=2.0)
    c1_cancelled = True
    proceed_to_poll.set()
    await asyncio.wait_for(poll_observed_cancel.wait(), timeout=2.0)

    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r91-h1-a", fetcher))
    await asyncio.wait_for(second_entered.wait(), timeout=2.0)
    release_first.set()

    with pytest.raises(SchedulerCancelledError):
        await t1
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    assert res2.body == b"OK"
    assert calls == 2


async def test_new_caller_does_not_coalesce_when_first_cancelled_before_poll() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    first_entered = asyncio.Event()
    release_first = asyncio.Event()
    second_entered = asyncio.Event()
    calls = 0

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        call_num = calls
        if call_num == 1:
            first_entered.set()
            await release_first.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None and active_cancel() is True
            raise SchedulerCancelledError("first cancelled")
        second_entered.set()
        return _make_response("https://example.com/r91-h1-b", body=b"OK")

    c1_cancelled = False
    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/r91-h1-b",
            fetcher,
            is_cancelled=lambda: c1_cancelled,
        )
    )
    await asyncio.wait_for(first_entered.wait(), timeout=2.0)
    c1_cancelled = True

    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r91-h1-b", fetcher))
    await asyncio.wait_for(second_entered.wait(), timeout=2.0)
    release_first.set()

    with pytest.raises(SchedulerCancelledError):
        await t1
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    assert res2.body == b"OK"
    assert calls == 2


async def test_caller2_joins_before_caller1_cancels_completes_once() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        active_cancel = resolve_active_cancel_check(None)
        assert active_cancel is not None and active_cancel() is False
        return _make_response("https://example.com/r91-h1-c", body=b"OK")

    c1_cancelled = False
    t1 = asyncio.create_task(
        scheduler.schedule(
            "https://example.com/r91-h1-c",
            fetcher,
            is_cancelled=lambda: c1_cancelled,
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r91-h1-c", fetcher))
    await asyncio.sleep(0)
    c1_cancelled = True
    release.set()

    with pytest.raises(SchedulerCancelledError):
        await t1
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    assert res2.body == b"OK"
    assert calls == 1


async def test_completed_inflight_responses_freed_without_cyclic_gc() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    task_refs: list[weakref.ReferenceType[object]] = []
    resp_refs: list[weakref.ReferenceType[FetchResponse]] = []

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        cur_task = asyncio.current_task()
        assert cur_task is not None
        task_refs.append(weakref.ref(cur_task))
        resp = _make_response(
            "https://example.com/r92-no-leak",
            body=b"x" * 100_000,
            headers={"Cache-Control": "no-store"},
        )
        resp_refs.append(weakref.ref(resp))
        return resp

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(24):
            out = await scheduler.schedule("https://example.com/r92-no-leak", fetcher)
            assert len(out.body) == 100_000
            del out
        await asyncio.sleep(0)
    finally:
        if was_enabled:
            gc.enable()

    assert len(task_refs) == 24
    assert len(resp_refs) == 24
    alive_tasks = [r() for r in task_refs if r() is not None]
    alive_resps = [r() for r in resp_refs if r() is not None]
    assert alive_tasks == [], f"{len(alive_tasks)} completed scheduler tasks retained without cyclic GC"
    assert alive_resps == [], f"{len(alive_resps)} completed FetchResponse objects retained without cyclic GC"


async def test_cancelling_last_waiter_awaits_shared_task_cleanup() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))
    started = asyncio.Event()
    cleanup_done = False

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal cleanup_done
        started.set()
        try:
            await asyncio.sleep(10.0)
            return _make_response("https://example.com/r93-h1-last", body=b"late")
        finally:
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            cleanup_done = True

    waiter = asyncio.create_task(scheduler.schedule("https://example.com/r93-h1-last", fetcher))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    waiter.cancel()
    # Send a nested cancellation while the waiter shields shared-task cleanup.
    await asyncio.sleep(0)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter

    assert cleanup_done is True
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []


async def test_cancelling_one_waiter_does_not_cancel_shared_task() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0
    cancelled_inside = False

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls, cancelled_inside
        calls += 1
        started.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            cancelled_inside = True
            raise
        return _make_response("https://example.com/r93-h1-shared", body=b"SHARED")

    t1 = asyncio.create_task(scheduler.schedule("https://example.com/r93-h1-shared", fetcher))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r93-h1-shared", fetcher))
    await asyncio.sleep(0)

    t1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t1

    assert cancelled_inside is False
    release.set()
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    assert res2.body == b"SHARED"
    assert calls == 1


async def test_failed_shared_fetch_freed_without_cyclic_gc() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    task_refs: list[weakref.ReferenceType[object]] = []
    resp_refs: list[weakref.ReferenceType[FetchResponse]] = []

    async def failing_fetcher(_: dict[str, str]) -> FetchResponse:
        cur_task = asyncio.current_task()
        assert cur_task is not None
        task_refs.append(weakref.ref(cur_task))
        del cur_task
        resp = _make_response(
            "https://example.com/r93-m1-fail",
            body=b"z" * 100_000,
            headers={"Cache-Control": "no-store"},
        )
        resp_refs.append(weakref.ref(resp))
        await asyncio.sleep(0)
        raise RuntimeError(f"boom {len(resp.body)}")

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(24):
            with pytest.raises(RuntimeError, match="boom 100000"):
                await scheduler.schedule("https://example.com/r93-m1-fail", failing_fetcher)
        # Also verify multi-waiter coalescing on a failing shared fetch.
        t1 = asyncio.create_task(scheduler.schedule("https://example.com/r93-m1-fail", failing_fetcher))
        t2 = asyncio.create_task(scheduler.schedule("https://example.com/r93-m1-fail", failing_fetcher))
        results = await asyncio.gather(t1, t2, return_exceptions=True)
        assert len(results) == 2
        assert all(isinstance(item, RuntimeError) for item in results)
        del results, t1, t2
        await asyncio.sleep(0)

        assert len(task_refs) == 25
        assert len(resp_refs) == 25
        alive_tasks = [r() for r in task_refs if r() is not None]
        alive_resps = [r() for r in resp_refs if r() is not None]
        assert alive_tasks == [], f"{len(alive_tasks)} failed scheduler tasks retained without cyclic GC"
        assert alive_resps == [], f"{len(alive_resps)} failed FetchResponse objects retained without cyclic GC"
    finally:
        if was_enabled:
            gc.enable()


async def test_single_flight_cancel_checks_use_each_waiters_contextvar() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))
    cancel_var: contextvars.ContextVar[bool] = contextvars.ContextVar("r95_cancel_var", default=True)
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0
    observed_cancel: list[bool] = []

    async def fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        active_cancel = resolve_active_cancel_check(None)
        assert active_cancel is not None
        observed_cancel.append(active_cancel())
        return _make_response("https://example.com/r95-h5", body=b"CTX-OK")

    # Waiter 1 has cancel_var=False with is_cancelled=cancel_var.get; waiter 2 joins with cancel_var=True.
    t1_tok = cancel_var.set(False)
    try:
        t1 = asyncio.create_task(
            scheduler.schedule(
                "https://example.com/r95-h5",
                fetcher,
                is_cancelled=cancel_var.get,
            )
        )
    finally:
        cancel_var.reset(t1_tok)

    await asyncio.wait_for(entered.wait(), timeout=2.0)

    t2_tok = cancel_var.set(True)
    try:
        t2 = asyncio.create_task(
            scheduler.schedule(
                "https://example.com/r95-h5",
                fetcher,
                is_cancelled=None,
            )
        )
    finally:
        cancel_var.reset(t2_tok)

    await asyncio.sleep(0)
    release.set()
    r1, r2 = await asyncio.gather(t1, t2)
    assert calls == 1
    assert observed_cancel == [False]
    assert r1.body == b"CTX-OK"
    assert r2.body == b"CTX-OK"

    # Also verify waiter 2 with cancel_var=True and is_cancelled=cancel_var.get does not cancel waiter 1.
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0
    observed_cancel.clear()
    url2 = "https://example.com/r95-h5-b"

    tok1 = cancel_var.set(False)
    try:
        w1 = asyncio.create_task(scheduler.schedule(url2, fetcher, is_cancelled=cancel_var.get))
    finally:
        cancel_var.reset(tok1)
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    tok2 = cancel_var.set(True)
    try:
        w2 = asyncio.create_task(scheduler.schedule(url2, fetcher, is_cancelled=cancel_var.get))
    finally:
        cancel_var.reset(tok2)

    await asyncio.sleep(0)
    release.set()
    res1 = await asyncio.wait_for(w1, timeout=2.0)
    with pytest.raises(SchedulerCancelledError):
        await asyncio.wait_for(w2, timeout=2.0)
    assert calls == 1
    assert observed_cancel == [False]
    assert res1.body == b"CTX-OK"


async def test_broken_waiter_cancel_predicate_does_not_fail_healthy_sibling() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))

    # Case 1: predicate raises at join time when waiter B joins waiter A.
    entered = asyncio.Event()
    release = asyncio.Event()
    should_boom_join = False
    calls = 0

    async def fetcher_join(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        call_num = calls
        if call_num == 1:
            entered.set()
            await release.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None
            assert active_cancel() is True
            raise SchedulerCancelledError("aborted first")
        return _make_response("https://example.com/r96-m1-join", body=b"JOIN-OK")

    def _boom_on_join() -> bool:
        if should_boom_join:
            raise ValueError("broken waiter A at join")
        return False

    t1 = asyncio.create_task(
        scheduler.schedule("https://example.com/r96-m1-join", fetcher_join, is_cancelled=_boom_on_join)
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    should_boom_join = True
    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r96-m1-join", fetcher_join))
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    assert res2.body == b"JOIN-OK"
    release.set()
    with pytest.raises(ValueError, match="broken waiter A at join"):
        await asyncio.wait_for(t1, timeout=2.0)
    assert calls == 2

    # Case 2: predicate starts raising mid-fetch while both waiters are attached.
    entered = asyncio.Event()
    release = asyncio.Event()
    should_boom = False
    calls = 0
    observed: list[bool] = []

    async def fetcher_mid(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        active_cancel = resolve_active_cancel_check(None)
        assert active_cancel is not None
        observed.append(active_cancel())
        return _make_response("https://example.com/r96-m1-mid", body=b"MID-OK")

    def _boom_later() -> bool:
        if should_boom:
            raise ValueError("broken waiter A mid-fetch")
        return False

    w1 = asyncio.create_task(
        scheduler.schedule("https://example.com/r96-m1-mid", fetcher_mid, is_cancelled=_boom_later)
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    w2 = asyncio.create_task(scheduler.schedule("https://example.com/r96-m1-mid", fetcher_mid))
    await asyncio.sleep(0)
    should_boom = True
    release.set()

    res_w2 = await asyncio.wait_for(w2, timeout=2.0)
    assert res_w2.body == b"MID-OK"
    with pytest.raises(ValueError, match="broken waiter A mid-fetch"):
        await asyncio.wait_for(w1, timeout=2.0)
    assert calls == 1
    assert observed == [False]


async def test_on_shared_task_exception_cancels_and_cleans_up_state() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))
    started = asyncio.Event()
    cancelled = False

    async def slow_fetcher(_: dict[str, str]) -> FetchResponse:
        nonlocal cancelled
        started.set()
        try:
            await asyncio.sleep(10.0)
            return _make_response("https://example.com/r96-m2", body=b"late")
        except asyncio.CancelledError:
            cancelled = True
            raise

    def _bad_observer(task: asyncio.Task[FetchResponse]) -> None:
        nonlocal captured_task
        captured_task = task
        raise RuntimeError("observer failed")

    captured_task: asyncio.Task[FetchResponse] | None = None
    with pytest.raises(RuntimeError, match="observer failed"):
        await scheduler.schedule(
            "https://example.com/r96-m2",
            slow_fetcher,
            on_shared_task=_bad_observer,
        )

    assert len(scheduler._loop_states) == 0
    # Wait one tick for any scheduled done callback; state remains empty and task never lingers.
    await asyncio.sleep(0)
    assert len(scheduler._loop_states) == 0
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []
    assert captured_task is not None and captured_task.done() and captured_task.cancelled()
    assert not started.is_set() or cancelled is True


async def test_waiter_predicate_raising_cancelled_error_does_not_cancel_healthy_sibling() -> None:
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))

    # Case 1: join-time CancelledError from waiter A's predicate.
    entered = asyncio.Event()
    release = asyncio.Event()
    should_cancel = False
    calls = 0

    async def fetcher_join(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        call_num = calls
        if call_num == 1:
            entered.set()
            await release.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None and active_cancel() is True
            raise SchedulerCancelledError("aborted first")
        return _make_response("https://example.com/r97-h2-join", body=b"ok")

    def _cancel_on_join() -> bool:
        if should_cancel:
            raise asyncio.CancelledError("predicate A cancel")
        return False

    t1 = asyncio.create_task(
        scheduler.schedule("https://example.com/r97-h2-join", fetcher_join, is_cancelled=_cancel_on_join)
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    should_cancel = True
    t2 = asyncio.create_task(scheduler.schedule("https://example.com/r97-h2-join", fetcher_join))
    res2 = await asyncio.wait_for(t2, timeout=2.0)
    release.set()
    out = await asyncio.gather(t1, return_exceptions=True)
    assert ["CancelledError" if isinstance(out[0], asyncio.CancelledError) else out[0], res2.body.decode()] == [
        "CancelledError",
        "ok",
    ]
    assert calls == 2

    # Case 2: post-fetch / mid-fetch CancelledError from waiter A's predicate.
    entered = asyncio.Event()
    release = asyncio.Event()
    should_cancel = False
    calls = 0

    async def fetcher_mid(_: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        active_cancel = resolve_active_cancel_check(None)
        assert active_cancel is not None and active_cancel() is False
        return _make_response("https://example.com/r97-h2-mid", body=b"ok")

    w1 = asyncio.create_task(
        scheduler.schedule("https://example.com/r97-h2-mid", fetcher_mid, is_cancelled=_cancel_on_join)
    )
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    w2 = asyncio.create_task(scheduler.schedule("https://example.com/r97-h2-mid", fetcher_mid))
    await asyncio.sleep(0)
    should_cancel = True
    release.set()
    out1, out2 = await asyncio.gather(w1, w2, return_exceptions=True)
    assert [
        "CancelledError" if isinstance(out1, asyncio.CancelledError) else out1,
        out2.body.decode() if isinstance(out2, FetchResponse) else out2,
    ] == ["CancelledError", "ok"]
    assert calls == 1


async def test_waiter_predicate_error_does_not_retain_body_without_cyclic_gc() -> None:
    import sys

    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0))
    body = b"r" * 65_536

    async def _run_case(*, join_time: bool) -> None:
        # Warm up once so baseline refcount excludes one-time caches/imports.
        async def _warmup(_: dict[str, str]) -> FetchResponse:
            return _make_response("https://example.com/r97-m2-warm", body=body, headers={"Cache-Control": "no-store"})

        warm = await scheduler.schedule("https://example.com/r97-m2-warm", _warmup)
        del warm
        await asyncio.sleep(0)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            baseline = sys.getrefcount(body)
            for idx in range(8):
                url = f"https://example.com/r97-m2-{int(join_time)}-{idx}"
                entered = asyncio.Event()
                release = asyncio.Event()
                flag = [False]

                async def _fetcher(_: dict[str, str], _url: str = url, _e: asyncio.Event = entered, _r: asyncio.Event = release) -> FetchResponse:
                    _e.set()
                    await _r.wait()
                    active_cancel = resolve_active_cancel_check(None)
                    if active_cancel is not None:
                        active_cancel()
                    return _make_response(_url, body=body, headers={"Cache-Control": "no-store"})

                def _pred(_flag: list[bool] = flag) -> bool:
                    if _flag[0]:
                        raise ValueError("boom predicate")
                    return False

                t1 = asyncio.create_task(scheduler.schedule(url, _fetcher, is_cancelled=_pred))
                await asyncio.wait_for(entered.wait(), timeout=2.0)
                if join_time:
                    flag[0] = True
                    t2 = asyncio.create_task(scheduler.schedule(url, _fetcher))
                else:
                    t2 = asyncio.create_task(scheduler.schedule(url, _fetcher))
                    await asyncio.sleep(0)
                    flag[0] = True
                release.set()
                res1, res2 = await asyncio.gather(t1, t2, return_exceptions=True)
                assert isinstance(res1, ValueError)
                assert isinstance(res2, FetchResponse) and len(res2.body) == len(body)
                del res1, res2, t1, t2, entered, release, _fetcher, _pred, flag
                await asyncio.sleep(0)

            after = sys.getrefcount(body)
            assert after - baseline == 0, (
                f"body refcount grew by {after - baseline} over 8 runs without cyclic GC (join_time={join_time})"
            )
        finally:
            if was_enabled:
                gc.enable()

    await _run_case(join_time=True)
    await _run_case(join_time=False)


@pytest.mark.parametrize("op", ["put", "get_fresh", "refresh_not_modified"])
def test_conditional_cache_close_thread_safe_with_paused_clock(op: str) -> None:
    import threading

    clock_entered = threading.Event()
    clock_release = threading.Event()
    armed = False
    now_val = 100.0
    errors: list[BaseException] = []

    def _clock() -> float:
        if armed:
            clock_entered.set()
            clock_release.wait(timeout=5.0)
        return now_val

    cache = ConditionalCache(ttl_s=60.0, max_entries=16, clock=_clock)
    key = ConditionalCache.make_key("https://example.com/r99-h2")
    resp = _make_response(
        "https://example.com/r99-h2",
        body=b"cache-body",
        headers={"Cache-Control": "max-age=60", "ETag": '"v1"'},
    )
    if op in ("get_fresh", "refresh_not_modified"):
        assert cache.put(key, resp) is True

    armed = True
    result_holder: list[object] = []

    def _worker() -> None:
        try:
            if op == "put":
                result_holder.append(cache.put(key, resp))
            elif op == "get_fresh":
                result_holder.append(cache.get_fresh(key))
            else:
                not_mod = _make_response(
                    "https://example.com/r99-h2",
                    status_code=304,
                    body=b"",
                    headers={"ETag": '"v1"'},
                )
                result_holder.append(cache.refresh_not_modified(key, not_mod))
        except BaseException as exc:  # noqa: BLE001 — capture worker exception for assertion
            errors.append(exc)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    try:
        assert clock_entered.wait(timeout=2.0)
        # Must not deadlock even while worker is paused inside _clock().
        cache.close()
        assert cache._closed is True
        assert len(cache) == 0
        clock_release.set()
        thread.join(timeout=2.0)
        assert not thread.is_alive()
        assert errors == []
        assert result_holder[0] in (False, None)
        assert len(cache) == 0
        armed = False
        assert cache.put(key, resp) is False
        assert cache.get_fresh(key) is None
    finally:
        clock_release.set()
        thread.join(timeout=2.0)


def test_stale_304_does_not_overwrite_newer_cached_entry_validator() -> None:
    now = 0.0
    cache = ConditionalCache(ttl_s=60.0, max_entries=16, clock=lambda: now)
    key = ConditionalCache.make_key("https://example.com/r100-m3")
    resp_a = _make_response(
        "https://example.com/r100-m3",
        body=b"A",
        headers={"Cache-Control": "max-age=1", "ETag": '"A"'},
    )
    assert cache.put(key, resp_a) is True

    # Both loops obtain stale revalidators for A (version 1).
    now = 5.0
    rev1 = cache.get_revalidator(key)
    rev2 = cache.get_revalidator(key)
    assert rev1 is not None and rev2 is not None
    assert rev1._version == rev2._version == 1

    # Loop 1 receives 200 with newer body B and ETag "B".
    resp_b = _make_response(
        "https://example.com/r100-m3",
        body=b"B",
        headers={"Cache-Control": "max-age=60", "ETag": '"B"'},
    )
    assert cache.put(key, resp_b) is True

    # Loop 2 receives a stale 304 for A; must not merge ETag "A" onto body B.
    not_mod_a = _make_response(
        "https://example.com/r100-m3",
        status_code=304,
        body=b"",
        headers={"ETag": '"A"'},
    )
    out = cache.refresh_not_modified(
        key,
        not_mod_a,
        fallback_entry=rev2,
        expected_version=rev2._version,
    )
    assert out is not None
    assert out.body == b"B"
    assert out.etag == '"B"'
    cached = cache.get_fresh(key)
    assert cached is not None
    assert cached.response.body == b"B"
    assert cached.etag == '"B"'

    # Also verify fallback when newer entry B is itself stale: body A pairs with ETag "A" and B stays untouched.
    now = 100.0
    out_stale = cache.refresh_not_modified(
        key,
        not_mod_a,
        fallback_entry=rev2,
        expected_version=rev2._version,
    )
    assert out_stale is not None
    assert out_stale.body == b"A"
    assert out_stale.etag == '"A"'
    b_rev = cache.get_revalidator(key)
    assert b_rev is not None
    assert b_rev.response.body == b"B"
    assert b_rev.etag == '"B"'


@pytest.mark.parametrize("directive", ["no-store", "private"])
async def test_uncacheable_response_and_redirected_304_do_not_resurrect_or_clobber(
    directive: str,
) -> None:
    now = 0.0
    cache = ConditionalCache(ttl_s=60.0, max_entries=16, clock=lambda: now)
    scheduler = FetchScheduler(
        ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0),
        cache=cache,
        clock=lambda: now,
    )
    url = f"https://example.com/r101-m2-{directive}"
    key = ConditionalCache.make_key(url)
    resp_a = _make_response(
        url,
        body=b"A",
        headers={"Cache-Control": "max-age=1", "ETag": '"A"'},
    )
    assert cache.put(key, resp_a) is True

    # Advance past expiry and capture revalidator A (version 1).
    now = 5.0
    rev_a = cache.get_revalidator(key)
    assert rev_a is not None

    # A newer uncacheable response (no-store / private) removes A and records a tombstone.
    async def _uncacheable_fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response(url, body=b"secret", headers={"Cache-Control": directive})

    out_unc = await scheduler.schedule(url, _uncacheable_fetcher)
    assert out_unc.body == b"secret"
    assert len(cache) == 0

    # Stale 304 for A must NOT resurrect A into the cache.
    not_mod_a = _make_response(url, status_code=304, body=b"", headers={"ETag": '"A"'})
    refreshed = cache.refresh_not_modified(
        key,
        not_mod_a,
        fallback_entry=rev_a,
        expected_version=rev_a._version,
    )
    assert refreshed is not None and refreshed.body == b"A" and refreshed.etag == '"A"'
    assert len(cache) == 0

    # Redirected 304 for stale A must NOT delete a newer cached entry B.
    assert cache.put(key, resp_a) is True
    now = 10.0
    old_rev = cache.get_revalidator(key)
    assert old_rev is not None
    resp_b = _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})
    assert cache.put(key, resp_b) is True
    cache.delete(key, expected_version=old_rev._version)
    still_b = cache.get_fresh(key)
    assert still_b is not None
    assert still_b.response.body == b"B"
    assert still_b.etag == '"B"'
async def test_evicted_tombstone_watermark_prevents_stale_304_resurrection() -> None:
    now = 0.0
    cache = ConditionalCache(ttl_s=60.0, max_entries=1, clock=lambda: now)
    sched1 = FetchScheduler(
        ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=1),
        cache=cache,
        clock=lambda: now,
    )
    sched2 = FetchScheduler(
        ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=1),
        cache=cache,
        clock=lambda: now,
    )
    url = "https://example.com/r102-m2"
    key = ConditionalCache.make_key(url)
    resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
    assert cache.put(key, resp_a) is True

    reval_entered = asyncio.Event()
    reval_release = asyncio.Event()

    async def _stale_304_fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        reval_entered.set()
        await reval_release.wait()
        return _make_response(url, status_code=304, body=b"", headers={"ETag": '"A"'})

    t1 = asyncio.create_task(sched1.schedule(url, _stale_304_fetcher))
    await asyncio.wait_for(reval_entered.wait(), timeout=2.0)

    async def _no_store_fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response(url, body=b"secret", headers={"Cache-Control": "no-store"})

    await sched2.schedule(url, _no_store_fetcher)
    assert len(cache) == 0

    # Process 70 other uncacheable responses to evict the original tombstone past cap 64.
    for idx in range(70):
        other_url = f"https://example.com/r102-m2-other-{idx}"

        async def _other_no_store(_hdrs: dict[str, str], _u: str = other_url) -> FetchResponse:
            return _make_response(_u, body=b"other", headers={"Cache-Control": "no-store"})

        await sched2.schedule(other_url, _other_no_store)

    reval_release.set()
    res1 = await asyncio.wait_for(t1, timeout=2.0)
    assert res1.body == b"A"
    assert cache.get_fresh(key) is None
    assert len(cache) == 0


async def test_schedule_rejecting_task_factory_cleans_state_and_no_warning() -> None:
    import warnings

    loop = asyncio.get_running_loop()
    scheduler = FetchScheduler(ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))

    async def _fetcher(_: dict[str, str]) -> FetchResponse:
        return _make_response("https://example.com/r102-factory", body=b"ok")

    def _reject_factory(_loop: asyncio.AbstractEventLoop, _coro: object) -> object:
        raise RuntimeError("task factory rejected")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_factory)
        try:
            with pytest.raises(RuntimeError, match="task factory rejected"):
                await scheduler.schedule("https://example.com/r102-factory", _fetcher)
        finally:
            loop.set_task_factory(None)

    assert len(scheduler._loop_states) == 0
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_stale_304_resurrection_matrix() -> None:
    url = "https://example.com/r103-m1"
    other_url = "https://example.com/r103-m1-other"
    key = ConditionalCache.make_key(url)

    def _new_pair() -> tuple[ConditionalCache, FetchScheduler, FetchScheduler]:
        cache = ConditionalCache(ttl_s=60.0, max_entries=1, clock=lambda: 0.0)
        cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=1)
        return cache, FetchScheduler(cfg, cache=cache), FetchScheduler(cfg, cache=cache)

    async def _run_stale_reval(
        sched1: FetchScheduler,
        cache: ConditionalCache,
        mutate_during_reval: Any,
        *,
        expect_restored: bool,
    ) -> None:
        resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
        assert cache.put(key, resp_a) is True
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _reval_304(_hdrs: dict[str, str]) -> FetchResponse:
            entered.set()
            await release.wait()
            return _make_response(
                url,
                status_code=304,
                body=b"",
                headers={"Cache-Control": "max-age=60", "ETag": '"A"'},
            )

        t1 = asyncio.create_task(sched1.schedule(url, _reval_304))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        await mutate_during_reval()
        release.set()
        res = await asyncio.wait_for(t1, timeout=2.0)
        assert res.body == b"A"
        entry = cache.get_fresh(key)
        if expect_restored:
            assert entry is not None and entry.response.body == b"A"
        else:
            assert entry is None

    # (a) clear() during revalidation of A -> never resurrects A
    cache_a, s1_a, s2_a = _new_pair()

    async def _do_clear() -> None:
        cache_a.clear()

    await _run_stale_reval(s1_a, cache_a, _do_clear, expect_restored=False)
    hits_a = 0

    async def _fresh_miss(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal hits_a
        hits_a += 1
        return _make_response(url, body=b"FRESH", headers={"Cache-Control": "max-age=60"})

    assert (await s2_a.schedule(url, _fresh_miss)).body == b"FRESH"
    assert hits_a == 1

    # (b) no-store during revalidation of A -> never resurrects A
    cache_b, s1_b, s2_b = _new_pair()

    async def _do_no_store() -> None:
        async def _ns(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(url, body=b"NS", headers={"Cache-Control": "no-store"})

        await s2_b.schedule(url, _ns)

    await _run_stale_reval(s1_b, cache_b, _do_no_store, expect_restored=False)

    # (c) plain LRU eviction of A -> STILL restores A
    cache_c, s1_c, s2_c = _new_pair()

    async def _do_lru_evict() -> None:
        async def _other(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"})

        await s2_c.schedule(other_url, _other)

    await _run_stale_reval(s1_c, cache_c, _do_lru_evict, expect_restored=True)

    # (d) replace A with B, then LRU-evict B -> stale 304 for A never resurrects A
    cache_d, s1_d, s2_d = _new_pair()

    async def _do_replace_then_evict() -> None:
        async def _resp_b(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})

        async def _other(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"})

        await s2_d.schedule(url, _resp_b)
        await s2_d.schedule(other_url, _other)

    await _run_stale_reval(s1_d, cache_d, _do_replace_then_evict, expect_restored=False)

    # (e) no-store during revalidation of A, then B, then LRU-evict B -> stale 304 for A never resurrects A
    cache_e, s1_e, s2_e = _new_pair()

    async def _do_no_store_then_replace_then_evict() -> None:
        async def _ns(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(url, body=b"NS", headers={"Cache-Control": "no-store"})

        async def _resp_b(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})

        async def _other(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"})

        await s2_e.schedule(url, _ns)
        await s2_e.schedule(url, _resp_b)
        await s2_e.schedule(other_url, _other)

    await _run_stale_reval(s1_e, cache_e, _do_no_store_then_replace_then_evict, expect_restored=False)


async def test_run_batch_rejecting_task_factory_cancels_spawned_and_no_warning() -> None:
    import warnings

    loop = asyncio.get_running_loop()
    scheduler = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
    called: list[str] = []
    batch_created = 0

    async def _worker(item: str) -> str:
        called.append(item)
        return item

    def _reject_second_batch_worker(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        nonlocal batch_created
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith("_batch_worker"):
            batch_created += 1
            if batch_created == 2:
                raise RuntimeError("batch factory rejected")
        return asyncio.Task(coro, loop=_loop)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_second_batch_worker)
        try:
            with pytest.raises(RuntimeError, match="batch factory rejected"):
                await scheduler.run_batch(["a", "b"], _worker)
        finally:
            loop.set_task_factory(None)
        assert called == []
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert called == []

    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_redirected_304_invalidates_a_without_clobbering_newer_evicted_b() -> None:
    url = "https://example.com/r104-m2"
    redir_url = "https://example.com/r104-m2-redir"
    other_url = "https://example.com/r104-m2-other"
    key = ConditionalCache.make_key(url)

    # Part 1: Two FetchSchedulers sharing ConditionalCache(max_entries=1).
    cache = ConditionalCache(ttl_s=60.0, max_entries=1, clock=lambda: 0.0)
    cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=1)
    sched1 = FetchScheduler(cfg, cache=cache)
    sched2 = FetchScheduler(cfg, cache=cache)
    resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
    assert cache.put(key, resp_a) is True

    redir_entered = asyncio.Event()
    redir_release = asyncio.Event()
    normal_entered = asyncio.Event()
    normal_release = asyncio.Event()

    async def _redir_304(_hdrs: dict[str, str]) -> FetchResponse:
        redir_entered.set()
        await redir_release.wait()
        return _make_response(
            url,
            redirect_chain=[url, redir_url],
            status_code=304,
            body=b"",
            headers={"Cache-Control": "no-store", "ETag": '"A"'},
        )

    async def _normal_304(_hdrs: dict[str, str]) -> FetchResponse:
        normal_entered.set()
        await normal_release.wait()
        return _make_response(
            url,
            status_code=304,
            body=b"",
            headers={"Cache-Control": "max-age=60", "ETag": '"A"'},
        )

    t1 = asyncio.create_task(sched1.schedule(url, _redir_304))
    await asyncio.wait_for(redir_entered.wait(), timeout=2.0)
    t2 = asyncio.create_task(sched2.schedule(url, _normal_304))
    await asyncio.wait_for(normal_entered.wait(), timeout=2.0)

    # LRU-evict A before either revalidation completes.
    cache.put(
        ConditionalCache.make_key(other_url),
        _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"}),
    )

    redir_release.set()
    await asyncio.wait_for(t1, timeout=2.0)
    normal_release.set()
    await asyncio.wait_for(t2, timeout=2.0)
    assert cache.get_fresh(key) is None
    assert cache.get_revalidator(key) is None

    # Part 2: Direct refresh_not_modified() with evicted A -> redirected 304 -> normal 304.
    cache2 = ConditionalCache(ttl_s=60.0, max_entries=1, clock=lambda: 0.0)
    assert cache2.put(key, resp_a) is True
    entry_a2 = cache2.get_revalidator(key)
    assert entry_a2 is not None
    cache2.put(
        ConditionalCache.make_key(other_url),
        _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"}),
    )
    redir_resp = _make_response(
        url,
        redirect_chain=[url, redir_url],
        status_code=304,
        body=b"",
        headers={"Cache-Control": "no-store", "ETag": '"A"'},
    )
    normal_resp = _make_response(
        url,
        status_code=304,
        body=b"",
        headers={"Cache-Control": "max-age=60", "ETag": '"A"'},
    )
    assert cache2.refresh_not_modified(key, redir_resp, fallback_entry=entry_a2) is None
    cache2.refresh_not_modified(key, normal_resp, fallback_entry=entry_a2)
    assert cache2.get_fresh(key) is None
    assert cache2.get_revalidator(key) is None

    # Part 3: Stale redirected 304 for A must NOT invalidate newer evicted B.
    cache3 = ConditionalCache(ttl_s=60.0, max_entries=1, clock=lambda: 0.0)
    assert cache3.put(key, resp_a) is True
    entry_a3 = cache3.get_revalidator(key)
    assert entry_a3 is not None
    resp_b = _make_response(url, body=b"B", headers={"Cache-Control": "no-cache", "ETag": '"B"'})
    assert cache3.put(key, resp_b) is True
    entry_b3 = cache3.get_revalidator(key)
    assert entry_b3 is not None
    cache3.put(
        ConditionalCache.make_key(other_url),
        _make_response(other_url, body=b"X", headers={"Cache-Control": "max-age=60"}),
    )
    assert cache3.refresh_not_modified(key, redir_resp, fallback_entry=entry_a3) is None
    normal_resp_b = _make_response(
        url,
        status_code=304,
        body=b"",
        headers={"Cache-Control": "max-age=60", "ETag": '"B"'},
    )
    refreshed_b = cache3.refresh_not_modified(key, normal_resp_b, fallback_entry=entry_b3)
    assert refreshed_b is not None and refreshed_b.body == b"B"
    restored_b = cache3.get_fresh(key)
    assert restored_b is not None and restored_b.response.body == b"B"


async def test_public_refresh_not_modified_defaults_expected_version_from_fallback() -> None:
    url = "https://example.com/r104-m3"
    key = ConditionalCache.make_key(url)

    # (a) After clear(), omitting expected_version must NOT resurrect entry_a.
    cache_a = ConditionalCache(ttl_s=60.0, max_entries=4, clock=lambda: 0.0)
    resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
    assert cache_a.put(key, resp_a) is True
    entry_a = cache_a.get_revalidator(key)
    assert entry_a is not None
    cache_a.clear()
    resp_304_a = _make_response(
        url,
        status_code=304,
        body=b"",
        headers={"Cache-Control": "max-age=60", "ETag": '"A"'},
    )
    cache_a.refresh_not_modified(key, resp_304_a, fallback_entry=entry_a)
    assert cache_a.get_fresh(key) is None
    assert len(cache_a) == 0

    # (b) After replacing A with B, omitting expected_version must preserve B's body and ETag.
    cache_b = ConditionalCache(ttl_s=60.0, max_entries=4, clock=lambda: 0.0)
    assert cache_b.put(key, resp_a) is True
    entry_a2 = cache_b.get_revalidator(key)
    assert entry_a2 is not None
    resp_b = _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})
    assert cache_b.put(key, resp_b) is True
    res = cache_b.refresh_not_modified(key, resp_304_a, fallback_entry=entry_a2)
    assert res is not None and res.body == b"B"
    still_b = cache_b.get_fresh(key)
    assert still_b is not None
    assert still_b.response.body == b"B"
    assert still_b.etag == '"B"'


@pytest.mark.parametrize(
    ("status_code", "body", "headers"),
    [
        (503, b"err", {}),
        (200, b"secret", {"Cache-Control": "no-store"}),
    ],
)
async def test_stale_503_and_no_store_do_not_delete_newer_cached_entry(
    status_code: int,
    body: bytes,
    headers: dict[str, str],
) -> None:
    url = "https://example.com/r105-m1"
    key = ConditionalCache.make_key(url)
    cache = ConditionalCache(ttl_s=60.0, max_entries=4, clock=lambda: 0.0)
    cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=4)
    sched_slow = FetchScheduler(cfg, cache=cache)
    sched_fast = FetchScheduler(cfg, cache=cache)

    resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
    assert cache.put(key, resp_a) is True

    slow_entered = asyncio.Event()
    slow_release = asyncio.Event()

    async def _slow_fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        slow_entered.set()
        await slow_release.wait()
        return _make_response(url, status_code=status_code, body=body, headers=headers)

    async def _fast_fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})

    slow_task = asyncio.create_task(sched_slow.schedule(url, _slow_fetcher))
    await asyncio.wait_for(slow_entered.wait(), timeout=2.0)
    fast_res = await asyncio.wait_for(sched_fast.schedule(url, _fast_fetcher), timeout=2.0)
    assert fast_res.body == b"B"

    slow_release.set()
    await asyncio.wait_for(slow_task, timeout=2.0)

    cached = cache.get_fresh(key)
    assert cached is not None
    assert cached.response.body == b"B"
    assert cached.etag == '"B"'

    fetch_called = 0

    async def _unexpected_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal fetch_called
        fetch_called += 1
        return _make_response(url, body=b"C")

    next_res = await sched_fast.schedule(url, _unexpected_fetch)
    assert next_res.body == b"B"
    assert next_res.from_cache is True
    assert fetch_called == 0


async def test_stale_cacheable_200_does_not_overwrite_newer_b_no_store_or_clear() -> None:
    url = "https://example.com/r106-m1"
    key = ConditionalCache.make_key(url)
    cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=4)

    async def _run_case(
        *,
        seed_a: bool,
        concurrent_action: str,
    ) -> tuple[ConditionalCache, FetchResponse]:
        cache = ConditionalCache(ttl_s=60.0, max_entries=4, clock=lambda: 0.0)
        sched_slow = FetchScheduler(cfg, cache=cache)
        sched_fast = FetchScheduler(cfg, cache=cache)
        if seed_a:
            assert cache.put(
                key,
                _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'}),
            )
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _slow_200(_hdrs: dict[str, str]) -> FetchResponse:
            entered.set()
            await release.wait()
            return _make_response(url, body=b"STALE200", headers={"Cache-Control": "max-age=60"})

        slow_task = asyncio.create_task(sched_slow.schedule(url, _slow_200))
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        if concurrent_action == "b":
            async def _fast_b(_hdrs: dict[str, str]) -> FetchResponse:
                return _make_response(url, body=b"B", headers={"Cache-Control": "max-age=60", "ETag": '"B"'})

            assert (await sched_fast.schedule(url, _fast_b)).body == b"B"
        elif concurrent_action == "no-store":
            async def _fast_ns(_hdrs: dict[str, str]) -> FetchResponse:
                return _make_response(url, body=b"NS", headers={"Cache-Control": "no-store"})

            await sched_fast.schedule(url, _fast_ns)
        else:
            cache.clear()

        release.set()
        slow_res = await asyncio.wait_for(slow_task, timeout=2.0)
        return cache, slow_res

    # (a) slow 200 after fast 200 B keeps B cached.
    cache_a, res_a = await _run_case(seed_a=True, concurrent_action="b")
    assert res_a.body == b"STALE200"
    entry_a = cache_a.get_fresh(key)
    assert entry_a is not None and entry_a.response.body == b"B"

    # (b) slow 200 after no-store leaves cache empty.
    cache_b, res_b = await _run_case(seed_a=True, concurrent_action="no-store")
    assert res_b.body == b"STALE200"
    assert cache_b.get_fresh(key) is None and len(cache_b) == 0

    # (c) slow 200 (with and without prior entry) after cache.clear() leaves cache empty.
    for seeded in (True, False):
        cache_c, res_c = await _run_case(seed_a=seeded, concurrent_action="clear")
        assert res_c.body == b"STALE200"
        assert cache_c.get_fresh(key) is None and len(cache_c) == 0


async def test_304_with_same_etag_bumps_version_blocking_stale_503() -> None:
    url = "https://example.com/r106-m2"
    key = ConditionalCache.make_key(url)
    cache = ConditionalCache(ttl_s=60.0, max_entries=4, clock=lambda: 0.0)
    cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=4)
    sched_fast = FetchScheduler(cfg, cache=cache)
    sched_slow = FetchScheduler(cfg, cache=cache)

    resp_a = _make_response(url, body=b"A", headers={"Cache-Control": "no-cache", "ETag": '"A"'})
    assert cache.put(key, resp_a) is True

    fast_entered = asyncio.Event()
    fast_release = asyncio.Event()
    slow_entered = asyncio.Event()
    slow_release = asyncio.Event()

    async def _fast_304(_hdrs: dict[str, str]) -> FetchResponse:
        fast_entered.set()
        await fast_release.wait()
        return _make_response(
            url,
            status_code=304,
            body=b"",
            headers={"Cache-Control": "max-age=60", "ETag": '"A"'},
        )

    async def _slow_503(_hdrs: dict[str, str]) -> FetchResponse:
        slow_entered.set()
        await slow_release.wait()
        return _make_response(url, status_code=503, body=b"err")

    t_fast = asyncio.create_task(sched_fast.schedule(url, _fast_304))
    await asyncio.wait_for(fast_entered.wait(), timeout=2.0)
    t_slow = asyncio.create_task(sched_slow.schedule(url, _slow_503))
    await asyncio.wait_for(slow_entered.wait(), timeout=2.0)

    fast_release.set()
    assert (await asyncio.wait_for(t_fast, timeout=2.0)).body == b"A"
    slow_release.set()
    assert (await asyncio.wait_for(t_slow, timeout=2.0)).status_code == 503

    cached = cache.get_fresh(key)
    assert cached is not None and cached.response.body == b"A"
    fetch_called = 0

    async def _unexpected(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal fetch_called
        fetch_called += 1
        return _make_response(url, body=b"NEW")

    next_res = await sched_fast.schedule(url, _unexpected)
    assert next_res.body == b"A" and next_res.from_cache is True and fetch_called == 0


@pytest.mark.parametrize(("max_entries", "new_count"), [(128, 8), (4, 4)])
async def test_full_cache_concurrent_new_urls_all_cached(
    max_entries: int,
    new_count: int,
) -> None:
    cache = ConditionalCache(ttl_s=60.0, max_entries=max_entries, clock=lambda: 0.0)
    cfg = ExtractConfig(jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0, cache_max_entries=max_entries)
    for idx in range(max_entries):
        seed_url = f"https://example.com/r107-seed-{idx}"
        assert cache.put(
            ConditionalCache.make_key(seed_url),
            _make_response(seed_url, body=f"seed-{idx}".encode(), headers={"Cache-Control": "max-age=60"}),
        )

    all_entered = asyncio.Event()
    release = asyncio.Event()
    entered_count = 0
    new_urls = [f"https://example.com/r107-new-{i}" for i in range(new_count)]

    async def _run_new(url: str) -> FetchResponse:
        sched = FetchScheduler(cfg, cache=cache)

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal entered_count
            entered_count += 1
            if entered_count == new_count:
                all_entered.set()
            await release.wait()
            return _make_response(url, body=url.encode(), headers={"Cache-Control": "max-age=60"})

        return await sched.schedule(url, _fetcher)

    tasks = [asyncio.create_task(_run_new(u)) for u in new_urls]
    await asyncio.wait_for(all_entered.wait(), timeout=2.0)
    release.set()
    results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=2.0)
    assert [r.body for r in results] == [u.encode() for u in new_urls]

    verify_sched = FetchScheduler(cfg, cache=cache)

    async def _unexpected(_hdrs: dict[str, str]) -> FetchResponse:
        pytest.fail("expected cache hit")

    for url in new_urls:
        cached_res = await verify_sched.schedule(url, _unexpected)
        assert cached_res.from_cache is True and cached_res.body == url.encode()


async def test_schedule_does_not_join_cancelling_shared_fetch_wait_active_and_direct() -> None:
    url = "https://example.com/r107-m3"

    # Case 1: wait_active(cancel=True) cancels task 1 paused in finally: while caller 2 starts fresh.
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    sched1 = FetchScheduler(cfg)
    calls1: list[str] = []
    t1_entered = asyncio.Event()
    t1_finally_entered = asyncio.Event()
    t1_finally_release = asyncio.Event()
    t2_entered = asyncio.Event()
    t2_release = asyncio.Event()

    async def _fetcher1(_hdrs: dict[str, str]) -> FetchResponse:
        if not calls1:
            calls1.append("first")
            t1_entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                t1_finally_entered.set()
                while not t1_finally_release.is_set():
                    await asyncio.sleep(0.005)
        calls1.append("fresh")
        t2_entered.set()
        await t2_release.wait()
        return _make_response(url, body=b"FRESH1", headers={"Cache-Control": "max-age=60"})

    task1 = asyncio.create_task(sched1.schedule(url, _fetcher1))
    await asyncio.wait_for(t1_entered.wait(), timeout=2.0)
    wait_task = asyncio.create_task(sched1.wait_active(cancel=True))
    await asyncio.wait_for(t1_finally_entered.wait(), timeout=2.0)

    task2 = asyncio.create_task(sched1.schedule(url, _fetcher1))
    await asyncio.wait_for(t2_entered.wait(), timeout=2.0)
    assert calls1 == ["first", "fresh"]

    # Release task 1's finally: BEFORE task 2 finishes; wait_active must return without cancelling task 2!
    t1_finally_release.set()
    await asyncio.wait_for(wait_task, timeout=2.0)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task1, timeout=2.0)
    assert not task2.done()
    t2_release.set()
    res2 = await asyncio.wait_for(task2, timeout=2.0)
    assert res2.body == b"FRESH1"

    # Case 2: direct cancellation via on_shared_task while task 1 is in finally:.
    sched2 = FetchScheduler(cfg)
    calls2: list[str] = []
    d1_entered = asyncio.Event()
    d1_finally_entered = asyncio.Event()
    d1_finally_release = asyncio.Event()
    captured_shared: list[asyncio.Task[FetchResponse]] = []

    async def _fetcher2(_hdrs: dict[str, str]) -> FetchResponse:
        if not calls2:
            calls2.append("first")
            d1_entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                d1_finally_entered.set()
                while not d1_finally_release.is_set():
                    await asyncio.sleep(0.005)
        calls2.append("fresh")
        return _make_response(url, body=b"FRESH2", headers={"Cache-Control": "max-age=60"})

    dt1 = asyncio.create_task(
        sched2.schedule(url, _fetcher2, on_shared_task=captured_shared.append)
    )
    await asyncio.wait_for(d1_entered.wait(), timeout=2.0)
    assert len(captured_shared) == 1
    captured_shared[0].cancel()
    await asyncio.wait_for(d1_finally_entered.wait(), timeout=2.0)

    dt2 = asyncio.create_task(sched2.schedule(url, _fetcher2))
    res_d2 = await asyncio.wait_for(dt2, timeout=2.0)
    assert res_d2.body == b"FRESH2"
    assert calls2 == ["first", "fresh"]
    d1_finally_release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(dt1, timeout=2.0)


async def test_cancel_task_once_does_not_interrupt_in_progress_finally() -> None:
    url = "https://example.com/r108-m2"
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)

    async def _run_case(via_wait_active: bool) -> None:
        sched = FetchScheduler(cfg)
        entered = asyncio.Event()
        cleanup_entered = asyncio.Event()
        cleanup_release = asyncio.Event()
        second_cancel_in_finally = False
        cleanup_finished = False
        refs: list[asyncio.Task[FetchResponse]] = []

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal second_cancel_in_finally, cleanup_finished
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleanup_entered.set()
                try:
                    await cleanup_release.wait()
                    cleanup_finished = True
                except asyncio.CancelledError:
                    second_cancel_in_finally = True
                    raise
            return _make_response(url, body=b"never")

        task = asyncio.create_task(sched.schedule(url, _fetcher, on_shared_task=refs.append))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        assert len(refs) == 1
        refs[0].cancel()
        await asyncio.wait_for(cleanup_entered.wait(), timeout=2.0)

        if via_wait_active:
            drain_task = asyncio.create_task(sched.wait_active(cancel=True))
        else:
            task.cancel()
            drain_task = task
        await asyncio.sleep(0.01)
        cleanup_release.set()
        if via_wait_active:
            await asyncio.wait_for(drain_task, timeout=2.0)
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2.0)
        else:
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(drain_task, timeout=2.0)

        assert cleanup_finished is True
        assert second_cancel_in_finally is False

    await _run_case(via_wait_active=True)
    await _run_case(via_wait_active=False)


@pytest.mark.parametrize("completion_order", ["a_first", "b_first"])
async def test_directly_cancelled_swallowed_task_cannot_poison_cache(
    completion_order: str,
) -> None:
    url = "https://example.com/r108-m3"
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    sched = FetchScheduler(cfg)
    a_entered = asyncio.Event()
    a_release = asyncio.Event()
    b_entered = asyncio.Event()
    b_release = asyncio.Event()
    refs: list[asyncio.Task[FetchResponse]] = []
    call_idx = 0

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            a_entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await a_release.wait()
                return _make_response(url, body=b"old", headers={"Cache-Control": "max-age=60"})
            return _make_response(url, body=b"unexpected")
        b_entered.set()
        await b_release.wait()
        return _make_response(url, body=b"new", headers={"Cache-Control": "max-age=60"})

    task_a = asyncio.create_task(sched.schedule(url, _fetcher, on_shared_task=refs.append))
    await asyncio.wait_for(a_entered.wait(), timeout=2.0)
    assert len(refs) == 1
    refs[0].cancel()
    await asyncio.sleep(0)

    task_b = asyncio.create_task(sched.schedule(url, _fetcher))
    await asyncio.wait_for(b_entered.wait(), timeout=2.0)

    if completion_order == "a_first":
        a_release.set()
        with pytest.raises(SchedulerCancelledError):
            await asyncio.wait_for(task_a, timeout=2.0)
        b_release.set()
        res_b = await asyncio.wait_for(task_b, timeout=2.0)
    else:
        b_release.set()
        res_b = await asyncio.wait_for(task_b, timeout=2.0)
        a_release.set()
        with pytest.raises(SchedulerCancelledError):
            await asyncio.wait_for(task_a, timeout=2.0)

    assert res_b.body == b"new"

    async def _unexpected(_hdrs: dict[str, str]) -> FetchResponse:
        pytest.fail("expected cached b'new'")

    cached = await sched.schedule(url, _unexpected)
    assert cached.body == b"new" and cached.from_cache is True


async def test_replaced_predicate_cancelled_entry_still_cancelled_by_wait_active() -> None:
    url = "https://example.com/r109-pre"
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    sched = FetchScheduler(cfg)
    a_entered = asyncio.Event()
    a_cancelled = asyncio.Event()
    b_entered = asyncio.Event()
    a_flag = [False]
    call_idx = 0

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            a_entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                a_cancelled.set()
                raise
            return _make_response(url, body=b"never")
        b_entered.set()
        await asyncio.Event().wait()
        return _make_response(url, body=b"never")

    task_a = asyncio.create_task(sched.schedule(url, _fetcher, is_cancelled=lambda: a_flag[0]))
    await asyncio.wait_for(a_entered.wait(), timeout=2.0)

    # Flip A's predicate to cancelled (without calling task.cancel() yet) and let B replace it.
    a_flag[0] = True
    task_b = asyncio.create_task(sched.schedule(url, _fetcher))
    await asyncio.wait_for(b_entered.wait(), timeout=2.0)
    assert call_idx == 2
    assert not a_cancelled.is_set()

    # wait_active(cancel=True) must still cancel A's underlying task instead of hanging.
    await asyncio.wait_for(sched.wait_active(cancel=True), timeout=2.0)
    assert a_cancelled.is_set()
    with pytest.raises((asyncio.CancelledError, SchedulerCancelledError)):
        await asyncio.wait_for(task_a, timeout=2.0)
    with pytest.raises((asyncio.CancelledError, SchedulerCancelledError)):
        await asyncio.wait_for(task_b, timeout=2.0)


async def test_run_batch_no_duplicate_cancel_and_fail_fast() -> None:
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0)

    # 1. Single cancel and 2. Double cancel while worker awaits cleanup in finally:.
    async def _run_cancel_case(double_cancel: bool) -> None:
        sched = FetchScheduler(cfg)
        entered = asyncio.Event()
        cleaning = asyncio.Event()
        release = asyncio.Event()
        cancel_count = 0
        cleanup_finished = False

        async def _worker(_item: str) -> str:
            nonlocal cancel_count, cleanup_finished
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancel_count += 1
                raise
            finally:
                cleaning.set()
                try:
                    await release.wait()
                    cleanup_finished = True
                except asyncio.CancelledError:
                    cancel_count += 1
                    raise
            return "never"

        batch = asyncio.create_task(sched.run_batch(["one"], _worker))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        batch.cancel()
        await asyncio.wait_for(cleaning.wait(), timeout=2.0)
        if double_cancel:
            batch.cancel()
            await asyncio.sleep(0.01)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch, timeout=2.0)
        assert cancel_count == 1
        assert cleanup_finished is True

    await _run_cancel_case(double_cancel=False)
    await _run_cancel_case(double_cancel=True)

    # 3. Direct worker cancel + batch.cancel() still delivers only one CancelledError.
    sched3 = FetchScheduler(cfg)
    entered3 = asyncio.Event()
    cleaning3 = asyncio.Event()
    release3 = asyncio.Event()
    cancel_count3 = 0
    cleanup_finished3 = False
    worker_task_ref: list[asyncio.Task[Any]] = []

    async def _worker3(_item: str) -> str:
        nonlocal cancel_count3, cleanup_finished3
        cur = asyncio.current_task()
        assert cur is not None
        worker_task_ref.append(cur)
        entered3.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancel_count3 += 1
            raise
        finally:
            cleaning3.set()
            try:
                await release3.wait()
                cleanup_finished3 = True
            except asyncio.CancelledError:
                cancel_count3 += 1
                raise
        return "never"

    batch3 = asyncio.create_task(sched3.run_batch(["one"], _worker3))
    await asyncio.wait_for(entered3.wait(), timeout=2.0)
    worker_task_ref[0].cancel()
    await asyncio.wait_for(cleaning3.wait(), timeout=2.0)
    batch3.cancel()
    await asyncio.sleep(0.01)
    release3.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(batch3, timeout=2.0)
    assert cancel_count3 == 1
    assert cleanup_finished3 is True

    # 4. Fail-fast (return_exceptions=False) raises first worker error and drains sibling cleanly.
    sched4 = FetchScheduler(cfg)
    sibling_entered = asyncio.Event()
    sibling_cancelled = asyncio.Event()

    async def _worker4(item: str) -> str:
        if item == "slow":
            sibling_entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                sibling_cancelled.set()
                raise
        await asyncio.wait_for(sibling_entered.wait(), timeout=2.0)
        raise ValueError("worker boom")

    with pytest.raises(ValueError, match="worker boom"):
        await asyncio.wait_for(
            sched4.run_batch(["slow", "boom"], _worker4, return_exceptions=False),
            timeout=2.0,
        )
    assert sibling_cancelled.is_set()


async def test_run_batch_aborts_before_starting_items_on_cancel() -> None:
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = FetchScheduler(cfg)
    loop = asyncio.get_running_loop()

    # 1. Cancelled before first worker runs -> zero items started.
    events_pre: list[int] = []

    async def _worker_pre(item: int) -> int:
        events_pre.append(item)
        return item

    batch_pre = asyncio.create_task(sched.run_batch([1, 2, 3], _worker_pre))
    loop.call_soon(batch_pre.cancel)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(batch_pre, timeout=2.0)
    assert events_pre == []

    # 2. Cancelled mid-batch right after item 1 completes -> only item 1 runs.
    cfg_seq = ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0)
    sched_seq = FetchScheduler(cfg_seq)
    events_mid: list[int] = []
    batch_mid_holder: list[asyncio.Task[Any]] = []

    async def _worker_mid(item: int) -> int:
        events_mid.append(item)
        if item == 1:
            batch_mid_holder[0].cancel()
        return item

    batch_mid = asyncio.create_task(sched_seq.run_batch([1, 2, 3], _worker_mid))
    batch_mid_holder.append(batch_mid)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(batch_mid, timeout=2.0)
    assert events_mid == [1]


def test_scheduler_multithreaded_active_loops_stress() -> None:
    import sys
    import threading

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0)
        sched = FetchScheduler(cfg)
        errors: list[BaseException] = []
        stop = threading.Event()

        def _worker(tid: int) -> None:
            try:
                for i in range(40):
                    url = f"https://example.com/r110-s-{tid}-{i}"

                    async def _run(_u: str = url, _bc: bool = (i % 2 == 0)) -> None:
                        async def _fetch(_h: dict[str, str]) -> FetchResponse:
                            await asyncio.sleep(0)
                            return _make_response(_u, body=b"ok")

                        await sched.schedule(_u, _fetch, bypass_cache=_bc)

                    asyncio.run(_run())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)

        import time as _time

        threads = [threading.Thread(target=_worker, args=(tid,), daemon=True) for tid in range(4)]
        for t in threads:
            t.start()
        deadline = _time.monotonic() + 15.0
        while any(t.is_alive() for t in threads) and not stop.is_set() and _time.monotonic() < deadline:
            try:
                for active_loop in sched.active_loops():
                    sched.has_active_on_loop(active_loop)
            except BaseException as exc:  # noqa: BLE001 — capture reader failure
                errors.append(exc)
                stop.set()
        for t in threads:
            t.join(timeout=5.0)
            assert not t.is_alive()
        assert errors == []
    finally:
        sys.setswitchinterval(old_interval)


def test_apply_jitter_seen_hosts_multithreaded_stress() -> None:
    import sys
    import threading

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        async def _instant_sleep(_delay: float) -> None:
            await asyncio.sleep(0)

        cfg = ExtractConfig(
            max_concurrency=4,
            jitter_min_s=0.0,
            jitter_max_s=0.01,
        )
        sched = FetchScheduler(cfg, sleep_fn=_instant_sleep)
        errors: list[BaseException] = []

        def _worker(tid: int) -> None:
            try:
                async def _run() -> None:
                    for i in range(600):
                        host = f"h-{tid}-{i}.example"
                        await sched._apply_jitter(host, is_cancelled=None)
                        await sched._apply_jitter(host, is_cancelled=None)

                asyncio.run(_run())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(tid,), daemon=True) for tid in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            assert not t.is_alive()
        assert errors == []
        assert len(sched._seen_hosts) <= 2048
    finally:
        sys.setswitchinterval(old_interval)


async def test_run_batch_strict_immediate_fail_fast() -> None:
    cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = FetchScheduler(cfg)
    started: list[int] = []

    async def _worker(item: int) -> int:
        started.append(item)
        if item == 0:
            raise ValueError("immediate fail")
        return item

    with pytest.raises(ValueError, match="immediate fail"):
        await asyncio.wait_for(
            sched.run_batch([0, 1, 2], _worker, return_exceptions=False),
            timeout=2.0,
        )
    assert 2 not in started


async def test_task_group_residual_cancelling_allows_run_batch_and_real_cancel() -> None:
    async def _fail() -> None:
        raise ValueError("tg boom")

    try:
        async with asyncio.TaskGroup() as tg:
            tg.create_task(_fail())
    except* ValueError:
        pass

    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _ok(x: int) -> int:
        await asyncio.sleep(0)
        return x * 2

    assert await sched.run_batch([1, 2, 3], _ok) == [2, 4, 6]

    entered = asyncio.Event()

    async def _slow(_x: int) -> int:
        entered.set()
        await asyncio.Event().wait()
        return 0

    t = asyncio.create_task(sched.run_batch([1], _slow))
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t, timeout=2.0)


def test_run_batch_eager_factory_and_strict_fail_fast_edges() -> None:
    def _custom_eager_factory(
        loop: asyncio.AbstractEventLoop,
        coro: Any,
        **kwargs: Any,
    ) -> asyncio.Future[Any]:
        class _EagerFuture(asyncio.Future[Any]):
            def __init__(self) -> None:
                super().__init__(loop=loop)
                self._name = "eager"

            def get_name(self) -> str:
                return self._name

            def set_name(self, value: Any) -> None:
                self._name = str(value)

        fut: asyncio.Future[Any] = _EagerFuture()
        raw_ctx = kwargs.get("context")
        ctx = raw_ctx if raw_ctx is not None else contextvars.copy_context()

        def _step(val: Any = None, exc: BaseException | None = None) -> None:
            try:
                nxt = coro.throw(exc) if exc is not None else coro.send(val)
            except StopIteration as stop:
                if not fut.done():
                    fut.set_result(stop.value)
            except asyncio.CancelledError:
                if not fut.done():
                    fut.cancel()
            except BaseException as err:  # noqa: BLE001 — relay onto eager future
                if not fut.done():
                    fut.set_exception(err)
            else:
                if isinstance(nxt, asyncio.Future):
                    def _on_next(done: asyncio.Future[Any]) -> None:
                        if done.cancelled():
                            _step(exc=asyncio.CancelledError())
                        elif done.exception() is not None:
                            _step(exc=done.exception())
                        else:
                            _step(done.result())

                    nxt.add_done_callback(_on_next, context=ctx)
                else:
                    loop.call_soon(_step, context=ctx)

        ctx.run(_step)
        return fut

    factories: list[Any] = [_custom_eager_factory]
    native_eager = getattr(asyncio, "eager_task_factory", None)
    if callable(native_eager):
        factories.append(native_eager)

    for factory in factories:
        async def _run_eager(tf: Any = factory) -> None:
            loop = asyncio.get_running_loop()
            loop.set_task_factory(tf)
            try:
                sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

                async def _boom(_x: int) -> int:
                    raise ValueError("immediate fail")

                with pytest.raises(ValueError, match="immediate fail"):
                    await sched.run_batch([0, 1], _boom, return_exceptions=False)

                async def _ok(x: int) -> int:
                    return x

                with pytest.raises(SchedulerCancelledError):
                    await sched.run_batch(
                        [0, 1],
                        _ok,
                        return_exceptions=False,
                        is_cancelled=lambda: True,
                    )
            finally:
                loop.set_task_factory(None)

        asyncio.run(_run_eager())

    async def _run_non_eager() -> None:
        # 2. Strict fail-fast when worker(0) raises asyncio.CancelledError().
        sched_c = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        started_c: list[int] = []

        async def _cancel_first(item: int) -> int:
            started_c.append(item)
            if item == 0:
                raise asyncio.CancelledError()
            return item

        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(
                sched_c.run_batch([0, 1, 2], _cancel_first, return_exceptions=False),
                timeout=2.0,
            )
        assert 2 not in started_c

        # 3. Strict fail-fast when first is_cancelled() raises ValueError("bad predicate").
        sched_p = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        started_p: list[int] = []

        def _bad_predicate() -> bool:
            raise ValueError("bad predicate")

        async def _record(item: int) -> int:
            started_p.append(item)
            return item

        with pytest.raises(ValueError, match="bad predicate"):
            await asyncio.wait_for(
                sched_p.run_batch([0, 1, 2], _record, is_cancelled=_bad_predicate),
                timeout=2.0,
            )
        assert started_p == []

    asyncio.run(_run_non_eager())


async def test_run_batch_worker_with_handled_taskgroup_still_cancels() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    ready = asyncio.Event()
    release = asyncio.Event()

    async def _tg_fail() -> None:
        raise ValueError("inner tg boom")

    async def _worker(_item: int) -> int:
        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_tg_fail())
        except* ValueError:
            pass
        ready.set()
        await release.wait()
        return 1

    batch = asyncio.create_task(sched.run_batch([1], _worker))
    await asyncio.wait_for(ready.wait(), timeout=2.0)
    batch.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(batch, timeout=2.0)
    release.set()


async def test_schedule_fetcher_with_handled_taskgroup_succeeds() -> None:
    url = "https://example.com/r113-h2"
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _tg_fail() -> None:
        raise ValueError("inner tg boom")

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_tg_fail())
        except* ValueError:
            pass
        return _make_response(url, body=b"tg-ok")

    res = await asyncio.wait_for(sched.schedule(url, _fetcher), timeout=2.0)
    assert res.body == b"tg-ok"


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_schedule_pre_entry_cancel_blocks_fetcher(bypass_cache: bool) -> None:
    calls = 0
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        return _make_response("https://example.com/r114-pre", body=b"nope")

    async def _run() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await sched.schedule("https://example.com/r114-pre", _fetcher, bypass_cache=bypass_cache)

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_run(), timeout=2.0)
    assert exc_info.value.args == ("real",)
    assert calls == 0


async def test_custom_task_factory_with_handled_taskgroup_in_schedule_and_run_batch() -> None:
    loop = asyncio.get_running_loop()
    loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

        async def _tg_fail() -> None:
            raise ValueError("inner tg boom")

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            try:
                async with asyncio.TaskGroup() as tg:
                    tg.create_task(_tg_fail())
            except* ValueError:
                pass
            return _make_response("https://example.com/r114-custom-tf", body=b"ok-tf")

        res = await asyncio.wait_for(
            sched.schedule("https://example.com/r114-custom-tf", _fetcher),
            timeout=2.0,
        )
        assert res.body == b"ok-tf"

        ready = asyncio.Event()
        release = asyncio.Event()

        async def _worker(_item: int) -> int:
            try:
                async with asyncio.TaskGroup() as tg:
                    tg.create_task(_tg_fail())
            except* ValueError:
                pass
            ready.set()
            await release.wait()
            return 1

        batch = asyncio.create_task(sched.run_batch([1], _worker))
        await asyncio.wait_for(ready.wait(), timeout=2.0)
        batch.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch, timeout=2.0)
        release.set()
    finally:
        loop.set_task_factory(None)


async def test_wait_active_empty_preserves_pre_entry_cancel() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _run() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await sched.wait_active()

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_run(), timeout=2.0)
    assert exc_info.value.args == ("real",)


async def _trigger_handled_internal_cancel(trigger: str) -> None:
    if trigger == "taskgroup":
        async def _tg_fail() -> None:
            raise ValueError("inner tg boom")

        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_tg_fail())
        except* ValueError:
            pass
    else:
        try:
            async with asyncio.timeout(0.0):
                await asyncio.sleep(0.05)
        except TimeoutError:
            pass


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("trigger", ["taskgroup", "timeout"])
async def test_run_batch_internal_cancel_racing_real_cancel_exits_promptly(
    custom_factory: bool,
    trigger: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        batch_holder: list[asyncio.Task[list[int | BaseException]]] = []

        async def _worker(_item: int) -> int:
            def _cancel_batch() -> None:
                if batch_holder:
                    batch_holder[0].cancel("real")

            if trigger == "taskgroup":
                async def _tg_fail() -> None:
                    raise ValueError("inner tg boom")

                try:
                    async with asyncio.TaskGroup() as tg:
                        tg.create_task(_tg_fail())
                except* ValueError:
                    # Residual cancelling() > 0 from TaskGroup._on_task_done; real cancel now arrives.
                    loop.call_soon(_cancel_batch)
            else:
                loop.call_soon(_cancel_batch)
                await _trigger_handled_internal_cancel(trigger)
            await asyncio.Event().wait()
            return 1

        batch = asyncio.create_task(sched.run_batch([1], _worker))
        batch_holder.append(batch)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch, timeout=2.0)
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_tracked_task_ignores_pending_taskgroup_and_timeout_cancels() -> None:
    from tls_extract.scheduler import _create_tracked_task, _has_pending_cancel, _is_task_cancelling

    loop = asyncio.get_running_loop()
    seen_during_tg: list[tuple[bool, bool]] = []
    seen_during_timeout: list[tuple[bool, bool]] = []
    after_real_cancel: list[bool] = []

    async def _check_tg() -> None:
        cur = asyncio.current_task()
        assert cur is not None

        async def _fail() -> None:
            raise ValueError("tg boom")

        try:
            async with asyncio.TaskGroup() as tg:
                t_fail = tg.create_task(_fail())
                t_fail.add_done_callback(
                    lambda _t: seen_during_tg.append((_has_pending_cancel(cur), _is_task_cancelling(cur)))
                )
        except* ValueError:
            pass
        assert _is_task_cancelling(cur) is False
        cur.cancel("real")
        after_real_cancel.append(_is_task_cancelling(cur))

    t1 = _create_tracked_task(loop, _check_tg())
    with pytest.raises(asyncio.CancelledError) as exc1:
        await asyncio.wait_for(t1, timeout=2.0)
    assert exc1.value.args == ("real",)
    assert seen_during_tg == [(True, False)]
    assert after_real_cancel == [True]

    async def _check_timeout() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        try:
            async with asyncio.timeout(0.0):
                await asyncio.sleep(0.05)
        except TimeoutError:
            seen_during_timeout.append((_has_pending_cancel(cur), _is_task_cancelling(cur)))
        cur.cancel("real")
        assert _is_task_cancelling(cur) is True

    t2 = _create_tracked_task(loop, _check_timeout())
    with pytest.raises(asyncio.CancelledError) as exc2:
        await asyncio.wait_for(t2, timeout=2.0)
    assert exc2.value.args == ("real",)
    assert seen_during_timeout == [(False, False)]


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("trigger", ["taskgroup", "timeout"])
async def test_schedule_second_waiter_during_internal_cancel_coalesces(
    custom_factory: bool,
    trigger: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url = f"https://example.com/r114-h2-{custom_factory}-{trigger}"
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        calls = 0
        release = asyncio.Event()
        second_task: list[asyncio.Task[FetchResponse]] = []

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal calls
            calls += 1
            loop.call_soon(lambda: second_task.append(asyncio.create_task(sched.schedule(url, _fetcher))))
            await _trigger_handled_internal_cancel(trigger)
            await release.wait()
            return _make_response(url, body=b"coalesced-ok")

        first = asyncio.create_task(sched.schedule(url, _fetcher))
        await asyncio.sleep(0.02)
        assert len(second_task) == 1
        release.set()
        res1, res2 = await asyncio.wait_for(asyncio.gather(first, second_task[0]), timeout=2.0)
        assert calls == 1
        assert res1.body == b"coalesced-ok"
        assert res2.body == b"coalesced-ok"
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("completion_order", ["a_first", "b_first"])
async def test_custom_task_factory_directly_cancelled_task_cannot_poison_cache(
    completion_order: str,
) -> None:
    loop = asyncio.get_running_loop()
    loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url = f"https://example.com/r114-h3-cache-{completion_order}"
        cfg = ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        sched = FetchScheduler(cfg)
        a_entered = asyncio.Event()
        a_release = asyncio.Event()
        b_entered = asyncio.Event()
        b_release = asyncio.Event()
        refs: list[asyncio.Task[FetchResponse]] = []
        call_idx = 0

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                a_entered.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    await a_release.wait()
                    return _make_response(url, body=b"old", headers={"Cache-Control": "max-age=60"})
                return _make_response(url, body=b"unexpected")
            b_entered.set()
            await b_release.wait()
            return _make_response(url, body=b"new", headers={"Cache-Control": "max-age=60"})

        task_a = asyncio.create_task(sched.schedule(url, _fetcher, on_shared_task=refs.append))
        await asyncio.wait_for(a_entered.wait(), timeout=2.0)
        assert len(refs) == 1
        refs[0].cancel("real")
        await asyncio.sleep(0)

        task_b = asyncio.create_task(sched.schedule(url, _fetcher))
        await asyncio.wait_for(b_entered.wait(), timeout=2.0)

        if completion_order == "a_first":
            a_release.set()
            with pytest.raises(SchedulerCancelledError):
                await asyncio.wait_for(task_a, timeout=2.0)
            b_release.set()
            res_b = await asyncio.wait_for(task_b, timeout=2.0)
        else:
            b_release.set()
            res_b = await asyncio.wait_for(task_b, timeout=2.0)
            a_release.set()
            with pytest.raises(SchedulerCancelledError):
                await asyncio.wait_for(task_a, timeout=2.0)

        assert call_idx == 2
        assert res_b.body == b"new"

        async def _unexpected(_hdrs: dict[str, str]) -> FetchResponse:
            pytest.fail("expected cached b'new'")

        cached = await asyncio.wait_for(sched.schedule(url, _unexpected), timeout=2.0)
        assert cached.body == b"new"
    finally:
        loop.set_task_factory(None)


async def test_custom_task_factory_wait_active_does_not_double_cancel() -> None:
    loop = asyncio.get_running_loop()
    loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url = "https://example.com/r114-h3-nodbl"
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        entered = asyncio.Event()
        cleanup_entered = asyncio.Event()
        cleanup_release = asyncio.Event()
        events: list[str] = []
        cancel_count = 0
        refs: list[asyncio.Task[FetchResponse]] = []

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal cancel_count
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleanup_entered.set()
                try:
                    await cleanup_release.wait()
                    events.append("cleaned")
                except asyncio.CancelledError:
                    cancel_count += 1
                    raise
            return _make_response(url, body=b"never")

        task = asyncio.create_task(sched.schedule(url, _fetcher, on_shared_task=refs.append))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        assert len(refs) == 1
        refs[0].cancel("real")
        await asyncio.wait_for(cleanup_entered.wait(), timeout=2.0)

        drain_task = asyncio.create_task(sched.wait_active(cancel=True))
        await asyncio.sleep(0.01)
        cleanup_release.set()
        await asyncio.wait_for(drain_task, timeout=2.0)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=2.0)

        assert events == ["cleaned"]
        assert cancel_count == 0
    finally:
        loop.set_task_factory(None)


@pytest.mark.parametrize(
    ("bypass_cache", "had_sensitive_headers"),
    [(False, False), (True, False), (False, True)],
)
@pytest.mark.parametrize("cancel_on_check", [1, 2])
async def test_schedule_predicate_self_cancel_returning_false_blocks_fetcher(
    bypass_cache: bool,
    had_sensitive_headers: bool,
    cancel_on_check: int,
) -> None:
    calls = 0
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
    url = f"https://example.com/r114-h4-{bypass_cache}-{had_sensitive_headers}-{cancel_on_check}"

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        return _make_response(url, body=b"nope")

    async def _run() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        seen = 0

        def _predicate() -> bool:
            nonlocal seen
            seen += 1
            if seen == cancel_on_check:
                cur.cancel("real")
            return False

        await sched.schedule(
            url,
            _fetcher,
            bypass_cache=bypass_cache,
            had_sensitive_headers=had_sensitive_headers,
            is_cancelled=_predicate,
        )

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_run(), timeout=2.0)
    assert exc_info.value.args == ("real",)
    assert calls == 0
    assert len(sched.cache) == 0


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_inner_task_self_cancel_cannot_poison_cache_or_coalesce(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url = f"https://example.com/r115-h1-{custom_factory}"
        sched = FetchScheduler(
            ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        )
        a_entered = asyncio.Event()
        a_release = asyncio.Event()
        b_entered = asyncio.Event()
        b_release = asyncio.Event()
        calls = 0

        async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal calls
            calls += 1
            if calls == 1:
                cur = asyncio.current_task()
                assert cur is not None
                a_entered.set()
                cur.cancel("real")
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    await a_release.wait()
                    return _make_response(url, body=b"old", headers={"Cache-Control": "max-age=60"})
                return _make_response(url, body=b"unexpected")
            b_entered.set()
            await b_release.wait()
            return _make_response(url, body=b"new", headers={"Cache-Control": "max-age=60"})

        task_a = asyncio.create_task(sched.schedule(url, _fetcher))
        await asyncio.wait_for(a_entered.wait(), timeout=2.0)
        await asyncio.sleep(0)

        task_b = asyncio.create_task(sched.schedule(url, _fetcher))
        await asyncio.wait_for(b_entered.wait(), timeout=2.0)

        a_release.set()
        with pytest.raises(SchedulerCancelledError):
            await asyncio.wait_for(task_a, timeout=2.0)
        b_release.set()
        res_b = await asyncio.wait_for(task_b, timeout=2.0)

        assert calls == 2
        assert res_b.body == b"new"

        async def _unexpected(_hdrs: dict[str, str]) -> FetchResponse:
            pytest.fail("expected cached b'new'")

        cached = await asyncio.wait_for(sched.schedule(url, _unexpected), timeout=2.0)
        assert cached.body == b"new"
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_supports_future_and_task_awaitables(custom_factory: bool) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched_fut = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

        def _fut_worker(item: int) -> asyncio.Future[int]:
            fut: asyncio.Future[int] = loop.create_future()
            fut.set_result(item)
            return fut

        assert await asyncio.wait_for(sched_fut.run_batch([1, 2], _fut_worker), timeout=2.0) == [1, 2]

        sched_task = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        active = 0
        max_active = 0
        created_tasks: list[asyncio.Task[int]] = []

        async def _inner(item: int) -> int:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                await asyncio.sleep(0)
                return item * 10
            finally:
                active -= 1

        def _task_worker(item: int) -> asyncio.Task[int]:
            t = loop.create_task(_inner(item))
            created_tasks.append(t)
            return t

        res = await asyncio.wait_for(sched_task.run_batch([0, 1, 2], _task_worker), timeout=2.0)
        assert res == [0, 10, 20]
        assert max_active == 1
        assert all(t.done() for t in created_tasks)
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_aborts_before_invoking_cancelled_workers(custom_factory: bool) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        events: list[Any] = []

        async def _never_worker(item: int) -> int:
            events.append(("started", item))
            return item

        batch = asyncio.create_task(sched.run_batch([0, 1, 2], _never_worker))
        if custom_factory:
            # Under custom task factory, _run_isolated_on_untracked_task adds an extra loop turn.
            loop.call_soon(loop.call_soon, lambda: events.append(("cancel", batch.cancel())))
        else:
            loop.call_soon(lambda: events.append(("cancel", batch.cancel())))
        try:
            await asyncio.wait_for(batch, timeout=2.0)
        except asyncio.CancelledError:
            events.append("cancelled")
        assert events == [("cancel", True), "cancelled"]

        started: list[int] = []
        batch2_holder: list[asyncio.Task[list[int | BaseException]]] = []

        async def _cancel_first_worker(item: int) -> int:
            started.append(item)
            if item == 0:
                batch2_holder[0].cancel()
                await asyncio.sleep(0)
            return item

        batch2 = asyncio.create_task(sched.run_batch([0, 1, 2], _cancel_first_worker))
        batch2_holder.append(batch2)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch2, timeout=2.0)
        assert started == [0]
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_is_cancelled_stops_immediately_without_extra_tick(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        stop = False
        started: list[int] = []

        async def _worker(item: int) -> int:
            nonlocal stop
            started.append(item)
            if item == 0:
                stop = True
            return item

        results = await asyncio.wait_for(
            sched.run_batch([0, 1, 2], _worker, return_exceptions=True, is_cancelled=lambda: stop),
            timeout=2.0,
        )
        assert started == [0]
        assert results[0] == 0
        assert isinstance(results[1], SchedulerCancelledError)
        assert isinstance(results[2], SchedulerCancelledError)
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("failure_kind", ["value_error", "cancelled"])
async def test_run_batch_strict_failure_prevents_item_2_from_starting(
    custom_factory: bool,
    failure_kind: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        events: list[tuple[str, int]] = []

        async def _worker(item: int) -> int:
            events.append(("start", item))
            if item == 0:
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                if failure_kind == "value_error":
                    raise ValueError("boom")
                raise asyncio.CancelledError()
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            events.append(("end", item))
            return item

        expected_exc: type[BaseException] = (
            ValueError if failure_kind == "value_error" else asyncio.CancelledError
        )
        with pytest.raises(expected_exc):
            await asyncio.wait_for(
                sched.run_batch([0, 1, 2], _worker, return_exceptions=False),
                timeout=2.0,
            )
        assert ("start", 2) not in events
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_worker_self_cancel_without_uncancel_stops_batch(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        events: list[str] = []

        async def _worker(item: int) -> int:
            events.append(f"start{item}")
            if item == 0:
                await asyncio.sleep(0)
                cur = asyncio.current_task()
                assert cur is not None
                cur.cancel("real")
                return 0
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            events.append(f"end{item}")
            return item

        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(
                sched.run_batch([0, 1, 2], _worker, return_exceptions=False),
                timeout=2.0,
            )
        assert "start2" not in events
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_swallowed_worker_cancel_without_vs_with_uncancel(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

        # Case 1: external cancel caught without uncancel() -> raises CancelledError, only [0] ran.
        ran1: list[int] = []
        entered1 = asyncio.Event()
        target1: list[asyncio.Task[Any]] = []

        async def _swallow_no_uncancel(item: int) -> int:
            ran1.append(item)
            if item == 0:
                cur = asyncio.current_task()
                assert cur is not None
                target1.append(cur)
                entered1.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    return 0
            return item

        batch1 = asyncio.create_task(
            sched.run_batch([0, 1, 2], _swallow_no_uncancel, return_exceptions=False)
        )
        await asyncio.wait_for(entered1.wait(), timeout=2.0)
        target1[0].cancel("ext")
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch1, timeout=2.0)
        assert ran1 == [0]

        # Case 2: control — explicit uncancel() clears external cancel -> batch succeeds [0, 1, 2].
        ran2: list[int] = []
        entered2 = asyncio.Event()
        target2: list[asyncio.Task[Any]] = []

        async def _swallow_with_uncancel(item: int) -> int:
            ran2.append(item)
            if item == 0:
                cur = asyncio.current_task()
                assert cur is not None
                target2.append(cur)
                entered2.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cur.uncancel()
                    return 0
            return item

        batch2 = asyncio.create_task(
            sched.run_batch([0, 1, 2], _swallow_with_uncancel, return_exceptions=False)
        )
        await asyncio.wait_for(entered2.wait(), timeout=2.0)
        target2[0].cancel("ext")
        res2 = await asyncio.wait_for(batch2, timeout=2.0)
        assert ran2 == [0, 1, 2]
        assert res2 == [0, 1, 2]
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("failure_kind", ["cancelled", "value_error"])
async def test_run_batch_failure_frees_payload_and_worker_without_cyclic_gc(
    custom_factory: bool,
    failure_kind: str,
) -> None:
    import gc
    import weakref

    class _Payload:
        pass

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        payload_refs: list[weakref.ReferenceType[_Payload]] = []

        async def _worker(item: int) -> _Payload:
            if item == 0:
                p = _Payload()
                payload_refs.append(weakref.ref(p))
                return p
            if failure_kind == "cancelled":
                raise asyncio.CancelledError()
            raise ValueError("boom")

        worker_ref = weakref.ref(_worker)
        expected_exc: type[BaseException] = (
            asyncio.CancelledError if failure_kind == "cancelled" else ValueError
        )
        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            got_exc = False
            try:
                async with asyncio.timeout(2.0):
                    await sched.run_batch([0, 1], _worker, return_exceptions=False)
            except expected_exc:
                got_exc = True
            assert got_exc is True
            del _worker
            await asyncio.sleep(0)
            assert len(payload_refs) == 1
            assert payload_refs[0]() is None, "payload retained without cyclic GC"
            assert worker_ref() is None, "worker retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_on_worker_done_ignores_cleared_done_fut(custom_factory: bool) -> None:
    loop = asyncio.get_running_loop()
    prev_handler = loop.get_exception_handler()
    errors: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _lp, ctx: errors.append(ctx))
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _worker(item: int) -> int:
            entered.set()
            await release.wait()
            return item

        batch = asyncio.create_task(sched.run_batch([1], _worker))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        release.set()
        batch.cancel()
        try:
            await asyncio.wait_for(batch, timeout=2.0)
        except asyncio.CancelledError:
            pass
        await asyncio.sleep(0)
        assert errors == []
    finally:
        loop.set_exception_handler(prev_handler)
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_run_batch_return_exceptions_detaches_results_without_cyclic_gc(
    custom_factory: bool,
) -> None:
    import gc
    import weakref

    class _Payload:
        pass

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        payload_refs: list[weakref.ReferenceType[_Payload]] = []

        async def _worker(item: int) -> _Payload:
            if item == 0:
                p = _Payload()
                payload_refs.append(weakref.ref(p))
                return p
            raise RuntimeError("boom")

        worker_ref = weakref.ref(_worker)
        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            async with asyncio.timeout(2.0):
                out: list[_Payload | BaseException] | None = await sched.run_batch(
                    [0, 1],
                    _worker,
                    return_exceptions=True,
                )
            assert isinstance(out[0], _Payload)
            assert isinstance(out[1], RuntimeError) and str(out[1]) == "boom"
            del out, _worker
            await asyncio.sleep(0)
            assert len(payload_refs) == 1
            assert payload_refs[0]() is None, "payload retained via closure-captured results"
            assert worker_ref() is None, "worker retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_wait_active_under_asyncio_timeout_inside_run_batch_raises_timeout() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
    for i in range(10):
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _slow(_hdrs: dict[str, str], _e: asyncio.Event = entered, _r: asyncio.Event = release, _i: int = i) -> FetchResponse:
            _e.set()
            await _r.wait()
            return _make_response(f"https://example.com/r121-to-{_i}", body=b"ok")

        fetch_task = asyncio.create_task(sched.schedule(f"https://example.com/r121-to-{i}", _slow))
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        async def _wait_with_timeout(_item: int) -> None:
            tm = asyncio.timeout(0)
            with pytest.raises(TimeoutError):
                async with tm:
                    await sched.wait_active(cancel=True)
            assert tm.expired() is True

        await asyncio.wait_for(sched.run_batch([0], _wait_with_timeout, return_exceptions=False), timeout=2.0)
        release.set()
        try:
            await asyncio.wait_for(fetch_task, timeout=2.0)
        except asyncio.CancelledError:
            pass


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_wait_active_from_inside_active_fetcher_does_not_deadlock(
    cancel: bool,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=3, jitter_min_s=0.0, jitter_max_s=0.0))
        sib_entered = asyncio.Event()
        sib_release = asyncio.Event()
        sib_cancelled = False

        async def _sibling(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal sib_cancelled
            sib_entered.set()
            try:
                await sib_release.wait()
            except asyncio.CancelledError:
                sib_cancelled = True
                raise
            return _make_response("https://example.com/r122-sib", body=b"sib")

        async def _self_waiter(_hdrs: dict[str, str]) -> FetchResponse:
            if not cancel:
                loop.call_later(0.01, sib_release.set)
            await sched.wait_active(cancel=cancel)
            return _make_response("https://example.com/r122-self", body=b"self-ok")

        sib_task = asyncio.create_task(sched.schedule("https://example.com/r122-sib", _sibling))
        await asyncio.wait_for(sib_entered.wait(), timeout=2.0)
        res = await asyncio.wait_for(
            sched.schedule("https://example.com/r122-self", _self_waiter),
            timeout=2.0,
        )
        assert res.body == b"self-ok"
        if cancel:
            assert sib_cancelled is True
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(sib_task, timeout=2.0)
        else:
            sib_res = await asyncio.wait_for(sib_task, timeout=2.0)
            assert sib_res.body == b"sib"
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_nested_schedule_wait_active_preserves_parent_owner(
    cancel: bool,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=3, jitter_min_s=0.0, jitter_max_s=0.0))
        parent_cancelled = False

        async def _child(_hdrs: dict[str, str]) -> FetchResponse:
            await sched.wait_active(cancel=cancel)
            return _make_response("https://example.com/r123-child", body=b"child-ok")

        async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal parent_cancelled
            try:
                child = await sched.schedule("https://example.com/r123-child", _child)
            except asyncio.CancelledError:
                parent_cancelled = True
                raise
            return _make_response("https://example.com/r123-parent", body=child.body + b"+parent")

        res = await asyncio.wait_for(
            sched.schedule("https://example.com/r123-parent", _parent),
            timeout=2.0,
        )
        assert parent_cancelled is False
        assert res.body == b"child-ok+parent"
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("limit_kind", ["per_host", "global"])
@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("start_mode", ["already_blocked", "just_scheduled"])
async def test_wait_active_skips_sibling_blocked_on_held_semaphore(
    limit_kind: str,
    custom_factory: bool,
    start_mode: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        if limit_kind == "per_host":
            cfg = ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
            url_a = "https://same.example.com/r123-a"
            url_b = "https://same.example.com/r123-b"
        else:
            cfg = ExtractConfig(max_concurrency=1, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
            url_a = "https://host-a.example.com/r123-a"
            url_b = "https://host-b.example.com/r123-b"
        sched = FetchScheduler(cfg)
        a_entered = asyncio.Event()
        wait_returned = asyncio.Event()
        b_ran = False
        b_task_holder: list[asyncio.Task[FetchResponse]] = []

        async def _fetcher_b(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal b_ran
            b_ran = True
            return _make_response(url_b, body=b"b-ok")

        async def _fetcher_a(_hdrs: dict[str, str]) -> FetchResponse:
            a_entered.set()
            if start_mode == "already_blocked":
                b_task_holder.append(asyncio.create_task(sched.schedule(url_b, _fetcher_b)))
                await asyncio.sleep(0.01)
            else:
                b_task_holder.append(asyncio.create_task(sched.schedule(url_b, _fetcher_b)))
            await sched.wait_active(cancel=False)
            wait_returned.set()
            return _make_response(url_a, body=b"a-ok")

        res_a = await asyncio.wait_for(sched.schedule(url_a, _fetcher_a), timeout=2.0)
        assert wait_returned.is_set() is True
        assert res_a.body == b"a-ok"
        res_b = await asyncio.wait_for(b_task_holder[0], timeout=2.0)
        assert b_ran is True
        assert res_b.body == b"b-ok"

        # Control: with spare host & global capacity, wait_active(cancel=False) MUST wait for B.
        ctrl_sched = FetchScheduler(
            ExtractConfig(max_concurrency=2, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
        )
        ctrl_b_done = False

        async def _ctrl_b(_hdrs: dict[str, str]) -> FetchResponse:
            nonlocal ctrl_b_done
            await asyncio.sleep(0.02)
            ctrl_b_done = True
            return _make_response("https://ctrl.example.com/b", body=b"ctrl-b")

        async def _ctrl_a(_hdrs: dict[str, str]) -> FetchResponse:
            b_t = asyncio.create_task(ctrl_sched.schedule("https://ctrl.example.com/b", _ctrl_b))
            await asyncio.sleep(0)
            await ctrl_sched.wait_active(cancel=False)
            assert ctrl_b_done is True
            await b_t
            return _make_response("https://ctrl.example.com/a", body=b"ctrl-a")

        res_ctrl = await asyncio.wait_for(
            ctrl_sched.schedule("https://ctrl.example.com/a", _ctrl_a),
            timeout=2.0,
        )
        assert res_ctrl.body == b"ctrl-a"
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_wait_active_skipped_blocked_sibling_stays_tracked_and_cancellable() -> None:
    loop = asyncio.get_running_loop()
    sched = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    url_a = "https://same-track.example.com/a"
    url_b = "https://same-track.example.com/b"
    b_task_holder: list[asyncio.Task[FetchResponse]] = []
    after_skip_active: list[bool] = []
    b_cancelled = False

    async def _fetcher_b(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal b_cancelled
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            b_cancelled = True
            raise
        return _make_response(url_b, body=b"never")

    async def _fetcher_a(_hdrs: dict[str, str]) -> FetchResponse:
        b_task_holder.append(asyncio.create_task(sched.schedule(url_b, _fetcher_b)))
        await sched.wait_active(cancel=False)
        after_skip_active.append(sched.has_active_on_loop(loop))
        return _make_response(url_a, body=b"a-done")

    res_a = await asyncio.wait_for(sched.schedule(url_a, _fetcher_a), timeout=2.0)
    assert res_a.body == b"a-done"
    assert after_skip_active == [True]
    assert sched.has_active_on_loop(loop) is True
    await asyncio.wait_for(sched.wait_active(cancel=True), timeout=2.0)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(b_task_holder[0], timeout=2.0)
    assert b_cancelled is True
    assert sched.has_active_on_loop(loop) is False


@pytest.mark.parametrize("limit_kind", ["per_host", "global"])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_wait_active_skips_two_siblings_blocked_on_held_semaphore(
    limit_kind: str,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        if limit_kind == "per_host":
            cfg = ExtractConfig(max_concurrency=3, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
            urls = [f"https://same2.example.com/{i}" for i in range(3)]
        else:
            cfg = ExtractConfig(max_concurrency=1, max_per_host=3, jitter_min_s=0.0, jitter_max_s=0.0)
            urls = [f"https://h2-{i}.example.com/" for i in range(3)]
        sched = FetchScheduler(cfg)
        sibs: list[asyncio.Task[FetchResponse]] = []

        async def _sib(idx: int) -> FetchResponse:
            return _make_response(urls[idx], body=f"s{idx}".encode())

        async def _holder(_hdrs: dict[str, str]) -> FetchResponse:
            sibs.append(asyncio.create_task(sched.schedule(urls[1], lambda _h: _sib(1))))
            sibs.append(asyncio.create_task(sched.schedule(urls[2], lambda _h: _sib(2))))
            await asyncio.sleep(0)
            await sched.wait_active(cancel=False)
            return _make_response(urls[0], body=b"h0")

        res0 = await asyncio.wait_for(sched.schedule(urls[0], _holder), timeout=2.0)
        assert res0.body == b"h0"
        res1, res2 = await asyncio.wait_for(asyncio.gather(*sibs), timeout=2.0)
        assert (res1.body, res2.body) == (b"s1", b"s2")
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_two_shared_tasks_barrier_wait_active_no_deadlock(
    cancel: bool,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        barrier = asyncio.Barrier(2)

        async def _peer(idx: int) -> FetchResponse:
            await barrier.wait()
            await sched.wait_active(cancel=cancel)
            return _make_response(f"https://bar-{idx}.example.com/", body=f"p{idx}".encode())

        t1 = asyncio.create_task(sched.schedule("https://bar-1.example.com/", lambda _h: _peer(1)))
        t2 = asyncio.create_task(sched.schedule("https://bar-2.example.com/", lambda _h: _peer(2)))
        results = await asyncio.wait_for(asyncio.gather(t1, t2, return_exceptions=True), timeout=2.0)
        assert all(
            isinstance(r, (FetchResponse, asyncio.CancelledError, SchedulerCancelledError))
            for r in results
        )
        if not cancel:
            assert [r.body for r in results if isinstance(r, FetchResponse)] == [b"p1", b"p2"]
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_waiting_active_multiset_preserves_concurrent_child_edges() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    barrier = asyncio.Barrier(3)
    child_done = asyncio.Event()

    async def _peer(idx: int) -> FetchResponse:
        await barrier.wait()
        await sched.wait_active(cancel=False)
        return _make_response(f"https://ms-{idx}.example.com/", body=f"p{idx}".encode())

    async def _child_waiter() -> None:
        await sched.wait_active(cancel=False)
        child_done.set()

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        await barrier.wait()
        # Two concurrent child wait_active() workers linked to parent via direct_waiting.
        await sched.run_batch([0, 1], lambda _i: _child_waiter())
        return _make_response("https://ms-parent.example.com/", body=b"parent-ok")

    t_parent = asyncio.create_task(sched.schedule("https://ms-parent.example.com/", _parent))
    t_x = asyncio.create_task(sched.schedule("https://ms-1.example.com/", lambda _h: _peer(1)))
    t_y = asyncio.create_task(sched.schedule("https://ms-2.example.com/", lambda _h: _peer(2)))
    res = await asyncio.wait_for(asyncio.gather(t_parent, t_x, t_y), timeout=2.0)
    assert child_done.is_set() is True
    assert [r.body for r in res] == [b"parent-ok", b"p1", b"p2"]


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_schedule_join_prestarted_task_wait_active_no_deadlock(
    cancel: bool,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
        url_a = "https://join-prestarted-a.example.com/"
        url_b = "https://join-prestarted-b.example.com/"
        b_started = asyncio.Event()
        a_joining = asyncio.Event()
        b_go = asyncio.Event()

        async def _fetcher_b(_hdrs: dict[str, str]) -> FetchResponse:
            b_started.set()
            await b_go.wait()
            await sched.wait_active(cancel=cancel)
            return _make_response(url_b, body=b"b-ok")

        async def _fetcher_a(_hdrs: dict[str, str]) -> FetchResponse:
            a_joining.set()
            joined = await sched.schedule(url_b, _fetcher_b)
            assert joined.body == b"b-ok"
            return _make_response(url_a, body=b"a-ok")

        t_b = asyncio.create_task(sched.schedule(url_b, _fetcher_b))
        await asyncio.wait_for(b_started.wait(), timeout=2.0)
        t_a = asyncio.create_task(sched.schedule(url_a, _fetcher_a))
        await asyncio.wait_for(a_joining.wait(), timeout=2.0)
        await asyncio.sleep(0.01)
        b_go.set()
        res_a, res_b = await asyncio.wait_for(asyncio.gather(t_a, t_b), timeout=2.0)
        assert (res_a.body, res_b.body) == (b"a-ok", b"b-ok")
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_schedule_child_does_not_retain_completed_parent_task_or_payload() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    state = sched._get_loop_state()
    child_started = asyncio.Event()
    child_release = asyncio.Event()
    child_holder: list[asyncio.Task[FetchResponse]] = []

    class _TrackedResponse(FetchResponse):
        pass

    shared_refs: list[weakref.ReferenceType[asyncio.Task[FetchResponse]]] = []
    resp_refs: list[weakref.ReferenceType[_TrackedResponse]] = []

    async def _child_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        child_started.set()
        await child_release.wait()
        return _make_response("https://weak-child.example.com/", body=b"c")

    async def _parent_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        child_holder.append(
            asyncio.create_task(sched.schedule("https://weak-child.example.com/", _child_fetch))
        )
        await child_started.wait()
        resp = _TrackedResponse(
            requested_url="https://weak-parent.example.com/",
            final_url="https://weak-parent.example.com/",
            status_code=200,
            headers={"Cache-Control": "no-store"},
            body=b"x" * (50 * 1024),
            content_type="text/html",
            profile="chrome",
            transport="stub",
        )
        resp_refs.append(weakref.ref(resp))
        return resp

    t_parent: asyncio.Task[FetchResponse] | None = asyncio.create_task(
        sched.schedule(
            "https://weak-parent.example.com/",
            _parent_fetch,
            on_shared_task=lambda st: shared_refs.append(weakref.ref(st)),
        )
    )
    parent_ref = weakref.ref(t_parent)
    res_parent: FetchResponse | None = await asyncio.wait_for(t_parent, timeout=2.0)
    assert res_parent is not None and len(res_parent.body) == 50 * 1024
    res_parent = None
    t_parent = None
    await asyncio.sleep(0)
    gc.collect()
    assert parent_ref() is None
    assert shared_refs[0]() is None
    assert resp_refs[0]() is None
    assert list(state.waiting_active.keys()) == []
    assert list(state.direct_waiting.keys()) == [child_holder[0]]
    child_release.set()
    res_child = await asyncio.wait_for(child_holder[0], timeout=2.0)
    assert res_child.body == b"c"


async def test_schedule_reentrant_cycle_detection_self_and_mutual() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    url_a = "https://cyc-a.example.com/"
    url_b = "https://cyc-b.example.com/"
    self_err: list[BaseException] = []
    self_hold = asyncio.Event()

    async def _self_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        try:
            await sched.schedule(url_a, _self_fetch)
        except RuntimeError as exc:
            self_err.append(exc)
        await self_hold.wait()
        return _make_response(url_a, body=b"a")

    t_self = asyncio.create_task(sched.schedule(url_a, _self_fetch))
    await asyncio.sleep(0.01)
    assert len(self_err) == 1 and "Reentrant fetch cycle" in str(self_err[0])
    t_self.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t_self, timeout=2.0)
    await asyncio.wait_for(sched.wait_active(cancel=True), timeout=2.0)

    # Mutual A -> B -> A
    a_ready = asyncio.Event()
    b_ready = asyncio.Event()
    mutual_errs: list[BaseException] = []

    async def _fetch_b(_hdrs: dict[str, str]) -> FetchResponse:
        b_ready.set()
        await a_ready.wait()
        try:
            await sched.schedule(url_a, _fetch_a)
        except RuntimeError as exc:
            mutual_errs.append(exc)
        return _make_response(url_b, body=b"b")

    async def _fetch_a(_hdrs: dict[str, str]) -> FetchResponse:
        a_ready.set()
        await b_ready.wait()
        try:
            joined = await sched.schedule(url_b, _fetch_b)
            assert joined.body == b"b"
        except RuntimeError as exc:
            mutual_errs.append(exc)
        return _make_response(url_a, body=b"a")

    ta = asyncio.create_task(sched.schedule(url_a, _fetch_a))
    tb = asyncio.create_task(sched.schedule(url_b, _fetch_b))
    ra, rb = await asyncio.wait_for(asyncio.gather(ta, tb), timeout=2.0)
    assert (ra.body, rb.body) == (b"a", b"b")
    assert len(mutual_errs) == 1 and "Reentrant fetch cycle" in str(mutual_errs[0])


async def test_schedule_reentrant_semaphore_deadlock_detection() -> None:
    sched1 = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _global_nested(_hdrs: dict[str, str]) -> FetchResponse:
        with pytest.raises(RuntimeError, match="Reentrant concurrency limit deadlock"):
            await sched1.schedule("https://sem-g2.example.com/", _leaf)
        return _make_response("https://sem-g1.example.com/", body=b"g1")

    async def _leaf(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response("https://sem-leaf.example.com/", body=b"leaf")

    res_g = await asyncio.wait_for(
        sched1.schedule("https://sem-g1.example.com/", _global_nested),
        timeout=2.0,
    )
    assert res_g.body == b"g1"

    sched2 = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )

    async def _host_nested(_hdrs: dict[str, str]) -> FetchResponse:
        with pytest.raises(RuntimeError, match="Reentrant per-host concurrency limit deadlock"):
            await sched2.schedule("https://same-host.example.com/2", _leaf)
        other = await sched2.schedule("https://other-host.example.com/1", _leaf)
        assert other.body == b"leaf"
        return _make_response("https://same-host.example.com/1", body=b"h1")

    res_h = await asyncio.wait_for(
        sched2.schedule("https://same-host.example.com/1", _host_nested),
        timeout=2.0,
    )
    assert res_h.body == b"h1"


@pytest.mark.parametrize(
    ("max_conc", "max_host", "url_a", "url_b"),
    [
        (2, 1, "https://join-dl.example.com/a", "https://join-dl.example.com/b"),
        (1, 2, "https://join-g-a.example.com/", "https://join-g-b.example.com/"),
    ],
)
async def test_schedule_join_blocked_inflight_deadlock_detection(
    max_conc: int,
    max_host: int,
    url_a: str,
    url_b: str,
) -> None:
    sched = FetchScheduler(
        ExtractConfig(max_concurrency=max_conc, max_per_host=max_host, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    a_entered = asyncio.Event()
    b_join_go = asyncio.Event()
    b_task_holder: list[asyncio.Task[FetchResponse]] = []

    async def _fetch_b(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response(url_b, body=b"b-ok")

    async def _fetch_a(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        b_task_holder.append(asyncio.create_task(sched.schedule(url_b, _fetch_b)))
        await asyncio.sleep(0.02)
        with pytest.raises(RuntimeError, match="Reentrant fetch cycle"):
            await sched.schedule(url_b, _fetch_b)
        b_join_go.set()
        return _make_response(url_a, body=b"a-ok")

    res_a = await asyncio.wait_for(sched.schedule(url_a, _fetch_a), timeout=2.0)
    assert res_a.body == b"a-ok"
    res_b = await asyncio.wait_for(b_task_holder[0], timeout=2.0)
    assert res_b.body == b"b-ok"

    # Control: free slot allows joining B cleanly.
    ctrl = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    cb_started = asyncio.Event()
    cb_go = asyncio.Event()

    async def _cb(_hdrs: dict[str, str]) -> FetchResponse:
        cb_started.set()
        await cb_go.wait()
        return _make_response(url_b, body=b"cb")

    async def _ca(_hdrs: dict[str, str]) -> FetchResponse:
        await cb_started.wait()
        cb_go.set()
        joined = await ctrl.schedule(url_b, _cb)
        return _make_response(url_a, body=joined.body)

    tb = asyncio.create_task(ctrl.schedule(url_b, _cb))
    ra = await asyncio.wait_for(ctrl.schedule(url_a, _ca), timeout=2.0)
    rb = await asyncio.wait_for(tb, timeout=2.0)
    assert (ra.body, rb.body) == (b"cb", b"cb")


async def test_would_deadlock_bankers_reduction_no_false_positive_and_control() -> None:
    # Exact repro: max_concurrency=3, max_per_host=1 -> D frees global slot, NO deadlock.
    sched = FetchScheduler(
        ExtractConfig(max_concurrency=3, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    b_has_host = asyncio.Event()
    all_three = asyncio.Barrier(3)
    d_release = asyncio.Event()
    a_done_waiting = asyncio.Event()

    async def _leaf(url: str, body: bytes) -> FetchResponse:
        return _make_response(url, body=body)

    async def _fetch_d(_hdrs: dict[str, str]) -> FetchResponse:
        await all_three.wait()
        await d_release.wait()
        return _make_response("https://d.example.com/", body=b"d")

    async def _fetch_b(_hdrs: dict[str, str]) -> FetchResponse:
        b_has_host.set()
        await all_three.wait()
        c = await sched.schedule("https://c.example.com/", lambda _h: _leaf("https://c.example.com/", b"c"))
        return _make_response("https://b.example.com/", body=c.body)

    async def _fetch_a(_hdrs: dict[str, str]) -> FetchResponse:
        await all_three.wait()
        await b_has_host.wait()
        await asyncio.sleep(0.01)
        e = await sched.schedule("https://b.example.com/e", lambda _h: _leaf("https://b.example.com/e", b"e"))
        a_done_waiting.set()
        return _make_response("https://a.example.com/", body=e.body)

    td = asyncio.create_task(sched.schedule("https://d.example.com/", _fetch_d))
    tb = asyncio.create_task(sched.schedule("https://b.example.com/", _fetch_b))
    ta = asyncio.create_task(sched.schedule("https://a.example.com/", _fetch_a))
    await asyncio.sleep(0.03)
    assert not a_done_waiting.is_set()
    d_release.set()
    ra, rb, rd = await asyncio.wait_for(asyncio.gather(ta, tb, td), timeout=2.0)
    assert (ra.body, rb.body, rd.body) == (b"e", b"c", b"d")

    # 2-slot deadlock control (no D): A requesting b.example.com/e while B awaits C MUST detect deadlock.
    sched2 = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    two_ready = asyncio.Barrier(2)

    async def _fetch_b2(_hdrs: dict[str, str]) -> FetchResponse:
        await two_ready.wait()
        try:
            await sched2.schedule("https://c2.example.com/", lambda _h: _leaf("https://c2.example.com/", b"c"))
        except RuntimeError:
            pass
        return _make_response("https://b2.example.com/", body=b"b2")

    async def _fetch_a2(_hdrs: dict[str, str]) -> FetchResponse:
        await two_ready.wait()
        await asyncio.sleep(0.01)
        try:
            await sched2.schedule("https://b2.example.com/e", lambda _h: _leaf("https://b2.example.com/e", b"e"))
        except RuntimeError:
            return _make_response("https://a2.example.com/", body=b"dl")
        return _make_response("https://a2.example.com/", body=b"ok")

    ra2, rb2 = await asyncio.wait_for(
        asyncio.gather(
            sched2.schedule("https://a2.example.com/", _fetch_a2),
            sched2.schedule("https://b2.example.com/", _fetch_b2),
        ),
        timeout=2.0,
    )
    assert (ra2.body, rb2.body) == (b"dl", b"b2")


@pytest.mark.parametrize("mode", ["bypass", "sensitive"])
async def test_schedule_background_child_does_not_retain_parent_or_deadlock(mode: str) -> None:
    sched = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    child_started = asyncio.Event()
    child_release = asyncio.Event()
    child_holder: list[asyncio.Task[FetchResponse]] = []

    class _TrackedResp(FetchResponse):
        pass

    resp_refs: list[weakref.ReferenceType[_TrackedResp]] = []

    async def _child(_hdrs: dict[str, str]) -> FetchResponse:
        child_started.set()
        await child_release.wait()
        return _make_response("https://bg-host.example.com/c", body=b"c")

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        child_holder.append(
            asyncio.create_task(
                sched.schedule(
                    "https://bg-host.example.com/c",
                    _child,
                    bypass_cache=(mode == "bypass"),
                    had_sensitive_headers=(mode == "sensitive"),
                )
            )
        )
        await child_started.wait()
        r = _TrackedResp(
            requested_url="https://bg-parent.example.com/",
            final_url="https://bg-parent.example.com/",
            status_code=200,
            headers={"Cache-Control": "no-store"},
            body=b"p" * 1024,
            content_type="text/html",
            profile="chrome",
            transport="stub",
        )
        resp_refs.append(weakref.ref(r))
        return r

    t_parent: asyncio.Task[FetchResponse] | None = asyncio.create_task(
        sched.schedule("https://bg-parent.example.com/", _parent)
    )
    parent_ref = weakref.ref(t_parent)
    res_p: FetchResponse | None = await asyncio.wait_for(t_parent, timeout=2.0)
    assert res_p is not None and res_p.body == b"p" * 1024
    res_p = None
    t_parent = None
    await asyncio.sleep(0)
    gc.collect()
    assert parent_ref() is None
    assert resp_refs[0]() is None
    child_release.set()
    assert (await asyncio.wait_for(child_holder[0], timeout=2.0)).body == b"c"


@pytest.mark.parametrize("order", ["b_first", "a_first"])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_wait_active_with_run_batch_bypass_child_no_deadlock(
    order: str,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        sched = FetchScheduler(
            ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0)
        )
        both_ready = asyncio.Barrier(2)
        b_queued = asyncio.Event()
        a_waiting = asyncio.Event()

        async def _c(_hdrs: dict[str, str]) -> FetchResponse:
            return _make_response("https://rb-c.example.com/", body=b"c")

        async def _run_c(_url: str) -> FetchResponse:
            b_queued.set()
            return await sched.schedule("https://rb-c.example.com/", _c, bypass_cache=True)

        async def _fetch_b(_hdrs: dict[str, str]) -> FetchResponse:
            await both_ready.wait()
            if order == "a_first":
                await a_waiting.wait()
                await asyncio.sleep(0.01)
            res = await sched.run_batch(["https://rb-c.example.com/"], _run_c)
            assert isinstance(res[0], FetchResponse) and res[0].body == b"c"
            return _make_response("https://rb-b.example.com/", body=b"b")

        async def _fetch_a(_hdrs: dict[str, str]) -> FetchResponse:
            await both_ready.wait()
            if order == "b_first":
                await b_queued.wait()
                await asyncio.sleep(0.01)
            a_waiting.set()
            await sched.wait_active(cancel=False)
            return _make_response("https://rb-a.example.com/", body=b"a")

        ra, rb = await asyncio.wait_for(
            asyncio.gather(
                sched.schedule("https://rb-a.example.com/", _fetch_a),
                sched.schedule("https://rb-b.example.com/", _fetch_b),
            ),
            timeout=2.0,
        )
        assert (ra.body, rb.body) == (b"a", b"b")
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("bypass_cache", [True, False])
async def test_400_distinct_hosts_queued_max_concurrency_one_perf(bypass_cache: bool) -> None:
    import time

    sched = FetchScheduler(
        ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    release = asyncio.Event()
    first_entered = asyncio.Event()

    async def _fetch(url: str, is_first: bool) -> FetchResponse:
        if is_first:
            first_entered.set()
            await release.wait()
        return _make_response(url, body=b"ok")

    t0 = time.monotonic()
    first = asyncio.create_task(
        sched.schedule(
            "https://h-0.example.com/",
            lambda _h: _fetch("https://h-0.example.com/", True),
            bypass_cache=bypass_cache,
        )
    )
    await first_entered.wait()
    queued = [
        asyncio.create_task(
            sched.schedule(
                f"https://h-{i}.example.com/",
                lambda _h, u=f"https://h-{i}.example.com/": _fetch(u, False),
                bypass_cache=bypass_cache,
            )
        )
        for i in range(1, 401)
    ]
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.wait_for(asyncio.gather(first, *queued), timeout=5.0)
    elapsed = time.monotonic() - t0
    assert len(results) == 401
    assert elapsed < 1.5, f"400 distinct hosts (bypass={bypass_cache}) took {elapsed:.3f}s (>= 1.5s)"
    print(f"PERF_400_HOSTS[bypass={bypass_cache}]={elapsed:.4f}s")


@pytest.mark.parametrize("max_conc", [2, 3])
@pytest.mark.parametrize("bypass", [False, True])
async def test_wait_active_cancel_b_finally_nested_schedule_no_deadlock(
    max_conc: int,
    bypass: bool,
) -> None:
    sched = FetchScheduler(
        ExtractConfig(max_concurrency=max_conc, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    both_ready = asyncio.Barrier(2)
    b_fin_done = asyncio.Event()

    async def _c(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response("https://r130-c.example.com/", body=b"c")

    async def _b(_hdrs: dict[str, str]) -> FetchResponse:
        await both_ready.wait()
        try:
            await asyncio.sleep(5.0)
            raise AssertionError("unreachable")
        finally:
            try:
                await sched.schedule("https://r130-c.example.com/", _c, bypass_cache=bypass)
            except RuntimeError:
                pass
            b_fin_done.set()

    async def _a(_hdrs: dict[str, str]) -> FetchResponse:
        await both_ready.wait()
        await asyncio.sleep(0.01)
        await sched.wait_active(cancel=True)
        return _make_response("https://r130-a.example.com/", body=b"a")

    ra, rb = await asyncio.wait_for(
        asyncio.gather(
            sched.schedule("https://r130-a.example.com/", _a),
            sched.schedule("https://r130-b.example.com/", _b),
            return_exceptions=True,
        ),
        timeout=2.0,
    )
    assert isinstance(ra, FetchResponse) and ra.body == b"a"
    assert isinstance(rb, asyncio.CancelledError)
    assert b_fin_done.is_set()

    # Freshly cancelled sibling waiting on A's slot MUST still be drained cleanly.
    sched_s = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    sib_shared: list[asyncio.Task[FetchResponse]] = []

    async def _sib(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response("https://r130-sib.example.com/", body=b"sib")

    async def _holder(_hdrs: dict[str, str]) -> FetchResponse:
        st = asyncio.create_task(
            sched_s.schedule(
                "https://r130-sib.example.com/",
                _sib,
                on_shared_task=sib_shared.append,
            )
        )
        await asyncio.sleep(0.01)
        await sched_s.wait_active(cancel=True)
        assert sib_shared and sib_shared[0].done() and sib_shared[0].cancelled()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(st, timeout=2.0)
        return _make_response("https://r130-h.example.com/", body=b"h")

    res_h = await asyncio.wait_for(sched_s.schedule("https://r130-h.example.com/", _holder), timeout=2.0)
    assert res_h.body == b"h"
    assert sched_s.has_active_on_loop(asyncio.get_running_loop()) is False


@pytest.mark.parametrize("max_conc", [2, 3])
async def test_wait_active_from_run_batch_worker_wakes_on_late_nested_schedule(max_conc: int) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=max_conc, jitter_min_s=0.0, jitter_max_s=0.0))
    both_ready = asyncio.Barrier(2)
    a_waiting = asyncio.Event()

    async def _c(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response("https://r130-h2-c.example.com/", body=b"c")

    async def _b(_hdrs: dict[str, str]) -> FetchResponse:
        await both_ready.wait()
        await a_waiting.wait()
        await asyncio.sleep(0.01)
        try:
            await sched.schedule("https://r130-h2-c.example.com/", _c, bypass_cache=True)
        except RuntimeError:
            pass
        return _make_response("https://r130-h2-b.example.com/", body=b"b")

    async def _worker(_item: int) -> None:
        a_waiting.set()
        await sched.wait_active(cancel=False)

    async def _a(_hdrs: dict[str, str]) -> FetchResponse:
        await both_ready.wait()
        await sched.run_batch([0], _worker)
        return _make_response("https://r130-h2-a.example.com/", body=b"a")

    ra, rb = await asyncio.wait_for(
        asyncio.gather(
            sched.schedule("https://r130-h2-a.example.com/", _a, bypass_cache=True),
            sched.schedule("https://r130-h2-b.example.com/", _b),
        ),
        timeout=2.0,
    )
    assert (ra.body, rb.body) == (b"a", b"b")


@pytest.mark.parametrize("limit_kind", ["global", "host"])
@pytest.mark.parametrize("custom_factory", [False, True])
async def test_external_wait_active_waits_for_fire_and_forget_child_on_full_slot(
    limit_kind: str,
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        cfg = (
            ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0)
            if limit_kind == "global"
            else ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
        )
        sched = FetchScheduler(cfg)
        a_release = asyncio.Event()
        b_done = asyncio.Event()
        b_task: list[asyncio.Task[FetchResponse]] = []

        async def _b(_hdrs: dict[str, str]) -> FetchResponse:
            b_done.set()
            return _make_response("https://r130-ff.example.com/b", body=b"b")

        async def _a(_hdrs: dict[str, str]) -> FetchResponse:
            b_task.append(asyncio.create_task(sched.schedule("https://r130-ff.example.com/b", _b)))
            await a_release.wait()
            return _make_response("https://r130-ff.example.com/a", body=b"a")

        ta = asyncio.create_task(sched.schedule("https://r130-ff.example.com/a", _a))
        await asyncio.sleep(0.01)
        wx = asyncio.create_task(sched.wait_active(cancel=False))
        await asyncio.sleep(0.02)
        assert not wx.done() and not b_done.is_set()
        a_release.set()
        await asyncio.wait_for(asyncio.gather(ta, wx, b_task[0]), timeout=2.0)
        assert b_done.is_set()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_would_deadlock_accepts_single_use_iterator() -> None:
    loop = asyncio.get_running_loop()
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    t = asyncio.current_task()
    assert t is not None
    assert sched.would_deadlock(loop, iter([t]), hypothetical_target=t) is True
    assert sched.would_deadlock(loop, [t], hypothetical_target=t) is True


@pytest.mark.parametrize("n_children", [2, 3])
async def test_wait_active_reentrant_children_no_notification_spin(n_children: int) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    b_started = asyncio.Event()
    b_release = asyncio.Event()
    cb_count = 0

    def _wrap_shared(task: asyncio.Task[FetchResponse]) -> None:
        orig_add = task.add_done_callback

        def _counted(cb: Any, *, context: Any = None) -> None:
            nonlocal cb_count
            cb_count += 1
            orig_add(cb, context=context)

        task.add_done_callback = _counted  # type: ignore[method-assign]

    async def _fetcher_b(_hdrs: dict[str, str]) -> FetchResponse:
        b_started.set()
        await b_release.wait()
        return _make_response("https://spin-b.example.com/", body=b"b")

    async def _child() -> None:
        await sched.wait_active(cancel=False)

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        await b_started.wait()
        loop = asyncio.get_running_loop()
        loop.call_later(0.06, b_release.set)
        await sched.run_batch(list(range(n_children)), lambda _i: _child())
        return _make_response("https://spin-parent.example.com/", body=b"p")

    t_b = asyncio.create_task(
        sched.schedule("https://spin-b.example.com/", _fetcher_b, on_shared_task=_wrap_shared)
    )
    t_p = asyncio.create_task(sched.schedule("https://spin-parent.example.com/", _parent))
    res_b, res_p = await asyncio.wait_for(asyncio.gather(t_b, t_p), timeout=2.0)
    assert (res_b.body, res_p.body) == (b"b", b"p")
    assert cb_count <= 20, f"expected bounded add_done_callback count, got {cb_count}"


async def test_wait_active_discards_done_tasks_before_on_done_callback() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
    state = sched._get_loop_state()
    t1 = asyncio.create_task(asyncio.sleep(0))
    t2 = asyncio.create_task(asyncio.sleep(0))
    await asyncio.gather(t1, t2)
    state.shared_tasks.update((t1, t2))  # type: ignore[arg-type]
    await asyncio.wait_for(sched.wait_active(cancel=False), timeout=1.0)
    assert not state.shared_tasks
    assert not state.cancelling_tasks


@pytest.mark.parametrize("factory_kind", ["default", "custom", "eager"])
@pytest.mark.parametrize(
    ("await_mode", "cancel"),
    [
        ("direct", False),
        ("shield", False),
        ("delayed", False),
        ("direct", True),
        ("shield", True),
    ],
)
async def test_wait_active_runtime_parent_child_await_modes(
    factory_kind: str,
    await_mode: str,
    cancel: bool,
) -> None:
    loop = asyncio.get_running_loop()

    def _eager(lp: asyncio.AbstractEventLoop, coro: Any) -> asyncio.Task[Any]:
        cur = asyncio.current_task(lp)
        task = asyncio.Task(coro, loop=lp)
        handle = lp._ready.pop()  # type: ignore[attr-defined]
        if cur is not None:
            asyncio.tasks._leave_task(lp, cur)  # type: ignore[attr-defined]
        try:
            handle._run()
        finally:
            if cur is not None:
                asyncio.tasks._enter_task(lp, cur)  # type: ignore[attr-defined]
        return task

    if factory_kind == "custom":
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    elif factory_kind == "eager":
        eager_stdlib = getattr(asyncio, "eager_task_factory", None)
        loop.set_task_factory(eager_stdlib if eager_stdlib is not None else _eager)
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

        async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
            child = asyncio.create_task(sched.wait_active(cancel=cancel))
            if await_mode == "direct":
                await child
            elif await_mode == "shield":
                await asyncio.shield(child)
            else:
                await asyncio.sleep(0.02)
                await child
            return _make_response("https://r131-pc.example.com/", body=b"ok")

        res = await asyncio.wait_for(sched.schedule("https://r131-pc.example.com/", _parent), timeout=2.0)
        assert res.body == b"ok"
    finally:
        if factory_kind != "default":
            loop.set_task_factory(None)


async def test_wait_active_fire_and_forget_child_waits_for_parent() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    p_release = asyncio.Event()
    child_holder: list[asyncio.Task[None]] = []

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        child_holder.append(asyncio.create_task(sched.wait_active(cancel=False)))
        await p_release.wait()
        return _make_response("https://r131-ff.example.com/", body=b"p")

    tp = asyncio.create_task(sched.schedule("https://r131-ff.example.com/", _parent))
    await asyncio.sleep(0.03)
    assert child_holder and not child_holder[0].done()
    p_release.set()
    res = await asyncio.wait_for(tp, timeout=2.0)
    await asyncio.wait_for(child_holder[0], timeout=2.0)
    assert res.body == b"p"


@pytest.mark.parametrize(
    "wrap_mode",
    [
        "shield_gather",
        "gather_shield",
        "shield_shield",
        "wait_for_shield",
    ],
)
@pytest.mark.parametrize("cancel", [False, True])
async def test_wait_active_allowlisted_future_chains(wrap_mode: str, cancel: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        child = asyncio.create_task(sched.wait_active(cancel=cancel))
        if wrap_mode == "shield_gather":
            await asyncio.shield(asyncio.gather(child))
        elif wrap_mode == "gather_shield":
            await asyncio.gather(asyncio.shield(child))
        elif wrap_mode == "shield_shield":
            await asyncio.shield(asyncio.shield(child))
        else:
            await asyncio.wait_for(asyncio.shield(child), 1.0)
        return _make_response("https://r132-h1.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r132-h1.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok"
    assert not tp.cancelled()


@pytest.mark.parametrize("limit_kind", ["global", "host"])
@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_reentrant_queued_child_deadlock_detected_when_parent_awaits_later(
    limit_kind: str,
    bypass_cache: bool,
) -> None:
    if limit_kind == "global":
        cfg = ExtractConfig(max_concurrency=1, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
        child_url = "https://r132-h2-child.example.com/"
    else:
        cfg = ExtractConfig(max_concurrency=2, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
        child_url = "https://r132-h2.example.com/child"
    sched = FetchScheduler(cfg)
    queued = asyncio.Event()

    async def _child_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response(child_url, body=b"child")

    async def _child() -> FetchResponse:
        queued.set()
        return await sched.schedule(child_url, _child_fetch, bypass_cache=bypass_cache)

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        ct = asyncio.create_task(_child())
        await queued.wait()
        await asyncio.sleep(0.02)
        with pytest.raises(RuntimeError, match="deadlock|cycle"):
            await ct
        return _make_response("https://r132-h2.example.com/parent", body=b"ok")

    res = await asyncio.wait_for(
        sched.schedule("https://r132-h2.example.com/parent", _parent, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert res.body == b"ok"

    # Fire-and-forget control: parent finishes without awaiting queued child.
    queued_ff = asyncio.Event()
    ff_holder: list[asyncio.Task[FetchResponse]] = []

    async def _ff_child() -> FetchResponse:
        queued_ff.set()
        return await sched.schedule(f"{child_url}?ff=1", _child_fetch, bypass_cache=bypass_cache)

    async def _ff_parent(_hdrs: dict[str, str]) -> FetchResponse:
        ff_holder.append(asyncio.create_task(_ff_child()))
        await queued_ff.wait()
        await asyncio.sleep(0.02)
        return _make_response("https://r132-h2.example.com/ff", body=b"ff")

    res_ff = await asyncio.wait_for(
        sched.schedule("https://r132-h2.example.com/ff", _ff_parent, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    res_ff_c = await asyncio.wait_for(ff_holder[0], timeout=2.0)
    assert (res_ff.body, res_ff_c.body) == (b"ff", b"child")

    # Free-slot control: parent awaits child cleanly when slot is available.
    free_sched = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
    )

    async def _free_parent(_hdrs: dict[str, str]) -> FetchResponse:
        c = await free_sched.schedule(child_url, _child_fetch, bypass_cache=bypass_cache)
        return _make_response("https://r132-h2.example.com/free", body=c.body)

    res_free = await asyncio.wait_for(
        free_sched.schedule("https://r132-h2.example.com/free", _free_parent, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert res_free.body == b"child"


async def test_reentrant_delayed_join_cycle_detected() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    url = "https://r132-join.example.com/"
    queued = asyncio.Event()

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        async def _child() -> FetchResponse:
            queued.set()
            return await sched.schedule(url, _parent)

        ct = asyncio.create_task(_child())
        await queued.wait()
        await asyncio.sleep(0.02)
        with pytest.raises(RuntimeError, match="cycle"):
            await ct
        return _make_response(url, body=b"ok")

    res = await asyncio.wait_for(sched.schedule(url, _parent), timeout=2.0)
    assert res.body == b"ok"

    # A child joining a shared task that raises TimeoutError propagates it immediately.
    shared_url = "https://r132-join-timeout.example.com/"
    shared_started = asyncio.Event()
    shared_release = asyncio.Event()

    async def _shared_timeout(_hdrs: dict[str, str]) -> FetchResponse:
        shared_started.set()
        await shared_release.wait()
        raise TimeoutError("boom")

    async def _parent_join_timeout(_hdrs: dict[str, str]) -> FetchResponse:
        async def _child() -> FetchResponse:
            return await sched.schedule(shared_url, _shared_timeout)

        ct = asyncio.create_task(_child())
        await asyncio.sleep(0.005)
        shared_release.set()
        with pytest.raises(TimeoutError, match="boom"):
            await ct
        return _make_response("https://r132-parent-timeout.example.com/", body=b"ok")

    t_shared = asyncio.create_task(sched.schedule(shared_url, _shared_timeout))
    await asyncio.wait_for(shared_started.wait(), timeout=2.0)
    res_to = await asyncio.wait_for(
        sched.schedule("https://r132-parent-timeout.example.com/", _parent_join_timeout),
        timeout=2.0,
    )
    with pytest.raises(TimeoutError, match="boom"):
        await t_shared
    assert res_to.body == b"ok"


async def test_wait_active_ignores_passive_observer_closing_over_future() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    log: list[bool] = []
    cb_done = asyncio.Event()
    child_holder: list[asyncio.Task[None]] = []
    release = asyncio.get_running_loop().create_future()

    def _on_child_done(_t: asyncio.Task[None]) -> None:
        log.append(release.done())
        cb_done.set()

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        child = asyncio.create_task(sched.wait_active(cancel=False))
        child_holder.append(child)
        child.add_done_callback(_on_child_done)
        await release
        return _make_response("https://r132-m2.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r132-m2.example.com/", _parent))
    await asyncio.sleep(0.04)
    assert child_holder and not child_holder[0].done()
    assert log == []
    release.set_result(None)
    res = await asyncio.wait_for(tp, timeout=2.0)
    await asyncio.wait_for(child_holder[0], timeout=2.0)
    await asyncio.wait_for(cb_done.wait(), timeout=2.0)
    assert res.body == b"ok"
    assert log == [True]


async def test_wait_active_and_schedule_ignore_mock_done_callback() -> None:
    from unittest.mock import Mock

    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    hold = asyncio.Event()
    other = asyncio.create_task(hold.wait())
    mock_cb = Mock()
    other.add_done_callback(mock_cb)
    started = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def _fetcher(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        started.set()
        await release.wait()
        return _make_response("https://r132-m3.example.com/", body=b"ok")

    try:
        t1 = asyncio.create_task(sched.schedule("https://r132-m3.example.com/", _fetcher))
        await asyncio.wait_for(started.wait(), timeout=2.0)
        t2 = asyncio.create_task(sched.schedule("https://r132-m3.example.com/", _fetcher))
        await asyncio.sleep(0.01)
        assert sched.would_deadlock(asyncio.get_running_loop(), [t1], hypothetical_target=other) is False
        release.set()
        r1, r2 = await asyncio.wait_for(asyncio.gather(t1, t2), timeout=2.0)
        assert (r1.body, r2.body) == (b"ok", b"ok")
        assert calls == 1
    finally:
        hold.set()
        await other
    mock_cb.assert_called_once()


async def test_normal_bypass_false_queue_schedules_zero_watchdog_timers_and_nested_fifo() -> None:
    import time

    loop = asyncio.get_running_loop()
    orig_call_later = loop.call_later
    active_monitors: set[object] = set()
    max_active_monitors = 0

    def _counting_call_later(delay: float, callback: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal max_active_monitors
        if getattr(callback, "__name__", "") == "_deadlock_monitor_tick":
            tok = object()

            def _wrapped(*w_args: Any, **w_kwargs: Any) -> Any:
                active_monitors.discard(tok)
                return callback(*w_args, **w_kwargs)

            active_monitors.add(tok)
            max_active_monitors = max(max_active_monitors, len(active_monitors))
            return orig_call_later(delay, _wrapped, *args, **kwargs)
        return orig_call_later(delay, callback, *args, **kwargs)

    loop.call_later = _counting_call_later  # type: ignore[method-assign]
    try:
        sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _fetch(url: str, hold: bool = False) -> FetchResponse:
            if hold:
                entered.set()
                await release.wait()
            return _make_response(url, body=b"ok")

        t0 = time.monotonic()
        t_first = asyncio.create_task(
            sched.schedule(
                "https://r133-q0.example.com/",
                lambda _h: _fetch("https://r133-q0.example.com/", True),
                bypass_cache=False,
            )
        )
        await entered.wait()
        queued = [
            asyncio.create_task(
                sched.schedule(
                    f"https://r133-q{i}.example.com/",
                    lambda _h, u=f"https://r133-q{i}.example.com/": _fetch(u),
                    bypass_cache=False,
                )
            )
            for i in range(1, 65)
        ]
        await asyncio.sleep(0.03)
        state = sched._loop_states.get(loop)
        assert max_active_monitors <= 1
        assert state is not None and (
            sum(1 for gw in state.guarded_waiters.values() if gw.kind == "sem") == 64
        )
        release.set()
        res = await asyncio.wait_for(asyncio.gather(t_first, *queued), timeout=0.5)
        assert len(res) == 65
        assert max_active_monitors <= 1
        assert sched._loop_states.get(loop) is None or (
            sched._loop_states[loop].deadlock_monitor_handle is None
        )
        assert (time.monotonic() - t0) < 0.5
    finally:
        loop.call_later = orig_call_later  # type: ignore[method-assign]

    # Nested children with a live ancestor keep FIFO order across multiple 10ms watchdog ticks.
    fifo_sched = FetchScheduler(
        ExtractConfig(max_concurrency=2, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
    )
    h_entered = asyncio.Event()
    h_release = asyncio.Event()
    p_release = asyncio.Event()
    order: list[int] = []
    children_done: list[asyncio.Task[FetchResponse]] = []

    async def _holder(_hdrs: dict[str, str]) -> FetchResponse:
        h_entered.set()
        await h_release.wait()
        return _make_response("https://r133-fifo-h.example.com/", body=b"h")

    async def _child(idx: int) -> FetchResponse:
        async def _cf(_hdrs: dict[str, str]) -> FetchResponse:
            order.append(idx)
            return _make_response(f"https://r133-fifo-c{idx}.example.com/", body=b"c")

        return await fifo_sched.schedule(
            f"https://r133-fifo-c{idx}.example.com/", _cf, bypass_cache=False
        )

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        for idx in range(5):
            children_done.append(asyncio.create_task(_child(idx)))
            await asyncio.sleep(0.004)
        await asyncio.sleep(0.04)
        h_release.set()
        await p_release.wait()
        return _make_response("https://r133-fifo-p.example.com/", body=b"p")

    th = asyncio.create_task(fifo_sched.schedule("https://r133-fifo-h.example.com/", _holder))
    await h_entered.wait()
    tp = asyncio.create_task(fifo_sched.schedule("https://r133-fifo-p.example.com/", _parent))
    await asyncio.sleep(0.09)
    p_release.set()
    await asyncio.wait_for(asyncio.gather(th, tp, *children_done), timeout=2.0)
    assert order == [0, 1, 2, 3, 4]


async def test_join_watchdog_10ms_boundary_preserves_result_and_timeout_error() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    loop = asyncio.get_running_loop()

    for delay_s in (0.005, 0.010, 0.015):
        url = f"https://r133-jok-{int(delay_s * 1000)}.example.com/"
        started = asyncio.Event()
        rel = asyncio.Event()

        async def _shared(_hdrs: dict[str, str], _s: asyncio.Event = started, _r: asyncio.Event = rel, _u: str = url) -> FetchResponse:
            _s.set()
            await _r.wait()
            return _make_response(_u, body=b"OK")

        async def _parent(_hdrs: dict[str, str], _u: str = url, _d: float = delay_s, _r: asyncio.Event = rel, _sf: Any = _shared) -> FetchResponse:
            async def _child() -> FetchResponse:
                return await sched.schedule(_u, _sf)

            ct = asyncio.create_task(_child())
            loop.call_later(_d, _r.set)
            got = await ct
            return got

        ts = asyncio.create_task(sched.schedule(url, _shared))
        await started.wait()
        res = await asyncio.wait_for(
            sched.schedule(f"{url}parent", _parent),
            timeout=2.0,
        )
        await ts
        assert res.body == b"OK"

    for i in range(10):
        url = f"https://r133-jto-{i}.example.com/"
        started = asyncio.Event()
        rel = asyncio.Event()

        async def _shared_to(_hdrs: dict[str, str], _s: asyncio.Event = started, _r: asyncio.Event = rel) -> FetchResponse:
            _s.set()
            await _r.wait()
            raise TimeoutError("boom")

        async def _parent_to(_hdrs: dict[str, str], _u: str = url, _r: asyncio.Event = rel, _sf: Any = _shared_to) -> FetchResponse:
            async def _child() -> FetchResponse:
                return await sched.schedule(_u, _sf)

            ct = asyncio.create_task(_child())
            loop.call_later(0.010, _r.set)
            with pytest.raises(TimeoutError, match="boom"):
                await ct
            return _make_response(f"{_u}parent", body=b"ok")

        ts = asyncio.create_task(sched.schedule(url, _shared_to))
        await started.wait()
        res = await asyncio.wait_for(
            sched.schedule(f"{url}parent", _parent_to),
            timeout=2.0,
        )
        with pytest.raises(TimeoutError, match="boom"):
            await ts
        assert res.body == b"ok"

    # Late-forming cycle on joined task still raises RuntimeError.
    cy_url = "https://r133-jcy.example.com/"
    cy_queued = asyncio.Event()

    async def _cy_parent(_hdrs: dict[str, str]) -> FetchResponse:
        async def _child() -> FetchResponse:
            cy_queued.set()
            return await sched.schedule(cy_url, _cy_parent)

        ct = asyncio.create_task(_child())
        await cy_queued.wait()
        await asyncio.sleep(0.02)
        with pytest.raises(RuntimeError, match="cycle"):
            await ct
        return _make_response(cy_url, body=b"ok")

    res_cy = await asyncio.wait_for(sched.schedule(cy_url, _cy_parent), timeout=2.0)
    assert res_cy.body == b"ok"


@pytest.mark.parametrize("cancel", [False, True])
async def test_as_completed_wait_active_and_deadlock_semantics(cancel: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent_single(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(sched.wait_active(cancel=cancel))
        await next(asyncio.as_completed([c]))
        c2 = asyncio.create_task(sched.wait_active(cancel=cancel))
        await next(asyncio.as_completed([asyncio.shield(c2)]))
        return _make_response("https://r133-ac-wa.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r133-ac-wa.example.com/", _parent_single))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()

    sched1 = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child_sched(u: str) -> FetchResponse:
        return await sched1.schedule(u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"c")), bypass_cache=True)

    async def _indep() -> bytes:
        await asyncio.sleep(0.01)
        return b"indep"

    async def _parent_cases(_hdrs: dict[str, str]) -> FetchResponse:
        # 1. single child -> deadlock detected
        with pytest.raises(RuntimeError, match="deadlock"):
            await next(asyncio.as_completed([asyncio.create_task(_child_sched("https://r133-ac-1.example.com/"))]))
        # 2. [child, independent] -> no false deadlock
        c_ind = asyncio.create_task(_child_sched("https://r133-ac-2.example.com/"))
        got = await next(asyncio.as_completed([c_ind, asyncio.create_task(_indep())]))
        assert got == b"indep"
        c_ind.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c_ind
        # 3. [child, external_fut] -> no false deadlock
        ext_fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_later(0.02, ext_fut.set_result, b"ext")
        c_ext = asyncio.create_task(_child_sched("https://r133-ac-3.example.com/"))
        assert await next(asyncio.as_completed([c_ext, ext_fut])) == b"ext"
        c_ext.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c_ext
        # 4. gather(*as_completed([child, independent])) -> deadlock detected
        with pytest.raises(RuntimeError, match="deadlock"):
            await asyncio.gather(
                *asyncio.as_completed([
                    asyncio.create_task(_child_sched("https://r133-ac-4.example.com/")),
                    asyncio.create_task(_indep()),
                ])
            )
        return _make_response("https://r133-ac-p.example.com/", body=b"ok")

    res1 = await asyncio.wait_for(
        sched1.schedule("https://r133-ac-p.example.com/", _parent_cases, bypass_cache=True),
        timeout=2.0,
    )
    assert res1.body == b"ok"


async def test_asyncio_wait_first_completed_and_all_completed_semantics() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child_sched(u: str) -> FetchResponse:
        return await sched.schedule(u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"c")), bypass_cache=True)

    async def _indep() -> bytes:
        await asyncio.sleep(0.02)
        return b"indep"

    async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
        # [child, independent] FIRST_COMPLETED -> no false deadlock
        c1 = asyncio.create_task(_child_sched("https://r133-w-1.example.com/"))
        t_ind = asyncio.create_task(_indep())
        done, pending = await asyncio.wait([c1, t_ind], return_when=asyncio.FIRST_COMPLETED)
        assert t_ind in done and c1 in pending
        c1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c1
        # [child, external_fut] FIRST_COMPLETED -> no false deadlock
        ext_fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_later(0.02, ext_fut.set_result, b"ext")
        c2 = asyncio.create_task(_child_sched("https://r133-w-2.example.com/"))
        done, pending = await asyncio.wait([c2, ext_fut], return_when=asyncio.FIRST_COMPLETED)
        assert ext_fut in done and c2 in pending
        c2.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c2
        # [child] FIRST_COMPLETED -> deadlock detected
        c3 = asyncio.create_task(_child_sched("https://r133-w-3.example.com/"))
        await asyncio.wait([c3], return_when=asyncio.FIRST_COMPLETED)
        with pytest.raises(RuntimeError, match="deadlock"):
            c3.result()
        # [child1, child2] FIRST_COMPLETED -> deadlock detected
        c4 = asyncio.create_task(_child_sched("https://r133-w-4.example.com/"))
        c5 = asyncio.create_task(_child_sched("https://r133-w-5.example.com/"))
        done, pending = await asyncio.wait([c4, c5], return_when=asyncio.FIRST_COMPLETED)
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for d in done:
            with pytest.raises(RuntimeError, match="deadlock"):
                d.result()
        # [child, independent] ALL_COMPLETED -> deadlock detected
        c6 = asyncio.create_task(_child_sched("https://r133-w-6.example.com/"))
        t_ind2 = asyncio.create_task(_indep())
        await asyncio.wait([c6, t_ind2], return_when=asyncio.ALL_COMPLETED)
        with pytest.raises(RuntimeError, match="deadlock"):
            c6.result()
        return _make_response("https://r133-w-p.example.com/", body=b"ok")

    res = await asyncio.wait_for(
        sched.schedule("https://r133-w-p.example.com/", _parent, bypass_cache=True),
        timeout=2.0,
    )
    assert res.body == b"ok"


async def test_taskgroup_body_vs_aexit_deadlock_semantics() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child_ok() -> FetchResponse:
        return await sched.schedule(
            "https://r133-tg-child.example.com/",
            lambda _h: asyncio.sleep(0, result=_make_response("https://r133-tg-child.example.com/", body=b"c")),
            bypass_cache=True,
        )

    # TaskGroup opened OUTSIDE parent: parent spawns child, yields, releases slot before __aexit__ -> succeeds!
    child_holder: list[asyncio.Task[FetchResponse]] = []
    async with asyncio.TaskGroup() as tg:
        async def _parent_outer(_hdrs: dict[str, str]) -> FetchResponse:
            child_holder.append(tg.create_task(_child_ok()))
            await asyncio.sleep(0.02)
            return _make_response("https://r133-tg-p1.example.com/", body=b"p1")

        res_p1 = await asyncio.wait_for(
            sched.schedule("https://r133-tg-p1.example.com/", _parent_outer, bypass_cache=True),
            timeout=2.0,
        )
    assert res_p1.body == b"p1"
    assert child_holder[0].result().body == b"c"

    # TaskGroup opened INSIDE fetcher: parent awaits __aexit__ holding slot -> deadlock detected / wait_active skips!
    async def _parent_inner_deadlock(_hdrs: dict[str, str]) -> FetchResponse:
        with pytest.raises(ExceptionGroup) as exc_info:
            async with asyncio.TaskGroup() as inner_tg:
                inner_tg.create_task(_child_ok())
        assert exc_info.group_contains(RuntimeError, match="deadlock")
        return _make_response("https://r133-tg-p2.example.com/", body=b"p2")

    res_p2 = await asyncio.wait_for(
        sched.schedule("https://r133-tg-p2.example.com/", _parent_inner_deadlock, bypass_cache=True),
        timeout=2.0,
    )
    assert res_p2.body == b"p2"

    sched_wa = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent_inner_wa(_hdrs: dict[str, str]) -> FetchResponse:
        async with asyncio.TaskGroup() as inner_tg:
            inner_tg.create_task(sched_wa.wait_active(cancel=False))
        return _make_response("https://r133-tg-wa.example.com/", body=b"wa")

    res_wa = await asyncio.wait_for(
        sched_wa.schedule("https://r133-tg-wa.example.com/", _parent_inner_wa, bypass_cache=True),
        timeout=2.0,
    )
    assert res_wa.body == b"wa"


async def test_sibling_shield_deadlock_detected_without_active_owner_chain() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    h_entered = asyncio.Event()
    sib_go = asyncio.Event()
    sib_holder: list[asyncio.Task[FetchResponse]] = []

    async def _sib_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response("https://r134-sib.example.com/", body=b"sib")

    async def _sib_runner() -> FetchResponse:
        await sib_go.wait()
        return await sched.schedule("https://r134-sib.example.com/", _sib_fetch, bypass_cache=True)

    async def _h_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        h_entered.set()
        asyncio.get_running_loop().call_later(0.01, sib_go.set)
        with pytest.raises(RuntimeError, match="deadlock"):
            await asyncio.shield(sib_holder[0])
        return _make_response("https://r134-h.example.com/", body=b"h")

    sib_task = asyncio.create_task(_sib_runner())
    sib_holder.append(sib_task)
    t_h = asyncio.create_task(
        sched.schedule("https://r134-h.example.com/", _h_fetch, bypass_cache=True)
    )
    await asyncio.wait_for(h_entered.wait(), timeout=2.0)
    res_h = await asyncio.wait_for(t_h, timeout=2.0)
    assert res_h.body == b"h"
    assert sib_task.done()


@pytest.mark.parametrize("mode", ["bypass_true", "bypass_false", "same_url_join"])
async def test_late_sibling_shield_deadlock_detected_by_loop_monitor(mode: str) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    a_entered = asyncio.Event()
    b_queued = asyncio.Event()
    a_await_b = asyncio.Event()
    b_holder: list[asyncio.Task[FetchResponse]] = []
    url_a = "https://r134-late-a.example.com/"
    url_b = url_a if mode == "same_url_join" else "https://r134-late-b.example.com/"
    bypass = mode == "bypass_true"

    async def _b_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        return _make_response(url_b, body=b"b")

    async def _b_runner() -> FetchResponse:
        await a_entered.wait()
        b_queued.set()
        return await sched.schedule(url_b, _b_fetch, bypass_cache=bypass)

    async def _a_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        await b_queued.wait()
        await asyncio.sleep(0.015)
        a_await_b.set()
        with pytest.raises(RuntimeError, match="deadlock|cycle"):
            await asyncio.shield(b_holder[0])
        return _make_response(url_a, body=b"a")

    b_task = asyncio.create_task(_b_runner())
    b_holder.append(b_task)
    a_task = asyncio.create_task(sched.schedule(url_a, _a_fetch, bypass_cache=bypass))
    res_a = await asyncio.wait_for(a_task, timeout=2.0)
    assert a_await_b.is_set() and res_a.body == b"a" and b_task.done()


@pytest.mark.parametrize("bypass_cache", [True, False])
async def test_sibling_deadlock_through_run_batch_detected(bypass_cache: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    a_entered = asyncio.Event()
    b_go = asyncio.Event()
    b_holder: list[asyncio.Task[list[Any]]] = []
    url_b = "https://r134-rb-b.example.com/"

    async def _worker(u: str) -> FetchResponse:
        return await sched.schedule(
            u,
            lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"w")),
            bypass_cache=bypass_cache,
        )

    async def _b_runner() -> list[Any]:
        await b_go.wait()
        return await sched.run_batch([url_b], _worker, return_exceptions=True)

    async def _a_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        asyncio.get_running_loop().call_later(0.01, b_go.set)
        results = await asyncio.shield(b_holder[0])
        assert len(results) == 1 and isinstance(results[0], RuntimeError)
        return _make_response("https://r134-rb-a.example.com/", body=b"a")

    b_task = asyncio.create_task(_b_runner())
    b_holder.append(b_task)
    a_task = asyncio.create_task(
        sched.schedule("https://r134-rb-a.example.com/", _a_fetch, bypass_cache=bypass_cache)
    )
    res_a = await asyncio.wait_for(a_task, timeout=2.0)
    assert res_a.body == b"a"


async def test_wait_active_after_first_completed_as_completed_and_late_sibling() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _indep() -> bytes:
        await asyncio.sleep(0.005)
        return b"ind"

    async def _p_wait(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(sched.wait_active(cancel=False))
        done, pending = await asyncio.wait(
            [c, asyncio.create_task(_indep())],
            return_when=asyncio.FIRST_COMPLETED,
        )
        assert c in pending and len(done) == 1
        await asyncio.shield(c)
        return _make_response("https://r134-wa-w.example.com/", body=b"w")

    async def _p_ac(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(sched.wait_active(cancel=False))
        got = await next(asyncio.as_completed([c, asyncio.create_task(_indep())]))
        assert got == b"ind"
        await asyncio.shield(c)
        return _make_response("https://r134-wa-ac.example.com/", body=b"ac")

    rw = await asyncio.wait_for(sched.schedule("https://r134-wa-w.example.com/", _p_wait), timeout=2.0)
    rac = await asyncio.wait_for(sched.schedule("https://r134-wa-ac.example.com/", _p_ac), timeout=2.0)
    assert (rw.body, rac.body) == (b"w", b"ac")

    # Late sibling wait_active() wakes when active task subsequently awaits shield(sibling).
    a_entered = asyncio.Event()
    sib_wa_started = asyncio.Event()
    sib_holder: list[asyncio.Task[None]] = []

    async def _sib_wa() -> None:
        await a_entered.wait()
        sib_wa_started.set()
        await sched.wait_active(cancel=False)

    async def _p_late(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        await sib_wa_started.wait()
        await asyncio.sleep(0.015)
        await asyncio.shield(sib_holder[0])
        return _make_response("https://r134-wa-sib.example.com/", body=b"sib")

    sib_t = asyncio.create_task(_sib_wa())
    sib_holder.append(sib_t)
    rl = await asyncio.wait_for(sched.schedule("https://r134-wa-sib.example.com/", _p_late), timeout=2.0)
    assert rl.body == b"sib" and sib_t.done()


async def test_first_exception_and_finite_timeout_avoid_false_deadlock() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child_ok(u: str) -> FetchResponse:
        return await sched.schedule(
            u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"ok")), bypass_cache=True
        )

    # 1. FIRST_EXCEPTION with independent raising ValueError -> child succeeds after parent releases slot.
    c1_h: list[asyncio.Task[FetchResponse]] = []

    async def _raise_ve() -> None:
        await asyncio.sleep(0.025)
        raise ValueError("boom")

    async def _p1(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child_ok("https://r134-m1-1.example.com/"))
        c1_h.append(c)
        done, _ = await asyncio.wait(
            [c, asyncio.create_task(_raise_ve())],
            return_when=asyncio.FIRST_EXCEPTION,
        )
        assert any(isinstance(d.exception(), ValueError) for d in done)
        return _make_response("https://r134-m1-p1.example.com/", body=b"p1")

    await asyncio.wait_for(sched.schedule("https://r134-m1-p1.example.com/", _p1, bypass_cache=True), timeout=2.0)
    assert (await asyncio.wait_for(c1_h[0], timeout=2.0)).body == b"ok"

    # 2. FIRST_EXCEPTION with already-failed future on same tick -> child succeeds.
    c2_h: list[asyncio.Task[FetchResponse]] = []

    async def _p2(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child_ok("https://r134-m1-2.example.com/"))
        c2_h.append(c)
        ff: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        ff.set_exception(ValueError("now"))
        done, _ = await asyncio.wait([c, ff], return_when=asyncio.FIRST_EXCEPTION)
        assert ff in done
        return _make_response("https://r134-m1-p2.example.com/", body=b"p2")

    await asyncio.wait_for(sched.schedule("https://r134-m1-p2.example.com/", _p2, bypass_cache=True), timeout=2.0)
    assert (await asyncio.wait_for(c2_h[0], timeout=2.0)).body == b"ok"

    # 3. FIRST_EXCEPTION with independent returning normally -> monitor detects deadlock.
    async def _ind_ok() -> str:
        await asyncio.sleep(0.005)
        return "fine"

    async def _p3(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child_ok("https://r134-m1-3.example.com/"))
        await asyncio.wait([c, asyncio.create_task(_ind_ok())], return_when=asyncio.FIRST_EXCEPTION)
        with pytest.raises(RuntimeError, match="deadlock"):
            c.result()
        return _make_response("https://r134-m1-p3.example.com/", body=b"p3")

    await asyncio.wait_for(sched.schedule("https://r134-m1-p3.example.com/", _p3, bypass_cache=True), timeout=2.0)

    # 4. asyncio.wait([child], timeout=0.025) -> child succeeds after timeout + slot release.
    c4_h: list[asyncio.Task[FetchResponse]] = []

    async def _p4(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child_ok("https://r134-m1-4.example.com/"))
        c4_h.append(c)
        done, pending = await asyncio.wait([c], timeout=0.025)
        assert not done and c in pending
        return _make_response("https://r134-m1-p4.example.com/", body=b"p4")

    await asyncio.wait_for(sched.schedule("https://r134-m1-p4.example.com/", _p4, bypass_cache=True), timeout=2.0)
    assert (await asyncio.wait_for(c4_h[0], timeout=2.0)).body == b"ok"

    # 5. asyncio.as_completed([child], timeout=0.025) -> child succeeds after timeout + slot release.
    c5_h: list[asyncio.Task[FetchResponse]] = []

    async def _p5(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child_ok("https://r134-m1-5.example.com/"))
        c5_h.append(c)
        with pytest.raises(TimeoutError):
            await next(asyncio.as_completed([c], timeout=0.025))
        return _make_response("https://r134-m1-p5.example.com/", body=b"p5")

    await asyncio.wait_for(sched.schedule("https://r134-m1-p5.example.com/", _p5, bypass_cache=True), timeout=2.0)
    assert (await asyncio.wait_for(c5_h[0], timeout=2.0)).body == b"ok"


async def test_400_coalesced_same_url_max_concurrency_one_perf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import time

    orig_all_tasks = asyncio.all_tasks
    fast_path_all_tasks = 0
    monitor_all_tasks = 0

    def _counting_all_tasks(lp: Any = None) -> Any:
        nonlocal fast_path_all_tasks, monitor_all_tasks
        is_monitor = False
        f = sys._getframe(1)
        while f is not None:
            if f.f_code.co_name == "_deadlock_monitor_tick":
                is_monitor = True
                break
            f = f.f_back
        if is_monitor:
            monitor_all_tasks += 1
        else:
            fast_path_all_tasks += 1
        return orig_all_tasks(lp)

    monkeypatch.setattr(asyncio, "all_tasks", _counting_all_tasks)
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0
    url = "https://r134-coalesce400.example.com/"

    async def _fetch(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        return _make_response(url, body=b"same")

    t0 = time.monotonic()
    first = asyncio.create_task(sched.schedule(url, _fetch))
    await entered.wait()
    fast_path_all_tasks = 0
    monitor_all_tasks = 0
    joiners = [asyncio.create_task(sched.schedule(url, _fetch)) for _ in range(399)]
    await asyncio.sleep(0)
    join_fast_all_tasks = fast_path_all_tasks
    join_monitor_all_tasks = monitor_all_tasks
    release.set()
    results = await asyncio.wait_for(asyncio.gather(first, *joiners), timeout=2.0)
    elapsed = time.monotonic() - t0
    assert calls == 1 and len(results) == 400
    assert join_fast_all_tasks == 0 and join_monitor_all_tasks <= 2
    assert all(r.body == b"same" for r in results)
    assert elapsed < 0.5, f"400 coalesced same-URL took {elapsed:.4f}s (>= 0.5s)"
    print(
        f"PERF_400_COALESCED={elapsed:.4f}s fast_all_tasks={join_fast_all_tasks} "
        f"monitor_all_tasks={join_monitor_all_tasks}"
    )

    # 400 coalesced requests to url_1 while url_0 holds global_sem (max_concurrency=1).
    sched2 = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    u0_entered = asyncio.Event()
    u0_release = asyncio.Event()
    u0_calls = 0
    u1_calls = 0
    u0 = "https://r134-c400-u0.example.com/"
    u1 = "https://r134-c400-u1.example.com/"

    async def _f0(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal u0_calls
        u0_calls += 1
        u0_entered.set()
        await u0_release.wait()
        return _make_response(u0, body=b"u0")

    async def _f1(_hdrs: dict[str, str]) -> FetchResponse:
        nonlocal u1_calls
        u1_calls += 1
        return _make_response(u1, body=b"u1")

    t1 = time.monotonic()
    t_u0 = asyncio.create_task(sched2.schedule(u0, _f0, bypass_cache=True))
    await u0_entered.wait()
    fast_path_all_tasks = 0
    monitor_all_tasks = 0
    u1_tasks = [asyncio.create_task(sched2.schedule(u1, _f1)) for _ in range(400)]
    await asyncio.sleep(0)
    queued_fast_all_tasks = fast_path_all_tasks
    queued_monitor_all_tasks = monitor_all_tasks
    u0_release.set()
    u1_results = await asyncio.wait_for(asyncio.gather(*u1_tasks), timeout=2.0)
    assert (await t_u0).body == b"u0"
    elapsed_q = time.monotonic() - t1
    assert u0_calls == 1 and u1_calls == 1 and len(u1_results) == 400
    assert queued_fast_all_tasks == 0 and queued_monitor_all_tasks <= 2
    assert all(r.body == b"u1" for r in u1_results)
    assert elapsed_q < 0.5, f"400 queued coalesced took {elapsed_q:.4f}s (>= 0.5s)"
    print(
        f"PERF_400_COALESCED_QUEUED={elapsed_q:.4f}s fast_all_tasks={queued_fast_all_tasks} "
        f"monitor_all_tasks={queued_monitor_all_tasks}"
    )


@pytest.mark.parametrize(
    "case",
    [
        "sem_bypass_true",
        "sem_bypass_false",
        "join_url_a",
        "join_shared_b_c_first",
        "join_shared_b_b_first",
        "c_arrives_after_cycle",
    ],
)
async def test_innocent_bystander_protected_from_deadlock_cycle(case: str) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    a_entered = asyncio.Event()
    c_ready = asyncio.Event()
    b_ready = asyncio.Event()
    a_go_wait = asyncio.Event()
    b_holder: list[asyncio.Task[FetchResponse]] = []

    url_a = "https://r135-a.example.com/"
    url_b = "https://r135-b.example.com/"
    url_c = "https://r135-c.example.com/"
    if case == "join_url_a":
        url_b = url_c = url_a
    elif case in ("join_shared_b_c_first", "join_shared_b_b_first"):
        url_c = url_b
    bypass = case == "sem_bypass_true"

    async def _simple(u: str, body: bytes) -> FetchResponse:
        return _make_response(u, body=body)

    async def _a_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        if case == "c_arrives_after_cycle":
            await b_ready.wait()
            with pytest.raises(RuntimeError, match="deadlock|cycle"):
                await asyncio.shield(b_holder[0])
        else:
            await c_ready.wait()
            await b_ready.wait()
            await a_go_wait.wait()
            with pytest.raises(RuntimeError, match="deadlock|cycle"):
                await asyncio.shield(b_holder[0])
        return _make_response(url_a, body=b"A")

    async def _c_runner() -> FetchResponse:
        if case == "c_arrives_after_cycle":
            await asyncio.sleep(0.025)
        else:
            await a_entered.wait()
            if case == "join_shared_b_b_first":
                await b_ready.wait()
                await asyncio.sleep(0.005)
            c_ready.set()
        return await sched.schedule(url_c, lambda _h: _simple(url_c, b"C"), bypass_cache=bypass)

    async def _b_runner() -> FetchResponse:
        await a_entered.wait()
        if case not in ("c_arrives_after_cycle", "join_shared_b_b_first"):
            await c_ready.wait()
            await asyncio.sleep(0.005)
        b_ready.set()
        if case != "c_arrives_after_cycle":
            asyncio.get_running_loop().call_later(0.015, a_go_wait.set)
        return await sched.schedule(url_b, lambda _h: _simple(url_b, b"B"), bypass_cache=bypass)

    t_a = asyncio.create_task(sched.schedule(url_a, _a_fetch, bypass_cache=bypass))
    t_b = asyncio.create_task(_b_runner())
    b_holder.append(t_b)
    t_c = asyncio.create_task(_c_runner())
    res_a, res_c = await asyncio.wait_for(asyncio.gather(t_a, t_c), timeout=2.0)
    with pytest.raises(RuntimeError, match="deadlock|cycle"):
        await asyncio.wait_for(t_b, timeout=2.0)
    assert res_a.body == b"A"
    expected_c = (
        b"A"
        if case == "join_url_a"
        else b"B"
        if case == "join_shared_b_b_first"
        else b"C"
    )
    assert res_c.body == expected_c


@pytest.mark.parametrize("bypass_cache", [True, False])
async def test_asyncio_timeout_and_wait_for_semantics(bypass_cache: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child(u: str) -> FetchResponse:
        return await sched.schedule(
            u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"ok")), bypass_cache=bypass_cache
        )

    # 1. asyncio.timeout(0.04) -> parent gets TimeoutError, child succeeds after slot release.
    c1_h: list[asyncio.Task[FetchResponse]] = []

    async def _p_to(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-to-1.example.com/"))
        c1_h.append(c)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.04):
                await asyncio.shield(c)
        return _make_response("https://r135-to-p1.example.com/", body=b"p1")

    await asyncio.wait_for(
        sched.schedule("https://r135-to-p1.example.com/", _p_to, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert (await asyncio.wait_for(c1_h[0], timeout=2.0)).body == b"ok"

    # 2. asyncio.timeout(None) -> deadlock detected immediately.
    async def _p_none(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-to-2.example.com/"))
        with pytest.raises(RuntimeError, match="deadlock"):
            async with asyncio.timeout(None):
                await asyncio.shield(c)
        return _make_response("https://r135-to-p2.example.com/", body=b"p2")

    await asyncio.wait_for(
        sched.schedule("https://r135-to-p2.example.com/", _p_none, bypass_cache=bypass_cache),
        timeout=2.0,
    )

    # 3. asyncio.wait_for(shield(child), 0.05) -> TimeoutError and child succeeds.
    c3_h: list[asyncio.Task[FetchResponse]] = []

    async def _p_wf(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-to-3.example.com/"))
        c3_h.append(c)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(c), 0.05)
        return _make_response("https://r135-to-p3.example.com/", body=b"p3")

    await asyncio.wait_for(
        sched.schedule("https://r135-to-p3.example.com/", _p_wf, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert (await asyncio.wait_for(c3_h[0], timeout=2.0)).body == b"ok"

    # 4. wait_active() skips timed parent immediately.
    async def _p_wa(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(sched.wait_active(cancel=False))
        async with asyncio.timeout(1.0):
            await asyncio.shield(c)
        return _make_response("https://r135-to-p4.example.com/", body=b"p4")

    res_wa = await asyncio.wait_for(
        sched.schedule("https://r135-to-p4.example.com/", _p_wa, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert res_wa.body == b"p4"


@pytest.mark.parametrize("bypass_cache", [True, False])
@pytest.mark.parametrize("wrapped_shield", [False, True])
async def test_gather_return_exceptions_and_shield_semantics(
    bypass_cache: bool,
    wrapped_shield: bool,
) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child(u: str) -> FetchResponse:
        return await sched.schedule(
            u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"ok")), bypass_cache=bypass_cache
        )

    async def _raise_ve() -> None:
        await asyncio.sleep(0.025)
        raise ValueError("gboom")

    # 1. gather(child, independent_raising_value_error) -> parent gets ValueError, child succeeds.
    c1_h: list[asyncio.Task[FetchResponse]] = []

    async def _p1(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-g1.example.com/"))
        c1_h.append(c)
        g = asyncio.gather(c, _raise_ve())
        with pytest.raises(ValueError, match="gboom"):
            await (asyncio.shield(g) if wrapped_shield else g)
        return _make_response("https://r135-gp1.example.com/", body=b"p1")

    await asyncio.wait_for(
        sched.schedule("https://r135-gp1.example.com/", _p1, bypass_cache=bypass_cache),
        timeout=2.0,
    )
    assert (await asyncio.wait_for(c1_h[0], timeout=2.0)).body == b"ok"

    # 2. gather(child, independent_returning_ok) -> monitor detects deadlock after independent returns.
    async def _ok_ind() -> str:
        await asyncio.sleep(0.01)
        return "ok"

    async def _p2(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-g2.example.com/"))
        g = asyncio.gather(c, _ok_ind())
        with pytest.raises(RuntimeError, match="deadlock"):
            await (asyncio.shield(g) if wrapped_shield else g)
        return _make_response("https://r135-gp2.example.com/", body=b"p2")

    await asyncio.wait_for(
        sched.schedule("https://r135-gp2.example.com/", _p2, bypass_cache=bypass_cache),
        timeout=2.0,
    )

    # 3. gather(child, independent, return_exceptions=True) -> deadlock detected immediately.
    async def _p3(_hdrs: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(_child("https://r135-g3.example.com/"))
        g = asyncio.gather(c, _raise_ve(), return_exceptions=True)
        res = await (asyncio.shield(g) if wrapped_shield else g)
        assert isinstance(res[0], RuntimeError) and isinstance(res[1], ValueError)
        return _make_response("https://r135-gp3.example.com/", body=b"p3")

    await asyncio.wait_for(
        sched.schedule("https://r135-gp3.example.com/", _p3, bypass_cache=bypass_cache),
        timeout=2.0,
    )

    # 4. gather(child1, child2) -> deadlock detected immediately.
    async def _p4(_hdrs: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r135-g4a.example.com/"))
        c2 = asyncio.create_task(_child("https://r135-g4b.example.com/"))
        g = asyncio.gather(c1, c2)
        with pytest.raises(RuntimeError, match="deadlock"):
            await (asyncio.shield(g) if wrapped_shield else g)
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r135-gp4.example.com/", body=b"p4")

    await asyncio.wait_for(
        sched.schedule("https://r135-gp4.example.com/", _p4, bypass_cache=bypass_cache),
        timeout=2.0,
    )


async def test_coalesced_400_check_waiter_cancelled_is_linear(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tls_extract.scheduler as mod

    orig = mod._InflightEntry._check_waiter_cancelled
    calls = 0

    def _counting(self: Any, tok: Any, ctx: Any, chk: Any) -> bool:
        nonlocal calls
        calls += 1
        return orig(self, tok, ctx, chk)

    monkeypatch.setattr(mod._InflightEntry, "_check_waiter_cancelled", _counting)
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    entered, release = asyncio.Event(), asyncio.Event()
    url = "https://r135-lin400.example.com/"

    async def _fetch(_h: dict[str, str]) -> FetchResponse:
        entered.set()
        await release.wait()
        return _make_response(url, body=b"ok")

    first = asyncio.create_task(sched.schedule(url, _fetch))
    await entered.wait()
    joiners = [asyncio.create_task(sched.schedule(url, _fetch)) for _ in range(399)]
    await asyncio.sleep(0)
    join_calls = calls
    release.set()
    results = await asyncio.wait_for(asyncio.gather(first, *joiners), timeout=1.0)
    assert len(results) == 400 and join_calls <= 800, f"expected <= 800 checks, got {join_calls}"


async def test_deadlock_monitor_isolates_context_without_cyclic_gc() -> None:
    import contextvars
    import gc
    import weakref

    class _Box:
        pass

    cv: contextvars.ContextVar[_Box | None] = contextvars.ContextVar("r135_cv", default=None)
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    entered, release, queued, q_rel = (asyncio.Event() for _ in range(4))

    async def _hold(_h: dict[str, str]) -> FetchResponse:
        entered.set()
        await release.wait()
        return _make_response("https://r135-ctx-h.example.com/", body=b"h")

    async def _waiter() -> FetchResponse:
        queued.set()
        return await sched.schedule(
            "https://r135-ctx-q.example.com/",
            lambda _h: q_rel.wait(),  # type: ignore[arg-type,return-value]
            bypass_cache=True,
        )

    gc.collect()
    gc.disable()
    try:
        box_ref_h: list[weakref.ReferenceType[_Box]] = []

        async def _trigger_ctx() -> None:
            b = _Box()
            box_ref_h.append(weakref.ref(b))
            tok = cv.set(b)
            try:
                queued.set()
                await sched.schedule(
                    "https://r135-ctx-t.example.com/",
                    lambda _h: asyncio.sleep(0, result=_make_response("https://r135-ctx-t.example.com/", body=b"t")),
                    bypass_cache=True,
                )
            finally:
                cv.reset(tok)
                del b

        # t_hold holds slot 1; t_trig (with _Box in cv) queues first and arms the monitor;
        # t_other queues behind t_trig and keeps the monitor continuously active after t_trig exits.
        t_hold = asyncio.create_task(sched.schedule("https://r135-ctx-h.example.com/", _hold, bypass_cache=True))
        await entered.wait()
        t_trig = asyncio.create_task(_trigger_ctx())
        await queued.wait()
        await asyncio.sleep(0.005)
        t_other = asyncio.create_task(_waiter())
        await asyncio.sleep(0.015)
        release.set()
        await asyncio.wait_for(t_hold, timeout=2.0)
        await asyncio.wait_for(t_trig, timeout=2.0)
        t_trig = None  # type: ignore[assignment]
        t_q2 = asyncio.create_task(
            sched.schedule(
                "https://r135-ctx-q2.example.com/",
                lambda _h: asyncio.sleep(0, result=_make_response("https://r135-ctx-q2.example.com/", body=b"q2")),
                bypass_cache=True,
            )
        )
        await asyncio.sleep(0.025)
        assert box_ref_h[0]() is None, "completed request ContextVar value leaked into monitor timer"
        q_rel.set()
        t_other.cancel()
        await asyncio.gather(t_other, t_q2, return_exceptions=True)
    finally:
        q_rel.set()
        gc.enable()
        gc.collect()


async def test_nested_gather_return_exceptions_false_deadlock_and_escape() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child(u: str) -> FetchResponse:
        return await sched.schedule(
            u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"ok")), bypass_cache=True
        )

    async def _raise_ve() -> None:
        await asyncio.sleep(0.025)
        raise ValueError("ngboom")

    # 1. gather(gather(c1, c2), c3) -> deadlock detected!
    async def _p1(_hdrs: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r136-ng1a.example.com/"))
        c2 = asyncio.create_task(_child("https://r136-ng1b.example.com/"))
        c3 = asyncio.create_task(_child("https://r136-ng1c.example.com/"))
        with pytest.raises(RuntimeError, match="deadlock"):
            await asyncio.gather(asyncio.gather(c1, c2), c3)
        for pending in (c1, c2, c3):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, c3, return_exceptions=True)
        return _make_response("https://r136-ngp1.example.com/", body=b"p1")

    await asyncio.wait_for(sched.schedule("https://r136-ngp1.example.com/", _p1, bypass_cache=True), timeout=2.0)

    # 2. gather(gather(c1, c2), gather(c3, c4)) -> deadlock detected!
    async def _p2(_hdrs: dict[str, str]) -> FetchResponse:
        cs = [asyncio.create_task(_child(f"https://r136-ng2-{i}.example.com/")) for i in range(4)]
        with pytest.raises(RuntimeError, match="deadlock"):
            await asyncio.gather(asyncio.gather(cs[0], cs[1]), asyncio.gather(cs[2], cs[3]))
        for pending in cs:
            if not pending.done():
                pending.cancel()
        await asyncio.gather(*cs, return_exceptions=True)
        return _make_response("https://r136-ngp2.example.com/", body=b"p2")

    await asyncio.wait_for(sched.schedule("https://r136-ngp2.example.com/", _p2, bypass_cache=True), timeout=2.0)

    # 3. gather(gather(c1, indep_raising_ve), c3) -> ValueError propagates, c1 & c3 succeed!
    ch: list[asyncio.Task[FetchResponse]] = []

    async def _p3(_hdrs: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r136-ng3a.example.com/"))
        c3 = asyncio.create_task(_child("https://r136-ng3c.example.com/"))
        ch.extend((c1, c3))
        with pytest.raises(ValueError, match="ngboom"):
            await asyncio.gather(asyncio.gather(c1, _raise_ve()), c3)
        return _make_response("https://r136-ngp3.example.com/", body=b"p3")

    await asyncio.wait_for(sched.schedule("https://r136-ngp3.example.com/", _p3, bypass_cache=True), timeout=2.0)
    r1, r3 = await asyncio.wait_for(asyncio.gather(*ch), timeout=2.0)
    assert (r1.body, r3.body) == (b"ok", b"ok")


@pytest.mark.parametrize("limit_kind", ["global", "host"])
@pytest.mark.parametrize("order", ["b_first", "c_first"])
async def test_immediate_acquire_sem_guarded_protects_shared_bystander(
    limit_kind: str,
    order: str,
) -> None:
    if limit_kind == "global":
        cfg = ExtractConfig(max_concurrency=1, max_per_host=2, jitter_min_s=0.0, jitter_max_s=0.0)
        url_a = "https://r137-imm-a.example.com/"
        url_bc = "https://r137-imm-bc.example.com/"
    else:
        cfg = ExtractConfig(max_concurrency=3, max_per_host=1, jitter_min_s=0.0, jitter_max_s=0.0)
        url_a = "https://r137-imm.example.com/a"
        url_bc = "https://r137-imm.example.com/bc"
    sched = FetchScheduler(cfg)
    a_entered, first_ready, both_ready = (asyncio.Event() for _ in range(3))
    b_holder: list[asyncio.Task[FetchResponse]] = []

    async def _a_fetch(_hdrs: dict[str, str]) -> FetchResponse:
        a_entered.set()
        await both_ready.wait()
        with pytest.raises(RuntimeError, match="deadlock|cycle"):
            await asyncio.shield(b_holder[0])
        return _make_response(url_a, body=b"A")

    async def _make_waiter(name: str, body: bytes) -> FetchResponse:
        await a_entered.wait()
        if (order == "b_first" and name == "b") or (order == "c_first" and name == "c"):
            first_ready.set()
        else:
            await first_ready.wait()
            both_ready.set()
        return await sched.schedule(
            url_bc,
            lambda _h: asyncio.sleep(0, result=_make_response(url_bc, body=body)),
        )

    t_a = asyncio.create_task(sched.schedule(url_a, _a_fetch))
    t_b = asyncio.create_task(_make_waiter("b", b"B"))
    b_holder.append(t_b)
    t_c = asyncio.create_task(_make_waiter("c", b"C"))
    res_a, res_c = await asyncio.wait_for(asyncio.gather(t_a, t_c), timeout=2.0)
    with pytest.raises(RuntimeError, match="deadlock|cycle"):
        await asyncio.wait_for(t_b, timeout=2.0)
    assert res_a.body == b"A"
    assert res_c.body == (b"B" if order == "b_first" else b"C")


@pytest.mark.parametrize("bypass_cache", [True, False])
async def test_future_dag_wait_as_completed_and_diamond_gather(bypass_cache: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _child(u: str) -> FetchResponse:
        return await sched.schedule(
            u, lambda _h: asyncio.sleep(0, result=_make_response(u, body=b"ok")), bypass_cache=bypass_cache
        )

    async def _raise_ve() -> None:
        await asyncio.sleep(0.025)
        raise ValueError("fdag_ve")

    # 1. wait([gather(c1, c2)], FIRST_COMPLETED) -> deadlock detected
    async def _p1(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-w1a.example.com/"))
        c2 = asyncio.create_task(_child("https://r137-w1b.example.com/"))
        g = asyncio.gather(c1, c2)
        await asyncio.wait([g], return_when=asyncio.FIRST_COMPLETED)
        with pytest.raises(RuntimeError, match="deadlock"):
            g.result()
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r137-p1.example.com/", body=b"p1")

    await asyncio.wait_for(sched.schedule("https://r137-p1.example.com/", _p1, bypass_cache=bypass_cache), timeout=2.0)

    # 2. as_completed([gather(c1, c2)]) -> deadlock detected
    async def _p2(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-ac1a.example.com/"))
        c2 = asyncio.create_task(_child("https://r137-ac1b.example.com/"))
        g = asyncio.gather(c1, c2)
        with pytest.raises(RuntimeError, match="deadlock"):
            await next(iter(asyncio.as_completed([g])))
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r137-p2.example.com/", body=b"p2")

    await asyncio.wait_for(sched.schedule("https://r137-p2.example.com/", _p2, bypass_cache=bypass_cache), timeout=2.0)

    # 3. Escape controls: gather(c1, indep_raising_ve) in wait(FIRST_COMPLETED) & as_completed
    c3h: list[asyncio.Task[FetchResponse]] = []

    async def _p3(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-esc1.example.com/"))
        c3h.append(c1)
        g_esc = asyncio.gather(c1, _raise_ve())
        done, _ = await asyncio.wait([g_esc], return_when=asyncio.FIRST_COMPLETED)
        assert g_esc in done and isinstance(g_esc.exception(), ValueError)
        return _make_response("https://r137-p3.example.com/", body=b"p3")

    await asyncio.wait_for(sched.schedule("https://r137-p3.example.com/", _p3, bypass_cache=bypass_cache), timeout=2.0)
    assert (await asyncio.wait_for(c3h[0], timeout=2.0)).body == b"ok"

    c4h: list[asyncio.Task[FetchResponse]] = []

    async def _p4(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-esc2.example.com/"))
        c4h.append(c1)
        g_esc = asyncio.gather(c1, _raise_ve())
        with pytest.raises(ValueError, match="fdag_ve"):
            await next(iter(asyncio.as_completed([g_esc])))
        return _make_response("https://r137-p4.example.com/", body=b"p4")

    await asyncio.wait_for(sched.schedule("https://r137-p4.example.com/", _p4, bypass_cache=bypass_cache), timeout=2.0)
    assert (await asyncio.wait_for(c4h[0], timeout=2.0)).body == b"ok"

    # 4. Diamond: gather(shield(g), shield(g)) and as_completed([shield(g), shield(g)]) -> deadlock detected
    async def _p5(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-dm1a.example.com/"))
        c2 = asyncio.create_task(_child("https://r137-dm1b.example.com/"))
        g = asyncio.gather(c1, c2)
        with pytest.raises(RuntimeError, match="deadlock"):
            await asyncio.gather(asyncio.shield(g), asyncio.shield(g))
        if g.done() and not g.cancelled():
            g.exception()
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r137-p5.example.com/", body=b"p5")

    await asyncio.wait_for(sched.schedule("https://r137-p5.example.com/", _p5, bypass_cache=bypass_cache), timeout=2.0)

    c6h: list[asyncio.Task[FetchResponse]] = []

    async def _p6(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-dm2.example.com/"))
        c6h.append(c1)
        g_esc = asyncio.gather(c1, _raise_ve())
        with pytest.raises(ValueError, match="fdag_ve"):
            await asyncio.gather(asyncio.shield(g_esc), asyncio.shield(g_esc))
        return _make_response("https://r137-p6.example.com/", body=b"p6")

    await asyncio.wait_for(sched.schedule("https://r137-p6.example.com/", _p6, bypass_cache=bypass_cache), timeout=2.0)
    assert (await asyncio.wait_for(c6h[0], timeout=2.0)).body == b"ok"

    async def _p7(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(_child("https://r137-dm3a.example.com/"))
        c2 = asyncio.create_task(_child("https://r137-dm3b.example.com/"))
        g = asyncio.gather(c1, c2)
        s1, s2 = asyncio.shield(g), asyncio.shield(g)
        with pytest.raises(RuntimeError, match="deadlock"):
            await next(iter(asyncio.as_completed([s1, s2])))
        for fut_done in (g, s1, s2):
            if fut_done.done() and not fut_done.cancelled():
                fut_done.exception()
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r137-p7.example.com/", body=b"p7")

    await asyncio.wait_for(sched.schedule("https://r137-p7.example.com/", _p7, bypass_cache=bypass_cache), timeout=2.0)


@pytest.mark.parametrize("cancel", [False, True])
async def test_wait_active_wait_first_completed_nested_gather(cancel: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(sched.wait_active(cancel=cancel))
        c2 = asyncio.create_task(sched.wait_active(cancel=cancel))
        g = asyncio.gather(c1, c2)
        await asyncio.wait([g], return_when=asyncio.FIRST_COMPLETED)
        return _make_response("https://r137-wa-ng.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r137-wa-ng.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


async def test_immediate_gather_400_coalesced_skips_gather_child_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import time

    import tls_extract.scheduler as mod

    orig_inspect = mod._inspect_gather_callback
    inspect_calls = 0
    fast_path_inspect_calls = 0
    orig_all_tasks = asyncio.all_tasks
    fast_path_all_tasks = 0

    def _counting_inspect(cb: Any) -> Any:
        nonlocal inspect_calls, fast_path_inspect_calls
        inspect_calls += 1
        f = sys._getframe(1)
        while f is not None:
            if f.f_code.co_name == "_reaches_any_task_via_callbacks":
                fast_path_inspect_calls += 1
                break
            f = f.f_back
        return orig_inspect(cb)

    def _counting_all_tasks(lp: Any = None) -> Any:
        nonlocal fast_path_all_tasks
        f = sys._getframe(1)
        while f is not None:
            if f.f_code.co_name == "_reaches_any_task_via_callbacks":
                fast_path_all_tasks += 1
                break
            f = f.f_back
        return orig_all_tasks(lp)

    monkeypatch.setattr(mod, "_inspect_gather_callback", _counting_inspect)
    monkeypatch.setattr(asyncio, "all_tasks", _counting_all_tasks)
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    url = "https://r137-imm-g400.example.com/"
    calls = 0

    async def _fetch(_h: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0)
        return _make_response(url, body=b"g400")

    t0 = time.monotonic()
    tasks = [asyncio.create_task(sched.schedule(url, _fetch)) for _ in range(400)]
    results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=1.0)
    elapsed = time.monotonic() - t0
    assert calls == 1 and len(results) == 400 and all(r.body == b"g400" for r in results)
    assert fast_path_inspect_calls == 0, (
        f"expected 0 fast-path _inspect_gather_callback calls, got {fast_path_inspect_calls}"
    )
    assert fast_path_all_tasks == 0
    assert inspect_calls <= 2, f"expected cached <= 2 monitor inspects, got {inspect_calls}"
    assert elapsed < 0.2, f"immediate gather(*400) took {elapsed:.4f}s"
    print(
        f"PERF_IMM_GATHER_400={elapsed:.4f}s fast_inspect={fast_path_inspect_calls} "
        f"total_inspect={inspect_calls} fast_all_tasks={fast_path_all_tasks}"
    )


async def test_unhashable_and_raising_eq_future_do_not_crash_deadlock_monitor() -> None:
    class _PlainFuture(asyncio.Future[Any]):
        __hash__ = None  # type: ignore[assignment]

    class _BadEqFuture(asyncio.Future[Any]):
        def __eq__(self, other: object) -> bool:
            raise RuntimeError("bad eq")

        def __hash__(self) -> int:
            return id(self)

    async def _await_fut(fut: asyncio.Future[Any]) -> Any:
        return await fut

    loop = asyncio.get_running_loop()
    f_unhash = _PlainFuture(loop=loop)
    f_badeq = _BadEqFuture(loop=loop)
    bg1 = asyncio.create_task(_await_fut(f_unhash))
    bg2 = asyncio.create_task(_await_fut(f_badeq))
    await asyncio.sleep(0)
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    a_entered, b_queued = asyncio.Event(), asyncio.Event()
    b_holder: list[asyncio.Task[FetchResponse]] = []

    async def _b() -> FetchResponse:
        await a_entered.wait()
        b_queued.set()
        return await sched.schedule(
            "https://r137b-b.example.com/",
            lambda _h: asyncio.sleep(0, result=_make_response("https://r137b-b.example.com/", body=b"b")),
            bypass_cache=True,
        )

    async def _a(_h: dict[str, str]) -> FetchResponse:
        a_entered.set()
        await b_queued.wait()
        await asyncio.sleep(0.015)
        with pytest.raises(RuntimeError, match="deadlock|cycle"):
            await asyncio.shield(b_holder[0])
        return _make_response("https://r137b-a.example.com/", body=b"a")

    try:
        tb = asyncio.create_task(_b())
        b_holder.append(tb)
        ta = asyncio.create_task(sched.schedule("https://r137b-a.example.com/", _a, bypass_cache=True))
        res_a = await asyncio.wait_for(ta, timeout=2.0)
        assert res_a.body == b"a" and tb.done()
        await asyncio.wait_for(sched.wait_active(cancel=False), timeout=2.0)
    finally:
        f_unhash.set_result(None)
        f_badeq.set_result(None)
        await asyncio.gather(bg1, bg2, return_exceptions=True)


@pytest.mark.parametrize("combinator", ["wait_first", "as_completed"])
@pytest.mark.parametrize("cancel1", [False, True])
@pytest.mark.parametrize("cancel2", [False, True])
async def test_wait_active_cancel_protects_parent_across_competing_or_branches(
    combinator: str,
    cancel1: bool,
    cancel2: bool,
) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(sched.wait_active(cancel=cancel1))
        c2 = asyncio.create_task(sched.wait_active(cancel=cancel2))
        g1 = asyncio.gather(c1)
        g2 = asyncio.gather(c2)
        if combinator == "wait_first":
            await asyncio.wait([g1, g2], return_when=asyncio.FIRST_COMPLETED)
        else:
            await next(iter(asyncio.as_completed([g1, g2])))
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, g1, g2, return_exceptions=True)
        return _make_response("https://r137b-or.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r137b-or.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


async def test_wait_active_cancel_still_cancels_independent_and_protects_ext_fut_or() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    other_started = asyncio.Event()
    other_cancelled = asyncio.Event()

    async def _other(_h: dict[str, str]) -> FetchResponse:
        other_started.set()
        try:
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            other_cancelled.set()
            raise
        raise AssertionError("unreachable")

    async def _parent_other(_h: dict[str, str]) -> FetchResponse:
        await other_started.wait()
        c1 = asyncio.create_task(sched.wait_active(cancel=True))
        ext_fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        done, _ = await asyncio.wait(
            [c1, ext_fut],
            return_when=asyncio.FIRST_COMPLETED,
        )
        assert c1 in done
        return _make_response("https://r137b-po.example.com/", body=b"ok")

    t_other = asyncio.create_task(sched.schedule("https://r137b-oth.example.com/", _other))
    t_p = asyncio.create_task(sched.schedule("https://r137b-po.example.com/", _parent_other))
    res_p = await asyncio.wait_for(t_p, timeout=2.0)
    assert res_p.body == b"ok" and not t_p.cancelled()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t_other, timeout=2.0)
    assert other_cancelled.is_set()


async def test_as_completed_400_todo_scan_is_linear_and_fast_path_skips_todo() -> None:
    import sys

    import tls_extract.scheduler as mod

    visits = 0
    fast_visits = 0

    class _CountingSet(set[Any]):
        def __iter__(self) -> Any:
            nonlocal visits, fast_visits
            in_fast = False
            f = sys._getframe(1)
            while f is not None:
                if f.f_code.co_name == "_reaches_any_task_via_callbacks":
                    in_fast = True
                    break
                f = f.f_back
            for item in super().__iter__():
                visits += 1
                if in_fast:
                    fast_visits += 1
                yield item

    def _wrap_todo(task: asyncio.Task[Any]) -> None:
        for cb_e in getattr(task, "_callbacks", None) or ():
            cb = cb_e[0] if isinstance(cb_e, tuple) else cb_e
            closure = getattr(cb, "__closure__", None)
            freevars = getattr(getattr(cb, "__code__", None), "co_freevars", ())
            if closure and "todo" in freevars:
                cell = closure[freevars.index("todo")]
                if not isinstance(cell.cell_contents, _CountingSet):
                    cell.cell_contents = _CountingSet(cell.cell_contents)
            else:
                self_obj = getattr(cb, "__self__", None)
                if self_obj is not None and hasattr(self_obj, "_todo"):
                    todo_obj = self_obj._todo
                    if isinstance(todo_obj, set) and not isinstance(todo_obj, _CountingSet):
                        self_obj._todo = _CountingSet(todo_obj)

    loop = asyncio.get_running_loop()
    hold = asyncio.Event()
    tasks = [asyncio.create_task(hold.wait()) for _ in range(400)]
    it = asyncio.as_completed(tasks)
    first_coro = next(iter(it))
    waiter = asyncio.create_task(first_coro)
    await asyncio.sleep(0)
    for t in tasks:
        _wrap_todo(t)
    visits = 0
    mod._collect_runtime_wait_graph(loop, include_wait_active=False, ignore_timed_waits=True)
    assert visits <= 800, f"expected linear <= 800 todo visits, got {visits}"
    hold.set()
    await waiter
    await asyncio.gather(*tasks)

    # Fast-path coalescing of 400 requests wrapped in as_completed makes 0 todo visits.
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    url = "https://r137b-ac400.example.com/"
    entered, rel = asyncio.Event(), asyncio.Event()

    async def _fetch(_h: dict[str, str]) -> FetchResponse:
        entered.set()
        await rel.wait()
        return _make_response(url, body=b"ok")

    ftasks = [asyncio.create_task(sched.schedule(url, _fetch)) for _ in range(400)]
    ac_it = asyncio.as_completed(ftasks)
    ac_first = asyncio.create_task(next(iter(ac_it)))
    for t in ftasks:
        _wrap_todo(t)
    fast_visits = 0
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    await asyncio.sleep(0)
    assert fast_visits == 0, f"expected 0 fast-path todo visits, got {fast_visits}"
    rel.set()
    await asyncio.wait_for(ac_first, timeout=2.0)
    await asyncio.wait_for(asyncio.gather(*ftasks), timeout=2.0)


@pytest.mark.parametrize("cancel1", [False, True])
@pytest.mark.parametrize("cancel2", [False, True])
async def test_bare_as_completed_wait_active_protects_parent(
    cancel1: bool,
    cancel2: bool,
) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(sched.wait_active(cancel=cancel1))
        c2 = asyncio.create_task(sched.wait_active(cancel=cancel2))
        await next(iter(asyncio.as_completed([c1, c2])))
        for pending in (c1, c2):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(c1, c2, return_exceptions=True)
        return _make_response("https://r138-bare.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r138-bare.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


async def test_as_completed_pre_resolved_future_protects_parent_and_detects_second_deadlock() -> None:
    # 1. Bare as_completed([ext_done, c1]) where ext_done finishes before c1 runs wait_active(cancel=True).
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    c1_ready = asyncio.Event()

    async def _parent_ext(_h: dict[str, str]) -> FetchResponse:
        loop = asyncio.get_running_loop()
        ext_done: asyncio.Future[None] = loop.create_future()

        async def _cancel_wait() -> None:
            c1_ready.set()
            ext_done.set_result(None)
            await sched.wait_active(cancel=True)

        c1 = asyncio.create_task(_cancel_wait())
        await next(iter(asyncio.as_completed([ext_done, c1])))
        assert c1_ready.is_set()
        if not c1.done():
            c1.cancel()
        await asyncio.gather(c1, return_exceptions=True)
        return _make_response("https://r138-ext.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r138-ext.example.com/", _parent_ext))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()

    # 2. gather(*as_completed([ext_done, c1])) with non-empty done_q protects parent on cancel=True
    #    and still detects deadlock on the second consumer (or_as_blocking=False).
    sched2 = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    ext_done2: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    c1_entered, b_queued = asyncio.Event(), asyncio.Event()
    p_holder: list[asyncio.Task[FetchResponse]] = []

    async def _parent_multi(_h: dict[str, str]) -> FetchResponse:
        async def _c1() -> None:
            c1_entered.set()
            await b_queued.wait()
            with pytest.raises(RuntimeError, match="deadlock|cycle"):
                await sched2.schedule(
                    "https://r138-m-b.example.com/",
                    lambda _hh: asyncio.sleep(0, result=_make_response("https://r138-m-b.example.com/")),
                    bypass_cache=True,
                )

        c1_task = asyncio.create_task(_c1())
        coros = list(asyncio.as_completed([ext_done2, c1_task]))
        waiters = [asyncio.create_task(coro) for coro in coros]
        await c1_entered.wait()
        await asyncio.sleep(0)
        # Resolve ext_done2 so done_q holds an item while waiters[1] stays in _getters.
        ext_done2.set_result(None)
        b_queued.set()
        await asyncio.gather(*waiters)
        return _make_response("https://r138-m-a.example.com/", body=b"multi")

    tp2 = asyncio.create_task(
        sched2.schedule("https://r138-m-a.example.com/", _parent_multi, bypass_cache=True)
    )
    p_holder.append(tp2)
    res2 = await asyncio.wait_for(tp2, timeout=2.0)
    assert res2.body == b"multi" and not tp2.cancelled()


async def test_as_completed_multi_consumer_400_is_linear_and_detects_scc() -> None:
    import time

    import tls_extract.scheduler as mod

    loop = asyncio.get_running_loop()
    hold = asyncio.Event()
    tasks = [asyncio.create_task(hold.wait()) for _ in range(400)]
    g = asyncio.gather(*asyncio.as_completed(tasks))
    await asyncio.sleep(0)
    for or_flag in (False, True):
        _and_edges, or_pools = mod._collect_runtime_wait_graph(
            loop,
            include_wait_active=False,
            ignore_timed_waits=False,
            or_as_blocking=or_flag,
        )
        total_pool_size = sum(len(m) + len(c) for m, c in or_pools)
        assert total_pool_size <= 1000, f"ignore_timed=False, or={or_flag}: {total_pool_size}"
        _and_edges_t, or_pools_t = mod._collect_runtime_wait_graph(
            loop,
            include_wait_active=False,
            ignore_timed_waits=True,
            or_as_blocking=or_flag,
        )
        max_pool = max((len(m) + len(c) for m, c in or_pools_t), default=0)
        total_t = sum(len(m) + len(c) for m, c in or_pools_t)
        assert max_pool <= 1000 and total_t <= 1300, (
            f"ignore_timed=True, or={or_flag}: max={max_pool} total={total_t}"
        )
    hold.set()
    await asyncio.wait_for(g, timeout=2.0)

    # Real 400-task coalesced gather(*as_completed(ftasks)) stays linear and fast.
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    url = "https://r138-gac400.example.com/"
    calls = 0

    async def _fetch(_h: dict[str, str]) -> FetchResponse:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.015)
        return _make_response(url, body=b"ok")

    t0 = time.monotonic()
    ftasks = [asyncio.create_task(sched.schedule(url, _fetch)) for _ in range(400)]
    results = await asyncio.wait_for(asyncio.gather(*asyncio.as_completed(ftasks)), timeout=2.0)
    elapsed = time.monotonic() - t0
    assert calls == 1 and len(results) == 400 and all(r.body == b"ok" for r in results)
    assert elapsed < 0.5, f"gather(*as_completed(400)) took {elapsed:.4f}s"

    # Tarjan SCC detects deadlock cycle passing through multi-consumer as_completed OR-pool.
    sched_c = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    a_entered, b_queued, c_queued = asyncio.Event(), asyncio.Event(), asyncio.Event()
    p_ref: list[asyncio.Task[FetchResponse]] = []

    async def _b(url: str, ev: asyncio.Event) -> FetchResponse:
        await a_entered.wait()
        ev.set()
        return await sched_c.schedule(
            url,
            lambda _h: asyncio.sleep(0, result=_make_response(url, body=b"b")),
            bypass_cache=True,
        )

    async def _a(_h: dict[str, str]) -> FetchResponse:
        tb = asyncio.create_task(_b("https://r138-scc-b.example.com/", b_queued))
        tc = asyncio.create_task(_b("https://r138-scc-c.example.com/", c_queued))
        a_entered.set()
        await b_queued.wait()
        await c_queued.wait()
        await asyncio.sleep(0.015)
        res_list = await asyncio.gather(*asyncio.as_completed([tb, tc]), return_exceptions=True)
        assert any(
            isinstance(r, RuntimeError) and ("deadlock" in str(r) or "cycle" in str(r))
            for r in res_list
        ), res_list
        return _make_response("https://r138-scc-a.example.com/", body=b"a")

    tp_c = asyncio.create_task(sched_c.schedule("https://r138-scc-a.example.com/", _a, bypass_cache=True))
    p_ref.append(tp_c)
    res_c = await asyncio.wait_for(tp_c, timeout=2.0)
    assert res_c.body == b"a"


async def test_gather_as_completed_unstarted_wait_for_one_protects_parent() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        ext_done: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        ext_done.set_result(None)
        c1 = asyncio.create_task(sched.wait_active(cancel=True))
        await asyncio.gather(*asyncio.as_completed([ext_done, c1]))
        return _make_response("https://r139-unstarted.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r139-unstarted.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


@pytest.mark.parametrize("cancel1", [False, True])
@pytest.mark.parametrize("cancel2", [False, True])
async def test_gather_as_completed_unstarted_all_combos(cancel1: bool, cancel2: bool) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        c1 = asyncio.create_task(sched.wait_active(cancel=cancel1))
        c2 = asyncio.create_task(sched.wait_active(cancel=cancel2))
        await asyncio.gather(*asyncio.as_completed([c1, c2]))
        return _make_response("https://r139-u4.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r139-u4.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


async def test_wait_active_cancel_protects_transitioning_and_bounds_looping_ancestor() -> None:
    # 1. Parent waking from wait([c1, ext_done], FIRST_COMPLETED) -> gather(ext_done) -> wait_for(c1).
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        ext_done: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        ext_done.set_result(None)
        c1 = asyncio.create_task(sched.wait_active(cancel=True))
        await asyncio.wait([c1, ext_done], return_when=asyncio.FIRST_COMPLETED)
        await asyncio.gather(ext_done)
        await asyncio.wait_for(c1, timeout=2.0)
        return _make_response("https://r139-trans.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule("https://r139-trans.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()

    # 2. Pathological ancestor looping sleep(0) stays bounded and does not hang wait_active(cancel=True).
    sched2 = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))
    c_holder: list[asyncio.Task[None]] = []

    async def _looper(_h: dict[str, str]) -> FetchResponse:
        c_holder.append(asyncio.create_task(sched2.wait_active(cancel=True)))
        while True:
            await asyncio.sleep(0)

    tl = asyncio.create_task(sched2.schedule("https://r139-loop.example.com/", _looper))
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(tl, timeout=2.0)
    await asyncio.wait_for(c_holder[0], timeout=2.0)


@pytest.mark.parametrize(
    "kind",
    [
        "gather_wait_for",
        "gather_wait",
        "shield_wait_for",
        "deep_nested",
        "gather_anext_ac",
        "task_group",
    ],
)
async def test_nested_unstarted_combinators_protect_parent(kind: str) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        c = asyncio.create_task(sched.wait_active(cancel=True))
        if kind == "gather_wait_for":
            await asyncio.gather(asyncio.wait_for(c, timeout=1.0))
        elif kind == "gather_wait":
            await asyncio.gather(asyncio.wait([c]))
        elif kind == "shield_wait_for":
            await asyncio.shield(asyncio.wait_for(c, timeout=1.0))
        elif kind == "deep_nested":
            await asyncio.shield(asyncio.gather(asyncio.wait_for(asyncio.wait([c]), timeout=1.0)))
        elif kind == "gather_anext_ac":
            it = asyncio.as_completed([c])
            if hasattr(it, "__anext__"):
                await asyncio.gather(it.__anext__())
            else:
                await asyncio.gather(next(iter(it)))
        elif hasattr(asyncio, "TaskGroup"):
            async with asyncio.TaskGroup() as tg:
                tg.create_task(asyncio.wait_for(c, timeout=1.0))
        else:
            await asyncio.gather(asyncio.wait_for(c, timeout=1.0))
        return _make_response(f"https://r140-{kind}.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule(f"https://r140-{kind}.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


@pytest.mark.parametrize(
    "kind",
    [
        "fut_set_result",
        "partial_set_result",
        "shield_gather_fut",
        "event_set",
        "queue_put_nowait",
        "sem_release",
    ],
)
async def test_call_soon_wakeups_protect_parent(kind: str) -> None:
    import functools

    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        loop = asyncio.get_running_loop()
        c = asyncio.create_task(sched.wait_active(cancel=True))
        if kind == "fut_set_result":
            f: asyncio.Future[None] = loop.create_future()
            loop.call_soon(f.set_result, None)
            await f
        elif kind == "partial_set_result":
            f = loop.create_future()
            loop.call_soon(functools.partial(f.set_result, None))
            await f
        elif kind == "shield_gather_fut":
            f = loop.create_future()
            loop.call_soon(f.set_result, None)
            await asyncio.shield(asyncio.gather(f))
        elif kind == "event_set":
            ev = asyncio.Event()
            loop.call_soon(ev.set)
            await ev.wait()
        elif kind == "queue_put_nowait":
            q: asyncio.Queue[int] = asyncio.Queue()
            loop.call_soon(q.put_nowait, 1)
            assert await q.get() == 1
        else:
            sem = asyncio.Semaphore(0)
            loop.call_soon(sem.release)
            await sem.acquire()
        await asyncio.wait_for(c, timeout=2.0)
        return _make_response(f"https://r141-{kind}.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule(f"https://r141-{kind}.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


@pytest.mark.parametrize(
    "kind",
    [
        "timeout_0",
        "timeout_at_0",
        "as_completed_sync_0",
        "as_completed_async_0",
        "call_later_0",
        "wait_0",
    ],
)
async def test_timeout_and_due_timer_handles_protect_parent(kind: str) -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        loop = asyncio.get_running_loop()
        if kind in ("call_later_0", "wait_0"):
            go = asyncio.Event()
            c_holder: list[asyncio.Task[None]] = []

            async def _child() -> None:
                await go.wait()
                await sched.wait_active(cancel=True)

            async def _setter() -> None:
                await asyncio.sleep(0)
                go.set()

            c_holder.append(asyncio.create_task(_child()))
            sp = asyncio.create_task(_setter())
            await go.wait()
            fut: asyncio.Future[None] = loop.create_future()
            if kind == "call_later_0":
                loop.call_later(0, fut.set_result, None)
                await fut
            else:
                await asyncio.wait([fut], timeout=0)
            await sp
            await asyncio.wait_for(c_holder[0], timeout=2.0)
            return _make_response(f"https://r142-{kind}.example.com/", body=b"ok")
        c = asyncio.create_task(sched.wait_active(cancel=True))
        if kind == "timeout_0" and hasattr(asyncio, "timeout"):
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0):
                    await asyncio.Event().wait()
        elif kind == "timeout_at_0" and hasattr(asyncio, "timeout_at"):
            with pytest.raises(TimeoutError):
                async with asyncio.timeout_at(0):
                    await asyncio.Event().wait()
        elif kind == "as_completed_sync_0":
            fut = loop.create_future()
            with pytest.raises(TimeoutError):
                for item in asyncio.as_completed([fut], timeout=0):
                    await item
        else:
            fut = loop.create_future()
            it = asyncio.as_completed([fut], timeout=0)
            with pytest.raises(TimeoutError):
                if hasattr(it, "__aiter__"):
                    async for item in it:
                        await item
                else:
                    for item in it:
                        await item
        await asyncio.wait_for(c, timeout=2.0)
        return _make_response(f"https://r142-{kind}.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule(f"https://r142-{kind}.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


@pytest.mark.parametrize("mode", ["get", "put", "join"])
async def test_queue_shutdown_call_soon_protects_parent(mode: str) -> None:
    if not hasattr(asyncio.Queue, "shutdown"):
        pytest.skip("asyncio.Queue.shutdown requires Python 3.13+")
    sched = FetchScheduler(ExtractConfig(max_concurrency=4, jitter_min_s=0.0, jitter_max_s=0.0))

    async def _parent(_h: dict[str, str]) -> FetchResponse:
        loop = asyncio.get_running_loop()
        c = asyncio.create_task(sched.wait_active(cancel=True))
        if mode == "get":
            q: asyncio.Queue[int] = asyncio.Queue()
            loop.call_soon(q.shutdown)
            with pytest.raises(asyncio.QueueShutDown):
                await q.get()
        elif mode == "put":
            q = asyncio.Queue(maxsize=1)
            q.put_nowait(1)
            loop.call_soon(q.shutdown)
            with pytest.raises(asyncio.QueueShutDown):
                await q.put(2)
        else:
            q = asyncio.Queue()
            q.put_nowait(1)
            loop.call_soon(q.shutdown, True)
            await q.join()
        await asyncio.wait_for(c, timeout=2.0)
        return _make_response(f"https://r142-q-{mode}.example.com/", body=b"ok")

    tp = asyncio.create_task(sched.schedule(f"https://r142-q-{mode}.example.com/", _parent))
    res = await asyncio.wait_for(tp, timeout=2.0)
    assert res.body == b"ok" and not tp.cancelled()


async def test_deadlock_monitor_backoff_and_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    import weakref

    import tls_extract.scheduler as mod

    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    loop = asyncio.get_running_loop()
    state = sched._get_loop_state()
    delays: list[float] = []
    orig_call_later = loop.call_later

    def _recording_call_later(delay: float, callback: Any, *args: Any, **kwargs: Any) -> asyncio.TimerHandle:
        if callback is FetchScheduler._deadlock_monitor_tick:
            delays.append(delay)
        return orig_call_later(delay, callback, *args, **kwargs)

    fake_now = [100.0]
    monkeypatch.setattr(loop, "call_later", _recording_call_later)
    monkeypatch.setattr(mod.time, "monotonic", lambda: fake_now[0])
    monkeypatch.setattr(
        sched,
        "_find_unfinishable_locked",
        lambda *_a, **_kw: set(),
    )

    waiter_task = asyncio.create_task(asyncio.Event().wait())
    gw = mod._GuardedWaiter("sem", weakref.ref(waiter_task), ())
    try:
        with sched._state_lock:
            sched._register_guarded_waiter_locked(loop, state, gw)
        assert delays == [0.01]

        expected = [0.02, 0.04, 0.08, 0.10, 0.10]
        for exp in expected:
            if state.deadlock_monitor_handle is not None:
                state.deadlock_monitor_handle.cancel()
                state.deadlock_monitor_handle = None
            FetchScheduler._deadlock_monitor_tick(
                weakref.ref(sched),
                weakref.ref(loop),
                weakref.ref(state),
            )
            assert state.deadlock_monitor_delay_s == pytest.approx(exp)
            assert delays[-1] == pytest.approx(exp)

        # Unregistering the last waiter cancels the handle and resets delay to 0.01s.
        with sched._state_lock:
            sched._unregister_guarded_waiter_locked(state, gw)
        assert state.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MIN_DELAY_S
        assert state.deadlock_monitor_handle is None

        # Slow scan duty-cycle bound: below-cap (0.02 -> 0.08) and cap-clamped (0.04 -> 0.10).
        with sched._state_lock:
            sched._register_guarded_waiter_locked(loop, state, gw)
        assert delays[-1] == mod._DEADLOCK_MONITOR_MIN_DELAY_S
        if state.deadlock_monitor_handle is not None:
            state.deadlock_monitor_handle.cancel()
            state.deadlock_monitor_handle = None
        fake_now[0] = 200.0

        def _slow_scan_below_cap(*_a: Any, **_kw: Any) -> set[asyncio.Task[Any]]:
            fake_now[0] = 200.02
            return set()

        monkeypatch.setattr(sched, "_find_unfinishable_locked", _slow_scan_below_cap)
        FetchScheduler._deadlock_monitor_tick(
            weakref.ref(sched),
            weakref.ref(loop),
            weakref.ref(state),
        )
        assert state.deadlock_monitor_delay_s == pytest.approx(0.08)
        assert delays[-1] == pytest.approx(0.08)

        if state.deadlock_monitor_handle is not None:
            state.deadlock_monitor_handle.cancel()
            state.deadlock_monitor_handle = None
        fake_now[0] = 250.0

        def _slow_scan_over_cap(*_a: Any, **_kw: Any) -> set[asyncio.Task[Any]]:
            fake_now[0] = 250.04
            return set()

        monkeypatch.setattr(sched, "_find_unfinishable_locked", _slow_scan_over_cap)
        FetchScheduler._deadlock_monitor_tick(
            weakref.ref(sched),
            weakref.ref(loop),
            weakref.ref(state),
        )
        assert state.deadlock_monitor_delay_s == pytest.approx(mod._DEADLOCK_MONITOR_MAX_DELAY_S)
        assert delays[-1] == pytest.approx(mod._DEADLOCK_MONITOR_MAX_DELAY_S)

        # Breaking a cycle resets delay back to 0.01s.
        fake_now[0] = 300.0
        monkeypatch.setattr(sched, "_find_unfinishable_locked", lambda *_a, **_kw: {waiter_task})
        monkeypatch.setattr(sched, "_break_cycle_victim_locked", lambda *_a, **_kw: True)
        if state.deadlock_monitor_handle is not None:
            state.deadlock_monitor_handle.cancel()
            state.deadlock_monitor_handle = None
        FetchScheduler._deadlock_monitor_tick(
            weakref.ref(sched),
            weakref.ref(loop),
            weakref.ref(state),
        )
        assert state.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MIN_DELAY_S
        assert delays[-1] == mod._DEADLOCK_MONITOR_MIN_DELAY_S

        # Pruning dead waiters to empty resets delay back to 0.01s.
        state.deadlock_monitor_delay_s = mod._DEADLOCK_MONITOR_MAX_DELAY_S
        waiter_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter_task
        if state.deadlock_monitor_handle is not None:
            state.deadlock_monitor_handle.cancel()
            state.deadlock_monitor_handle = None
        FetchScheduler._deadlock_monitor_tick(
            weakref.ref(sched),
            weakref.ref(loop),
            weakref.ref(state),
        )
        assert state.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MIN_DELAY_S
        assert state.deadlock_monitor_handle is None
    finally:
        if state.deadlock_monitor_handle is not None:
            state.deadlock_monitor_handle.cancel()
            state.deadlock_monitor_handle = None
        if not waiter_task.done():
            waiter_task.cancel()
            await asyncio.gather(waiter_task, return_exceptions=True)
        with sched._state_lock:
            state.guarded_waiters.clear()
            sched._loop_states.pop(loop, None)


async def test_deadlock_monitor_late_forming_deadlock_at_max_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import time

    import tls_extract.scheduler as mod

    limit = 0.5 if sys.platform == "win32" else 0.25
    sched = FetchScheduler(ExtractConfig(max_concurrency=1, jitter_min_s=0.0, jitter_max_s=0.0))
    orig_tick = FetchScheduler._deadlock_monitor_tick
    armed_at_max = asyncio.Event()
    saw_break_reset = False

    def _spy_tick(sched_ref: Any, loop_ref: Any, state_ref: Any) -> None:
        nonlocal saw_break_reset
        st = state_ref()
        was_at_max = (
            st is not None and st.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MAX_DELAY_S
        )
        orig_tick(sched_ref, loop_ref, state_ref)
        if st is not None:
            if was_at_max and st.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MAX_DELAY_S:
                armed_at_max.set()
            elif armed_at_max.is_set() and st.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MIN_DELAY_S:
                saw_break_reset = True

    monkeypatch.setattr(FetchScheduler, "_deadlock_monitor_tick", staticmethod(_spy_tick))

    idle_event = asyncio.Event()
    bg_tasks = [asyncio.create_task(idle_event.wait()) for _ in range(400)]
    child_holder: list[asyncio.Task[FetchResponse]] = []
    elapsed_holder: list[float] = []
    try:
        async def _child() -> FetchResponse:
            return await sched.schedule(
                "https://late-deadlock-child.example.com/",
                lambda _h: asyncio.sleep(0, result=_make_response("https://late-deadlock-child.example.com/", body=b"c")),
                bypass_cache=True,
            )

        async def _parent(_hdrs: dict[str, str]) -> FetchResponse:
            child = asyncio.create_task(_child())
            child_holder.append(child)
            await asyncio.sleep(0)
            state = sched._get_loop_state()
            assert state.guarded_waiters
            await asyncio.wait_for(armed_at_max.wait(), timeout=2.0)
            loop = asyncio.get_running_loop()
            timed_out = False

            def _on_timeout() -> None:
                nonlocal timed_out
                timed_out = True
                child.cancel()

            # Use loop.call_later + untimed `await child` so Python 3.11's
            # asyncio.wait_for(_release_waiter) does not hide the cycle edge.
            timeout_handle = loop.call_later(limit, _on_timeout)
            t0 = time.monotonic()
            try:
                with pytest.raises(RuntimeError, match="deadlock|cycle"):
                    await child
            finally:
                timeout_handle.cancel()
            assert not timed_out, f"external {limit}s timeout won the race"
            elapsed_holder.append(time.monotonic() - t0)
            assert state.deadlock_monitor_delay_s == mod._DEADLOCK_MONITOR_MIN_DELAY_S
            return _make_response("https://late-deadlock-parent.example.com/", body=b"ok")

        res = await asyncio.wait_for(
            sched.schedule("https://late-deadlock-parent.example.com/", _parent, bypass_cache=True),
            timeout=3.0,
        )
        assert res.body == b"ok"
        assert elapsed_holder and elapsed_holder[0] < limit, (
            f"late deadlock detection took {elapsed_holder}s (limit {limit}s)"
        )
        assert saw_break_reset is True
    finally:
        for t in (*child_holder, *bg_tasks):
            if not t.done():
                t.cancel()
        await asyncio.gather(*child_holder, *bg_tasks, return_exceptions=True)
