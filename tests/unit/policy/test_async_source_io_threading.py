"""S22: synchronous policy sources must not block an asyncio event loop."""

import asyncio
import io
import json
import sys
import threading
from types import SimpleNamespace

import pytest

from rbacx.core.engine import Guard
from rbacx.policy.loader import HotReloader
from rbacx.store.file_store import FilePolicySource
from rbacx.store.http_store import HTTPPolicySource
from rbacx.store.s3_store import S3PolicySource

POLICY = {"rules": [{"id": "allow", "effect": "permit", "actions": ["read"]}]}


class SyncSource:
    def __init__(self, *, etag="v1", fail=False, cached=False):
        self.value = etag
        self.fail = fail
        self.etag_requires_load = cached
        self.calls = []

    def etag(self):
        self.calls.append(("etag", threading.get_ident()))
        return self.value

    def load(self):
        self.calls.append(("load", threading.get_ident()))
        if self.fail:
            raise FileNotFoundError("no policy")
        return POLICY


@pytest.mark.asyncio
async def test_sync_source_etag_and_load_run_off_loop():
    owner = threading.get_ident()
    source = SyncSource()
    reloader = HotReloader(Guard({}), source, initial_load=True)
    assert await reloader.check_and_reload_async() is True
    assert [name for name, _ in source.calls] == ["etag", "load"]
    assert all(tid != owner for _, tid in source.calls)
    source.value = "v2"
    assert await reloader.check_and_reload_async() is True
    assert len(source.calls) == 4
    assert await reloader.check_and_reload_async() is False
    assert len(source.calls) == 5
    assert all(tid != owner for _, tid in source.calls)


@pytest.mark.asyncio
async def test_force_reload_sync_source_off_loop_even_with_etag():
    owner = threading.get_ident()
    source = SyncSource()
    reloader = HotReloader(Guard({}), source, initial_load=True)
    assert await reloader.check_and_reload_async(force=True) is True
    assert [name for name, _ in source.calls] == ["load", "etag"]
    assert all(tid != owner for _, tid in source.calls)


@pytest.mark.asyncio
async def test_async_construction_defers_sync_etag_and_primes_once():
    owner = threading.get_ident()
    source = SyncSource()
    reloader = HotReloader(Guard({}), source, initial_load=False)
    assert source.calls == []  # no synchronous I/O in async constructor
    assert reloader.last_etag is None
    assert await reloader.check_and_reload_async() is False
    assert reloader.last_etag == "v1"
    assert [name for name, _ in source.calls] == ["etag", "etag"]
    assert all(tid != owner for _, tid in source.calls)
    source.value = "v2"
    assert await reloader.check_and_reload_async() is True
    assert [name for name, _ in source.calls][-2:] == ["etag", "load"]


@pytest.mark.asyncio
async def test_force_reload_skips_pending_async_priming():
    owner = threading.get_ident()
    source = SyncSource()
    reloader = HotReloader(Guard({}), source)  # constructed inside loop
    assert source.calls == []
    assert await reloader.check_and_reload_async(force=True) is True
    assert [name for name, _ in source.calls] == ["load", "etag"]
    assert await reloader.check_and_reload_async() is False
    assert [name for name, _ in source.calls] == ["load", "etag", "etag"]
    assert all(tid != owner for _, tid in source.calls)


@pytest.mark.asyncio
async def test_sync_source_load_error_backoff_preserves_guard():
    owner = threading.get_ident()
    source = SyncSource(fail=True)
    initial = {"rules": [{"id": "deny", "effect": "deny", "actions": ["read"]}]}
    guard = Guard(initial)
    reloader = HotReloader(guard, source, initial_load=True)
    assert await reloader.check_and_reload_async(force=True) is False
    assert isinstance(reloader.last_error, FileNotFoundError)
    assert guard.policy == initial
    assert reloader.suppressed_until > 0
    assert all(tid != owner for _, tid in source.calls)


@pytest.mark.asyncio
async def test_cached_etag_source_calls_load_off_loop():
    owner = threading.get_ident()
    source = SyncSource(cached=True)
    reloader = HotReloader(Guard({}), source, initial_load=True)
    assert await reloader.check_and_reload_async() is True
    assert await reloader.check_and_reload_async() is False
    assert [name for name, _ in source.calls] == ["load", "etag", "load", "etag"]
    assert all(tid != owner for _, tid in source.calls)


@pytest.mark.asyncio
async def test_native_async_source_runs_on_event_loop():
    owner = threading.get_ident()
    calls = []

    class Source:
        async def etag(self):
            calls.append(("etag", threading.get_ident()))
            return "v1"

        async def load(self):
            calls.append(("load", threading.get_ident()))
            return POLICY

    reloader = HotReloader(Guard({}), Source(), initial_load=True)
    assert await reloader.check_and_reload_async() is True
    assert calls == [("etag", owner), ("load", owner)]


@pytest.mark.asyncio
async def test_sync_method_returning_awaitable_is_awaited():
    owner = threading.get_ident()
    calls = []

    class Source:
        def etag(self):
            calls.append(("etag", threading.get_ident()))
            return asyncio.sleep(0, result="v1")

        def load(self):
            calls.append(("load", threading.get_ident()))
            return asyncio.sleep(0, result=POLICY)

    reloader = HotReloader(Guard({}), Source(), initial_load=True)
    assert await reloader.check_and_reload_async() is True
    assert reloader.last_etag == "v1"
    assert all(tid != owner for _, tid in calls)


@pytest.mark.asyncio
async def test_http_policy_source_get_is_off_loop(monkeypatch):
    owner = threading.get_ident()
    calls = []

    def get(url, **kwargs):
        calls.append(threading.get_ident())
        return SimpleNamespace(
            status_code=200,
            headers={"ETag": "v1"},
            json=lambda: POLICY,
            raise_for_status=lambda: None,
        )

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=get))
    reloader = HotReloader(
        Guard({}),
        HTTPPolicySource("https://example.test/policy.json", block_private_ips=False),
        initial_load=True,
    )
    assert await reloader.check_and_reload_async() is True
    assert calls and all(tid != owner for tid in calls)


@pytest.mark.asyncio
async def test_s3_head_and_get_are_off_loop():
    owner = threading.get_ident()
    calls = []

    class Client:
        def head_object(self, **kwargs):
            calls.append(("head", threading.get_ident()))
            return {"ETag": '"v1"'}

        def get_object(self, **kwargs):
            calls.append(("get", threading.get_ident()))
            return {"Body": io.BytesIO(json.dumps(POLICY).encode()), "ETag": '"v1"'}

    reloader = HotReloader(
        Guard({}),
        S3PolicySource("s3://example/policy.json", client=Client(), validate_schema=False),
        initial_load=True,
    )
    assert await reloader.check_and_reload_async() is True
    assert [name for name, _ in calls] == ["head", "get"]
    assert all(tid != owner for _, tid in calls)


@pytest.mark.asyncio
async def test_file_policy_source_hash_and_read_are_off_loop(tmp_path, monkeypatch):
    owner = threading.get_ident()
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(POLICY), encoding="utf-8")
    source = FilePolicySource(str(path))
    calls = []
    orig_hash = source._hash_file
    orig_load = source.load

    def traced_hash():
        calls.append(("hash", threading.get_ident()))
        return orig_hash()

    def traced_load():
        calls.append(("load", threading.get_ident()))
        return orig_load()

    monkeypatch.setattr(source, "_hash_file", traced_hash)
    monkeypatch.setattr(source, "load", traced_load)
    reloader = HotReloader(Guard({}), source, initial_load=True)
    assert await reloader.check_and_reload_async() is True
    assert [name for name, _ in calls] == ["hash", "load"]
    assert all(tid != owner for _, tid in calls)


@pytest.mark.asyncio
async def test_event_loop_remains_responsive_while_sync_load_waits():
    entered = threading.Event()
    release = threading.Event()

    class BlockingSource:
        def load(self):
            entered.set()
            if not release.wait(2.0):
                raise TimeoutError("test release not signalled")
            return POLICY

        def etag(self):
            return "v1"

    reloader = HotReloader(Guard({}), BlockingSource(), initial_load=True)
    operation = asyncio.create_task(reloader.check_and_reload_async(force=True))
    try:
        assert await asyncio.wait_for(asyncio.to_thread(entered.wait, 1.5), timeout=2.0)
        heartbeat = asyncio.create_task(asyncio.sleep(0))
        await asyncio.wait_for(heartbeat, timeout=1.0)
    finally:
        release.set()
    assert await asyncio.wait_for(operation, timeout=2.0) is True


@pytest.mark.asyncio
async def test_concurrent_async_priming_preserves_first_accepted_etag():
    """Two initial checks can both start an ETag probe before either returns."""
    barrier = threading.Barrier(2)
    observed = []

    class Source:
        def etag(self):
            observed.append(threading.get_ident())
            if len(observed) <= 2:
                barrier.wait(timeout=3.0)
            return "v1"

        def load(self):
            return POLICY

    reloader = HotReloader(Guard({}), Source(), initial_load=False)
    results = await asyncio.gather(
        reloader.check_and_reload_async(),
        reloader.check_and_reload_async(),
    )
    assert results == [False, False]
    assert reloader.last_etag == "v1"
    assert len(observed) >= 3
