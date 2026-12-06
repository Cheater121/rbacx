"""S31: ReBAC decision cache is usable only with a fresh authoritative ACL revision."""

import asyncio
import re
import threading

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject

POLICY = {
    "rules": [
        {
            "id": "viewer",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc"},
            "condition": {"rel": "viewer"},
        }
    ]
}


def inputs():
    return Subject("user:1"), Action("read"), Resource("doc", "doc:1"), Context({})


class Checker:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = 0

    def check(self, subject, relation, resource, *, context=None):
        self.calls += 1
        return self.allowed


class TrackedCache(DefaultInMemoryCache):
    def __init__(self):
        super().__init__()
        self.read_keys = []
        self.write_keys = []

    def get(self, key):
        self.read_keys.append(key)
        return super().get(key)

    def set(self, key, value, ttl=None):
        self.write_keys.append(key)
        return super().set(key, value, ttl=ttl)


class Revision:
    def __init__(self):
        self.value = 1
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return self.value


def test_legacy_rebac_still_bypasses_cache_without_revision():
    checker = Checker()
    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    assert guard.evaluate_sync(*inputs()).allowed
    assert checker.calls == 2
    assert not cache.read_keys and not cache.write_keys


def test_versioned_rebac_cache_hits_and_revision_is_checked_every_time():
    checker = Checker()
    revision = Revision()
    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    assert guard.evaluate_sync(*inputs()).allowed
    assert checker.calls == 1
    assert revision.calls == 4
    assert len(cache.read_keys) == 2
    assert len(cache.write_keys) == 1


def test_revocation_causes_cache_miss_without_ttl_expiry():
    checker = Checker()
    revision = Revision()
    cache = TrackedCache()
    guard = Guard(
        POLICY, relationship_checker=checker, acl_revision=revision, cache=cache, cache_ttl=7200
    )
    assert guard.evaluate_sync(*inputs()).allowed
    old_key = cache.write_keys[0]
    checker.allowed = False
    revision.value += 1
    deny = guard.evaluate_sync(*inputs())
    assert deny.allowed is False
    assert checker.calls == 2
    assert cache.write_keys[1] != old_key
    assert guard.evaluate_sync(*inputs()).allowed is False
    assert checker.calls == 2


def test_grant_after_revision_change_is_visible():
    checker = Checker(False)
    revision = Revision()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=TrackedCache())
    assert not guard.evaluate_sync(*inputs()).allowed
    checker.allowed = True
    revision.value = 2
    assert guard.evaluate_sync(*inputs()).allowed
    assert checker.calls == 2


@pytest.mark.parametrize("broken", [None, "", True, object(), "x" * 256])
def test_invalid_revision_fails_closed_even_with_a_cached_permit(broken):
    checker = Checker(True)
    revision = Revision()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=TrackedCache())
    assert guard.evaluate_sync(*inputs()).allowed
    guard.acl_revision = lambda: broken
    result = guard.evaluate_sync(*inputs())
    assert not result.allowed
    assert result.reason == "acl_revision_unavailable"
    assert checker.calls == 1


def test_revision_supplier_errors_fail_closed_and_recover():
    checker = Checker()
    revision = Revision()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=TrackedCache())
    assert guard.evaluate_sync(*inputs()).allowed

    def broken():
        raise OSError("revision service down")

    guard.acl_revision = broken
    result = guard.evaluate_sync(*inputs())
    assert not result.allowed and result.reason == "acl_revision_unavailable"
    guard.acl_revision = revision
    assert guard.evaluate_sync(*inputs()).allowed


def test_revision_changes_while_evaluating_forces_recheck():
    checker = Checker(True)
    seen = []

    def revision():
        seen.append(len(seen) + 1)
        if len(seen) == 2:
            checker.allowed = False
        return 1 if len(seen) == 1 else 2

    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    result = guard.evaluate_sync(*inputs())
    assert result.allowed is False
    assert checker.calls == 2
    assert len(cache.write_keys) == 1
    assert len(seen) == 4


def test_revision_churn_always_denies_and_never_caches():
    checker = Checker(True)
    revisions = iter(range(100))
    cache = TrackedCache()
    guard = Guard(
        POLICY, relationship_checker=checker, acl_revision=lambda: next(revisions), cache=cache
    )
    result = guard.evaluate_sync(*inputs())
    assert not result.allowed and result.reason == "acl_revision_changed"
    assert len(cache.write_keys) == 0
    assert checker.calls == 3


def test_second_read_failure_cannot_cache_prior_permit():
    checker = Checker(True)
    calls = 0

    def revision():
        nonlocal calls
        calls += 1
        if calls == 2:
            raise TimeoutError("revision check failed")
        return 1

    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    result = guard.evaluate_sync(*inputs())
    assert not result.allowed and result.reason == "acl_revision_unavailable"
    assert not cache.write_keys


@pytest.mark.asyncio
async def test_async_revision_supplier_is_awaited():
    checker = Checker(True)
    calls = 0

    async def revision():
        nonlocal calls
        calls += 1
        await asyncio.sleep(0)
        return "cluster:version-1"

    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=TrackedCache())
    assert (await guard.evaluate_async(*inputs())).allowed
    assert (await guard.evaluate_async(*inputs())).allowed
    assert calls == 4 and checker.calls == 1


@pytest.mark.asyncio
async def test_sync_revision_supplier_is_run_off_the_event_loop():
    checker = Checker(True)
    main_thread = threading.get_ident()
    threads = []

    def revision():
        threads.append(threading.get_ident())
        return 7

    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=TrackedCache())
    assert (await guard.evaluate_async(*inputs())).allowed
    assert threads and all(tid != main_thread for tid in threads)


@pytest.mark.asyncio
async def test_sync_callable_returning_coroutine_is_supported():
    async def revision_async():
        return 1

    def revision_sync():
        return revision_async()

    checker = Checker(True)
    guard = Guard(
        POLICY, relationship_checker=checker, acl_revision=revision_sync, cache=TrackedCache()
    )
    assert (await guard.evaluate_async(*inputs())).allowed


def test_revision_is_not_leaked_to_cache_backend():
    checker = Checker(True)
    cache = TrackedCache()
    token = "super-secret-revision-key"
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=lambda: token, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    assert cache.write_keys and token not in cache.write_keys[0]
    assert re.fullmatch(r"[a-f0-9]{64}", cache.write_keys[0].split(":")[-1])


def test_checker_replacement_does_not_reuse_previous_rebac_cache_entry():
    checker = Checker(True)
    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=lambda: 1, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    guard.relationship_checker = Checker(False)
    assert not guard.evaluate_sync(*inputs()).allowed


def test_revision_int_and_string_with_same_contents_are_distinct():
    checker = Checker(True)
    revision = Revision()
    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    revision.value = "1"
    assert guard.evaluate_sync(*inputs()).allowed
    assert checker.calls == 2


@pytest.mark.asyncio
async def test_missing_revision_supplier_helper_rejects_direct_call():
    guard = Guard(POLICY, relationship_checker=Checker(True), cache=TrackedCache())
    with pytest.raises(ValueError, match="missing"):
        await guard._read_acl_revision()


def test_cache_hit_is_rechecked_if_revision_changes_mid_request():
    checker = Checker(True)
    revision = Revision()
    cache = TrackedCache()
    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed

    def revision_on_hit():
        revision.calls += 1
        # First read still sees the cached grant; second read sees revocation.
        if revision.calls == 4:
            revision.value = 2
            checker.allowed = False
        return revision.value

    guard.acl_revision = revision_on_hit
    result = guard.evaluate_sync(*inputs())
    assert not result.allowed
    assert checker.calls == 2
    assert len(cache.write_keys) == 2


def test_integer_zero_is_valid_revision():
    checker = Checker(True)
    guard = Guard(
        POLICY, relationship_checker=checker, acl_revision=lambda: 0, cache=TrackedCache()
    )
    assert guard.evaluate_sync(*inputs()).allowed
    assert guard.evaluate_sync(*inputs()).allowed
    assert checker.calls == 1


def test_shared_redis_cache_revisions_revoke_without_ttl_wait():
    from rbacx.core.redis_cache import RedisCache

    class RedisStub:
        def __init__(self):
            self.values = {}

        def get(self, key):
            return self.values.get(key)

        def setex(self, key, ttl, value):
            self.values[key] = value

        def scan_iter(self, pattern):
            return iter(())

    server = RedisStub()
    revision = Revision()
    checker1 = Checker(True)
    checker2 = Checker(True)
    shared = RedisCache(server, prefix="rbacx:test:")
    first = Guard(
        POLICY, cache=shared, relationship_checker=checker1, acl_revision=revision, cache_ttl=3600
    )
    second = Guard(
        POLICY, cache=shared, relationship_checker=checker2, acl_revision=revision, cache_ttl=3600
    )
    assert first.evaluate_sync(*inputs()).allowed
    assert second.evaluate_sync(*inputs()).allowed
    assert first.evaluate_sync(*inputs()).allowed
    assert second.evaluate_sync(*inputs()).allowed
    assert (checker1.calls, checker2.calls) == (1, 1)
    # Each process/Guard has a separate HMAC namespace; these are not shared hits.
    assert len(server.values) == 2
    checker1.allowed = checker2.allowed = False
    revision.value += 1
    assert not first.evaluate_sync(*inputs()).allowed
    assert not second.evaluate_sync(*inputs()).allowed
    assert (checker1.calls, checker2.calls) == (2, 2)
    # The old opaque keys may remain until TTL but cannot serve a revoked grant.
    assert len(server.values) == 4


def test_two_acl_revision_retries_then_stable_result_is_cached():
    """The third bounded attempt can succeed without an extra ACL read."""
    checker = Checker(True)
    cache = TrackedCache()
    observed = []
    values = iter([1, 2, 2, 3, 3, 3, 3, 3])

    def revision():
        value = next(values)
        observed.append(value)
        return value

    guard = Guard(POLICY, relationship_checker=checker, acl_revision=revision, cache=cache)
    assert guard.evaluate_sync(*inputs()).allowed
    assert observed == [1, 2, 2, 3, 3, 3]
    assert checker.calls == 3
    assert len(cache.write_keys) == 1
    assert len(cache.read_keys) == 3

    assert guard.evaluate_sync(*inputs()).allowed
    assert observed == [1, 2, 2, 3, 3, 3, 3, 3]
    assert checker.calls == 3  # cache hit, but revision checked both times
