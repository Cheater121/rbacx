"""S04: Guard decisions must not reuse stale or foreign ReBAC permissions."""

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject

REL_POLICY = {
    "id": "rel-cache-s04",
    "rules": [
        {
            "id": "viewer",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc"},
            "condition": {"rel": "viewer"},
        }
    ],
}

PLAIN_POLICY = {
    "id": "plain-cache-s04",
    "rules": [
        {"id": "allow", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}
    ],
}


class ChangingChecker:
    def __init__(self, allowed: bool) -> None:
        self.allowed = allowed
        self.calls = 0

    def check(self, subject, relation, resource, *, context=None):
        self.calls += 1
        return self.allowed


class ObservedCache(DefaultInMemoryCache):
    def __init__(self):
        super().__init__()
        self.get_calls = 0
        self.set_calls = 0

    def get(self, key):
        self.get_calls += 1
        return super().get(key)

    def set(self, key, value, ttl=None):
        self.set_calls += 1
        return super().set(key, value, ttl=ttl)


def _inputs():
    return (Subject("u1"), Action("read"), Resource("doc", "d1"), Context({}))


def test_shared_cache_cannot_transfer_rebac_permit_to_other_provider():
    cache = ObservedCache()
    allow = ChangingChecker(True)
    deny = ChangingChecker(False)
    first = Guard(REL_POLICY, relationship_checker=allow, cache=cache)
    second = Guard(REL_POLICY, relationship_checker=deny, cache=cache)

    assert first.evaluate_sync(*_inputs()).allowed is True
    assert second.evaluate_sync(*_inputs()).allowed is False
    assert (allow.calls, deny.calls) == (1, 1)
    # The current API has no ACL revision token; ReBAC decisions are never cached.
    assert (cache.get_calls, cache.set_calls) == (0, 0)


def test_revoked_permission_is_evaluated_again_without_ttl_wait():
    checker = ChangingChecker(True)
    cache = ObservedCache()
    guard = Guard(REL_POLICY, relationship_checker=checker, cache=cache, cache_ttl=3600)
    assert guard.evaluate_sync(*_inputs()).allowed is True
    checker.allowed = False
    assert guard.evaluate_sync(*_inputs()).allowed is False
    assert checker.calls == 2
    assert (cache.get_calls, cache.set_calls) == (0, 0)


@pytest.mark.asyncio
async def test_async_rebac_rechecks_after_acl_change():
    checker = ChangingChecker(False)
    guard = Guard(REL_POLICY, relationship_checker=checker, cache=ObservedCache())
    assert (await guard.evaluate_async(*_inputs())).allowed is False
    checker.allowed = True
    assert (await guard.evaluate_async(*_inputs())).allowed is True
    assert checker.calls == 2


def test_checker_added_after_cached_deny_is_not_poisoned():
    cache = ObservedCache()
    guard = Guard(REL_POLICY, cache=cache)
    assert guard.evaluate_sync(*_inputs()).allowed is False
    assert cache.set_calls == 1
    checker = ChangingChecker(True)
    guard.relationship_checker = checker
    assert guard.evaluate_sync(*_inputs()).allowed is True
    assert checker.calls == 1
    assert cache.get_calls == 1  # only the first provider-less evaluation


def test_checker_removed_does_not_reuse_prior_permit():
    checker = ChangingChecker(True)
    guard = Guard(REL_POLICY, relationship_checker=checker, cache=ObservedCache())
    assert guard.evaluate_sync(*_inputs()).allowed is True
    guard.relationship_checker = None
    assert guard.evaluate_sync(*_inputs()).allowed is False


def test_unrelated_guards_have_different_cache_namespaces_even_without_rebac():
    cache = ObservedCache()
    first = Guard(PLAIN_POLICY, cache=cache)
    second = Guard(PLAIN_POLICY, cache=cache)
    same_env = {"action": "read"}
    key_one = first._cache_key(same_env)
    key_two = second._cache_key(same_env)
    assert key_one and key_two and key_one != key_two
    cache.set(key_one, {"decision": "deny", "obligations": []})
    # The second Guard must compute its own result, not use the other Guard's deny.
    assert second.evaluate_sync(*_inputs()).allowed is True


def test_plain_policy_still_uses_normal_decision_cache():
    cache = ObservedCache()
    guard = Guard(PLAIN_POLICY, cache=cache)
    assert guard.evaluate_sync(*_inputs()).allowed is True
    assert guard.evaluate_sync(*_inputs()).allowed is True
    assert (cache.get_calls, cache.set_calls) == (2, 1)
