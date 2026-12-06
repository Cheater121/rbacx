"""S17: policies passed to Guard must not remain mutable shared state."""

import asyncio
from copy import deepcopy

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject


def _policy(effect="permit"):
    return {
        "id": "documents",
        "algorithm": "deny-overrides",
        "rules": [
            {
                "id": "document-read",
                "actions": ["read"],
                "resource": {"type": "document", "attrs": {"owner": "alice"}},
                "effect": effect,
            }
        ],
    }


def _check(guard, *, explain=False):
    return guard.evaluate_sync(
        Subject(id="alice", roles=[]),
        Action("read"),
        Resource(type="document", id="doc1", attrs={"owner": "alice"}),
        explain=explain,
    )


def test_init_copies_nested_source_for_compiled_and_explain_paths():
    source = _policy()
    initial = deepcopy(source)
    guard = Guard(source)
    etag = guard.policy_etag

    source["algorithm"] = "first-applicable"
    source["rules"][0]["effect"] = "deny"
    source["rules"][0]["actions"].clear()
    source["rules"][0]["resource"]["attrs"]["owner"] = "mallory"
    source["rules"].append({"id": "all-deny", "effect": "deny", "actions": ["*"]})

    assert guard.policy == initial
    assert guard.policy_etag == etag
    assert _check(guard).allowed is True
    assert _check(guard, explain=True).allowed is True


def test_set_policy_copies_nested_source_and_keeps_cache_consistent():
    cache = DefaultInMemoryCache()
    guard = Guard(_policy("deny"), cache=cache)
    assert _check(guard).allowed is False

    source = _policy()
    guard.set_policy(source)
    etag = guard.policy_etag
    assert _check(guard).allowed is True

    source["rules"][0]["effect"] = "deny"
    source["rules"][0]["resource"]["attrs"]["owner"] = "other"
    assert guard.policy_etag == etag
    assert _check(guard).allowed is True  # previously cached permit is still valid
    assert _check(guard, explain=True).allowed is True


def test_policyset_copies_nested_rules_and_explain_uses_same_snapshot():
    policy = {"algorithm": "deny-overrides", "policies": [_policy()]}
    guard = Guard(policy)
    policy["policies"][0]["rules"][0]["effect"] = "deny"
    policy["policies"].clear()

    assert _check(guard).allowed is True
    assert _check(guard, explain=True).allowed is True


def test_policy_property_returns_a_defensive_copy():
    guard = Guard(_policy(), cache=DefaultInMemoryCache())
    snapshot = guard.policy
    snapshot["rules"][0]["effect"] = "deny"
    snapshot["rules"][0]["resource"]["attrs"]["owner"] = "other"
    snapshot["rules"].clear()

    assert len(guard.policy["rules"]) == 1
    assert _check(guard).allowed is True
    assert _check(guard, explain=True).allowed is True


def test_assigning_policy_uses_safe_setter_and_invalidates_cache():
    guard = Guard(_policy(), cache=DefaultInMemoryCache())
    old_etag = guard.policy_etag
    assert _check(guard).allowed is True

    replacement = _policy("deny")
    guard.policy = replacement
    replacement["rules"][0]["effect"] = "permit"

    assert guard.policy_etag != old_etag
    assert _check(guard).allowed is False
    assert _check(guard, explain=True).allowed is False


def test_update_policy_and_async_evaluation_use_defensive_snapshot():
    async def run():
        guard = Guard(_policy("deny"))
        source = _policy()
        guard.update_policy(source)
        source["rules"][0]["effect"] = "deny"
        args = (
            Subject("alice", roles=[]),
            Action("read"),
            Resource("document", "doc1", attrs={"owner": "alice"}),
        )
        assert (await guard.evaluate_async(*args)).allowed is True
        assert (await guard.evaluate_async(*args, explain=True)).allowed is True

    asyncio.run(run())


def test_replacement_does_not_keep_stale_compiled_evaluator(monkeypatch):
    import rbacx.core.engine as engine

    guard = Guard(_policy())
    assert guard._compiled is not None
    assert _check(guard).allowed is True

    # The optional compiler may become unavailable. Never keep its evaluator
    # for the previous policy generation after set_policy().
    monkeypatch.setattr(engine, "compile_policy", None)
    guard.set_policy(_policy("deny"))

    assert guard._compiled is None
    assert _check(guard).allowed is False
    assert _check(guard, explain=True).allowed is False
