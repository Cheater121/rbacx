"""Generative checks against a small independent graph/relation oracle."""

from hypothesis import given, settings
from hypothesis import strategies as st

from rbacx.rebac.local import (
    InMemoryRelationshipStore,
    LocalRelationshipChecker,
    TupleToUserset,
)


@given(paths=st.lists(st.booleans(), max_size=10))
@settings(max_examples=100, deadline=None)
def test_tupleset_access_iff_an_allowed_caveat_path_exists(paths):
    store = InMemoryRelationshipStore()
    for index, allowed in enumerate(paths):
        folder = f"folder:{index}"
        store.add(folder, "parent", "doc:one", caveat="allow" if allowed else "deny")
        store.add("user:alice", "reader", folder)
    checker = LocalRelationshipChecker(
        store,
        rules={"doc": {"read": TupleToUserset("parent", "reader")}},
        caveat_registry={"allow": lambda _: True, "deny": lambda _: False},
        max_fanout=12,
        max_queue=12,
        deadline_ms=1000,
    )
    assert checker.check("user:alice", "read", "doc:one") is any(paths)
    # No extra graph edges or caveats may authenticate a different principal.
    assert checker.check("user:bob", "read", "doc:one") is False


@given(count=st.integers(min_value=2, max_value=12), allow=st.booleans())
@settings(max_examples=60, deadline=None)
def test_bounded_bfs_denies_overflow_without_granting_a_prefix(count, allow):
    store = InMemoryRelationshipStore()
    for index in range(count):
        folder = f"folder:{index}"
        store.add(folder, "parent", "doc:one")
        if allow and index == 0:
            store.add("user:alice", "reader", folder)
    kwargs = {
        "rules": {"doc": {"read": TupleToUserset("parent", "reader")}},
        "max_queue": count,
        "deadline_ms": 1000,
    }
    bounded = LocalRelationshipChecker(store, max_fanout=count - 1, **kwargs)
    assert bounded.check("user:alice", "read", "doc:one") is False
    exact = LocalRelationshipChecker(store, max_fanout=count, **kwargs)
    assert exact.check("user:alice", "read", "doc:one") is allow


@given(allowed=st.booleans(), unrelated_count=st.integers(min_value=0, max_value=15))
@settings(max_examples=70, deadline=None)
def test_unrelated_direct_edges_cannot_authorize_another_user(allowed, unrelated_count):
    store = InMemoryRelationshipStore()
    if allowed:
        store.add("user:alice", "viewer", "doc:one")
    for i in range(unrelated_count):
        store.add(f"user:other{i}", "viewer", "doc:one")
        store.add("user:alice", "viewer", f"doc:other{i}")
    checker = LocalRelationshipChecker(store, deadline_ms=1000)
    assert checker.check("user:alice", "viewer", "doc:one") is allowed
    assert checker.check("user:bob", "viewer", "doc:one") is False
