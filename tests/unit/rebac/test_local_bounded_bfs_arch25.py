"""Bounded traversal regressions for the in-process ReBAC checker (arch 25)."""

from rbacx.rebac.local import (
    ComputedUserset,
    InMemoryRelationshipStore,
    LocalRelationshipChecker,
    TupleToUserset,
)


def _parents(count: int) -> tuple[InMemoryRelationshipStore, dict]:
    store = InMemoryRelationshipStore()
    for i in range(count):
        store.add(f"folder:{i}", "parent", "doc:1")
        store.add("user:alice", "reader", f"folder:{i}")
    rules = {"doc": {"read": TupleToUserset("parent", "reader")}}
    return store, rules


def test_fanout_limit_fails_closed_even_when_later_path_would_allow():
    store, rules = _parents(5)
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=4, max_queue=10)
    assert checker.check("user:alice", "read", "doc:1") is False


def test_fanout_exactly_at_limit_keeps_valid_paths():
    store, rules = _parents(3)
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=3, max_queue=3)
    assert checker.check("user:alice", "read", "doc:1") is True


def test_queue_limit_fails_closed_before_later_allow():
    store, rules = _parents(5)
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=10, max_queue=4)
    assert checker.check("user:alice", "read", "doc:1") is False


def test_queue_limit_exactly_at_limit_allows():
    store, rules = _parents(3)
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=3, max_queue=3)
    assert checker.check("user:alice", "read", "doc:1") is True


def test_repeated_edges_do_not_fill_queue():
    store = InMemoryRelationshipStore()
    for _ in range(10):
        store.add("folder:one", "parent", "doc:1")
    store.add("user:alice", "reader", "folder:one")
    rules = {"doc": {"read": TupleToUserset("parent", "reader")}}
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=10, max_queue=1)
    assert checker.check("user:alice", "read", "doc:1") is True


def test_fanout_counts_duplicate_edges_to_limit_work():
    store = InMemoryRelationshipStore()
    for _ in range(10):
        store.add("folder:one", "parent", "doc:1")
    store.add("user:alice", "reader", "folder:one")
    rules = {"doc": {"read": TupleToUserset("parent", "reader")}}
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=9, max_queue=10)
    assert checker.check("user:alice", "read", "doc:1") is False


def test_invalid_queue_capacity_fails_closed_even_for_direct_tuple():
    store = InMemoryRelationshipStore()
    store.add("user:alice", "reader", "doc:1")
    checker = LocalRelationshipChecker(store, max_queue=0)
    assert checker.check("user:alice", "reader", "doc:1") is False


def test_no_rewrites_does_not_consume_fanout_budget():
    store = InMemoryRelationshipStore()
    store.add("user:alice", "reader", "doc:1")
    checker = LocalRelationshipChecker(store, max_fanout=0)
    assert checker.check("user:alice", "reader", "doc:1") is True


def test_looped_computed_relation_is_evaluated_once():
    store = InMemoryRelationshipStore()
    store.add("user:alice", "owner", "doc:1")
    rules = {
        "doc": {
            "read": [ComputedUserset("read"), ComputedUserset("owner")],
        }
    }
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=2, max_queue=1)
    assert checker.check("user:alice", "read", "doc:1") is True


def test_expansion_budgets_are_applied_on_every_level():
    store = InMemoryRelationshipStore()
    store.add("folder:one", "parent", "doc:1")
    for i in range(4):
        store.add(f"team:{i}", "group", "folder:one")
        store.add("user:alice", "member", f"team:{i}")
    rules = {
        "doc": {"read": TupleToUserset("parent", "reader")},
        "folder": {"reader": TupleToUserset("group", "member")},
    }
    checker = LocalRelationshipChecker(store, rules=rules, max_fanout=3, max_queue=10)
    assert checker.check("user:alice", "read", "doc:1") is False
