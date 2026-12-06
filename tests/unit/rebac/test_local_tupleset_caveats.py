"""S03: caveats on object-to-object tupleset edges are authorization gates."""

import logging

import pytest

from rbacx.rebac.local import (
    ComputedUserset,
    InMemoryRelationshipStore,
    LocalRelationshipChecker,
    This,
    TupleToUserset,
)


def _checker(*, caveat=None, caveats=None, extra_edges=()):
    store = InMemoryRelationshipStore()
    store.add("folder:parent", "parent", "document:1", caveat=caveat)
    store.add("user:alice", "member", "folder:parent")
    for target, edge_caveat in extra_edges:
        store.add(target, "parent", "document:1", caveat=edge_caveat)
        store.add("user:alice", "member", target)
    rules = {
        "document": {"viewer": [This(), TupleToUserset("parent", "member")]},
        "folder": {"member": [This()]},
    }
    return LocalRelationshipChecker(store, rules=rules, caveat_registry=caveats)


@pytest.mark.parametrize("result", [False, None, 0, ""])
def test_falsey_tupleset_caveat_blocks_inherited_access(result):
    checker = _checker(caveat="can_traverse", caveats={"can_traverse": lambda ctx: result})
    assert checker.check("user:alice", "viewer", "document:1") is False


def test_unknown_tupleset_caveat_fails_closed():
    checker = _checker(caveat="not_registered")
    assert checker.check("user:alice", "viewer", "document:1") is False


def test_true_tupleset_caveat_allows_only_when_context_matches():
    observed = []

    def predicate(context):
        observed.append(context)
        return bool(context and context.get("allow"))

    checker = _checker(caveat="can_traverse", caveats={"can_traverse": predicate})
    assert checker.check("user:alice", "viewer", "document:1", context={"allow": True})
    assert not checker.check("user:alice", "viewer", "document:1", context={"allow": False})
    assert observed == [{"allow": True}, {"allow": False}]


def test_uncaveated_tupleset_preserves_existing_inheritance():
    checker = _checker()
    assert checker.check("user:alice", "viewer", "document:1") is True


def test_broken_tupleset_predicate_fails_closed_and_logs(caplog):
    def bad_predicate(context):
        raise ValueError("bad caveat")

    checker = _checker(caveat="broken", caveats={"broken": bad_predicate})
    with caplog.at_level(logging.WARNING, logger="rbacx.rebac.local"):
        assert checker.check("user:alice", "viewer", "document:1") is False
    assert any("ReBAC caveat 'broken' failed" in r.message for r in caplog.records)


def test_rejected_edge_does_not_block_independent_valid_edge():
    checker = _checker(
        caveat="blocked",
        caveats={"blocked": lambda ctx: False, "valid": lambda ctx: True},
        extra_edges=[("folder:other", "valid")],
    )
    assert checker.check("user:alice", "viewer", "document:1") is True


def test_batch_check_respects_tupleset_caveat_and_context():
    checker = _checker(caveat="allowed", caveats={"allowed": lambda ctx: ctx["allow"]})
    triples = [("user:alice", "viewer", "document:1")] * 2
    assert checker.batch_check(triples, context={"allow": False}) == [False, False]
    assert checker.batch_check(triples, context={"allow": True}) == [True, True]


def test_each_tupleset_edge_in_multi_hop_path_must_pass():
    store = InMemoryRelationshipStore()
    store.add("folder:f1", "parent", "document:d1", caveat="first")
    store.add("group:g1", "grant", "folder:f1", caveat="second")
    store.add("user:alice", "member", "group:g1")
    rules = {
        "document": {"viewer": TupleToUserset("parent", "viewer")},
        "folder": {"viewer": [ComputedUserset("owner"), TupleToUserset("grant", "member")]},
    }
    checker = LocalRelationshipChecker(
        store,
        rules=rules,
        caveat_registry={
            "first": lambda ctx: ctx["first"],
            "second": lambda ctx: ctx["second"],
        },
    )
    for first, second, permitted in [
        (False, False, False),
        (False, True, False),
        (True, False, False),
        (True, True, True),
    ]:
        assert (
            checker.check(
                "user:alice",
                "viewer",
                "document:d1",
                context={"first": first, "second": second},
            )
            is permitted
        )


def test_guard_rel_condition_observes_caveated_parent_edge():
    from rbacx.core.engine import Guard
    from rbacx.core.model import Action, Context, Resource, Subject

    checker = _checker(caveat="allowed", caveats={"allowed": lambda ctx: bool(ctx["allow"])})
    policy = {
        "rules": [
            {
                "id": "document-viewer",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "document"},
                "condition": {"rel": "viewer"},
            }
        ]
    }
    guard = Guard(policy, relationship_checker=checker)
    subject, action, resource = Subject("alice", []), Action("read"), Resource("document", "1")
    assert not guard.evaluate_sync(
        subject, action, resource, Context({"_rebac": {"allow": False}})
    ).allowed
    assert guard.evaluate_sync(
        subject, action, resource, Context({"_rebac": {"allow": True}})
    ).allowed
