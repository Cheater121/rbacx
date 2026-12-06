"""S21: validation at Guard boundaries, and explicit fail-closed policy states."""

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard, PolicyValidationError
from rbacx.core.model import Action, Resource, Subject


def policy(effect="permit"):
    return {
        "rules": [{"id": "r", "effect": effect, "actions": ["read"], "resource": {"type": "doc"}}]
    }


def result(guard, explain=False):
    return guard.evaluate_sync(Subject("u"), Action("read"), Resource("doc"), explain=explain)


def test_invalid_initial_policy_fails_before_guard_can_be_used():
    with pytest.raises(PolicyValidationError, match="policy validation failed"):
        Guard({"rules": [{"id": "bad", "effect": "permit"}]})


def test_unknown_algorithm_rejected_on_startup():
    with pytest.raises(PolicyValidationError):
        Guard({"algorithm": "typo", "rules": []})


def test_empty_deny_all_bootstrap_remains_supported():
    g = Guard({})
    assert g.policy_state == "ACTIVE"
    assert not result(g).allowed
    assert g.policy_error is None


def test_invalid_mode_rejected():
    with pytest.raises(ValueError, match="on_invalid_policy"):
        Guard(policy(), on_invalid_policy="unknown")


def test_invalid_update_blocks_old_permit_and_preserves_snapshot():
    g = Guard(policy(), cache=DefaultInMemoryCache())
    assert result(g).allowed
    before_etag = g.policy_etag
    with pytest.raises(PolicyValidationError):
        g.set_policy({"rules": [{"id": "broken", "effect": "permit"}]})
    assert g.policy_state == "INVALID"
    assert isinstance(g.policy_error, PolicyValidationError)
    assert g.policy == policy()
    assert g.policy_etag == before_etag
    for explain in (False, True):
        d = result(g, explain=explain)
        assert d.effect == "deny" and not d.allowed
        assert d.reason == "invalid_policy"
        assert d.obligations == []


@pytest.mark.asyncio
async def test_invalid_state_does_not_permit_async_and_recovers_on_valid_update():
    g = Guard(policy())
    with pytest.raises(PolicyValidationError):
        g.update_policy({"rules": [{"id": "bad", "effect": "oops", "actions": ["read"]}]})
    assert (
        await g.evaluate_async(Subject("u"), Action("read"), Resource("doc"))
    ).reason == "invalid_policy"
    g.set_policy(policy("deny"))
    assert g.policy_state == "ACTIVE" and g.policy_error is None
    assert result(g).reason != "invalid_policy"
    g.policy = policy()
    assert result(g).allowed


def test_invalid_deepcopy_input_also_blocks_and_raises():
    g = Guard(policy())
    with pytest.raises(PolicyValidationError):
        g.set_policy(
            {"rules": [{"id": "bad", "effect": "permit", "actions": ["read"], "x": object()}]}
        )
    assert result(g).reason == "invalid_policy"


def test_opt_in_keep_last_valid_is_visible_not_silent():
    g = Guard(policy(), on_invalid_policy="keep_last_valid")
    with pytest.raises(PolicyValidationError):
        g.set_policy({"rules": [{"id": "no", "effect": "invalid", "actions": ["read"]}]})
    assert g.policy_state == "INVALID" and g.policy_error is not None
    assert result(g).allowed  # explicitly requested by operator
    g.set_policy(policy("deny"))
    assert not result(g).allowed and g.policy_state == "ACTIVE"


def test_validate_policy_false_keeps_runtime_fail_closed_test_path():
    g = Guard(
        {"rules": [{"id": "r", "effect": "unknown", "actions": ["read"]}]}, validate_policy=False
    )
    assert not result(g).allowed
    assert result(g).reason == "invalid_effect"


def test_reject_policy_direct_and_recovery():
    g = Guard(policy())
    err = ValueError("bad policy")
    g.reject_policy(err)
    assert g.policy_error is err
    assert result(g).reason == "invalid_policy"
    g.set_policy(policy())
    assert g.policy_error is None
    assert result(g).allowed


def test_stale_default_keeps_valid_permissions_but_reports_status():
    g = Guard(policy())
    err = ConnectionError("unavailable")
    g.mark_source_unavailable(err)
    assert g.policy_state == "STALE" and g.policy_error is err
    assert result(g).allowed
    g.mark_source_available()
    assert g.policy_state == "ACTIVE" and g.policy_error is None


def test_stale_deny_blocks_sync_explain_and_async():
    g = Guard(policy(), cache=DefaultInMemoryCache())
    assert result(g).allowed
    g.mark_source_unavailable(TimeoutError("source"), deny=True)
    assert result(g).reason == "stale_policy"
    assert result(g, explain=True).effect == "deny"
    g.mark_source_available()
    assert result(g).allowed


@pytest.mark.asyncio
async def test_stale_deny_async():
    g = Guard(policy())
    g.mark_source_unavailable(RuntimeError("timeout"), deny=True)
    assert (
        await g.evaluate_async(Subject("u"), Action("read"), Resource("doc"))
    ).reason == "stale_policy"


def test_mark_available_does_not_undo_invalid_policy():
    g = Guard(policy())
    g.reject_policy(ValueError("bad"))
    g.mark_source_available()
    g.mark_source_unavailable(ConnectionError("network"))
    assert g.policy_state == "INVALID"
    assert result(g).reason == "invalid_policy"


def test_concurrent_invalid_revision_prevents_returning_old_permit(monkeypatch):
    g = Guard(policy())

    # Trigger an update while the async evaluator is suspended: the last
    # state check must override the permit computed for the former policy.
    async def decide_then_invalidate(env):
        g.reject_policy(ValueError("invalid revision"))
        return {"decision": "permit", "reason": "rule_matched", "obligations": []}

    monkeypatch.setattr(g, "_decide_async", decide_then_invalidate)
    assert result(g).reason == "invalid_policy"


def test_runtime_preflight_still_rejects_bad_policy_if_schema_accepts(monkeypatch):
    # Schema validation and runtime defensive checks are independent layers.
    from types import SimpleNamespace

    import rbacx.core.engine as engine_module

    monkeypatch.setattr(
        engine_module,
        "_policy_validator",
        lambda: SimpleNamespace(validate=lambda policy: None),
    )
    with pytest.raises(PolicyValidationError, match="invalid rule"):
        Guard({"algorithm": "unsupported", "rules": []})


def test_deepcopy_failure_invalidates_guard_fail_closed():
    class Uncopyable:
        def __deepcopy__(self, _memo):
            raise RuntimeError("deepcopy failed")

    g = Guard(policy())
    with pytest.raises(PolicyValidationError, match="policy validation failed"):
        g.set_policy({"source": Uncopyable()})
    assert g.policy_state == "INVALID"
    assert result(g).reason == "invalid_policy"
