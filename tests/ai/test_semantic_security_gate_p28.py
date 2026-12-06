"""Trusted semantic acceptance cases for AI-generated and refined policies."""

import json
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from rbacx.ai import (
    AIPolicy,
    PolicySecurityError,
    SecurityCase,
    SemanticSecurityGate,
)
from rbacx.ai._refinement import RefinementSession
from rbacx.ai._result import PolicyResult
from rbacx.ai._security_gate import SecurityViolation
from rbacx.core.decision import Decision

_OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Docs", "version": "1.0"},
    "paths": {"/docs": {"get": {"responses": {"200": {"description": "ok"}}}}},
}


def _policy(*, cross_tenant: bool = False) -> dict[str, Any]:
    conditions: list[dict[str, Any]] = [
        {"==": [{"attr": "subject.id"}, {"attr": "resource.attrs.owner_id"}]},
    ]
    if not cross_tenant:
        conditions.append(
            {
                "==": [
                    {"attr": "subject.attrs.tenant_id"},
                    {"attr": "resource.attrs.tenant_id"},
                ]
            }
        )
    return {
        "algorithm": "deny-overrides",
        "rules": [
            {
                "id": "owner_read",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": {"and": conditions},
            },
        ],
    }


def _case(
    name: str = "owner",
    *,
    owner: str = "u1",
    tenant: str = "acme",
    role: str = "editor",
    action: str = "read",
    allowed: bool = True,
) -> SecurityCase:
    return SecurityCase(
        name=name,
        subject={"id": "u1", "roles": [role], "attrs": {"tenant_id": "acme"}},
        action=action,
        resource={"id": "d1", "type": "doc", "attrs": {"owner_id": owner, "tenant_id": tenant}},
        allowed=allowed,
    )


def _cases() -> list[SecurityCase]:
    return [
        _case(),
        _case("cross-tenant", tenant="other", allowed=False),
        _case("not-owner", owner="other", allowed=False),
        _case("role-delete", action="delete", allowed=False),
    ]


def _ai(*policies: dict[str, Any]) -> AIPolicy:
    mock_openai = MagicMock()
    mock_openai.chat.completions.create = AsyncMock(
        side_effect=[_completion(json.dumps(policy)) for policy in policies]
    )
    with patch("rbacx.ai._client.AsyncOpenAI", return_value=mock_openai):
        return AIPolicy(api_key="sk-test", model="test")


def _completion(value: str) -> MagicMock:
    response = MagicMock()
    response.choices = [MagicMock(message=MagicMock(content=value))]
    return response


@pytest.mark.asyncio
async def test_gate_enforces_owner_tenant_role_and_positive_paths() -> None:
    assert await SemanticSecurityGate.verify(_policy(), _cases()) is None


@pytest.mark.asyncio
async def test_gate_rejects_broad_policy_even_if_dsl_is_valid() -> None:
    with pytest.raises(PolicySecurityError) as exc:
        await SemanticSecurityGate.verify(_policy(cross_tenant=True), _cases())
    assert [(f.name, f.expected, f.actual) for f in exc.value.failures] == [
        ("cross-tenant", False, True)
    ]
    assert "acme" not in str(exc.value)
    assert "other" not in str(exc.value)


@pytest.mark.asyncio
async def test_gate_checks_action_and_resource_type() -> None:
    bad = {"rules": [{"id": "all", "effect": "permit", "actions": ["*"], "resource": {}}]}
    with pytest.raises(PolicySecurityError) as exc:
        await SemanticSecurityGate.verify(bad, _cases())
    assert {f.name for f in exc.value.failures} == {"cross-tenant", "not-owner", "role-delete"}


@pytest.mark.asyncio
async def test_gate_denies_all_policy_when_an_allow_is_expected() -> None:
    with pytest.raises(PolicySecurityError) as exc:
        await SemanticSecurityGate.verify({}, [_case()])
    assert exc.value.failures[0].actual is False


@pytest.mark.asyncio
async def test_gate_rejects_invalid_policy_even_when_denial_expected() -> None:
    with pytest.raises(PolicySecurityError, match="could not validate") as exc:
        await SemanticSecurityGate.verify(
            {"rules": [{"id": "bad", "effect": "unknown", "actions": ["read"]}]},
            [_case("deny", allowed=False)],
        )
    assert exc.value.failures == ()


@pytest.mark.asyncio
async def test_gate_records_evaluation_errors_even_when_denial_expected() -> None:
    with patch("rbacx.ai._security_gate.Guard.evaluate_async", side_effect=RuntimeError("SECRET")):
        with pytest.raises(PolicySecurityError) as exc:
            await SemanticSecurityGate.verify(_policy(), [_case(allowed=False)])
    assert exc.value.failures == (SecurityViolation("owner", False, None, "evaluation_error"),)
    assert "SECRET" not in str(exc.value)


@pytest.mark.asyncio
async def test_gate_surfaces_reason_for_failed_positive_case() -> None:
    with patch(
        "rbacx.ai._security_gate.Guard.evaluate_async",
        return_value=Decision(allowed=False, effect="deny", reason="blocked"),
    ):
        with pytest.raises(PolicySecurityError) as exc:
            await SemanticSecurityGate.verify(_policy(), [_case()])
    assert exc.value.failures[0].reason == "blocked"


@pytest.mark.asyncio
async def test_gate_carries_context_into_guard_decision() -> None:
    policy = {
        "rules": [
            {
                "id": "internal",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": {"==": [{"attr": "context.approved"}, True]},
            }
        ]
    }
    case = replace(_case(), context={"approved": True})
    assert await SemanticSecurityGate.verify(policy, [case]) is None


@pytest.mark.parametrize(
    ("cases", "exception"),
    [
        ([], ValueError),
        ([object()], TypeError),
        ([replace(_case(), name="")], ValueError),
        ([_case(), _case()], ValueError),
        ([replace(_case(), allowed=1)], ValueError),
        ([replace(_case(), action="")], ValueError),
        ([replace(_case(), subject={})], ValueError),
        ([replace(_case(), resource={})], ValueError),
        ([replace(_case(), resource={"type": "doc", "id": 123})], ValueError),
        ([replace(_case(), subject={"id": "u1", "roles": "admin"})], ValueError),
        ([replace(_case(), subject={"id": "u1", "roles": [2]})], ValueError),
        ([replace(_case(), subject={"id": "u1", "attrs": []})], ValueError),
        ([replace(_case(), resource={"type": "doc", "attrs": []})], ValueError),
        ([replace(_case(), context=[])], ValueError),
    ],
)
def test_prepare_rejects_malformed_cases(cases: Any, exception: type[Exception]) -> None:
    with pytest.raises(exception):
        SemanticSecurityGate.prepare(cases)


def test_prepare_accepts_none_and_snapshots_caller_cases() -> None:
    assert SemanticSecurityGate.prepare(None) is None
    inputs = _cases()
    prepared = SemanticSecurityGate.prepare(inputs)
    assert prepared is not None
    inputs[0].subject["attrs"]["tenant_id"] = "tampered"
    assert prepared[0].subject["attrs"]["tenant_id"] == "acme"


@pytest.mark.asyncio
async def test_from_schema_enforces_cases_and_returns_result_when_safe() -> None:
    ai = _ai(_policy())
    result = await ai.from_schema(_OPENAPI, security_cases=_cases())
    assert isinstance(result, PolicyResult)
    assert ai._session is not None
    assert len(ai._session.security_cases or ()) == 4


@pytest.mark.asyncio
async def test_from_schema_blocks_broad_policy_and_does_not_replace_prior_session() -> None:
    ai = _ai(_policy(), _policy(cross_tenant=True))
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    original = ai._session
    with pytest.raises(PolicySecurityError):
        await ai.from_schema(_OPENAPI, security_cases=_cases())
    assert ai._session is original


@pytest.mark.asyncio
async def test_from_schema_gate_runs_when_safe_mode_false() -> None:
    ai = _ai(_policy(cross_tenant=True))
    with pytest.raises(PolicySecurityError):
        await ai.from_schema(_OPENAPI, safe_mode=False, security_cases=_cases())
    assert ai._session is None


@pytest.mark.asyncio
async def test_empty_cases_rejected_before_llm_call() -> None:
    ai = _ai(_policy())
    with pytest.raises(ValueError, match="at least one"):
        await ai.from_schema(_OPENAPI, security_cases=[])
    assert ai._session is None


@pytest.mark.asyncio
async def test_refine_inherits_cases_and_rolls_back_on_violation() -> None:
    ai = _ai(_policy(), _policy(cross_tenant=True), _policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    old_session = ai._session
    assert old_session is not None
    with pytest.raises(PolicySecurityError):
        await ai.refine_policy("make it broader")
    assert old_session.current_policy == _policy()
    assert old_session.history == []
    assert ai._session is old_session
    result = await ai.refine_policy("restore tenant isolation")
    assert result.dsl == _policy()
    assert len(old_session.history) == 1


@pytest.mark.asyncio
async def test_refine_explicit_suite_override_is_persisted_after_success() -> None:
    ai = _ai(_policy(), _policy())
    await ai.from_schema(_OPENAPI, security_cases=[_case()])
    alternative = [_case("deny-delete", action="delete", allowed=False)]
    await ai.refine_policy("change", security_cases=alternative)
    assert ai._session is not None
    assert [case.name for case in ai._session.security_cases or ()] == ["deny-delete"]


@pytest.mark.asyncio
async def test_refine_bad_override_keeps_original_suite() -> None:
    ai = _ai(_policy(), _policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    session = ai._session
    with pytest.raises(ValueError):
        await ai.refine_policy("anything", security_cases=[])
    assert ai._session is session
    assert [case.name for case in session.security_cases or ()] == [case.name for case in _cases()]


@pytest.mark.asyncio
async def test_refine_new_baseline_is_validated_before_session_reset() -> None:
    ai = _ai(_policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    session = ai._session
    with pytest.raises(PolicySecurityError):
        await ai.refine_policy("make safe", policy=_policy(cross_tenant=True))
    assert ai._session is session


@pytest.mark.asyncio
async def test_refine_new_baseline_success_replaces_session_atomically() -> None:
    ai = _ai(_policy(), _policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    session = ai._session
    result = await ai.refine_policy("keep safe", policy=_policy())
    assert result.dsl == _policy()
    assert ai._session is not session
    assert ai._session is not None
    assert len(ai._session.history) == 1


@pytest.mark.asyncio
async def test_refine_without_session_with_explicit_baseline_and_cases() -> None:
    ai = _ai(_policy())
    result = await ai.refine_policy("keep safe", policy=_policy(), security_cases=_cases())
    assert result.dsl == _policy()
    assert ai._session is not None
    assert len(ai._session.security_cases or ()) == 4


@pytest.mark.asyncio
async def test_refine_new_baseline_failure_does_not_create_session() -> None:
    ai = _ai(_policy())
    with pytest.raises(PolicySecurityError):
        await ai.refine_policy("fix it", policy=_policy(cross_tenant=True), security_cases=_cases())
    assert ai._session is None


@pytest.mark.asyncio
async def test_refine_compile_failure_keeps_session_state() -> None:
    ai = _ai(_policy(), _policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    with patch("rbacx.ai._refinement.RefinementSession._compile", side_effect=RuntimeError):
        with pytest.raises(RuntimeError):
            await ai.refine_policy("change", compile=True)
    assert ai._session is not None
    assert ai._session.history == []


def test_refinement_session_returns_defensive_suite() -> None:
    session = RefinementSession(
        client=MagicMock(),
        generator=MagicMock(),
        validator=MagicMock(),
        initial_policy=_policy(),
        initial_messages=[],
        security_cases=_cases(),
    )
    exposed = session.security_cases
    assert exposed is not None
    exposed[0].subject["id"] = "attacker"
    assert session.security_cases is not None
    assert session.security_cases[0].subject["id"] == "u1"


@pytest.mark.asyncio
async def test_refine_session_directly_inherits_suite() -> None:
    client = MagicMock()
    client.complete = AsyncMock(return_value=json.dumps(_policy(cross_tenant=True)))
    from rbacx.ai._generator import PolicyGenerator
    from rbacx.ai._validator import PolicyValidator

    session = RefinementSession(
        client=client,
        generator=PolicyGenerator(client),
        validator=PolicyValidator(),
        initial_policy=_policy(),
        initial_messages=[],
        security_cases=_cases(),
    )
    with pytest.raises(PolicySecurityError):
        await session.refine("broad")
    assert session.history == []


def test_violation_structured_fields_and_custom_message() -> None:
    failures = [SecurityViolation("no-cross-tenant", expected=False, actual=True)]
    error = PolicySecurityError(failures, "Security check rejected")
    assert error.failures[0].name == "no-cross-tenant"
    assert str(error) == "Security check rejected"


@pytest.mark.asyncio
async def test_public_gate_cannot_silently_pass_an_empty_suite() -> None:
    with pytest.raises(ValueError, match="at least one"):
        await SemanticSecurityGate.verify(_policy(), [])
    with pytest.raises(ValueError, match="at least one"):
        await SemanticSecurityGate.verify(_policy(), None)


@pytest.mark.asyncio
async def test_gate_failure_prevents_compile_and_explanation_calls() -> None:
    ai = _ai(_policy(cross_tenant=True))
    with (
        patch.object(AIPolicy, "_compile") as compiler,
        patch.object(ai._explain_gen, "explain_rules", new_callable=AsyncMock) as explainer,
    ):
        with pytest.raises(PolicySecurityError):
            await ai.from_schema(_OPENAPI, security_cases=_cases(), compile=True, explain=True)
    compiler.assert_not_called()
    explainer.assert_not_awaited()


@pytest.mark.asyncio
async def test_gate_matches_strict_default_on_bool_integer_alias() -> None:
    # In 2.0 the default Guard is strict: 1 cannot satisfy a True condition.
    # The acceptance gate must evaluate the *same* mode as the runtime.
    unsafe = {
        "rules": [
            {
                "id": "bool_alias",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": {"==": [{"attr": "subject.attrs.is_admin"}, True]},
            }
        ]
    }
    case = replace(_case(allowed=False), subject={"id": "u1", "attrs": {"is_admin": 1}})
    assert await SemanticSecurityGate.verify(unsafe, [case]) is None
    # The same request cannot satisfy an expected permit under strict typing.
    with pytest.raises(PolicySecurityError) as exc:
        await SemanticSecurityGate.verify(unsafe, [replace(case, allowed=True)])
    assert exc.value.failures[0].actual is False


@pytest.mark.asyncio
async def test_returned_policy_cannot_mutate_the_accepted_refinement_baseline() -> None:
    ai = _ai(_policy())
    result = await ai.from_schema(_OPENAPI, security_cases=_cases())
    result.dsl["rules"][0]["condition"] = {"==": [1, 1]}
    assert ai._session is not None
    assert ai._session.current_policy == _policy()


@pytest.mark.asyncio
async def test_history_and_current_policy_expose_only_defensive_snapshots() -> None:
    ai = _ai(_policy(), _policy())
    await ai.from_schema(_OPENAPI, security_cases=_cases())
    await ai.refine_policy("keep safe")
    assert ai._session is not None
    ai._session.current_policy["rules"][0]["effect"] = "deny"
    ai._session.history[0].policy["rules"][0]["effect"] = "deny"
    assert ai._session.current_policy == _policy()
    assert ai._session.history[0].policy == _policy()
