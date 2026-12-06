"""Regressions for S05/S06: numeric/conditional obligations must fail closed."""

import pytest

from rbacx import Action, Context, Guard, Resource, Subject
from rbacx.core.obligations import BasicObligationChecker
from rbacx.core.policy import MAX_CONDITION_DEPTH


def _decision(obligation):
    return {"decision": "permit", "obligations": [obligation]}


def _guard(obligation, *, checker=None):
    policy = {
        "rules": [
            {
                "id": "document-read",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "obligations": [obligation],
            }
        ]
    }
    return Guard(policy, obligation_checker=checker)


def _evaluate(guard, attrs=None):
    return guard.evaluate_sync(
        Subject(id="alice"),
        Action("read"),
        Resource(type="doc", id="doc1"),
        Context(attrs=attrs or {}),
    )


@pytest.mark.parametrize(
    "minimum,auth_level",
    [
        ("not-a-number", 5),
        (-1, 5),
        (True, 5),
        (1.7, 5),
        (None, 5),
        ([], 5),
        ("2", None),
        (2, "invalid"),
        (2, -2),
        (2, False),
        (2, 1.5),
    ],
)
def test_require_level_rejects_bad_threshold_and_context(minimum, auth_level):
    attrs = {"auth_level": auth_level} if auth_level is not None else {}
    result = BasicObligationChecker().check(
        _decision({"type": "require_level", "attrs": {"min": minimum}}), attrs
    )
    assert result == (False, "step_up")


@pytest.mark.parametrize(
    "max_age,elapsed",
    [
        ("not-a-number", 0),
        (-1, 0),
        (True, 0),
        (2.5, 0),
        (None, 0),
        ({}, 0),
        (300, None),
        (300, "invalid"),
        (300, -1),
        (300, True),
        (300, 1.1),
    ],
)
def test_require_reauth_rejects_bad_limit_and_context(max_age, elapsed):
    attrs = {"reauth_age_seconds": elapsed} if elapsed is not None else {}
    result = BasicObligationChecker().check(
        _decision({"type": "require_reauth", "attrs": {"max_age": max_age}}), attrs
    )
    assert result == (False, "reauth")


@pytest.mark.parametrize(
    "typ, attrs, ctx, challenge",
    [
        ("require_level", {}, {"auth_level": 5}, "step_up"),
        ("require_reauth", {}, {"reauth_age_seconds": 0}, "reauth"),
        ("require_level", {"min": 0}, {}, "step_up"),
        ("require_reauth", {"max_age": 0}, {}, "reauth"),
    ],
)
def test_missing_required_numeric_field_fails_closed(typ, attrs, ctx, challenge):
    assert BasicObligationChecker().check(_decision({"type": typ, "attrs": attrs}), ctx) == (
        False,
        challenge,
    )


@pytest.mark.parametrize(
    "typ, ob_attrs, ctx",
    [
        ("require_level", {"min": 2}, {"auth_level": 2}),
        ("require_level", {"min": "2"}, {"auth_level": "3"}),
        ("require_level", {"min": 0}, {"auth_level": 0}),
        ("require_reauth", {"max_age": 300}, {"reauth_age_seconds": 300}),
        ("require_reauth", {"max_age": "300"}, {"reauth_age_seconds": "0"}),
        ("require_reauth", {"max_age": 0}, {"reauth_age_seconds": 0}),
    ],
)
def test_numeric_obligations_accept_valid_integer_values(typ, ob_attrs, ctx):
    assert BasicObligationChecker().check(_decision({"type": typ, "attrs": ob_attrs}), ctx) == (
        True,
        None,
    )


def test_checker_condition_type_error_denies_even_if_mfa_is_present():
    guard = _guard(
        {
            "type": "require_mfa",
            "condition": {">": [{"attr": "subject.id"}, 42]},
        }
    )
    decision = _evaluate(guard, {"mfa": True})
    assert decision.effect == "deny"
    assert decision.reason == "obligation_failed"


def test_checker_condition_depth_error_denies():
    condition = {"==": [1, 1]}
    for _ in range(MAX_CONDITION_DEPTH + 2):
        condition = {"and": [condition]}
    guard = _guard({"type": "require_mfa", "condition": condition})
    decision = _evaluate(guard, {"mfa": True})
    assert decision.allowed is False
    assert decision.reason == "obligation_failed"


class _PassThroughChecker:
    """Custom checker may miss obligation conditions: Guard must defend itself."""

    def check(self, decision, context):
        return True, None


@pytest.mark.parametrize("error_kind", ["type", "depth"])
def test_handler_condition_error_denies_with_custom_checker(error_kind):
    if error_kind == "type":
        condition = {">": [{"attr": "subject.id"}, 42]}
    else:
        condition = {"==": [1, 1]}
        for _ in range(MAX_CONDITION_DEPTH + 2):
            condition = {"and": [condition]}

    guard = _guard({"type": "check_custom", "condition": condition}, checker=_PassThroughChecker())
    invoked = []
    guard.register_obligation_handler("check_custom", lambda d, c: invoked.append(True))
    decision = _evaluate(guard)
    assert decision.allowed is False
    assert decision.reason == "obligation_failed"
    assert invoked == []


@pytest.mark.asyncio
async def test_async_invalid_numeric_obligation_denied():
    guard = _guard({"type": "require_reauth", "attrs": {"max_age": 60}})
    decision = await guard.evaluate_async(
        Subject(id="alice"), Action("read"), Resource(type="doc"), Context(attrs={})
    )
    assert (decision.allowed, decision.challenge, decision.reason) == (
        False,
        "reauth",
        "obligation_failed",
    )


@pytest.mark.parametrize(
    "obligation, ctx, challenge",
    [
        (
            {"type": "require_reauth", "attrs": {"max_age": "oops"}},
            {"reauth_age_seconds": 0},
            "reauth",
        ),
        ({"type": "require_level", "attrs": {"min": "oops"}}, {"auth_level": 50}, "step_up"),
    ],
)
def test_guard_does_not_permit_invalid_numeric_obligations(obligation, ctx, challenge):
    decision = _evaluate(_guard(obligation), ctx)
    assert (decision.effect, decision.challenge, decision.reason) == (
        "deny",
        challenge,
        "obligation_failed",
    )
