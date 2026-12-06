"""S02: errors in the decision-level obligation checker must never grant access."""

import logging

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject

_PERMIT = {
    "rules": [
        {
            "id": "read-doc",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc"},
            "obligations": [{"type": "require_geo", "on": "permit"}],
        }
    ]
}
_DENY = {
    "rules": [
        {
            "id": "deny-doc",
            "effect": "deny",
            "actions": ["read"],
            "resource": {"type": "doc"},
        }
    ]
}
_SUBJECT = Subject(id="alice")
_ACTION = Action(name="read")
_RESOURCE = Resource(type="doc", id="123")
_CONTEXT = Context(attrs={"geo": "EU"})


class CrashingChecker:
    def check(self, decision, context):
        raise RuntimeError("checker unavailable")


class AsyncCrashingChecker:
    async def check(self, decision, context):
        raise RuntimeError("checker unavailable")


class FlakyChecker:
    def __init__(self):
        self.calls = 0

    def check(self, decision, context):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("transient error")
        return True, None


class RecordingLogger:
    def __init__(self):
        self.decisions = []

    def log(self, payload):
        self.decisions.append(payload)


@pytest.mark.parametrize("explain", [False, True])
def test_checker_exception_denies_sync_and_records_denial(explain, caplog):
    sink = RecordingLogger()
    guard = Guard(_PERMIT, obligation_checker=CrashingChecker(), logger_sink=sink)

    with caplog.at_level(logging.ERROR, logger="rbacx.engine"):
        decision = guard.evaluate_sync(_SUBJECT, _ACTION, _RESOURCE, _CONTEXT, explain=explain)

    assert decision.allowed is False
    assert decision.effect == "deny"
    assert decision.reason == "obligation_failed"
    assert decision.challenge is None
    assert decision.rule_id == "read-doc"
    assert decision.obligations == []  # never expose executable obligations after denial
    assert sink.decisions[-1]["allowed"] is False
    assert sink.decisions[-1]["decision"] == "deny"
    assert "RBACX: obligation checker failed" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("explain", [False, True])
async def test_async_checker_exception_denies(explain, caplog):
    guard = Guard(_PERMIT, obligation_checker=AsyncCrashingChecker())

    with caplog.at_level(logging.ERROR, logger="rbacx.engine"):
        decision = await guard.evaluate_async(
            _SUBJECT, _ACTION, _RESOURCE, _CONTEXT, explain=explain
        )

    assert decision.allowed is False
    assert decision.effect == "deny"
    assert decision.reason == "obligation_failed"
    assert "RBACX: obligation checker failed" in caplog.text


def test_checker_failure_does_not_run_handlers_or_poison_cached_policy_decision():
    checker = FlakyChecker()
    guard = Guard(_PERMIT, obligation_checker=checker, cache=DefaultInMemoryCache())
    handler_calls = []
    guard.register_obligation_handler(
        "require_geo", lambda decision, context: handler_calls.append("called")
    )

    denied = guard.evaluate_sync(_SUBJECT, _ACTION, _RESOURCE, _CONTEXT)
    assert denied.allowed is False
    assert denied.reason == "obligation_failed"
    assert handler_calls == []

    permitted = guard.evaluate_sync(_SUBJECT, _ACTION, _RESOURCE, _CONTEXT)
    assert permitted.allowed is True
    assert permitted.effect == "permit"
    assert permitted.reason == "matched"
    assert handler_calls == ["called"]
    assert checker.calls == 2


def test_checker_not_invoked_for_already_denied_decision():
    guard = Guard(_DENY, obligation_checker=CrashingChecker())
    decision = guard.evaluate_sync(_SUBJECT, _ACTION, _RESOURCE, _CONTEXT)

    assert decision.allowed is False
    assert decision.effect == "deny"
    assert decision.reason != "obligation_failed"
