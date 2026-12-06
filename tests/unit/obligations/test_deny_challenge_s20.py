"""S20: explicit-deny HTTP challenges are metadata, not executable obligations."""

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.compiler import compile as compile_policy
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject
from rbacx.core.policy import evaluate
from rbacx.core.policyset import decide as decide_policyset


def _env(action="read", **context):
    return {
        "subject": {"id": "u", "roles": [], "attrs": {}},
        "action": action,
        "resource": {"type": "doc", "id": "d", "attrs": {}},
        "context": context,
    }


def _rule(effect="deny", *, obligations=None, rid="r"):
    rule = {"id": rid, "effect": effect, "actions": ["read"], "resource": {"type": "doc"}}
    if obligations is not None:
        rule["obligations"] = obligations
    return rule


def _http(scheme="Basic", **extra):
    return {"type": "http_challenge", "on": "deny", "attrs": {"scheme": scheme}, **extra}


def _guard(policy, *, cache=None):
    return Guard(policy, cache=cache, validate_policy=False)


def _evaluate(guard, *, explain=False, context=None):
    return guard.evaluate_sync(
        Subject("u"),
        Action("read"),
        Resource("doc", "d"),
        context or Context(),
        explain=explain,
    )


@pytest.mark.parametrize("algorithm", ["deny-overrides", "permit-overrides", "first-applicable"])
@pytest.mark.parametrize(
    "scheme,expected",
    [
        ("Basic", "http_basic"),
        ("BEARER", "http_bearer"),
        ("digest", "http_digest"),
        ("Other", "http_auth"),
    ],
)
def test_deny_challenge_surfaces_in_guard_and_raw_decisions(algorithm, scheme, expected):
    policy = {"algorithm": algorithm, "rules": [_rule(obligations=[_http(scheme)])]}
    for decide in (evaluate, compile_policy(policy)):
        raw = decide(policy, _env()) if decide is evaluate else decide(_env())
        assert raw["decision"] == "deny"
        assert raw["obligations"] == []
        assert raw["challenge"] == expected
    decision = _evaluate(_guard(policy))
    assert (decision.effect, decision.allowed, decision.challenge, decision.obligations) == (
        "deny",
        False,
        expected,
        [],
    )
    assert decision.reason == "explicit_deny"


@pytest.mark.parametrize("algorithm", ["deny-overrides", "permit-overrides", "first-applicable"])
def test_only_winning_explicit_deny_can_supply_challenge(algorithm):
    policy = {
        "algorithm": algorithm,
        "rules": [
            _rule(obligations=[_http("Bearer")], rid="deny-first"),
            _rule(obligations=[_http("Basic")], rid="deny-second"),
        ],
    }
    # deny-overrides and first-applicable stop at first; permit-overrides uses last deny
    expected = "http_basic" if algorithm == "permit-overrides" else "http_bearer"
    assert _evaluate(_guard(policy)).challenge == expected


def test_permit_overrides_must_not_leak_a_losing_deny_challenge():
    policy = {
        "algorithm": "permit-overrides",
        "rules": [
            _rule(obligations=[_http("Bearer")], rid="denied"),
            _rule("permit", rid="allowed"),
        ],
    }
    decision = _evaluate(_guard(policy))
    assert decision.allowed is True
    assert decision.challenge is None


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
def test_policyset_propagates_only_selected_deny_challenge(algo):
    root = {
        "algorithm": algo,
        "policies": [
            {"id": "deny-child", "rules": [_rule(obligations=[_http("Bearer")])]},
            {"id": "permit-child", "rules": [_rule("permit")]},
        ],
    }
    raw = decide_policyset(root, _env())
    decision = _evaluate(_guard(root))
    if algo == "permit-overrides":
        assert raw["decision"] == "permit"
        assert decision.allowed and decision.challenge is None
    else:
        assert raw["decision"] == "deny"
        assert raw["challenge"] == "http_bearer"
        assert raw["obligations"] == []
        assert not decision.allowed and decision.challenge == "http_bearer"


def test_nested_policysets_preserve_challenge_and_never_emit_obligations():
    root = {
        "policies": [
            {
                "id": "nested",
                "policies": [
                    {"id": "deep", "rules": [_rule(obligations=[_http("Digest")])]},
                ],
            }
        ]
    }
    raw = decide_policyset(root, _env())
    assert (raw["decision"], raw["challenge"], raw["obligations"]) == (
        "deny",
        "http_digest",
        [],
    )
    assert _evaluate(_guard(root), explain=True).challenge == "http_digest"


def test_mismatching_deny_rule_and_plain_deny_have_no_challenge():
    policy = {"rules": [_rule(obligations=[_http("Basic")])]}
    assert evaluate(policy, _env("write")).get("challenge") is None
    assert _evaluate(_guard({"rules": [_rule()]})).challenge is None


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "require_mfa", "on": "deny"},
        {"type": "http_challenge", "on": "permit", "attrs": {"scheme": "Basic"}},
        {"type": "unregistered", "on": "deny"},
        None,
        "not-a-dict",
    ],
)
def test_deny_obligations_cannot_trigger_side_effects_or_spurious_challenge(bad):
    policy = {"rules": [_rule(obligations=[bad])]}
    guard = _guard(policy)
    calls = []
    guard.register_obligation_handler("require_mfa", lambda *_: calls.append("called"))
    decision = _evaluate(guard)
    assert not decision.allowed
    assert decision.obligations == []
    assert decision.challenge is None
    assert calls == []


@pytest.mark.parametrize(
    "attrs,expected",
    [
        ({}, "http_auth"),
        (None, "http_auth"),
        ([], "http_auth"),
        ({"scheme": None}, "http_auth"),
        ({"scheme": "Basic"}, "http_basic"),
    ],
)
def test_deny_challenge_with_missing_or_invalid_scheme(attrs, expected):
    ob = {"type": "http_challenge", "on": "deny", "attrs": attrs}
    assert evaluate({"rules": [_rule(obligations=[ob])]}, _env()).get("challenge") == expected


def test_conditioned_deny_challenge_only_when_condition_true():
    ob = _http("Bearer", condition={"==": [{"attr": "context.challenge"}, True]})
    policy = {"rules": [_rule(obligations=[ob])]}
    assert evaluate(policy, _env(challenge=True))["challenge"] == "http_bearer"
    assert evaluate(policy, _env(challenge=False)).get("challenge") is None


@pytest.mark.parametrize(
    "condition",
    [
        {"__unsupported__": [True, True]},
        {"==": [{"attr": "context.absent"}, {"attr": "context.missing"}]},
    ],
)
def test_broken_deny_challenge_condition_keeps_deny_without_a_hint(condition):
    policy = {"rules": [_rule(obligations=[_http("Basic", condition=condition)])]}
    raw = evaluate(policy, _env())
    assert raw["decision"] == "deny"
    assert raw.get("challenge") is None


def test_deny_challenge_is_preserved_in_cached_results_and_explain():
    policy = {"rules": [_rule(obligations=[_http("Basic")])]}
    guard = _guard(policy, cache=DefaultInMemoryCache())
    for explain in (False, False, True):
        decision = _evaluate(guard, explain=explain)
        assert not decision.allowed
        assert decision.challenge == "http_basic"
        assert decision.obligations == []


def test_failed_permit_never_exposes_executable_obligations():
    policy = {"rules": [_rule("permit", obligations=[{"type": "require_mfa"}])]}
    decision = _evaluate(_guard(policy))
    assert (decision.allowed, decision.challenge, decision.obligations) == (False, "mfa", [])


def test_registered_handler_failure_preserves_challenge_but_clears_obligations():
    policy = {"rules": [_rule("permit", obligations=[{"type": "custom"}])]}
    guard = _guard(policy)
    from rbacx.core.engine import ObligationNotMetError

    def fail(*_):
        raise ObligationNotMetError("authentication needed", challenge="custom_auth")

    guard.register_obligation_handler("custom", fail)
    decision = _evaluate(guard)
    assert (decision.allowed, decision.challenge, decision.obligations) == (
        False,
        "custom_auth",
        [],
    )


def test_permit_overrides_policyset_with_only_denials_passes_challenge():
    root = {
        "algorithm": "permit-overrides",
        "policies": [
            {"id": "first", "rules": [_rule(obligations=[_http("Bearer")])]},
            {"id": "second", "rules": [_rule(obligations=[_http("Basic")])]},
        ],
    }
    raw = decide_policyset(root, _env())
    assert (raw["decision"], raw["challenge"], raw["policy_id"]) == (
        "deny",
        "http_bearer",
        "first",
    )
    assert raw["obligations"] == []
    assert _evaluate(_guard(root)).challenge == "http_bearer"


def test_deny_targeted_metadata_does_not_run_on_successful_permit():
    policy = {"rules": [_rule("permit", obligations=[_http("Basic")])]}
    guard = _guard(policy)
    invoked = []
    guard.register_obligation_handler("http_challenge", lambda *_: invoked.append(True))
    decision = _evaluate(guard)
    assert decision.allowed
    assert decision.challenge is None
    assert decision.obligations == []
    assert invoked == []


def test_only_permit_targeted_handler_runs_for_mixed_obligations():
    ob_permit = {"on": "permit", "type": "check_custom"}
    policy = {"rules": [_rule("permit", obligations=[_http("Bearer"), ob_permit])]}
    guard = _guard(policy)
    invoked = []
    guard.register_obligation_handler("http_challenge", lambda *_: invoked.append("deny"))
    guard.register_obligation_handler("check_custom", lambda *_: invoked.append("permit"))
    decision = _evaluate(guard)
    assert decision.allowed
    assert decision.obligations == [ob_permit]
    assert invoked == ["permit"]
