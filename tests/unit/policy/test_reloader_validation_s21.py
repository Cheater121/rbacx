"""S21: invalid reloads stop permits, source outages are classified separately."""

import json

import pytest
from jsonschema.exceptions import ValidationError

from rbacx.core.engine import Guard, PolicyValidationError
from rbacx.core.model import Action, Resource, Subject
from rbacx.policy.loader import HotReloader


def policy(effect="permit"):
    return {
        "rules": [{"id": "r", "effect": effect, "actions": ["read"], "resource": {"type": "doc"}}]
    }


def decision(guard):
    return guard.evaluate_sync(Subject("u"), Action("read"), Resource("doc"))


class Source:
    def __init__(self):
        self.version = "v1"
        self.value = policy()
        self.error = None
        self.etag_requires_load = False
        self.calls = 0

    def etag(self):
        return self.version

    def load(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.value


@pytest.mark.asyncio
async def test_invalid_reload_revokes_access_until_valid_update():
    g = Guard(policy())
    source = Source()
    r = HotReloader(g, source, initial_load=True, jitter_ratio=0.0)
    assert await r.check_and_reload_async()
    assert decision(g).allowed
    source.value = {"rules": [{"id": "bad", "effect": "permit"}]}
    source.version = "v2"
    assert not await r.check_and_reload_async()
    assert g.policy_state == "INVALID"
    assert not decision(g).allowed
    assert decision(g).reason == "invalid_policy"
    assert r.last_etag == "v1"
    assert isinstance(r.last_error, PolicyValidationError)
    assert source.calls == 2
    source.value = policy("deny")
    source.version = "v3"
    assert await r.check_and_reload_async(force=True)
    assert g.policy_state == "ACTIVE"
    assert g.policy_error is None
    assert not decision(g).allowed
    assert r.last_etag == "v3"
    assert r.last_error is None


def test_invalid_json_source_is_not_mistaken_for_stale_network():
    g = Guard(policy())
    src = Source()
    src.error = json.JSONDecodeError("invalid", "{", 0)
    r = HotReloader(g, src, initial_load=True)
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"
    assert decision(g).reason == "invalid_policy"
    assert r.suppressed_until > 0


def test_schema_validation_error_from_source_is_invalid():
    g = Guard(policy())
    src = Source()
    src.error = ValidationError("bad")
    r = HotReloader(g, src, initial_load=True)
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"


def test_yaml_parse_error_from_source_is_invalid():
    yaml = pytest.importorskip("yaml")
    g = Guard(policy())
    src = Source()
    src.error = yaml.YAMLError("bad yaml")
    r = HotReloader(g, src, initial_load=True)
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"


def test_connection_failure_can_explicitly_keep_last_valid():
    g = Guard(policy())
    src = Source()
    src.error = ConnectionError("timeout")
    r = HotReloader(g, src, initial_load=True, on_source_error="keep_last_valid")
    assert not r.check_and_reload()
    assert g.policy_state == "STALE" and decision(g).allowed
    src.error = None
    assert r.check_and_reload(force=True)
    assert g.policy_state == "ACTIVE"


def test_network_error_denies_by_default():
    g = Guard(policy())
    src = Source()
    src.error = OSError("unavailable")
    r = HotReloader(g, src, initial_load=True)
    assert r.on_source_error == "deny"
    assert r.max_staleness is None
    assert not r.check_and_reload()
    assert g.policy_state == "STALE" and not decision(g).allowed
    assert decision(g).reason == "stale_policy"
    src.error = None
    assert r.check_and_reload(force=True)
    assert decision(g).allowed


def test_reloader_unknown_source_error_mode_rejected():
    with pytest.raises(ValueError, match="on_source_error"):
        HotReloader(Guard(policy()), Source(), on_source_error="oops")


def test_etag_unchanged_recovers_stale_state_without_reapplying_policy():
    g = Guard(policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()
    src.error = ConnectionError("down")
    # Force to fail even when ETag matches.
    assert not r.check_and_reload(force=True)
    assert g.policy_state == "STALE"
    src.error = None
    # The source has recovered; bypass the intentional retry backoff.
    r._suppress_until = 0.0
    assert r.check_and_reload() is False
    assert g.policy_state == "ACTIVE"
    assert src.calls == 2


def test_unchanged_etag_after_invalid_update_requires_revalidation():
    g = Guard(policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()
    g.reject_policy(ValueError("bad"))
    assert r.check_and_reload()
    assert g.policy_state == "ACTIVE"
    assert src.calls == 2


def test_http_etag_requires_load_unchanged_recovers_invalid():
    g = Guard(policy())
    src = Source()
    src.etag_requires_load = True
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()
    g.reject_policy(ValueError("bad"))
    assert r.check_and_reload()
    assert g.policy_state == "ACTIVE"
    assert src.calls == 2
    assert r.check_and_reload() is False


def test_opt_in_keep_last_valid_with_invalid_source():
    g = Guard(policy(), on_invalid_policy="keep_last_valid")
    src = Source()
    src.value = {"rules": [{"id": "broken", "effect": "permit"}]}
    r = HotReloader(g, src, initial_load=True)
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"
    assert decision(g).allowed


def test_cached_etag_with_plain_guard_test_double_returns_unchanged():
    class FakeGuard:
        def __init__(self):
            self.policies = []

        def set_policy(self, value):
            self.policies.append(value)

    g = FakeGuard()
    src = Source()
    src.etag_requires_load = True
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload() is True
    assert r.check_and_reload() is False
    assert g.policies == [policy()]


@pytest.mark.parametrize("error_type", [ConnectionError, FileNotFoundError, OSError])
def test_v2_default_denies_cached_permits_on_detected_source_failure(error_type):
    """The new default must override decisions already cached as permit."""
    from rbacx.core.cache import DefaultInMemoryCache

    cache = DefaultInMemoryCache()
    g = Guard(policy(), cache=cache)
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()
    assert decision(g).allowed
    assert cache._data  # a permit has actually been cached

    src.error = error_type("source unavailable")
    assert not r.check_and_reload(force=True)
    assert g.policy_state == "STALE"
    assert decision(g).reason == "stale_policy"
    assert not decision(g).allowed
    assert not cache._data  # stale cached grants must not survive the failure

    src.error = None
    # The next confirmed *unchanged* ETag should recover without reapplying a policy.
    r._suppress_until = 0
    assert r.check_and_reload() is False
    assert g.policy_state == "ACTIVE"
    assert decision(g).allowed


@pytest.mark.asyncio
async def test_v2_default_denies_on_async_source_error_and_recovers():
    g = Guard(policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert await r.check_and_reload_async()
    src.error = ConnectionError("timeout")
    assert not await r.check_and_reload_async(force=True)
    assert g.policy_state == "STALE"
    assert decision(g).reason == "stale_policy"
    src.error = None
    assert await r.check_and_reload_async(force=True)
    assert g.policy_state == "ACTIVE"
    assert decision(g).allowed


def test_explicit_legacy_source_error_mode_still_permits_without_deadline():
    g = Guard(policy())
    src = Source()
    r = HotReloader(
        g,
        src,
        initial_load=True,
        on_source_error="keep_last_valid",
        max_staleness=None,
    )
    assert r.check_and_reload()
    assert decision(g).allowed
    src.error = OSError("temporary storage outage")
    assert not r.check_and_reload(force=True)
    assert g.policy_state == "STALE"
    assert decision(g).allowed
    assert r.on_source_error == "keep_last_valid"
    assert r.max_staleness is None


@pytest.mark.parametrize("on_invalid_policy", ["deny", "keep_last_valid"])
def test_source_failure_denies_even_after_invalid_policy_fallback(on_invalid_policy):
    g = Guard(policy(), on_invalid_policy=on_invalid_policy)
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()

    src.version = "v2"
    src.value = {"rules": [{"id": "invalid", "effect": "permit"}]}
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"
    assert decision(g).allowed is (on_invalid_policy == "keep_last_valid")

    src.error = ConnectionError("source unavailable")
    assert not r.check_and_reload(force=True)
    assert g.policy_state == "INVALID"  # do not obscure the validation failure
    assert not decision(g).allowed
    assert decision(g).reason == (
        "invalid_policy" if on_invalid_policy == "deny" else "stale_policy"
    )

    src.error = None
    src.value = policy()
    assert r.check_and_reload(force=True)
    assert g.policy_state == "ACTIVE"
    assert decision(g).allowed
