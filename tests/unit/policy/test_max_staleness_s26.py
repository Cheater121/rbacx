"""S26: an unreachable policy source cannot authorize forever after its freshness limit."""

import math

import pytest

import rbacx.core.engine as engine_module
from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject
from rbacx.policy.loader import HotReloader


def permit_policy():
    return {
        "rules": [
            {"id": "reader", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}
        ]
    }


def check(guard, *, explain=False):
    return guard.evaluate_sync(Subject("u"), Action("read"), Resource("doc"), explain=explain)


class Source:
    def __init__(self):
        self.version = "v1"
        self.value = permit_policy()
        self.error = None
        self.load_calls = 0
        self.etag_requires_load = False

    def etag(self):
        return self.version

    def load(self):
        self.load_calls += 1
        if self.error is not None:
            raise self.error
        return self.value


@pytest.fixture
def fake_clock(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(engine_module, "_freshness_now", lambda: now[0])
    return now


@pytest.mark.parametrize("bad", [0, -0.1, float("nan"), math.inf, -math.inf, True, "10", [], {}])
def test_invalid_freshness_limits_rejected(bad):
    with pytest.raises(ValueError, match="max_staleness"):
        HotReloader(Guard(permit_policy()), Source(), max_staleness=bad)


def test_no_freshness_limit_preserves_default_behavior(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True)
    assert r.check_and_reload()
    fake_clock[0] += 1_000_000
    assert g.policy_state == "ACTIVE"
    assert check(g).allowed
    assert r.last_etag == "v1"


def test_deadline_is_enforced_at_decision_time_without_polling(fake_clock, caplog):
    cache = DefaultInMemoryCache()
    g = Guard(permit_policy(), cache=cache)
    r = HotReloader(g, Source(), initial_load=True, max_staleness=5)
    assert r.check_and_reload()
    assert check(g).allowed
    fake_clock[0] = 104.999
    assert check(g).allowed
    fake_clock[0] = 105.0
    assert not check(g).allowed
    assert check(g).reason == "stale_policy"
    assert g.policy_state == "STALE"
    assert isinstance(g.policy_error, TimeoutError)
    assert len(cache._data) == 0
    assert not check(g, explain=True).allowed
    assert sum("freshness" in r.message for r in caplog.records) == 1


def test_failed_refresh_keeps_prior_deadline_not_extend_it(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(
        g,
        src,
        initial_load=True,
        max_staleness=10,
        on_source_error="keep_last_valid",
        jitter_ratio=0,
    )
    assert r.check_and_reload()
    fake_clock[0] = 106.0
    src.error = ConnectionError("temporarily offline")
    assert not r.check_and_reload(force=True)
    assert g.policy_state == "STALE"
    assert check(g).allowed
    fake_clock[0] = 110.0
    assert not check(g).allowed
    assert check(g).reason == "stale_policy"
    assert isinstance(g.policy_error, ConnectionError)


def test_successful_unchanged_etag_renews_freshness(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True, max_staleness=5)
    assert r.check_and_reload()
    fake_clock[0] = 105
    assert check(g).reason == "stale_policy"
    assert not r.check_and_reload()
    assert g.policy_state == "ACTIVE"
    assert g.policy_error is None
    assert check(g).allowed
    fake_clock[0] = 109.9
    assert check(g).allowed
    fake_clock[0] = 110.0
    assert check(g).reason == "stale_policy"


def test_invalid_update_never_renews_timer_and_stays_invalid(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True, max_staleness=5)
    assert r.check_and_reload()
    fake_clock[0] = 104.0
    src.version = "v2"
    src.value = {"rules": [{"effect": "permit", "actions": ["read"]}]}
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"
    fake_clock[0] = 106.0
    assert not check(g).allowed
    assert check(g).reason == "invalid_policy"
    assert g.policy_state == "INVALID"
    src.value = permit_policy()
    assert r.check_and_reload(force=True)
    assert check(g).allowed
    assert g.policy_state == "ACTIVE"


def test_opt_in_invalid_keep_last_valid_still_expires(fake_clock):
    g = Guard(permit_policy(), on_invalid_policy="keep_last_valid")
    src = Source()
    r = HotReloader(g, src, initial_load=True, max_staleness=2)
    assert r.check_and_reload()
    src.value = {"rules": [{"effect": "permit"}]}
    src.version = "v2"
    assert not r.check_and_reload()
    assert g.policy_state == "INVALID"
    assert check(g).allowed
    fake_clock[0] = 102
    assert not check(g).allowed
    assert check(g).reason == "stale_policy"
    assert g.policy_state == "INVALID"


def test_unconfirmed_startup_is_bounded_even_without_first_reload(fake_clock):
    g = Guard(permit_policy())
    HotReloader(g, Source(), initial_load=False, max_staleness=1)
    assert check(g).allowed
    fake_clock[0] = 101
    assert check(g).reason == "stale_policy"


def test_first_freshness_poll_loads_policy_instead_of_trusting_primed_etag(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    src.value = {"rules": [{"id": "deny", "effect": "deny", "actions": ["read"]}]}
    r = HotReloader(g, src, initial_load=False, max_staleness=5)
    assert r.last_etag is None
    assert r.check_and_reload()
    assert src.load_calls == 1
    assert not check(g).allowed
    assert g.policy_state == "ACTIVE"


def test_manual_policy_replacement_does_not_fake_source_confirmation(fake_clock):
    g = Guard(permit_policy())
    HotReloader(g, Source(), max_staleness=2)
    fake_clock[0] = 102
    assert not check(g).allowed
    g.set_policy(permit_policy())
    assert check(g).reason == "stale_policy"
    assert g.policy_state == "STALE"


def test_source_error_deny_is_immediate_even_before_deadline(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True, max_staleness=999, on_source_error="deny")
    assert r.check_and_reload()
    src.error = OSError("offline")
    assert not r.check_and_reload(force=True)
    assert check(g).reason == "stale_policy"


@pytest.mark.asyncio
async def test_async_reload_confirms_freshness_for_new_version(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    r = HotReloader(g, src, initial_load=True, max_staleness=2)
    assert await r.check_and_reload_async()
    fake_clock[0] = 102
    result = await g.evaluate_async(Subject("u"), Action("read"), Resource("doc"))
    assert result.reason == "stale_policy"
    src.version = "v2"
    src.value = {"rules": [{"id": "block", "effect": "deny", "actions": ["read"]}]}
    assert await r.check_and_reload_async()
    assert g.policy_state == "ACTIVE"
    assert not check(g).allowed
    assert check(g).reason != "stale_policy"


def test_cached_http_source_confirms_unchanged_revision(fake_clock):
    g = Guard(permit_policy())
    src = Source()
    src.etag_requires_load = True
    r = HotReloader(g, src, initial_load=True, max_staleness=1)
    assert r.check_and_reload()
    fake_clock[0] = 101
    assert check(g).reason == "stale_policy"
    assert not r.check_and_reload()
    assert check(g).allowed
    assert src.load_calls == 2


def test_plain_test_double_without_guard_freshness_api_remains_supported():
    class FakeGuard:
        def set_policy(self, policy):
            self.policy = policy

    fake = FakeGuard()
    r = HotReloader(fake, Source(), initial_load=True, max_staleness=1)
    assert r.check_and_reload()
    assert fake.policy == permit_policy()


def test_real_monotonic_source_clock_returns_seconds():
    # The other tests replace this helper with a deterministic clock; exercise
    # its real path too so branch/line coverage remains complete.
    assert isinstance(engine_module._freshness_now(), float)
