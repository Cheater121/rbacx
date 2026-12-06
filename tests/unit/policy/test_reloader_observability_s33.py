"""S33: reload monitoring is safe, monotonic and independent of polling."""

from dataclasses import FrozenInstanceError

import pytest

import rbacx.policy.loader as loader_module
from rbacx.core.engine import Guard
from rbacx.policy.loader import HotReloader, ReloadDiagnostics

POLICY = {"rules": [{"id": "reader", "effect": "permit", "actions": ["read"]}]}


class Source:
    def __init__(self):
        self.version = "v1"
        self.failure = None
        self.value = POLICY
        self.etag_requires_load = False

    def etag(self):
        return self.version

    def load(self):
        if self.failure is not None:
            raise self.failure
        return self.value


def make_reloader(*, max_staleness=None, initial_load=True):
    guard = Guard(POLICY)
    source = Source()
    return (
        HotReloader(
            guard,
            source,
            initial_load=initial_load,
            max_staleness=max_staleness,
            jitter_ratio=0,
        ),
        guard,
        source,
    )


def test_initial_status_is_safe_and_immutable():
    r, _, _ = make_reloader()
    snapshot = r.diagnostics
    assert isinstance(snapshot, ReloadDiagnostics)
    assert snapshot.policy_state == "ACTIVE"
    assert (snapshot.confirmations, snapshot.reloads, snapshot.errors) == (0, 0, 0)
    assert snapshot.consecutive_errors == 0
    assert snapshot.last_error_kind is None
    assert snapshot.seconds_since_confirmation is None
    assert snapshot.retry_after_seconds == 0
    assert snapshot.polling is False
    assert "POLICY" not in repr(snapshot)
    with pytest.raises(FrozenInstanceError):
        snapshot.errors = 3


def test_new_revision_then_unchanged_etag_counts_confirmations():
    r, _, src = make_reloader()
    assert r.check_and_reload()
    first = r.diagnostics
    assert first.confirmations == 1
    assert first.reloads == 1
    assert first.seconds_since_confirmation is not None
    assert not r.check_and_reload()
    second = r.diagnostics
    assert second.confirmations == 2
    assert second.reloads == 1
    src.version = "v2"
    assert r.check_and_reload()
    assert r.diagnostics.confirmations == 3
    assert r.diagnostics.reloads == 2


def test_errors_backoff_and_unchanged_etag_recover_without_leaking_secrets(caplog):
    r, guard, src = make_reloader()
    assert r.check_and_reload()
    src.failure = ConnectionError("SECRET_PASSWORD_IN_EXCEPTION")
    assert not r.check_and_reload(force=True)
    snap = r.diagnostics
    assert snap.policy_state == "STALE"
    assert snap.errors == 1
    assert snap.consecutive_errors == 1
    assert snap.last_error_kind == "source_error"
    assert snap.retry_after_seconds > 0
    assert "SECRET_PASSWORD_IN_EXCEPTION" not in repr(snap)
    assert "SECRET_PASSWORD_IN_EXCEPTION" not in caplog.text
    assert not r.check_and_reload()
    assert r.diagnostics.errors == 1  # suppressed checks are not errors
    src.failure = None
    assert not r.check_and_reload(force=False)  # still suppressed
    assert r.check_and_reload(force=True)  # forced load succeeds
    recovered = r.diagnostics
    assert recovered.policy_state == "ACTIVE"
    assert recovered.errors == 1
    assert recovered.consecutive_errors == 0
    assert recovered.last_error_kind is None
    assert recovered.retry_after_seconds == 0
    assert recovered.confirmations == 2
    assert recovered.reloads == 2
    assert r.last_error is None
    assert guard.policy_state == "ACTIVE"
    # Trigger an unchanged ETag check as another confirmation.
    assert not r.check_and_reload()
    assert r.diagnostics.confirmations == 3


def test_successful_unchanged_etag_clears_previous_outage():
    r, _, src = make_reloader()
    assert r.check_and_reload()
    src.failure = OSError("temporary")
    assert not r.check_and_reload(force=True)
    assert r.last_error is not None
    assert not r.check_and_reload(force=False)  # suppressed
    src.failure = None
    # Force just a single pass past the suppression deadline; same ETag.
    r._suppress_until = 0
    assert not r.check_and_reload()
    snap = r.diagnostics
    assert snap.confirmations == 2
    assert snap.reloads == 1
    assert snap.last_error_kind is None
    assert snap.consecutive_errors == 0
    assert r.last_error is None


@pytest.mark.parametrize(
    ("error", "kind", "state"),
    [
        (ValueError("SECRET_INVALID_CONTENT"), "invalid_policy", "INVALID"),
        (FileNotFoundError("SECRET_FILE_PATH"), "not_found", "STALE"),
        (RuntimeError("SECRET_PROVIDER"), "source_error", "STALE"),
    ],
)
def test_error_classifications_are_fixed_labels(error, kind, state):
    r, _, src = make_reloader()
    src.failure = error
    assert not r.check_and_reload()
    snap = r.diagnostics
    assert (snap.last_error_kind, snap.policy_state) == (kind, state)
    assert snap.errors == 1
    assert str(error) not in repr(snap)


def test_two_failures_and_successful_force_reset_streak():
    r, _, src = make_reloader()
    src.failure = OSError("secret")
    assert not r.check_and_reload(force=True)
    assert not r.check_and_reload(force=True)
    assert r.diagnostics.errors == 2
    assert r.diagnostics.consecutive_errors == 2
    src.failure = None
    assert r.check_and_reload(force=True)
    assert r.diagnostics.errors == 2
    assert r.diagnostics.consecutive_errors == 0
    assert r.diagnostics.reloads == 1


def test_cached_http_etag_counts_confirmation_without_reapplication():
    r, _, src = make_reloader()
    src.etag_requires_load = True
    assert r.check_and_reload()
    assert not r.check_and_reload()
    assert (r.diagnostics.confirmations, r.diagnostics.reloads) == (2, 1)


def test_monotonic_age_and_expiry_visible_without_background_thread(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(loader_module.time, "monotonic", lambda: now[0])
    from rbacx.core import engine as engine_module

    monkeypatch.setattr(engine_module, "_freshness_now", lambda: now[0])
    r, _, _ = make_reloader(max_staleness=5)
    assert r.check_and_reload()
    now[0] = 103.5
    assert r.diagnostics.seconds_since_confirmation == pytest.approx(3.5)
    now[0] = 105
    snap = r.diagnostics
    assert snap.policy_state == "STALE"
    assert snap.confirmations == 1
    assert snap.errors == 0  # time expiry is not a failed source request
    assert snap.seconds_since_confirmation == 5
    assert not snap.polling
    assert not r.check_and_reload()
    assert r.diagnostics.policy_state == "ACTIVE"
    assert r.diagnostics.seconds_since_confirmation == 0


def test_fake_guard_has_unknown_state_and_thread_status():
    class FakeGuard:
        def set_policy(self, policy):
            self.policy = policy

    class FakeThread:
        def is_alive(self):
            return True

    reloader = HotReloader(FakeGuard(), Source(), initial_load=True)
    reloader._thread = FakeThread()
    assert reloader.diagnostics.policy_state == "UNKNOWN"
    assert reloader.diagnostics.polling
    assert reloader.check_and_reload()
    assert reloader.diagnostics.confirmations == 1


def test_primed_etag_without_initial_load_is_not_false_source_confirmation():
    r, _, _ = make_reloader(initial_load=False)
    assert r.last_etag == "v1"
    assert not r.check_and_reload()
    assert r.diagnostics.confirmations == 0
    assert r.diagnostics.seconds_since_confirmation is None
    assert r.diagnostics.reloads == 0
    assert r.check_and_reload(force=True)
    assert r.diagnostics.confirmations == 1
    assert not r.check_and_reload()
    assert r.diagnostics.confirmations == 2


def test_force_reload_without_real_guard_retains_compatibility():
    class FakeGuard:
        def set_policy(self, policy):
            self.policy = policy

    reloader = HotReloader(FakeGuard(), Source(), initial_load=True)
    assert reloader.check_and_reload(force=True)
    assert reloader.diagnostics.policy_state == "UNKNOWN"
    assert reloader.diagnostics.confirmations == 1
