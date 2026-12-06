"""S33: source-health exporter uses bounded labels and live Guard state."""

import pytest

from rbacx.core.engine import Guard
from rbacx.metrics.reload import PrometheusReloadCollector
from rbacx.policy.loader import HotReloader


class Source:
    def __init__(self):
        self.version = "1"
        self.error = None

    def etag(self):
        return self.version

    def load(self):
        if self.error is not None:
            raise self.error
        return {}


def test_reloader_collector_requires_safe_fixed_source_names():
    reloader = HotReloader(Guard({}), Source(), initial_load=True)
    with pytest.raises(ValueError, match="must not be empty"):
        PrometheusReloadCollector({})
    for key in ("", "path/to/config", "https://server", "a b", "a" * 65, "пароль", 4):
        with pytest.raises(ValueError, match="source labels"):
            PrometheusReloadCollector({key: reloader})
    assert PrometheusReloadCollector({"policy_primary-1": reloader})


def test_prometheus_scrape_reports_active_stale_recovery_and_metrics(monkeypatch):
    from prometheus_client import CollectorRegistry, generate_latest

    from rbacx.core import engine as engine_module
    from rbacx.policy import loader as loader_module

    now = [200.0]
    monkeypatch.setattr(engine_module, "_freshness_now", lambda: now[0])
    monkeypatch.setattr(loader_module.time, "monotonic", lambda: now[0])

    source = Source()
    reloader = HotReloader(Guard({}), source, initial_load=True, max_staleness=3)
    registry = CollectorRegistry()
    registry.register(PrometheusReloadCollector({"primary": reloader}))

    before = generate_latest(registry).decode()
    assert 'rbacx_policy_source_confirmed{source="primary"} 0.0' in before
    assert 'rbacx_policy_confirmation_age_seconds{source="primary"}' not in before
    assert 'rbacx_policy_source_state{source="primary",state="ACTIVE"} 1.0' in before

    assert reloader.check_and_reload()
    after = generate_latest(registry).decode()
    assert 'rbacx_policy_source_confirmed{source="primary"} 1.0' in after
    assert 'rbacx_policy_reloads_total{source="primary"} 1.0' in after
    assert 'rbacx_policy_confirmations_total{source="primary"} 1.0' in after
    assert 'rbacx_policy_confirmation_age_seconds{source="primary"} 0.0' in after

    now[0] = 203.0
    expired = generate_latest(registry).decode()
    assert 'rbacx_policy_source_state{source="primary",state="STALE"} 1.0' in expired
    assert 'rbacx_policy_source_state{source="primary",state="ACTIVE"} 0.0' in expired
    assert 'rbacx_policy_confirmation_age_seconds{source="primary"} 3.0' in expired
    assert reloader.check_and_reload() is False
    recovered = generate_latest(registry).decode()
    assert 'rbacx_policy_source_state{source="primary",state="ACTIVE"} 1.0' in recovered
    assert 'rbacx_policy_confirmations_total{source="primary"} 2.0' in recovered

    source.error = FileNotFoundError("UNSAFE_SECRET_FILE_PATH")
    assert not reloader.check_and_reload(force=True)
    failure = generate_latest(registry).decode()
    assert 'rbacx_policy_reload_errors_total{source="primary"} 1.0' in failure
    assert 'rbacx_policy_reload_consecutive_errors{source="primary"} 1.0' in failure
    assert 'rbacx_policy_reload_retry_seconds{source="primary"} ' in failure
    assert "UNSAFE_SECRET_FILE_PATH" not in failure
    source.error = None
    assert reloader.check_and_reload(force=True)
    again = generate_latest(registry).decode()
    assert 'rbacx_policy_reload_consecutive_errors{source="primary"} 0.0' in again
    assert 'rbacx_policy_reloads_total{source="primary"} 2.0' in again


def test_multiple_sources_in_one_collector_include_invalid_state():
    from prometheus_client import CollectorRegistry, generate_latest

    one = HotReloader(Guard({}), Source(), initial_load=True)
    two = HotReloader(Guard({}), Source(), initial_load=True)
    two.guard.reject_policy(ValueError("SECRET"))
    registry = CollectorRegistry()
    registry.register(PrometheusReloadCollector({"one": one, "two": two}))
    metrics = generate_latest(registry).decode()
    assert 'rbacx_policy_source_state{source="one",state="ACTIVE"} 1.0' in metrics
    assert 'rbacx_policy_source_state{source="two",state="INVALID"} 1.0' in metrics
    assert 'rbacx_policy_source_state{source="two",state="STALE"} 0.0' in metrics
    assert "SECRET" not in metrics
