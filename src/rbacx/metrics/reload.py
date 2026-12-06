"""Opt-in Prometheus collector for HotReloader health.

Install the ``metrics`` extra and explicitly register one collector per
Prometheus registry. Names are chosen by the application, not from policy URLs.
"""

from collections.abc import Iterator, Mapping
from typing import Any

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from rbacx.policy.loader import HotReloader


class PrometheusReloadCollector:
    """Export bounded-cardinality reload status from one or more sources.

    ``source`` labels must be fixed, non-sensitive application identifiers.
    Metrics are collected on scrape, so a stopped reloader still shows STALE
    when ``max_staleness`` expires. Counters reset on process restart.

    Register this instance once using ``registry.register(collector)``.
    """

    def __init__(self, reloaders: Mapping[str, HotReloader]) -> None:
        if not reloaders:
            raise ValueError("reloaders must not be empty")
        for name in reloaders:
            # Reject dynamic, path-like, or URL-like labels. The application
            # still must avoid putting secrets into its static source names.
            if (
                not isinstance(name, str)
                or not (1 <= len(name) <= 64)
                or not all(char.isascii() and (char.isalnum() or char in "_-") for char in name)
            ):
                raise ValueError("source labels must be fixed, simple identifiers")
        self._reloaders = dict(reloaders)

    def collect(self) -> Iterator[Any]:
        state = GaugeMetricFamily(
            "rbacx_policy_source_state",
            "Current Guard state: exactly one of ACTIVE, STALE, INVALID is 1.",
            labels=["source", "state"],
        )
        confirmed = GaugeMetricFamily(
            "rbacx_policy_source_confirmed",
            "Whether the source has been successfully verified since startup.",
            labels=["source"],
        )
        age = GaugeMetricFamily(
            "rbacx_policy_confirmation_age_seconds",
            "Seconds since the last successful source confirmation.",
            labels=["source"],
        )
        retry = GaugeMetricFamily(
            "rbacx_policy_reload_retry_seconds",
            "Remaining backoff before the next reload attempt.",
            labels=["source"],
        )
        consecutive = GaugeMetricFamily(
            "rbacx_policy_reload_consecutive_errors",
            "Consecutive failed source checks since last confirmation.",
            labels=["source"],
        )
        errors = CounterMetricFamily(
            "rbacx_policy_reload_errors",
            "Failed source checks since process startup.",
            labels=["source"],
        )
        reloads = CounterMetricFamily(
            "rbacx_policy_reloads",
            "Successfully activated policy loads since process startup.",
            labels=["source"],
        )
        confirmations = CounterMetricFamily(
            "rbacx_policy_confirmations",
            "Successful source confirmations, including unchanged ETags.",
            labels=["source"],
        )

        for name, reloader in self._reloaders.items():
            current = reloader.diagnostics
            for value in ("ACTIVE", "STALE", "INVALID"):
                state.add_metric([name, value], int(current.policy_state == value))
            confirmed.add_metric([name], int(current.confirmations > 0))
            if current.seconds_since_confirmation is not None:
                age.add_metric([name], current.seconds_since_confirmation)
            retry.add_metric([name], current.retry_after_seconds)
            consecutive.add_metric([name], current.consecutive_errors)
            errors.add_metric([name], current.errors)
            reloads.add_metric([name], current.reloads)
            confirmations.add_metric([name], current.confirmations)

        yield state
        yield confirmed
        yield age
        yield retry
        yield consecutive
        yield errors
        yield reloads
        yield confirmations
