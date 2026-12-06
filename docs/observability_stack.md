
# Observability (Prometheus + Grafana) via Docker Compose

A ready-to-run stack lives in `deploy/compose/metrics`:
- `app` – FastAPI demo exposing `/metrics` using `prometheus_client.generate_latest()`
- `prometheus` – scrapes `app:8000/metrics`
- `grafana` – UI at `http://localhost:3000` (admin / password provided via environment variable)

The demo services bind to **127.0.0.1**, not a public interface. Set an
admin password before starting; no default password is committed:

```bash
export RBACX_GRAFANA_ADMIN_PASSWORD="choose-a-strong-local-password"
docker compose -f deploy/compose/metrics/docker-compose.yml up --build
open http://localhost:8000/docs
open http://localhost:9090
open http://localhost:3000
```

PowerShell: `$env:RBACX_GRAFANA_ADMIN_PASSWORD = "choose-a-strong-local-password"`.
Do not expose demo metrics, Grafana or admin credentials to untrusted networks.

Prometheus best practices: prefer **Histograms** for latency, choose buckets thoughtfully; when changing buckets, use a new metric name and keep the old during the transition to preserve history.


## Policy reload monitoring

`HotReloader.diagnostics` provides a safe, read-only snapshot that can be used in
an application health endpoint even when the background polling worker has
stopped. Accessing it does **not** fetch the remote policy; reading the attached
`Guard.policy_state` does enforce `max_staleness` on demand.

```python
from rbacx import Guard, HotReloader
from rbacx.store import FilePolicySource

reloader = HotReloader(
    Guard({}), FilePolicySource("policy.json"),
    initial_load=True, max_staleness=60.0,
    # on_source_error="deny" is the default in 2.0.0
)
reloader.check_and_reload()
status = reloader.diagnostics
if status.policy_state != "ACTIVE" or status.confirmations == 0:
    # Signal unhealthy to your own monitoring/health endpoint.
    ...
```

Install `rbacx[metrics]` to publish scrape-time Prometheus metrics. Register
**one** collector per Prometheus registry, passing a dictionary of *fixed,
non-sensitive* source names; do not generate names from user IDs, source URLs,
file paths or ETags. The collector does not alter the existing `PrometheusMetrics`
decision counters.

```python
from prometheus_client import REGISTRY, generate_latest
from rbacx.metrics.reload import PrometheusReloadCollector

REGISTRY.register(PrometheusReloadCollector({"primary": reloader}))
# Expose generate_latest(REGISTRY) through the application's /metrics endpoint.
```

Metrics (labels are `source` unless otherwise noted):

| Metric | Meaning |
| --- | --- |
| `rbacx_policy_source_state{source,state}` | 0/1 for each of `ACTIVE`, `STALE`, `INVALID`. |
| `rbacx_policy_source_confirmed` | 1 if a policy has actually been loaded and confirmed since startup; 0 otherwise. |
| `rbacx_policy_confirmation_age_seconds` | Seconds since last successful upstream check; **absent** before first confirmation. |
| `rbacx_policy_reload_consecutive_errors` | Consecutive failed attempts; resets on successful reload or confirmed unchanged ETag. |
| `rbacx_policy_reload_retry_seconds` | Seconds remaining until the backoff window ends. |
| `rbacx_policy_reload_errors_total` | Failed attempts since process startup. Suppressed attempts are not errors. |
| `rbacx_policy_reloads_total` | Policy activations since startup (not unchanged ETags). |
| `rbacx_policy_confirmations_total` | Successful loads + valid unchanged-ETag confirmations. |

Example Prometheus alert rules (select intervals to suit your poll interval
and availability requirements):

```yaml
groups:
  - name: rbacx-policy
    rules:
      - alert: RBACXPolicyStaleOrInvalid
        expr: rbacx_policy_source_state{state=~"STALE|INVALID"} == 1
        for: 1m
        labels:
          severity: critical
      - alert: RBACXPolicyNeverConfirmed
        expr: rbacx_policy_source_confirmed == 0
        for: 2m
        labels:
          severity: warning
      - alert: RBACXPolicyReloadFailures
        expr: increase(rbacx_policy_reload_errors_total[5m]) >= 3
        for: 1m
        labels:
          severity: warning
```

The `STALE` state also covers a transient source failure where
`on_source_error="keep_last_valid"` still permits access *until*
`max_staleness` expires. The default `on_source_error="deny"` denies detected
outages immediately; alerting does not itself enforce authorization or detect
stopped polling. Configure a finite `max_staleness` for remote policies. The
collector observes Guard state even without fresh reload polls, but **the
metrics endpoint must still be scraped**. Monitor target availability (`up`)
separately. Counters restart with the process; compare them using `increase()`
or `rate()` rather than absolute cross-restart values.

The collector includes no policy content, exception messages, user attributes,
source URLs, or ETags. Application-supplied source labels must also be
non-sensitive and stable to avoid accidental disclosure and cardinality growth.
