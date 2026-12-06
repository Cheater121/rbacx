# CI and coverage policy

RBACX tests are run on Python 3.10, 3.11, 3.12, and 3.13. Every CI matrix job
installs the full test environment, including **all optional integrations**
(Flask, Django/DRF, FastAPI, Litestar, OpenFGA, SpiceDB, OpenAI, etc.).
An independent `minimal-install` CI job builds a wheel, creates a **fresh**
virtualenv, installs only that wheel plus its **base runtime requirements**
(`jsonschema` and its transitive dependencies), runs `pip check`, and checks
root imports, authorization allow/deny, and 2.0.0 HotReloader defaults.
It explicitly rejects installation or eager import of optional frameworks and
SDKs. This job never runs Mypy or full Pytest: those require dev/test extras.

The `dev` extra pins Ruff **0.6.7**, matching `.pre-commit-config.yaml`
(`ruff-pre-commit` v0.6.7). The CI matrix installs this same version;
using unconstrained newer Ruff releases can introduce additional lint rules
without any source change. Upgrade both pins together after reviewing new diagnostics.

The `dev` extra also installs `setuptools>=77.0.3` and `wheel`. The
bytecode-in-wheel regression invokes `pip wheel --no-build-isolation`, so its
build backend must already be present in the test environment. These are
**development-only** requirements, not dependencies of the installed RBACX
runtime. Release wheel/sdist builds continue using isolated PEP 517 builds.

A successful **full CI workflow run** requires:

1. `ruff check src`, `mypy src` and the release documentation audit to pass.
2. The **entire** test suite to pass; **zero skipped or xfailed tests** are allowed.
3. Coverage to report **100% statements and branches** (with the explicitly
   recorded legacy exclusion baseline described below).
4. Coverage exclusion inventory to match exactly, with no silent additions.

To reproduce locally, use a complete Python virtual environment:

```bash
python -m pip install -e '.[dev,tests,yaml,adapters-fastapi,adapters-flask,adapters-drf,adapters-litestar,metrics,dates,http,s3,otel,validate,cache-redis,rebac-openfga,rebac-spicedb,ai]'
ruff check src
mypy src
python scripts/check_release_docs.py
python scripts/check_coverage_exclusions.py
coverage run -m pytest -q -o xfail_strict=true --junitxml=test-results.xml
python scripts/check_test_results.py test-results.xml
coverage report --show-missing --fail-under=100
```

When tests are skipped due to missing extras, install the missing extras; do
not suppress skipped tests or lower the threshold to make CI pass. The command
`pytest -q` alone **cannot** establish full test coverage: an incomplete
installation can pass while skipping entire integrations.


## Live service integration tests (separate CI job)

The `CI / live-integrations` job exercises **real network clients** (not
monkeypatches): Redis (RedisCache), OpenFGA (HTTP store/model/write/check/batch/
revoke), SpiceDB (gRPC schema/write/check/batch/revoke), and S3 (boto3 with an
S3-compatible Adobe S3Mock endpoint). The services run as ephemeral Docker
containers, bind only to `127.0.0.1`, and the job removes their volumes when
finished. **This validates S3 protocol interoperability, not AWS IAM, AWS S3
itself, production TLS, or real cloud availability.**

Tests are in `tests_live/` rather than `tests/`. `pyproject.toml` sets
`testpaths = ["tests"]` so `pytest` / `coverage run -m pytest` still run the
entire regular unit/integration/property suite without Docker and with no
skipped live tests. The external suite runs explicitly in its own CI job and
**fails** if the services are absent; it never skips silently. This is separate
from the standard 100% source/branch coverage gate, which is not weakened.

To reproduce locally with Docker Compose installed:

```bash
python -m pip install -e '.[dev,tests,cache-redis,rebac-openfga,rebac-spicedb,s3]'
docker compose -f .github/integration/docker-compose.yml up -d
python scripts/wait_for_live_services.py
RBACX_LIVE_SERVICES=1 python -m pytest -q tests_live --junitxml=test-results-live.xml
python scripts/check_test_results.py test-results-live.xml
docker compose -f .github/integration/docker-compose.yml down -v
```

In PowerShell, set the flag before invoking Pytest:

```powershell
$env:RBACX_LIVE_SERVICES = '1'
python -m pytest -q tests_live
Remove-Item Env:RBACX_LIVE_SERVICES
```

Default live endpoints can be overridden with `RBACX_LIVE_REDIS_URL`,
`RBACX_LIVE_OPENFGA_URL`, `RBACX_LIVE_SPICEDB_ENDPOINT`,
`RBACX_LIVE_SPICEDB_TOKEN`, and `RBACX_LIVE_S3_ENDPOINT`. Never point these
write/delete integration tests at production stores. The job uses pinned
service image versions to limit surprise upgrades; update them deliberately.
The new live integration job must be included among required branch protection
status checks alongside the ordinary Python matrix.

## Property-based security regressions (Hypothesis)

RBACX includes bounded, generative authorization tests under `tests/property/`.
The **`tests` and `dev` extras both install `hypothesis>=6.140.0`**;
these tests are part of the ordinary `pytest` command and CI matrix, not an
optional or separately skipped suite. To run just the property tests:

```bash
python -m pip install -e '.[dev,tests]'
python -m pytest -q tests/property
```

The properties use Hypothesis strategies and an independent decision oracle
where possible, rather than only duplicating the implementation:

- ABAC comparisons: missing/null attributes never gain access through
  negation; strict equality rejects cross-type comparisons; valid boolean
  operations preserve their usual truth tables.
- Compiled vs interpreted policies: generated valid rules, resource selectors,
  action selectors, conditions and combining algorithms must agree on the
  **final permit/deny decision**. Rule IDs and trace order are intentionally
  not compared because specificity-indexed compilation may reorder equally
  effective matching rules.
- PolicySet: first-applicable/deny-overrides/permit-overrides must match an
  independent reference outcome; override algorithms are insensitive to child
  order; invalid effects/algorithms must fail closed even after a permit.
- Local ReBAC: user access requires an actual caveat-approved graph path;
  unrelated graph edges cannot authorize users; fanout overruns deny rather
  than granting access from an arbitrary prefix of the search.

Each generated test uses a bounded number of examples and small policies or
graphs to keep CI predictable across Python 3.10–3.13. On a failure, Hypothesis
shrinks the input to a smaller counterexample and prints it in the test output.
**Do not turn found failures into `xfail`/`skip` or weaken the oracle**: save a
minimal concrete regression, fix the implementation, then rerun the full
coverage gate. Generative tests complement, rather than replace, the existing
named security regressions. Property checks do not prove the absence of all
vulnerabilities; they cover specifically stated invariants.

## Existing `# pragma: no cover` exclusions

The project currently contains **78 legacy `# pragma: no cover` markers**.
Coverage.py omits those statements/branches from its denominator, so its
**100% is not evidence that every physical line of source has been exercised**.
These markers are **tracked technical debt**, not automatic proof that their
exclusion is justified.

The baseline is checked in at `scripts/coverage_exclusions.json`, grouped by
source filename and normalized statement. `scripts/check_coverage_exclusions.py`
fails if anyone adds, removes, or changes a marker without an explicit baseline
update. The manifest classifies exceptions as:

- `optional_integration`: optional-dependency absence or integration fallback
- `error_recovery`: defensive branches and exceptional recovery paths
- `protocol`: abstract protocol or stub methods
- `entrypoint`: direct CLI invocation guard

Updating the manifest requires review; never add a pragma merely to make the
coverage gate pass. Prefer mocking failure paths and removing exclusions. A
future hardening pass should eliminate as many legacy pragmas as possible, in
particular fallback paths of the authorization engine. The baseline intentionally
makes this remaining gap visible rather than silently claiming raw 100%.

Compatibility branches must be covered on **each** supported Python version,
not just across the aggregate CI matrix. For example, Django's public coroutine
marker uses `asgiref` on Python 3.10/3.11 and `inspect` on 3.12+; tests explicitly
simulate both API availability states so 100% branch coverage does not depend
on which interpreter runs them. Do not mark the other branch as excluded.

The coverage badge workflow uses the **same complete installation, zero-skips
check, and 100% coverage gate** and refuses to publish a badge from a partial run.

## Release artifact integrity

The build job runs `python -m build` and `twine check dist/*`, followed by
`python scripts/check_dist_artifacts.py dist`. The same check runs before
publication in `.github/workflows/release.yml`. It rejects interpreter-specific
bytecode (`*.pyc`/`*.pyo` or `__pycache__`) from the wheel and sdist, verifies
that critical runtime data such as the policy JSON Schema, `py.typed`, and
AI prompt/examples are packaged, and checks distribution metadata/version
consistency. These checks are especially important because the build can occur
**after** pytest has compiled files in the source tree. No version bump or
change to public authorization behavior is required for this packaging fix.

To reproduce after running tests:

```bash
python -m build
python scripts/check_dist_artifacts.py dist
```

Always build from a clean set of `dist/` artifacts; the checker deliberately
rejects directories with multiple wheels or sdists, which can hide stale
releases. It validates artifacts, not installation in a separate interpreter;
add a clean-wheel installation smoke test before final PyPI publication.

## GitHub Release → PyPI: reuse verified full CI for the exact SHA

`.github/workflows/release.yml` still publishes to PyPI on GitHub Release
**published** events. It no longer calls the full, dependency-heavy matrix
again during publication. Instead its **verify** job checks out the release
tag, resolves the **actual commit SHA** (`git rev-parse HEAD`) and calls
`scripts/check_release_ci.py` with the repository and SHA. A read-only
`GITHUB_TOKEN` (`actions: read`, `contents: read`) queries GitHub's Actions API.

The release is **blocked** unless the latest matching CI run is `completed`
and `success`, and has **all** of these properties:

- exact checked-out commit SHA (never a different tag/branch/head SHA);
- `push` event on `main` in the same repository (PR and fork CI do not count);
- `.github/workflows/ci.yml` as the workflow (not a different workflow);
- all six mandatory jobs present and successful, verified via GitHub's Jobs API:
  the 3.10–3.13 matrix, `live-integrations`, and `minimal-install`.

CI includes the complete Python 3.10–3.13 matrix (Ruff, Mypy, full tests,
zero skips/xfail, 100% measured statement+branch coverage), live integration
checks, and the isolated minimal wheel installation. **Every CI job must
succeed for the workflow run to be successful.** A running/failed/cancelled
latest CI, skipped/incomplete job, missing run, unavailable API, or missing
token blocks the release.
The verification does not treat an independent coverage-badge job as a proxy
for CI. A successful PR run does **not** substitute for a `main` push.

Once verified, the build job checks out the **same commit SHA**, builds wheel
and sdist, validates both using `twine` and `check_dist_artifacts.py`, then
installs the built wheel **without extras** into another fresh venv and runs
`pip check` + `check_minimal_install.py`. For actual releases, the tag must
match the distribution version (`2.0.0` or `v2.0.0`), otherwise publication is
blocked. Manual `workflow_dispatch` performs these checks and packaging but
**never publishes**. The PyPI job downloads only those verified artifacts
and retains the existing `pypi` environment and OIDC Trusted Publisher.

**Required GitHub setup:** protect `main`; require the full Python CI matrix,
`live-integrations`, and `minimal-install` jobs for merging. Keep GitHub Actions
workflow changes reviewed. `main` must have a successful **push** CI run for
the exact tagged SHA before publishing a GitHub Release. If CI has not yet
finished, wait for it to finish successfully and rerun the Release workflow.
If the release tag points to an old commit, the gate can still recognize an
older matching successful push CI; the maintainer must choose the intended
commit and avoid releasing obsolete code. GitHub API read access to workflow
runs must be enabled. The preflight makes no third-party SDK installation
requests; the wheel's base runtime dependencies and packaging tools still
require access to package sources unless cached.

Local full check (dev/test extras installed):

```bash
ruff check src
mypy src
coverage erase
coverage run -m pytest -q -o xfail_strict=true --junitxml=test-results.xml
python scripts/check_test_results.py test-results.xml
coverage report --show-missing --fail-under=100
```

Local release-artifact smoke (no SDK extras inside the fresh virtualenv):

```bash
python -m build
python scripts/check_dist_artifacts.py dist --release-tag v2.0.0
python -m venv .venv-smoke
.venv-smoke/bin/python -m pip install dist/*.whl
.venv-smoke/bin/python -m pip check
.venv-smoke/bin/python scripts/check_minimal_install.py
```

On Windows use `.venv-smoke\Scripts\python` instead of `.venv-smoke/bin/python`
and provide the wheel's actual filename instead of the shell glob.

## Documentation and version gate (2.0.0)

`python scripts/check_release_docs.py` is an explicit CI gate. It checks that
`pyproject.toml`, the source-tree version fallback, and the dated CHANGELOG
section agree, and that all documentation Markdown links/anchors resolve and
Python snippets have valid syntax. The audit also verifies that the README,
security overview, 2.0 migration guide, and CHANGELOG upgrade checklist all
name the three security-related default changes (`strict_types=True`,
`block_private_ips=True`, and `on_source_error="deny"`). Runnable quickstart
examples are also executed by `tests/unit/docs/test_release_docs_2_0.py`.

This is a static/local audit, not a proof of semantic correctness of every
external framework snippet or a replacement for MkDocs building. Documentation
and examples must still be reviewed as the underlying public API changes.


### Release license metadata (PEP 639)

Distribution builds require `setuptools>=77.0.3`, use SPDX `MIT` in
`pyproject.toml`, and include the full `LICENSE` file in both wheel and sdist.
`python scripts/check_dist_artifacts.py dist` verifies the SPDX
`License-Expression`, `License-File` metadata, and the wheel's bundled
license file before publishing to PyPI. These metadata checks do not change
RBACX runtime behavior.

Wheel/sdist SPDX license metadata are parsed as package metadata headers,
not matched as raw lines; both LF and CRLF (Windows) line endings are valid.
