# CI and coverage policy

RBACX tests are run on Python 3.10, 3.11, 3.12, and 3.13. Every CI matrix job
installs the full test environment, including **all optional integrations**
(Flask, Django/DRF, FastAPI, Litestar, OpenFGA, SpiceDB, OpenAI, etc.).
A successful run requires:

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

## GitHub Release → PyPI: mandatory verification gate

`.github/workflows/release.yml` still publishes to PyPI automatically when a
GitHub Release is **published**. Before building a distributable, it now calls
`.github/workflows/ci.yml` as a reusable workflow. This re-runs both mandatory
CI jobs on the **release tag's commit**: the Python 3.10–3.13 matrix (Ruff,
Mypy, all tests, zero skips/xfail, 100% measured statement+branch coverage)
and the real Redis/OpenFGA/SpiceDB/S3 integration suite. A failing job blocks
build and upload. This does **not** rely on a passing CI run from a different
commit or event.

After CI passes, the build step verifies wheel/sdist contents, then checks the
GitHub Release tag against the distribution version (`1.2.3` and `v1.2.3`
are both accepted). An incorrect tag blocks publication; a version is not
silently inferred from the tag. A manual `workflow_dispatch` runs verification
and packaging but **never** the PyPI publish job. Publishing retains the
`pypi` environment and OIDC Trusted Publisher identity; only the publish job
has `id-token: write`.

To release: commit/test all changes, update the version and CHANGELOG, tag the
same commit with the corresponding version, then publish the GitHub Release.
Avoid publishing a release from an old commit. No local `twine upload` is
needed. The PyPI Trusted Publisher settings must continue to reference
`.github/workflows/release.yml` and the `pypi` environment. To validate tag
matching locally:

```bash
python -m build
python scripts/check_dist_artifacts.py dist --release-tag vX.Y.Z
```

This gate protects only the GitHub Actions path. Maintainers should also
protect the default branch and require review for release workflow changes.

## Documentation and version gate (2.0.0)

`python scripts/check_release_docs.py` is an explicit CI gate. It checks that
`pyproject.toml`, the source-tree version fallback, and the unreleased CHANGELOG
section agree, and that all documentation Markdown links/anchors resolve and
Python snippets have valid syntax. Runnable quickstart examples are also
executed by `tests/unit/docs/test_release_docs_2_0.py`.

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
