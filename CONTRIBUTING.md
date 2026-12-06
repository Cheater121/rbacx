
# Contributing to RBACX

Thanks for your interest!

## Dev setup
```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,tests,yaml,adapters-fastapi,adapters-flask,adapters-drf,adapters-litestar,metrics,dates,http,s3,otel,validate,cache-redis,rebac-openfga,rebac-spicedb,ai,docs]'
pre-commit install
```

The `dev` extra includes `types-jsonschema` for Mypy checks of the mandatory
JSON Schema validator. If your environment predates this dependency update,
refresh it with `python -m pip install -e '.[dev]'` before running Mypy.

## Running checks
```bash
ruff check src
ruff format --check
mypy src
python scripts/check_coverage_exclusions.py
coverage run -m pytest -q -o xfail_strict=true --junitxml=test-results.xml
python scripts/check_test_results.py test-results.xml
coverage report --show-missing --fail-under=100
```

The full test environment must produce zero skips and 100% coverage of the
configured statements and branches. The 78 existing `# pragma: no cover`
exclusions are explicitly inventoried and must not grow without review.
See [CI and coverage](docs/ci.md) for the audit limitations and commands.

## Commit style
- Follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Keep PRs small and focused; include tests and docs where possible.

## Code of Conduct
This project follows the Contributor Covenant v2.1. See `CODE_OF_CONDUCT.md`.


### Live service integration CI (patch 32)

The default test suite does not launch external services. To run real Redis,
OpenFGA, SpiceDB and S3-compatible protocol tests locally, follow
`docs/ci.md` and use the Docker stack in `.github/integration/docker-compose.yml`.
The `CI / live-integrations` job is a separate required check; never replace it
with mocked tests or mark missing services as skipped.

## Release artifact validation

Build from the complete repository (not from an incremental patch archive).
Tests can create `__pycache__` directories in `src/`; these must not enter the
source distribution or the universal wheel. `MANIFEST.in` excludes compiled
bytecode, and CI verifies the resulting files:

```bash
python -m build
python scripts/check_dist_artifacts.py dist
```

The same artifact check is required by the release workflow. It also checks
that `py.typed`, JSON Schema, and bundled AI prompt files are present and that
the wheel/sdist versions match. The check is not a substitute for installing
the built wheel and running smoke tests in a clean environment.


## Publishing through GitHub Releases

Publish a GitHub Release on a tag matching the version in `pyproject.toml`
(`X.Y.Z` or `vX.Y.Z`). First merge the release commit to protected `main`
and confirm that a complete CI **push** run has succeeded on that exact SHA,
including Python 3.10–3.13, live services, zero skips and 100% coverage.
The `Release` workflow verifies the successful GitHub Actions run and each
mandatory job by exact SHA without reinstalling integration SDKs. It then
checks artifact versions, installs the wheel in a clean minimal venv, and
uploads via the existing PyPI Trusted Publisher. `workflow_dispatch` validates
and builds but cannot publish. Never upload an unchecked local wheel to PyPI;
see `docs/ci.md` for the release checklist.
