"""Prevent a GitHub Release from bypassing a completed same-SHA CI run."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.unit.ci.test_release_artifacts import _archives

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github/workflows"


def _workflow(filename: str) -> dict:
    # BaseLoader preserves the GitHub 'on' key (PyYAML's default YAML 1.1 treats it as True).
    value = yaml.load((WORKFLOWS / filename).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert isinstance(value, dict)
    return value


def test_release_requires_prior_ci_and_blocks_publish_until_verified():
    ci = _workflow("ci.yml")
    release = _workflow("release.yml")
    assert "workflow_call" in ci["on"]
    assert set(ci["jobs"]) >= {"test", "live-integrations"}
    assert "release" in release["on"]
    assert "published" in release["on"]["release"]["types"]
    assert "workflow_dispatch" in release["on"]
    assert set(ci["jobs"]) >= {"test", "live-integrations", "minimal-install"}
    assert ci["jobs"]["test"]["name"] == "test (${{ matrix.python-version }})"
    verify = release["jobs"]["verify"]
    assert verify["permissions"]["actions"] == "read"
    assert verify["outputs"]["commit_sha"] == "${{ steps.commit.outputs.sha }}"
    check = next(s for s in verify["steps"] if s.get("name", "").startswith("Require prior"))
    assert "scripts/check_release_ci.py" in check["run"]
    assert check["env"]["RBACX_COMMIT_SHA"] == "${{ steps.commit.outputs.sha }}"
    assert check["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    build = release["jobs"]["build"]
    assert build["steps"][0]["with"]["ref"] == "${{ needs.verify.outputs.commit_sha }}"
    assert any("scripts/check_minimal_install.py" in s.get("run", "") for s in build["steps"])
    assert release["jobs"]["build"]["needs"] == "verify"
    assert release["jobs"]["publish"]["needs"] == "build"


def test_minimal_ci_installs_only_wheel_and_runtime_dependencies():
    ci = _workflow("ci.yml")
    steps = ci["jobs"]["minimal-install"]["steps"]
    commands = "\n".join(step.get("run", "") for step in steps)
    assert "python -m build --wheel" in commands
    assert "python -m venv .venv-minimal" in commands
    assert "pip install dist/*.whl" in commands
    assert "python -m pip check" in commands
    assert "scripts/check_minimal_install.py" in commands
    assert ".[dev," not in commands
    assert "adapters-fastapi" not in commands
    assert "pytest" not in commands
    assert "mypy" not in commands


def test_publish_requires_release_event_and_minimal_oidc_permissions():
    release = _workflow("release.yml")
    jobs = release["jobs"]
    assert jobs["publish"]["if"] == "github.event_name == 'release'"
    assert jobs["verify"]["permissions"] == {"contents": "read", "actions": "read"}
    assert jobs["publish"]["permissions"]["id-token"] == "write"
    assert "id-token" not in release["permissions"]
    assert "id-token" not in jobs["build"].get("permissions", {})
    assert "actions" not in jobs["publish"]["permissions"]
    assert jobs["publish"]["environment"]["name"] == "pypi"
    assert jobs["publish"]["steps"][-1]["uses"] == "pypa/gh-action-pypi-publish@release/v1"


def test_build_checks_tag_from_event_without_shell_interpolation():
    release = _workflow("release.yml")
    steps = release["jobs"]["build"]["steps"]
    step = next(
        s for s in steps if s.get("name") == "Require release tag to match distribution version"
    )
    assert step["if"] == "github.event_name == 'release'"
    assert step["env"]["RBACX_RELEASE_TAG"] == "${{ github.event.release.tag_name }}"
    assert '--release-tag "$RBACX_RELEASE_TAG"' in step["run"]


def _audit(tmp_path: Path, tag: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/check_dist_artifacts.py"),
            str(tmp_path),
            "--release-tag",
            tag,
        ],
        check=False,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("tag", ["2.0.0", "v2.0.0"])
def test_release_tag_matching_version_is_accepted(tmp_path: Path, tag: str):
    _archives(tmp_path)
    result = _audit(tmp_path, tag)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tag", ["", "v2.0.1", "1.19.0", "main", "v2.0.0-hotfix"])
def test_mismatched_release_tag_is_rejected(tmp_path: Path, tag: str):
    _archives(tmp_path)
    result = _audit(tmp_path, tag)
    assert result.returncode == 1
    assert "does not match distribution version" in result.stderr
