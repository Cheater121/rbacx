"""Regression tests for the CI coverage and skip guards (S24)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / "scripts"


def run_script(name: str, *args: Path | str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / name), *(str(arg) for arg in args)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_coverage_baseline_matches_current_source():
    result = run_script("check_coverage_exclusions.py")
    assert result.returncode == 0, result.stderr
    assert "78 existing pragmas" in result.stdout


@pytest.mark.parametrize(
    ("body", "valid"),
    [
        ('<testsuite><testcase name="ok" /></testsuite>', True),
        ('<testsuite><testcase name="skipped"><skipped /></testcase></testsuite>', False),
        (
            '<testsuite><testcase name="xfail"><skipped type="pytest.xfail" /></testcase></testsuite>',
            False,
        ),
        ('<testsuite><testcase name="bad"><failure /></testcase></testsuite>', False),
        ('<testsuite><testcase name="bad"><error /></testcase></testsuite>', False),
        ("<testsuite></testsuite>", False),
        ("<garbage", False),
    ],
)
def test_skip_gate(tmp_path: Path, body: str, valid: bool):
    report = tmp_path / "test-results.xml"
    report.write_text(body, encoding="utf-8")
    result = run_script("check_test_results.py", report)
    assert (result.returncode == 0) is valid


def test_skip_gate_rejects_missing_report(tmp_path: Path):
    result = run_script("check_test_results.py", tmp_path / "missing.xml")
    assert result.returncode != 0


def test_coverage_audit_blocks_new_exclusion(tmp_path: Path):
    source = tmp_path / "src" / "rbacx" / "module.py"
    source.parent.mkdir(parents=True)
    source.write_text("x = 1  # pragma: no cover\n", encoding="utf-8")
    manifest = tmp_path / "baseline.json"
    manifest.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
    result = run_script("check_coverage_exclusions.py", "--root", tmp_path, "--manifest", manifest)
    assert result.returncode != 0
    assert "+ 1x" in result.stderr


def test_coverage_audit_rejects_unreviewed_changes(tmp_path: Path):
    source = tmp_path / "src" / "rbacx" / "module.py"
    source.parent.mkdir(parents=True)
    source.write_text("x = 1  # pragma: no cover\n", encoding="utf-8")
    manifest = tmp_path / "baseline.json"
    manifest.write_text(
        json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "path": "src/rbacx/module.py",
                        "kind": "cover",
                        "statement": "x = 2",
                        "count": 1,
                        "category": "error_recovery",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = run_script("check_coverage_exclusions.py", "--root", tmp_path, "--manifest", manifest)
    assert result.returncode != 0
    assert "+ 1x" in result.stderr
    assert "- 1x" in result.stderr


def test_coverage_audit_rejects_invalid_manifest(tmp_path: Path):
    source = tmp_path / "src" / "rbacx" / "module.py"
    source.parent.mkdir(parents=True)
    source.write_text("", encoding="utf-8")
    manifest = tmp_path / "baseline.json"
    manifest.write_text("{}", encoding="utf-8")
    result = run_script("check_coverage_exclusions.py", "--root", tmp_path, "--manifest", manifest)
    assert result.returncode != 0
    assert "Invalid coverage exclusion manifest" in result.stderr


def test_full_ci_enforces_100_percent_on_each_supported_python():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    badge_workflow = (ROOT / ".github" / "workflows" / "coverage-badge.yml").read_text(
        encoding="utf-8"
    )
    assert "['3.10', '3.11', '3.12', '3.13']" in workflow
    for contents in (workflow, badge_workflow):
        assert "--fail-under=100" in contents
        assert "check_test_results.py" in contents
        assert "xfail_strict=true" in contents
        assert "check_coverage_exclusions.py" in contents
        assert "rebac-spicedb" in contents
        assert "adapters-flask" in contents
        assert "rebac-openfga" in contents
        assert "tests," in contents
