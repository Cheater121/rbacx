"""Public imports must work without earlier test imports masking missing exports."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_api_imports_in_fresh_interpreter():
    """The root namespace advertises these subpackages as real attributes."""
    code = """
import importlib
import sys
import rbacx

# Root import must never pull in optional integration SDKs.
for optional in ("fastapi", "flask", "django", "litestar", "authzed", "httpx", "boto3", "openai"):
    assert optional not in sys.modules, f"Eager optional dependency: {optional}"

expected = (
    "Guard", "Subject", "Action", "Resource", "Context", "Decision",
    "RuleTrace", "HotReloader", "load_policy", "core", "adapters",
    "storage", "obligations", "__version__",
)
assert set(expected) == set(rbacx.__all__)
for name in expected:
    assert hasattr(rbacx, name), f"Missing public import: rbacx.{name}"
for name in ("core", "adapters", "storage", "obligations"):
    assert getattr(rbacx, name) is importlib.import_module("rbacx." + name)

from rbacx import *
for name in expected:
    assert name in globals(), f"Wildcard import omitted {name}"
"""
    env = os.environ.copy()
    root_src = str(ROOT / "src")
    env["PYTHONPATH"] = root_src + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
