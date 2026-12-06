"""Smoke-test a built RBACX wheel installed without any optional extras.

Run with the Python interpreter in a fresh virtual environment after pip
installs only the wheel and its declared base dependencies.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import sys
from importlib.metadata import version

OPTIONAL = (
    "fastapi",
    "flask",
    "django",
    "rest_framework",
    "litestar",
    "boto3",
    "openai",
    "authzed",
    "prometheus_client",
    "redis",
)


def main() -> None:
    for module in OPTIONAL:
        if importlib.util.find_spec(module) is not None:
            raise AssertionError(f"Optional SDK unexpectedly installed: {module}")

    import rbacx
    from rbacx import Action, Guard, Resource, Subject

    assert version("rbacx") == rbacx.__version__
    for name in rbacx.__all__:
        assert hasattr(rbacx, name), f"Missing public root export: {name}"
    for module in ("core", "adapters", "storage", "obligations"):
        assert getattr(rbacx, module) is importlib.import_module(f"rbacx.{module}")

    for module in OPTIONAL:
        assert module not in sys.modules, f"Root import eagerly loaded optional SDK: {module}"

    policy = {
        "rules": [
            {"id": "read", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}
        ]
    }
    guard = Guard(policy)
    actor, resource = Subject("alice"), Resource("doc")
    assert guard.evaluate_sync(actor, Action("read"), resource).allowed
    assert not guard.evaluate_sync(actor, Action("delete"), resource).allowed
    assert not Guard({}).evaluate_sync(actor, Action("read"), resource).allowed

    # Guard the explicitly accepted RBACX 2.0.0 security defaults.
    parameters = inspect.signature(rbacx.HotReloader).parameters
    assert parameters["on_source_error"].default == "deny"
    assert parameters["max_staleness"].default is None
    print(f"Minimal wheel smoke passed: RBACX {rbacx.__version__}, no optional SDKs")


if __name__ == "__main__":
    main()
