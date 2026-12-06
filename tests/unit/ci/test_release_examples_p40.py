"""Runnable examples and local Docker demos must match the v2 public API.

External OpenFGA/SpiceDB network checks remain in tests_live/. These checks
exercise executable local demos and lint the configuration of remote demos.
"""

import inspect
import runpy
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("examples/basic_quickstart.py", "True matched"),
        ("examples/conditions_time.py", "True matched"),
        ("examples/hotreload_file.py", "after: deny"),
        ("examples/policyset.py", "permit matched"),
        ("examples/rebac/rebac_local_demo.py", "allowed = True"),
        ("examples/rebac/rebac_local_demo_with_helper.py", "allowed=True"),
        ("examples/rebac/rebac_more_realistic_demo.py", "True"),
        ("examples/logging/decision_logger_demo.py", "Done."),
    ],
)
def test_standalone_examples_run_as_documented(path: str, expected: str) -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / path)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert expected in result.stdout


def test_benchmark_smoke_with_small_policy():
    data = runpy.run_path(str(ROOT / "bench/bench_pdp.py"))
    result = data["run"](2, 2)
    assert result["allowed"] is True
    assert set(result) == {"p50", "avg", "p90", "allowed"}
    assert all(result[field] >= 0 for field in ("p50", "avg", "p90"))


@pytest.mark.parametrize("size,iters", [(0, 1), (-1, 1), (1, 1), (2, 0), (2, -3)])
def test_benchmark_rejects_nonpositive_values(size: int, iters: int):
    data = runpy.run_path(str(ROOT / "bench/bench_pdp.py"))
    with pytest.raises(ValueError):
        data["run"](size, iters)


@pytest.mark.parametrize("args", [("--sizes", "0"), ("--iters", "0")])
def test_benchmark_cli_rejects_invalid_values(args: tuple[str, str]):
    result = subprocess.run(
        [sys.executable, str(ROOT / "bench/bench_pdp.py"), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "error:" in result.stderr


def test_async_django_example_uses_public_coroutine_marker():
    module = runpy.run_path(str(ROOT / "examples/async_django_demo/async_rbacx_demo/middleware.py"))
    middleware_cls = module["XRoleDemoMiddleware"]

    async def dummy_response(request):
        return request.demo_role

    instance = middleware_cls(dummy_response)
    # Python 3.10/3.11's inspect.iscoroutinefunction() does not recognize
    # the marker used by Django/asgiref for async callable instances.
    try:
        from asgiref.sync import iscoroutinefunction
    except ImportError:
        # On Python 3.12+, the stdlib marker works without the optional Django extra.
        iscoroutinefunction = inspect.iscoroutinefunction

    assert inspect.iscoroutinefunction(instance.__call__)
    assert iscoroutinefunction(instance)
    import asyncio

    req = SimpleNamespace(headers={"X-Role": "admin"}, META={})
    assert asyncio.run(instance(req)) == "admin"


def test_openfga_parent_edges_use_direct_objects_not_usersets():
    config = yaml.safe_load(
        (ROOT / "deploy/compose/openfga/store.fga.yaml").read_text(encoding="utf-8")
    )
    parents = {t["object"]: t["user"] for t in config["tuples"] if t["relation"] == "parent"}
    assert parents == {"camera:cam1": "site:site1", "clip:clip1": "camera:cam1"}
    assert "define parent: [site]" in config["model"]
    assert "define parent: [camera]" in config["model"]


def test_local_demo_compose_ports_bind_only_to_loopback():
    for path in sorted((ROOT / "deploy/compose").glob("*/docker-compose.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert data["services"]
        for name, service in data["services"].items():
            for port in service.get("ports", []):
                assert isinstance(port, str)
                assert port.startswith("127.0.0.1:"), f"{path}: {name} publishes {port}"


def test_metrics_stack_requires_explicit_grafana_password():
    data = yaml.safe_load(
        (ROOT / "deploy/compose/metrics/docker-compose.yml").read_text(encoding="utf-8")
    )
    grafana = data["services"]["grafana"]
    settings = grafana["environment"]
    assert any("RBACX_GRAFANA_ADMIN_PASSWORD:?" in v for v in settings)
    assert not any(v == "GF_SECURITY_ADMIN_PASSWORD=admin" for v in settings)


def test_fastapi_ai_demo_does_not_expose_policy_by_default(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    monkeypatch.syspath_prepend(str(ROOT))
    from examples.ai_fastapi_demo import app as demo

    monkeypatch.delenv("RBACX_AI_API_KEY", raising=False)
    monkeypatch.delenv("RBACX_DEMO_SHOW_POLICY", raising=False)
    demo._guard.set_policy(demo._FALLBACK_POLICY)
    demo._generated_policy = None
    with TestClient(demo.app) as client:
        assert client.get("/policy").status_code == 404
        assert client.get("/documents").status_code == 403
        assert client.get("/documents", headers={"X-Role": "viewer"}).status_code == 200
        assert client.post("/documents", headers={"X-Role": "viewer"}).status_code == 403
        assert client.get("/reports/monthly", headers={"X-Role": "viewer"}).status_code == 403
        assert client.get("/reports/monthly", headers={"X-Role": "admin"}).status_code == 200
        monkeypatch.setenv("RBACX_DEMO_SHOW_POLICY", "1")
        assert client.get("/policy").status_code == 200


def test_fastapi_ai_demo_updates_original_guard_dependency(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.syspath_prepend(str(ROOT))
    from examples.ai_fastapi_demo import app as demo

    guard_before = demo._guard
    demo._guard.set_policy(demo._FALLBACK_POLICY)
    demo._generated_policy = None
    monkeypatch.delenv("RBACX_DEMO_SHOW_POLICY", raising=False)

    restricted = {
        "rules": [
            {
                "id": "only-admin",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "document"},
                "roles": ["admin"],
            }
        ]
    }

    async def generated(schema):
        return restricted

    monkeypatch.setattr(demo, "_generate_policy", generated)
    try:
        with TestClient(demo.app) as client:
            assert demo._guard is guard_before
            assert client.get("/documents", headers={"X-Role": "viewer"}).status_code == 403
            assert client.get("/documents", headers={"X-Role": "admin"}).status_code == 200
    finally:
        demo._guard.set_policy(demo._FALLBACK_POLICY)
        demo._generated_policy = None


def test_ai_demo_requires_key_before_making_network_request(monkeypatch):
    monkeypatch.delenv("RBACX_AI_API_KEY", raising=False)
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples/ai_demo/demo.py")],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "RBACX_AI_API_KEY" in result.stderr


def test_litestar_demo_lifecycle_callbacks_are_zero_argument():
    # Use a minimal framework stand-in, so this contract is checked even when
    # the optional Litestar SDK is not installed in the current environment.
    code = """
import inspect
import sys
import types

litestar = types.ModuleType('litestar')
litestar.get = lambda *args, **kwargs: lambda func: func

class Litestar:
    def __init__(self, **kwargs):
        self.on_startup = kwargs['on_startup']
        self.on_shutdown = kwargs['on_shutdown']

litestar.Litestar = Litestar
sys.modules['litestar'] = litestar

di = types.ModuleType('litestar.di')
di.Provide = lambda func, **kwargs: func
sys.modules['litestar.di'] = di

middleware = types.ModuleType('litestar.middleware')
middleware.DefineMiddleware = lambda *args, **kwargs: None
sys.modules['litestar.middleware'] = middleware

from examples.litestar_demo.app import app, reloader

assert len(app.on_startup) == 1
assert len(app.on_shutdown) == 1
for callback in [*app.on_startup, *app.on_shutdown]:
    assert not inspect.signature(callback).parameters

app.on_startup[0]()
assert reloader.diagnostics.polling
app.on_shutdown[0]()
assert not reloader.diagnostics.polling
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_litestar_demo_health_registered_and_asgi_mode_inject():
    try:
        distribution("litestar")
    except PackageNotFoundError:
        pytest.skip("Litestar is not installed in this partial test environment")

    code = """
from litestar.testing import TestClient
from examples.litestar_demo.app import app, reloader
with TestClient(app=app) as client:
    assert reloader.diagnostics.polling  # lifespan startup actually started the worker
    assert client.get('/health').status_code == 200
    assert client.get('/health').json() == {'ok': True}
assert not reloader.diagnostics.polling  # lifespan shutdown stopped the worker
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "project",
    [
        "examples/django_demo/manage.py",
        "examples/drf_demo/manage.py",
        "examples/async_django_demo/manage.py",
    ],
)
def test_django_demo_project_configuration(project: str):
    try:
        distribution("django")
    except PackageNotFoundError:
        pytest.skip("Django is not installed in this partial test environment")
    result = subprocess.run(
        [sys.executable, str(ROOT / project), "check"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_plain_fastapi_demo_enforces_route(monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    monkeypatch.syspath_prepend(str(ROOT))
    from examples.fastapi_demo.app import app

    with TestClient(app) as client:
        assert client.get("/ping").status_code == 200
        assert client.get("/doc").status_code == 200


def test_plain_flask_demo_enforces_route(monkeypatch):
    try:
        distribution("flask")
    except PackageNotFoundError:
        pytest.skip("Flask is not installed in this partial test environment")
    monkeypatch.syspath_prepend(str(ROOT))
    from examples.flask_demo.app import app

    with app.test_client() as client:
        assert client.get("/ping").status_code == 200
        assert client.get("/doc").status_code == 200


def test_checked_in_example_policies_remain_valid():
    import json

    from rbacx import Guard

    paths = sorted((ROOT / "examples").rglob("*.json"))
    assert paths
    for path in paths:
        if path.name.startswith("bad_policy"):
            continue
        policy = json.loads(path.read_text(encoding="utf-8"))
        Guard(policy)


def test_deliberately_bad_policy_example_stays_invalid():
    import json

    from rbacx import Guard
    from rbacx.core.engine import PolicyValidationError

    path = ROOT / "examples/policies/bad_policy.json"
    with pytest.raises(PolicyValidationError):
        Guard(json.loads(path.read_text(encoding="utf-8")))


def test_spicedb_demo_uses_configurable_development_token():
    source = (ROOT / "deploy/compose/spicedb/demo.py").read_text(encoding="utf-8")
    assert 'os.getenv("SPICEDB_PRESHARED_KEY", "rbacx-dev-secret")' in source
    assert (ROOT / "deploy/compose/spicedb/README.md").is_file()


def test_openfga_demo_server_and_cli_images_are_pinned():
    config = yaml.safe_load(
        (ROOT / "deploy/compose/openfga/docker-compose.yml").read_text(encoding="utf-8")
    )
    images = [service["image"] for service in config["services"].values()]
    assert images == ["openfga/openfga:v1.18.2", "openfga/cli:v0.7.20"]
