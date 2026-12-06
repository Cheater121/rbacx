"""Release documentation: validate actual copy/paste APIs and static references."""

from __future__ import annotations

import ast
import importlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.check_release_docs import _check_markdown, check_release_docs

ROOT = Path(__file__).resolve().parents[3]


def _python_blocks(path: str) -> list[str]:
    markdown = (ROOT / path).read_text(encoding="utf-8")
    return re.findall(r"```python\s*\n(.*?)\n```", markdown, re.DOTALL)


def test_release_metadata_documentation_and_links_agree():
    assert check_release_docs(ROOT) == []
    assert re.search(
        r"^## 2\.0\.0 — 2026-12-07$",
        (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
        re.MULTILINE,
    )


def test_missing_document_link_and_bad_python_are_reported(tmp_path: Path):
    page = tmp_path / "broken.md"
    page.write_text("[missing](ghost.md)\n\n```python\nif:\n```\n", encoding="utf-8")
    failures = _check_markdown(page)
    assert any("missing local link" in failure for failure in failures)
    assert any("invalid Python" in failure for failure in failures)


def test_missing_anchor_is_reported(tmp_path: Path):
    page = tmp_path / "broken.md"
    page.write_text("# Available\n\n[missing](#not-available)\n", encoding="utf-8")
    assert any("missing anchor" in failure for failure in _check_markdown(page))


def test_documentation_landing_page_example_actually_permits():
    blocks = _python_blocks("docs/index.md")
    code = next(b for b in blocks if "result = Guard(policy).evaluate_sync" in b)
    namespace: dict[str, object] = {}
    exec(compile(code, "docs/index.md", "exec"), namespace)
    decision = namespace["result"]
    assert decision.allowed is True
    assert decision.effect == "permit"
    assert decision.rule_id == "allow_read_public"


def test_local_rebac_quickstart_actually_permits_owner():
    blocks = _python_blocks("docs/quickstart.md")
    initial = next(b for b in blocks if "store = InMemoryRelationshipStore()" in b)
    checking = next(b for b in blocks if "result = guard.evaluate_sync(" in b)
    namespace: dict[str, object] = {}
    exec(compile(initial, "docs/quickstart.md", "exec"), namespace)
    exec(compile(checking, "docs/quickstart.md", "exec"), namespace)
    assert namespace["result"].allowed is True


def test_readme_quickstart_matches_decision_attributes():
    blocks = _python_blocks("README.md")
    code = next(b for b in blocks if "d = g.evaluate_sync(" in b)
    namespace: dict[str, object] = {}
    exec(compile(code, "README.md", "exec"), namespace)
    assert namespace["d"].allowed is True
    assert namespace["d"].reason == "matched"


def test_previous_legacy_rebac_example_is_rejected():
    from rbacx import Guard
    from rbacx.core.engine import PolicyValidationError

    previous_example = {
        "id": "rebac-local-demo",
        "alg": "deny-overrides",
        "rules": [
            {
                "id": "can-read",
                "when": {"rel": "viewer"},
                "effect": "permit",
                "actions": ["document.read"],
                "resources": [{"type": "document"}],
            }
        ],
    }
    with pytest.raises(PolicyValidationError):
        Guard(previous_example)


def test_spicedb_documented_options_match_dataclass_fields():
    snippet = _python_blocks("docs/rebac/spicedb.md")[0]
    code = ast.parse(snippet)
    configured = {
        kw.arg
        for node in ast.walk(code)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "SpiceDBConfig"
        for kw in node.keywords
    }
    source = ast.parse((ROOT / "src/rbacx/rebac/spicedb.py").read_text(encoding="utf-8"))
    definition = next(
        cls for cls in source.body if isinstance(cls, ast.ClassDef) and cls.name == "SpiceDBConfig"
    )
    fields = {
        assignment.target.id
        for assignment in definition.body
        if isinstance(assignment, ast.AnnAssign) and isinstance(assignment.target, ast.Name)
    }
    assert configured <= fields
    assert "timeout_seconds" in configured
    assert "deadline_ms" not in configured


def test_openfga_and_spicedb_documented_batch_inputs_use_three_part_tuples():
    for path in ("docs/rebac/openfga.md", "docs/rebac/spicedb.md"):
        code = _python_blocks(path)[-1]
        example = ast.parse(code)
        lists = [
            node.value
            for node in ast.walk(example)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "pairs" for target in node.targets
            )
            and isinstance(node.value, ast.List)
        ]
        assert len(lists) == 1, path
        assert all(isinstance(item, ast.Tuple) and len(item.elts) == 3 for item in lists[0].elts)
        assert "list[bool]" in code


def test_optional_spicedb_provider_import_is_safe_without_optional_dependencies():
    program = """
import builtins
original = builtins.__import__
def deny_optional(name, *args, **kwargs):
    if name.startswith(('authzed', 'grpc', 'google.protobuf')):
        raise ImportError('test simulates missing optional packages')
    return original(name, *args, **kwargs)
builtins.__import__ = deny_optional
from rbacx.rebac.spicedb import SpiceDBChecker, SpiceDBConfig
try:
    SpiceDBChecker(SpiceDBConfig(endpoint='example:50051'))
except RuntimeError as exc:
    assert 'rebac-spicedb' in str(exc)
else:
    raise AssertionError('missing provider dependencies must be rejected')
"""
    result = subprocess.run(
        [sys.executable, "-c", program],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_documented_rbacx_imports_exist():
    """Keep code snippets aligned with exported public/optional module names."""
    documents = [ROOT / "README.md", *(ROOT / "docs").rglob("*.md")]
    for path in documents:
        for snippet in re.findall(
            r"```(?:python|py)\s*\n(.*?)\n```", path.read_text(encoding="utf-8"), re.DOTALL
        ):
            for node in ast.walk(ast.parse(snippet)):
                if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("rbacx"):
                    module = importlib.import_module(node.module)
                    for alias in node.names:
                        if alias.name == "*" or hasattr(module, alias.name):
                            continue
                        try:
                            submodule = importlib.util.find_spec(f"{node.module}.{alias.name}")
                        except (AttributeError, ModuleNotFoundError):
                            submodule = None
                        assert submodule is not None, f"{path}: {node.module}.{alias.name}"
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("rbacx"):
                            importlib.import_module(alias.name)
