"""S14/S15 regressions: OpenAPI security inheritance and AI installation metadata."""

import ast
import re
from pathlib import Path
from typing import Any

import pytest

from rbacx.ai._schema_parser import SchemaParser
from rbacx.ai.exceptions import SchemaParseError


def _document(
    version: int, *, security: Any = None, include_security: bool = False
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        ("openapi" if version == 3 else "swagger"): ("3.0.3" if version == 3 else "2.0"),
        "info": {"title": "Auth API", "version": "1.0"},
        "paths": {"/private": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    if include_security:
        doc["security"] = security
    return doc


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize(
    "requirements,expected",
    [
        ([{"bearerAuth": []}], True),
        ([{"oauth2": ["read:documents"]}], True),
        ([{"apiKey": []}], True),
        ([{"bearerAuth": [], "apiKey": []}], True),
        ([{"oauth2": ["read"]}, {"apiKey": []}], True),
        ([], False),
        ([{}], False),
        ([{"bearerAuth": []}, {}], False),
    ],
)
def test_global_security_requirements(
    version: int, requirements: list[dict[str, Any]], expected: bool
) -> None:
    doc = _document(version, security=requirements, include_security=True)
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is expected


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize(
    "global_security,operation_security,expected",
    [
        ([{"bearerAuth": []}], [], False),
        ([{"bearerAuth": []}], [{}], False),
        ([{"bearerAuth": []}], [{"apiKey": []}], True),
        ([], [{"bearerAuth": []}], True),
        ([], [], False),
    ],
)
def test_operation_security_overrides_document(
    version: int,
    global_security: list[dict[str, Any]],
    operation_security: list[dict[str, Any]],
    expected: bool,
) -> None:
    doc = _document(version, security=global_security, include_security=True)
    doc["paths"]["/private"]["get"]["security"] = operation_security
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is expected


@pytest.mark.parametrize("version", [2, 3])
def test_security_schemes_without_requirements_do_not_imply_auth(version: int) -> None:
    doc = _document(version)
    if version == 3:
        doc["components"] = {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
        }
    else:
        doc["securityDefinitions"] = {
            "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
        }
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is False


@pytest.mark.parametrize("version", [2, 3])
def test_header_heuristic_only_without_explicit_security(version: int) -> None:
    doc = _document(version)
    doc["paths"]["/private"]["get"]["parameters"] = [
        {"in": "header", "name": "x-api-key", "required": True},
    ]
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is True
    doc["security"] = []
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is False
    doc["paths"]["/private"]["get"]["security"] = [{"apiKey": []}]
    assert SchemaParser.parse(doc).endpoints[0].requires_auth is True


@pytest.mark.parametrize("version", [2, 3])
def test_prompt_reports_security_requirement(version: int) -> None:
    doc = _document(version, security=[{"bearerAuth": []}], include_security=True)
    prompt = SchemaParser.parse(doc).to_prompt_repr()
    assert "Auth required: yes" in prompt


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("bad_security", [None, "bearerAuth", {}, ["bearerAuth"], [None]])
def test_malformed_explicit_security_is_rejected(version: int, bad_security: Any) -> None:
    doc = _document(version, security=bad_security, include_security=True)
    with pytest.raises(SchemaParseError, match="security"):
        SchemaParser.parse(doc)


@pytest.mark.parametrize("version", [2, 3])
def test_malformed_operation_security_is_rejected(version: int) -> None:
    doc = _document(version)
    doc["paths"]["/private"]["get"]["security"] = "invalid"
    with pytest.raises(SchemaParseError, match="security"):
        SchemaParser.parse(doc)


def test_ai_extra_includes_schema_validation_dependency() -> None:
    """The safe_mode=True default must work after installing only rbacx[ai]."""
    pyproject = (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    section = pyproject.split("[project.optional-dependencies]", 1)[1].split("\n[", 1)[0]
    match = re.search(r"(?m)^ai\s*=\s*(\[[^\n]*\])", section)
    assert match is not None, "Missing ai extra in pyproject.toml"
    dependencies = ast.literal_eval(match.group(1))
    assert any(dep.startswith("jsonschema>=") for dep in dependencies)
