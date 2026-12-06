"""The dated 2.0 migration notices must not silently omit a breaking default."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.check_release_docs import SECURE_DEFAULTS, _check_secure_defaults

ROOT = Path(__file__).resolve().parents[3]


def test_real_release_docs_reconcile_three_breaking_defaults():
    assert _check_secure_defaults(ROOT) == []


@pytest.mark.parametrize("default", SECURE_DEFAULTS)
@pytest.mark.parametrize(
    "path",
    [
        "CHANGELOG.md",
        "README.md",
        "docs/security.md",
        "docs/migration_1_to_2.md",
    ],
)
def test_release_docs_audit_rejects_missing_default_in_each_summary(
    tmp_path: Path, default: str, path: str
):
    for filename, terminator in [
        ("CHANGELOG.md", "## 1.18.0"),
        ("README.md", "## Installation"),
        ("docs/security.md", "- **AI policy prompts:**"),
        ("docs/migration_1_to_2.md", "**Strict types:**"),
    ]:
        target = tmp_path / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        contents = " ".join(SECURE_DEFAULTS)
        if filename == "CHANGELOG.md":
            contents = "### Upgrade checklist\n" + contents
        contents += "\n" + terminator + "\n"
        if filename == path:
            contents = contents.replace(default, "<removed>", 1)
        target.write_text(contents, encoding="utf-8")
    section_names = {
        "CHANGELOG.md": "upgrade checklist",
        "README.md": "migration notice",
        "docs/security.md": "security summary",
        "docs/migration_1_to_2.md": "default table",
    }
    assert _check_secure_defaults(tmp_path) == [
        f"{path} {section_names[path]}: missing 2.0.0 secure default {default}"
    ]


def test_release_docs_audit_rejects_missing_upgrade_checklist(tmp_path: Path):
    for filename in ("README.md", "CHANGELOG.md", "docs/security.md", "docs/migration_1_to_2.md"):
        target = tmp_path / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(" ".join(SECURE_DEFAULTS), encoding="utf-8")
    assert _check_secure_defaults(tmp_path) == [
        f"CHANGELOG.md upgrade checklist: missing 2.0.0 secure default {default}"
        for default in SECURE_DEFAULTS
    ]
