"""The release lint gate must use the same Ruff as pre-commit."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def test_ruff_is_pinned_and_matches_precommit():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    hooks = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    pinned = re.search(r'"ruff==(\d+\.\d+\.\d+)"', pyproject)
    assert pinned is not None, "Unpinned Ruff can change lint results across environments"
    assert f"rev: v{pinned.group(1)}" in hooks
    assert "ruff check src" in ci
