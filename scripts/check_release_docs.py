"""Check release version and local documentation references/examples.

Usage: python scripts/check_release_docs.py

No third-party dependencies are required. This is intentionally a *static*
documentation gate; runnable API examples are tested separately by Pytest.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"(?<!!)\[([^]]+)\]\(([^)]+)\)")
PYTHON_BLOCK = re.compile(r"```(?:python|py)\s*\n(.*?)\n```", re.DOTALL)
VERSION = re.compile(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$', re.MULTILINE)


def _slug(title: str) -> str:
    title = re.sub(r"<[^>]+>", "", title)
    title = title.replace("`", "")
    title = re.sub(r"[^\w\- ]", "", title.lower(), flags=re.UNICODE)
    return re.sub(r"\s+", "-", title.strip())


def _headings(source: str) -> set[str]:
    result: set[str] = set()
    count: dict[str, int] = {}
    for line in source.splitlines():
        match = re.match(r"^#{1,6}\s+(.+)", line)
        if match is None:
            continue
        heading = _slug(match.group(1))
        occurrence = count.get(heading, 0)
        count[heading] = occurrence + 1
        result.add(f"{heading}-{occurrence}" if occurrence else heading)
    return result


def _check_markdown(path: Path) -> list[str]:
    failures: list[str] = []
    source = path.read_text(encoding="utf-8")
    for match in PYTHON_BLOCK.finditer(source):
        try:
            ast.parse(match.group(1), filename=str(path))
        except SyntaxError as exc:
            failures.append(
                f"{path}: invalid Python example at line {source[:match.start()].count(chr(10)) + 1}: {exc.msg}"
            )

    for match in LINK.finditer(source):
        destination = match.group(2).split(" ", 1)[0].strip("<>")
        if not destination or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", destination):
            continue
        target, separator, anchor = destination.partition("#")
        resolved = (path.parent / target) if target else path
        if not resolved.is_file():
            failures.append(f"{path}: missing local link {destination}")
            continue
        if separator and anchor and anchor not in _headings(resolved.read_text(encoding="utf-8")):
            failures.append(f"{path}: missing anchor {destination}")
    return failures


SECURE_DEFAULTS = (
    "strict_types=True",
    "block_private_ips=True",
    'on_source_error="deny"',
)


def _check_secure_defaults(root: Path) -> list[str]:
    """Keep every upgrade-facing summary aligned with the three breaking defaults."""
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    upgrade = changelog.partition("### Upgrade checklist")[2].partition("## 1.18.0")[0]
    sections = {
        "CHANGELOG.md upgrade checklist": upgrade,
        "README.md migration notice": (root / "README.md")
        .read_text(encoding="utf-8")
        .split("## Installation", 1)[0],
        "docs/security.md security summary": (root / "docs/security.md")
        .read_text(encoding="utf-8")
        .split("- **AI policy prompts:**", 1)[0],
        "docs/migration_1_to_2.md default table": (root / "docs/migration_1_to_2.md")
        .read_text(encoding="utf-8")
        .split("**Strict types:**", 1)[0],
    }
    failures: list[str] = []
    for name, section in sections.items():
        for default in SECURE_DEFAULTS:
            if default not in section:
                failures.append(f"{name}: missing 2.0.0 secure default {default}")
    return failures


def check_release_docs(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    metadata = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = VERSION.search(metadata)
    if match is None:
        return ["pyproject.toml: expected a literal project version"]
    version = match.group(1)
    failures.extend(_check_secure_defaults(root))
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    if not re.search(
        rf"^## {re.escape(version)} — \d{{4}}-\d{{2}}-\d{{2}}$", changelog, re.MULTILINE
    ):
        failures.append(f"CHANGELOG.md: missing dated {version} release section")
    if "## 1.18.0" not in changelog:
        failures.append("CHANGELOG.md: missing previously released history")
    if re.search(r"\bS\d\d\b", changelog.split("## 1.18.0", 1)[0]):
        failures.append("CHANGELOG.md: internal ticket IDs remain in release notes")

    # Installed metadata is the primary version source; the fallback applies
    # to source trees without installed distribution metadata.
    runtime = (root / "src/rbacx/__init__.py").read_text(encoding="utf-8")
    if f'return "{version}"' not in runtime:
        failures.append("src/rbacx/__init__.py: source-tree fallback version mismatch")

    markdown = [root / "README.md", root / "API_STABILITY.md", root / "DEPRECATION.md"]
    markdown.extend(sorted((root / "docs").rglob("*.md")))
    for path in markdown:
        failures.extend(_check_markdown(path))

    mkdocs = (root / "mkdocs.yml").read_text(encoding="utf-8")
    if "migration_1_to_2.md" not in mkdocs:
        failures.append("mkdocs.yml: 2.0 migration guide missing from navigation")
    return failures


def main() -> int:
    failures = check_release_docs()
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    print("Release documentation audit passed: version, links, anchors, Python examples")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
