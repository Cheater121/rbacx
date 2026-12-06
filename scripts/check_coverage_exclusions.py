"""Enforce an explicit, reviewed baseline for coverage.py exclusion pragmas.

This does NOT make excluded code covered. The manifest is a debt register for
legacy exclusions; changing or adding an exclusion must be explicitly reviewed.

Usage: python scripts/check_coverage_exclusions.py
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PRAGMA = re.compile(r"#\s*pragma:\s*no\s+(cover|branch)\b")


def normalized_statement(line: str) -> str:
    match = PRAGMA.search(line)
    if match is None:
        return ""
    return " ".join(line[: match.start()].split())


def scan_pragmas(root: Path) -> Counter[tuple[str, str, str]]:
    result: Counter[tuple[str, str, str]] = Counter()
    for path in sorted((root / "src" / "rbacx").rglob("*.py")):
        relpath = path.relative_to(root).as_posix()
        for line in path.read_text(encoding="utf-8").splitlines():
            match = PRAGMA.search(line)
            if match is not None:
                result[(relpath, match.group(1), normalized_statement(line))] += 1
    return result


def parse_manifest(path: Path) -> Counter[tuple[str, str, str]]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if data.get("version") != 1 or not isinstance(data.get("entries"), list):
        raise ValueError("Invalid coverage exclusion manifest format")

    entries: Counter[tuple[str, str, str]] = Counter()
    for entry in data["entries"]:
        if not isinstance(entry, dict):
            raise ValueError("Invalid coverage exclusion entry")
        filepath = entry.get("path")
        kind = entry.get("kind")
        statement = entry.get("statement")
        count = entry.get("count")
        category = entry.get("category")
        if (
            not isinstance(filepath, str)
            or not filepath.startswith("src/rbacx/")
            or ".." in Path(filepath).parts
            or kind not in {"cover", "branch"}
            or not isinstance(statement, str)
            or not statement
            or type(count) is not int
            or count <= 0
            or category not in {"optional_integration", "error_recovery", "protocol", "entrypoint"}
        ):
            raise ValueError(f"Invalid coverage exclusion entry: {entry!r}")
        key = (filepath, kind, statement)
        if key in entries:
            raise ValueError(f"Duplicated coverage exclusion entry: {key!r}")
        entries[key] = count
    return entries


def verify(root: Path, manifest: Path) -> tuple[bool, str]:
    try:
        expected = parse_manifest(manifest)
        actual = scan_pragmas(root)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return False, f"Unable to verify coverage exclusions: {exc}"

    if actual == expected:
        return (
            True,
            f"Coverage exclusions audited: {sum(actual.values())} existing pragmas; 0 unreviewed changes",
        )

    added = actual - expected
    removed = expected - actual
    messages = [
        "Coverage exclusion baseline changed; review and update scripts/coverage_exclusions.json:"
    ]
    for key, count in sorted(added.items()):
        messages.append(f"  + {count}x {key[0]}: {key[2]} (# pragma: no {key[1]})")
    for key, count in sorted(removed.items()):
        messages.append(f"  - {count}x {key[0]}: {key[2]} (# pragma: no {key[1]})")
    return False, "\n".join(messages)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1], help="repository root"
    )
    parser.add_argument("--manifest", type=Path, help="override baseline for testing")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    manifest = args.manifest or root / "scripts" / "coverage_exclusions.json"
    success, message = verify(root, manifest)
    print(message, file=sys.stdout if success else sys.stderr)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
