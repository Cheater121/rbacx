"""Reject skipped, xfailed or failed tests in an exported pytest JUnit report.

Usage: python scripts/check_test_results.py test-results.xml
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from xml.etree import ElementTree


def check_report(path: Path) -> tuple[bool, str]:
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        return False, f"Unable to read pytest JUnit XML ({path}): {exc}"

    cases = list(root.iter("testcase"))
    if not cases:
        return False, "No test cases in JUnit XML: refusing to accept an empty test run"

    skipped = [case for case in cases if case.find("skipped") is not None]
    failed = [
        case for case in cases if case.find("failure") is not None or case.find("error") is not None
    ]
    if skipped or failed:
        examples = [
            f"{case.get('classname', '?')}.{case.get('name', '?')}"
            for case in (skipped + failed)[:8]
        ]
        return (
            False,
            f"Test suite is incomplete: {len(skipped)} skipped/xfail, "
            f"{len(failed)} failed/error out of {len(cases)}; "
            f"examples: {', '.join(examples)}",
        )

    return True, f"Complete test run: {len(cases)} passed, 0 skipped/xfail, 0 failures"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="pytest --junitxml output")
    args = parser.parse_args(argv)
    success, message = check_report(args.report)
    print(message, file=sys.stdout if success else sys.stderr)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
