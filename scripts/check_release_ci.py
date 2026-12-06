"""Require a successful complete CI push run on main for the exact release commit.

This preflight intentionally calls GitHub's workflow-runs API instead of
reinstalling optional integration SDKs during a PyPI release. It fails closed
when GitHub is unavailable, the response is malformed, or the latest relevant
CI run is incomplete/unsuccessful.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any
from urllib.parse import urlencode
from urllib.request import Request, urlopen

CI_WORKFLOW = ".github/workflows/ci.yml"
REQUIRED_JOBS = {
    "test (3.10)",
    "test (3.11)",
    "test (3.12)",
    "test (3.13)",
    "live-integrations",
    "minimal-install",
}


def verify_runs(payload: Any, *, repository: str, sha: str) -> str:
    """Return the verified run URL, or reject an unverified commit."""
    if not isinstance(payload, dict) or not isinstance(payload.get("workflow_runs"), list):
        raise ValueError("Invalid GitHub Actions workflow-runs response")

    candidates = []
    for run in payload["workflow_runs"]:
        if not isinstance(run, dict):
            continue
        head_repo = run.get("head_repository")
        if (
            run.get("head_sha") == sha
            and run.get("event") == "push"
            and run.get("head_branch") == "main"
            and isinstance(head_repo, dict)
            and head_repo.get("full_name") == repository
            and str(run.get("path", "")).split("@", 1)[0] == CI_WORKFLOW
        ):
            candidates.append(run)

    if not candidates:
        raise ValueError(f"No trusted full CI push run on main for release commit {sha}")

    # The API normally sorts newest first. Be explicit so a later failed run
    # cannot be hidden behind an earlier successful one for the same SHA.
    latest = max(
        candidates,
        key=lambda run: (
            str(run.get("created_at", "")),
            int(run.get("run_attempt", 0)),
            int(run.get("id", 0)),
        ),
    )
    if latest.get("status") != "completed" or latest.get("conclusion") != "success":
        raise ValueError(
            f"Latest CI run for {sha} is not successful: "
            f"status={latest.get('status')!r}, conclusion={latest.get('conclusion')!r}"
        )
    url = latest.get("html_url")
    if url != f"https://github.com/{repository}/actions/runs/{latest.get('id')}":
        raise ValueError("CI run has an invalid GitHub URL")
    return url


def verify_jobs(payload: Any) -> None:
    """Reject skipped/missing CI jobs even if the workflow conclusion is success."""
    if not isinstance(payload, dict) or not isinstance(payload.get("jobs"), list):
        raise ValueError("Invalid GitHub Actions jobs response")
    jobs = payload["jobs"]
    if not jobs or payload.get("total_count") != len(jobs):
        raise ValueError("CI jobs list is empty or incomplete")
    if any(not isinstance(job, dict) for job in jobs):
        raise ValueError("Invalid GitHub Actions job entry")
    names = [job.get("name") for job in jobs]
    if len(set(names)) != len(names) or not REQUIRED_JOBS.issubset(names):
        raise ValueError("Full CI is missing one or more required jobs")
    for job in jobs:
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            raise ValueError(
                f"CI job {job.get('name')!r} did not succeed: "
                f"{job.get('status')!r}/{job.get('conclusion')!r}"
            )


def fetch_json(url: str, *, token: str) -> Any:
    request = Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "rbacx-release-gate",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            return json.load(response)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot verify GitHub CI: {type(exc).__name__}") from exc


def check_release_ci(*, repository: str, sha: str, token: str) -> str:
    """Read CI history from GitHub using a read-only Actions permission."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Invalid GitHub repository identifier")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        raise ValueError("Expected a full 40-character commit SHA")
    if not token:
        raise ValueError("GITHUB_TOKEN is required to verify release CI")

    query = urlencode({"head_sha": sha, "event": "push", "branch": "main", "per_page": 100})
    base = f"https://api.github.com/repos/{repository}"
    run_url = verify_runs(
        fetch_json(f"{base}/actions/workflows/ci.yml/runs?{query}", token=token),
        repository=repository,
        sha=sha,
    )
    run_id = run_url.rsplit("/", 1)[1]
    jobs_url = f"{base}/actions/runs/{run_id}/jobs?filter=latest&per_page=100"
    verify_jobs(fetch_json(jobs_url, token=token))
    return run_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, help="owner/repository")
    parser.add_argument("--sha", required=True, help="Checked-out commit SHA")
    args = parser.parse_args(argv)
    try:
        url = check_release_ci(
            repository=args.repository,
            sha=args.sha,
            token=os.environ.get("GITHUB_TOKEN", ""),
        )
    except ValueError as exc:
        print(f"Release gate blocked: {exc}", file=sys.stderr)
        return 1
    print(f"Release gate passed: completed full CI for exact commit {args.sha}: {url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
