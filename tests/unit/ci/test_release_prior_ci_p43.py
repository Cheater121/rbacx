"""Release preflight must not trust a successful run from a different SHA/event/repo."""

from __future__ import annotations

import io
import json
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit

import pytest

from scripts import check_release_ci as gate

SHA = "b" * 40
REPO = "Cheater121/rbacx"


def run(**updates):
    data = {
        "head_sha": SHA,
        "event": "push",
        "head_branch": "main",
        "head_repository": {"full_name": REPO},
        "path": ".github/workflows/ci.yml@refs/heads/main",
        "created_at": "2026-12-01T10:00:00Z",
        "run_attempt": 1,
        "id": 800,
        "status": "completed",
        "conclusion": "success",
        "html_url": f"https://github.com/{REPO}/actions/runs/800",
    }
    data.update(updates)
    return data


def verify(runs):
    return gate.verify_runs({"workflow_runs": runs}, repository=REPO, sha=SHA)


def test_exact_successful_push_main_is_accepted():
    assert verify([run()]).endswith("/800")


@pytest.mark.parametrize(
    "mutation",
    [
        {"head_sha": "c" * 40},
        {"event": "pull_request"},
        {"event": "workflow_dispatch"},
        {"head_branch": "feature"},
        {"head_repository": {"full_name": "someone/fork"}},
        {"head_repository": None},
        {"path": ".github/workflows/other.yml@refs/heads/main"},
        {"path": ""},
    ],
)
def test_rejects_success_from_wrong_identity(mutation):
    with pytest.raises(ValueError, match="No trusted full CI"):
        verify([run(**mutation)])


@pytest.mark.parametrize("runs", [[], [None], ["not a run"]])
def test_no_trusted_runs_fails_closed(runs):
    with pytest.raises(ValueError, match="No trusted full CI"):
        verify(runs)


@pytest.mark.parametrize("response", [None, [], {}, {"workflow_runs": {}}, {"workflow_runs": None}])
def test_malformed_api_response_fails_closed(response):
    with pytest.raises(ValueError, match="Invalid GitHub Actions"):
        gate.verify_runs(response, repository=REPO, sha=SHA)


@pytest.mark.parametrize(
    "update",
    [
        {"status": "queued", "conclusion": None},
        {"status": "in_progress", "conclusion": None},
        {"status": "completed", "conclusion": "failure"},
        {"status": "completed", "conclusion": "cancelled"},
        {"status": "completed", "conclusion": "skipped"},
    ],
)
def test_incomplete_or_failed_ci_is_not_success(update):
    with pytest.raises(ValueError, match="not successful"):
        verify([run(**update)])


def test_newer_failure_overrides_older_success():
    older = run()
    newer = run(
        created_at="2026-12-02T10:00:00Z",
        id=801,
        conclusion="failure",
    )
    with pytest.raises(ValueError, match="not successful"):
        verify([older, newer])


def test_newer_success_overrides_older_failure():
    older = run(conclusion="failure")
    newer = run(
        created_at="2026-12-02T10:00:00Z",
        id=801,
        html_url=f"https://github.com/{REPO}/actions/runs/801",
    )
    assert verify([older, newer]).endswith("/801")


def test_latest_attempt_breaks_equal_date_tie():
    with pytest.raises(ValueError, match="not successful"):
        verify([run(), run(run_attempt=2, conclusion="failure")])


def test_latest_run_id_breaks_equal_date_and_attempt_ties():
    with pytest.raises(ValueError, match="not successful"):
        verify([run(), run(id=801, conclusion="failure")])


@pytest.mark.parametrize(
    "url", [None, "", "https://evil.example/800", "https://github.com/fork/runs/800"]
)
def test_invalid_run_url_is_rejected(url):
    with pytest.raises(ValueError, match="invalid GitHub URL"):
        verify([run(html_url=url)])


@pytest.mark.parametrize(
    ("repo", "sha", "token", "expected"),
    [
        ("bad", SHA, "token", "repository"),
        (REPO, "not-sha", "token", "SHA"),
        (REPO, SHA, "", "GITHUB_TOKEN"),
    ],
)
def test_bad_inputs_never_call_api(monkeypatch, repo, sha, token, expected):
    def forbidden(*args, **kwargs):
        raise AssertionError("Network must not be used")

    monkeypatch.setattr(gate, "urlopen", forbidden)
    with pytest.raises(ValueError, match=expected):
        gate.check_release_ci(repository=repo, sha=sha, token=token)


def jobs(**updates):
    job_list = [
        {"name": name, "status": "completed", "conclusion": "success"}
        for name in sorted(gate.REQUIRED_JOBS)
    ]
    data = {"jobs": job_list, "total_count": len(job_list)}
    data.update(updates)
    return data


def test_all_required_jobs_must_be_present_and_successful():
    gate.verify_jobs(jobs())
    with pytest.raises(ValueError, match="missing"):
        gate.verify_jobs(jobs(jobs=jobs()["jobs"][:-1], total_count=5))
    with pytest.raises(ValueError, match="incomplete"):
        gate.verify_jobs(jobs(total_count=100))
    with pytest.raises(ValueError, match="incomplete"):
        gate.verify_jobs(jobs(jobs=[], total_count=0))
    with pytest.raises(ValueError, match="missing"):
        gate.verify_jobs(jobs(jobs=jobs()["jobs"] * 2, total_count=12))
    with pytest.raises(ValueError, match="Invalid GitHub Actions job entry"):
        gate.verify_jobs(jobs(jobs=[None], total_count=1))


@pytest.mark.parametrize("bad", [None, [], {}, {"jobs": None}])
def test_malformed_jobs_payload_is_rejected(bad):
    with pytest.raises(ValueError, match="Invalid GitHub Actions jobs"):
        gate.verify_jobs(bad)


@pytest.mark.parametrize("conclusion", ["skipped", "failure", "cancelled"])
def test_skipped_or_failed_job_is_rejected(conclusion):
    data = jobs()
    data["jobs"][0]["conclusion"] = conclusion
    with pytest.raises(ValueError, match="did not succeed"):
        gate.verify_jobs(data)


def test_unfinished_job_is_rejected():
    data = jobs()
    data["jobs"][0]["status"] = "in_progress"
    with pytest.raises(ValueError, match="did not succeed"):
        gate.verify_jobs(data)


def test_api_request_filters_sha_branch_event_and_authorizes(monkeypatch):
    requests = []

    def fake_open(request, *, timeout):
        requests.append((request, timeout))
        if "/jobs?" in request.full_url:
            data = jobs()
        else:
            data = {"workflow_runs": [run()]}
        return io.BytesIO(json.dumps(data).encode())

    monkeypatch.setattr(gate, "urlopen", fake_open)
    assert gate.check_release_ci(repository=REPO, sha=SHA, token="secret").endswith("/800")
    assert len(requests) == 2
    request, timeout = requests[0]
    query = parse_qs(urlsplit(request.full_url).query)
    assert query == {"head_sha": [SHA], "event": ["push"], "branch": ["main"], "per_page": ["100"]}
    assert request.get_header("Authorization") == "Bearer secret"
    assert timeout == 20
    assert requests[1][0].full_url.endswith("/actions/runs/800/jobs?filter=latest&per_page=100")
    assert requests[1][0].get_header("Authorization") == "Bearer secret"


@pytest.mark.parametrize(
    "failure", [URLError("offline"), OSError("offline"), ValueError("bad JSON")]
)
def test_github_unavailable_fails_closed(monkeypatch, failure):
    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(gate, "urlopen", fail)
    with pytest.raises(ValueError, match="Cannot verify GitHub CI"):
        gate.check_release_ci(repository=REPO, sha=SHA, token="secret")


def test_cli_success_and_error(monkeypatch, capsys):
    monkeypatch.setattr(gate, "check_release_ci", lambda **kwargs: run()["html_url"])
    assert gate.main(["--repository", REPO, "--sha", SHA]) == 0
    assert "Release gate passed" in capsys.readouterr().out

    def reject(**kwargs):
        raise ValueError("CI failed")

    monkeypatch.setattr(gate, "check_release_ci", reject)
    assert gate.main(["--repository", REPO, "--sha", SHA]) == 1
    assert "Release gate blocked" in capsys.readouterr().err
