
import hashlib
import hmac
import io
import json
import tarfile
from pathlib import Path
from unittest.mock import Mock

from fastapi.testclient import TestClient

import app.main as webhook
import integrations.pr_review_service as pr_review_service
import orchestrator.graph as review_graph


SECRET = "test-webhook-secret"
TOKEN = "test-github-token"
URL = "/webhooks/github"


def _write_repository_archive(destination: Path, files: dict[str, str]) -> None:
    with tarfile.open(destination, mode="w:gz") as archive:
        root = "test-repo-head456"

        root_info = tarfile.TarInfo(f"{root}/")
        root_info.type = tarfile.DIRTYPE
        archive.addfile(root_info)

        for filename, code in files.items():
            contents = code.encode("utf-8")
            member = tarfile.TarInfo(f"{root}/{filename}")
            member.size = len(contents)
            archive.addfile(member, io.BytesIO(contents))


def test_signed_webhook_runs_pr_review_and_publishes_comment(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)

    # Reset webhook deduplication state.
    with webhook._review_lock:
        webhook._reviews_in_progress.clear()
        webhook._completed_reviews.clear()

    source_code = (
        "def greet():\n"
        "    return 'hello'\n"
    )

    # Simulated GitHub API client.
    github_client = Mock()

    github_client.get_pull_request.return_value = {
        "title": "Add greeting function",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {
            "ref": "feature/greeting",
            "sha": "head456",
        },
    }

    github_client.get_pull_request_files.return_value = [
        {
            "filename": "src/module.py",
            "status": "modified",
            "additions": 1,
            "deletions": 0,
            "patch": (
                "@@ -1,1 +1,2 @@\n"
                " def greet():\n"
                "+    return 'hello'\n"
            ),
        }
    ]

    github_client.get_file_content.return_value = source_code

    github_client.download_repository_archive.side_effect = (
        lambda _owner, _repo, _ref, destination:
        _write_repository_archive(
            destination,
            {"src/module.py": source_code},
        )
    )

    # Simulated AI finding.
    finding = {
        "file": "src/module.py",
        "line": 2,
        "severity": "HIGH",
        "title": "Example review finding",
        "description": "Example issue detected in the changed code.",
        "recommendation": "Consider improving this implementation.",
        "reported_by": "code_reviewer",
    }

    statuses = {
        agent: "SUCCESS"
        for agent in review_graph.AGENT_NAMES
    }

    review_result = {
        "all_findings": [finding],
        "errors": {},
        "summary": {
            "agent_statuses": statuses,
            "partial_agents": 0,
            "warnings": [],
        },
    }

    # Replace only the external GitHub client and AI review execution.
    monkeypatch.setattr(
        webhook,
        "GitHubClient",
        Mock(return_value=github_client),
    )

    monkeypatch.setattr(
        pr_review_service,
        "run_review",
        Mock(return_value=review_result),
    )

    payload = {
        "action": "opened",
        "number": 17,
        "repository": {
            "name": "test-repo",
            "owner": {"login": "test-owner"},
        },
        "pull_request": {
            "number": 17,
            "head": {"sha": "head456"},
        },
    }

    body = json.dumps(payload).encode("utf-8")

    signature = hmac.new(
        SECRET.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()

    headers = {
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": f"sha256={signature}",
        "Content-Type": "application/json",
    }

    # Send the signed webhook through the real FastAPI endpoint.
    client = TestClient(webhook.app)
    response = client.post(URL, content=body, headers=headers)

    assert response.status_code == 202

    # Verify that the real PR service fetched the PR and source.
    github_client.get_pull_request.assert_called_once_with(
        "test-owner", "test-repo", 17
    )

    github_client.get_file_content.assert_called_once_with(
        "test-owner",
        "test-repo",
        "src/module.py",
        "head456",
    )

    github_client.download_repository_archive.assert_called_once()

    # Verify that the real PR service published an inline review.
    github_client.submit_pull_request_review.assert_called_once()

    review_call = github_client.submit_pull_request_review.call_args
    args = review_call.args

    assert args[0] == "test-owner"
    assert args[1] == "test-repo"
    assert args[2] == 17
    assert args[3] == "head456"

    comments = args[5]

    assert len(comments) == 1
    assert comments[0]["path"] == "src/module.py"
    assert comments[0]["line"] == 2
    assert comments[0]["side"] == "RIGHT"

    assert "Example review finding" in comments[0]["body"]

    # Verify webhook processing completed successfully.
    assert (
        "test-owner",
        "test-repo",
        17,
        "head456",
    ) in webhook._completed_reviews
