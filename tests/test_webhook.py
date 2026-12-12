import hashlib
import hmac
import json
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import app.main as webhook


SECRET = "test-webhook-secret"
TOKEN = "test-github-token"
URL = "/webhooks/github"


def make_payload(**overrides):
    payload = {
        "action": "opened",
        "number": 17,
        "repository": {
            "name": "codeguard",
            "owner": {"login": "test-owner"},
        },
        "pull_request": {"number": 17, "head": {"sha": "head456"}},
    }
    payload.update(overrides)
    return payload


def signed_headers(body, event="pull_request"):
    digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    return {
        "X-GitHub-Event": event,
        "X-Hub-Signature-256": f"sha256={digest}",
    }


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    with webhook._review_lock:
        webhook._reviews_in_progress.clear()
        webhook._completed_reviews.clear()
    return TestClient(webhook.app)


def test_valid_signature_queues_existing_pr_review(client, monkeypatch):
    github_client = Mock()
    review_service = Mock()
    github_client_factory = Mock(return_value=github_client)
    review_service_factory = Mock(return_value=review_service)
    monkeypatch.setattr(webhook, "GitHubClient", github_client_factory)
    monkeypatch.setattr(webhook, "PRReviewService", review_service_factory)

    body = json.dumps(make_payload()).encode()
    response = client.post(URL, content=body, headers=signed_headers(body))

    assert response.status_code == 202
    assert response.json() == {
        "status": "queued",
        "owner": "test-owner",
        "repo": "codeguard",
        "pull_request": 17,
    }
    github_client_factory.assert_called_once_with(TOKEN)
    review_service_factory.assert_called_once_with(github_client)
    review_service.review_pull_request.assert_called_once_with(
        "test-owner", "codeguard", 17, expected_head_sha="head456"
    )


def test_duplicate_webhook_does_not_repeat_review(client, monkeypatch):
    github_client = Mock()
    review_service = Mock()
    monkeypatch.setattr(webhook, "GitHubClient", Mock(return_value=github_client))
    monkeypatch.setattr(webhook, "PRReviewService", Mock(return_value=review_service))
    body = json.dumps(make_payload()).encode()

    first = client.post(URL, content=body, headers=signed_headers(body))
    retry = client.post(URL, content=body, headers=signed_headers(body))

    assert first.status_code == retry.status_code == 202
    review_service.review_pull_request.assert_called_once_with(
        "test-owner", "codeguard", 17, expected_head_sha="head456"
    )


def test_new_head_sha_is_reviewed_as_a_distinct_webhook(client, monkeypatch):
    github_client = Mock()
    review_service = Mock()
    monkeypatch.setattr(webhook, "GitHubClient", Mock(return_value=github_client))
    monkeypatch.setattr(webhook, "PRReviewService", Mock(return_value=review_service))

    for head_sha in ("head456", "next789"):
        body = json.dumps(
            make_payload(
                pull_request={"number": 17, "head": {"sha": head_sha}}
            )
        ).encode()
        response = client.post(URL, content=body, headers=signed_headers(body))
        assert response.status_code == 202

    assert review_service.review_pull_request.call_count == 2
    assert [
        call.kwargs["expected_head_sha"]
        for call in review_service.review_pull_request.call_args_list
    ] == ["head456", "next789"]


def test_invalid_signature_is_rejected(client, monkeypatch):
    review_service_factory = Mock()
    monkeypatch.setattr(webhook, "PRReviewService", review_service_factory)
    body = json.dumps(make_payload()).encode()
    headers = signed_headers(body)
    headers["X-Hub-Signature-256"] = "sha256=invalid"

    response = client.post(URL, content=body, headers=headers)

    assert response.status_code == 401
    review_service_factory.assert_not_called()


def test_missing_signature_is_rejected(client):
    body = json.dumps(make_payload()).encode()

    response = client.post(URL, content=body, headers={"X-GitHub-Event": "pull_request"})

    assert response.status_code == 401


def test_unsupported_event_is_ignored(client):
    body = json.dumps(make_payload()).encode()

    response = client.post(
        URL,
        content=body,
        headers=signed_headers(body, event="issues"),
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "ignored",
        "reason": "unsupported_event",
    }


def test_unsupported_pull_request_action_is_ignored(client):
    body = json.dumps(make_payload(action="closed")).encode()

    response = client.post(URL, content=body, headers=signed_headers(body))

    assert response.status_code == 200
    assert response.json() == {
        "status": "ignored",
        "reason": "unsupported_action",
    }


@pytest.mark.parametrize(
    "payload",
    [
        {"action": "opened", "number": 17},
        {
            "action": "opened",
            "number": 17,
            "repository": {"name": "codeguard"},
        },
        {
            "action": "opened",
            "number": 17,
            "repository": {
                "owner": {"login": "test-owner"},
            },
        },
        {
            "action": "opened",
            "number": 0,
            "repository": {
                "name": "codeguard",
                "owner": {"login": "test-owner"},
            },
        },
        {
            "action": "opened",
            "number": "17",
            "repository": {
                "name": "codeguard",
                "owner": {"login": "test-owner"},
            },
        },
        {
            "action": "opened",
            "number": 17,
            "repository": {
                "name": "../codeguard",
                "owner": {"login": "test-owner"},
            },
        },
        {
            "action": "opened",
            "number": 17,
            "repository": {
                "name": "codeguard",
                "owner": {"login": "test-owner"},
            },
            "pull_request": {"number": 17, "head": {"sha": ""}},
        },
    ],
)
def test_invalid_pull_request_information_is_rejected(client, payload):
    body = json.dumps(payload).encode()

    response = client.post(URL, content=body, headers=signed_headers(body))

    assert response.status_code == 400


def test_missing_configuration_is_reported_without_queueing(monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    body = json.dumps(make_payload()).encode()

    response = TestClient(webhook.app).post(
        URL,
        content=body,
        headers={"X-Hub-Signature-256": "sha256=not-verified"},
    )

    assert response.status_code == 503


def test_missing_github_token_is_reported_without_queueing(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    body = json.dumps(make_payload()).encode()

    response = TestClient(webhook.app).post(
        URL,
        content=body,
        headers=signed_headers(body),
    )

    assert response.status_code == 503


def test_review_failure_is_logged_without_credentials(client, monkeypatch, caplog):
    github_client = Mock()
    review_service = Mock()
    review_service.review_pull_request.side_effect = RuntimeError(
        "remote request failed"
    )
    monkeypatch.setattr(webhook, "GitHubClient", Mock(return_value=github_client))
    monkeypatch.setattr(webhook, "PRReviewService", Mock(return_value=review_service))
    body = json.dumps(make_payload()).encode()

    response = client.post(URL, content=body, headers=signed_headers(body))
    retry = client.post(URL, content=body, headers=signed_headers(body))

    assert response.status_code == retry.status_code == 202
    assert review_service.review_pull_request.call_count == 2
    assert "PR review failed for test-owner/codeguard#17 (RuntimeError)" in caplog.text
    assert TOKEN not in caplog.text
    assert SECRET not in caplog.text
