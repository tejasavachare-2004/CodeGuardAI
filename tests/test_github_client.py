
import pytest
import base64
from unittest.mock import Mock, patch

from integrations.github_client import GitHubClient


def test_github_client_requires_token():
    with pytest.raises(ValueError, match="GitHub token is required"):
        GitHubClient("")


@patch("integrations.github_client.httpx.get")
def test_get_pull_request(mock_get):
    mock_response = Mock()

    mock_response.json.return_value = {
        "number": 1,
        "title": "Add login feature",
        "state": "open",
        "user": {"login": "test-user"},
    }

    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    client = GitHubClient("fake-token")

    result = client.get_pull_request(
        "test-owner",
        "test-repo",
        1,
    )

    assert result["number"] == 1
    assert result["title"] == "Add login feature"
    assert result["state"] == "open"

    mock_get.assert_called_once()


@patch("integrations.github_client.httpx.get")
def test_get_pull_request_files(mock_get):
    first_response = Mock()

    first_response.json.return_value = [
        {
            "filename": "main.py",
            "status": "modified",
            "additions": 5,
            "deletions": 2,
            "patch": "@@ -1,2 +1,5 @@",
        }
    ]

    first_response.raise_for_status.return_value = None

    second_response = Mock()
    second_response.json.return_value = []
    second_response.raise_for_status.return_value = None

    mock_get.side_effect = [
        first_response,
        second_response,
    ]

    client = GitHubClient("fake-token")

    result = client.get_pull_request_files(
        "test-owner",
        "test-repo",
        1,
    )

    assert len(result) == 1
    assert result[0]["filename"] == "main.py"
    assert result[0]["status"] == "modified"
    assert result[0]["patch"] == "@@ -1,2 +1,5 @@"

    assert mock_get.call_count == 2


@patch("integrations.github_client.httpx.get")
def test_get_pull_request_files_pagination(mock_get):
    first_response = Mock()
    first_response.json.return_value = [
        {"filename": "main.py", "patch": "first patch"}
    ]
    first_response.raise_for_status.return_value = None

    second_response = Mock()
    second_response.json.return_value = [
        {"filename": "utils.py", "patch": "second patch"}
    ]
    second_response.raise_for_status.return_value = None

    third_response = Mock()
    third_response.json.return_value = []
    third_response.raise_for_status.return_value = None

    mock_get.side_effect = [
        first_response,
        second_response,
        third_response,
    ]

    client = GitHubClient("fake-token")

    result = client.get_pull_request_files(
        "test-owner",
        "test-repo",
        1,
    )

    assert len(result) == 2
    assert result[0]["filename"] == "main.py"
    assert result[1]["filename"] == "utils.py"
    assert mock_get.call_count == 3


@patch("integrations.github_client.httpx.get")
def test_get_pull_request_api_error(mock_get):
    mock_response = Mock()

    mock_response.raise_for_status.side_effect = (
        Exception("GitHub API error")
    )

    mock_get.return_value = mock_response

    client = GitHubClient("fake-token")

    with pytest.raises(Exception, match="GitHub API error"):
        client.get_pull_request(
            "test-owner",
            "test-repo",
            1,
        )

@patch("integrations.github_client.httpx.get")
def test_get_file_content(mock_get):
    source_code = "def hello():\n    return 'Hello World'\n"

    mock_response = Mock()
    mock_response.json.return_value = {
        "type": "file",
        "encoding": "base64",
        "content": base64.b64encode(
            source_code.encode("utf-8")
        ).decode("utf-8"),
    }

    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    client = GitHubClient("fake-token")

    result = client.get_file_content(
        "test-owner",
        "test-repo",
        "src/my file.py",
        "head456",
    )

    assert result == source_code

    call_args = mock_get.call_args

    assert call_args.args[0].endswith("/contents/src/my%20file.py")
    assert call_args.kwargs["params"] == {"ref": "head456"}


@patch("integrations.github_client.httpx.get")
@pytest.mark.parametrize(
    ("file_data", "message"),
    [
        ({"type": "dir", "encoding": "base64"}, "Expected a file"),
        ({"type": "file", "encoding": "utf-8"}, "Unsupported file encoding"),
    ],
)
def test_get_file_content_rejects_non_file_or_unsupported_encoding(
    mock_get, file_data, message
):
    mock_response = Mock()
    mock_response.json.return_value = file_data
    mock_response.raise_for_status.return_value = None
    mock_get.return_value = mock_response

    client = GitHubClient("fake-token")

    with pytest.raises(ValueError, match=message):
        client.get_file_content("test-owner", "test-repo", "main.py", "head456")


@patch("integrations.github_client.httpx.post")
def test_submit_pull_request_review(mock_post):
    mock_response = Mock()
    mock_response.json.return_value = {"id": 123, "state": "COMMENTED"}
    mock_response.raise_for_status.return_value = None
    mock_post.return_value = mock_response

    client = GitHubClient("fake-token")
    comments = [
        {
            "path": "src/main.py",
            "line": 4,
            "side": "RIGHT",
            "body": "**[HIGH] Code Reviewer**\n\nUse a safer API.",
        }
    ]

    result = client.submit_pull_request_review(
        "test-owner",
        "test-repo",
        17,
        "head456",
        "CodeGuard AI review",
        comments,
    )

    assert result == {"id": 123, "state": "COMMENTED"}
    mock_post.assert_called_once_with(
        "https://api.github.com/repos/test-owner/test-repo/pulls/17/reviews",
        headers=client.headers,
        json={
            "commit_id": "head456",
            "body": "CodeGuard AI review",
            "event": "COMMENT",
            "comments": comments,
        },
        timeout=client.timeout,
    )


@patch("integrations.github_client.httpx.post")
def test_submit_pull_request_review_propagates_api_errors(mock_post):
    mock_response = Mock()
    mock_response.raise_for_status.side_effect = RuntimeError("GitHub API error")
    mock_post.return_value = mock_response

    client = GitHubClient("fake-token")

    with pytest.raises(RuntimeError, match="GitHub API error"):
        client.submit_pull_request_review(
            "test-owner", "test-repo", 17, "head456", "Review", []
        )


@patch("integrations.github_client.httpx.stream")
def test_download_repository_archive_streams_the_requested_ref(mock_stream, tmp_path):
    response = Mock()
    response.iter_bytes.return_value = [b"archive-", b"contents"]
    response.raise_for_status.return_value = None
    mock_stream.return_value.__enter__.return_value = response

    destination = tmp_path / "repository.tar.gz"
    client = GitHubClient("fake-token")

    client.download_repository_archive(
        "test-owner",
        "test-repo",
        "head456",
        destination,
    )

    assert destination.read_bytes() == b"archive-contents"
    request = mock_stream.call_args
    assert request.args == (
        "GET",
        "https://api.github.com/repos/test-owner/test-repo/tarball/head456",
    )
    assert request.kwargs["follow_redirects"] is True
    response.raise_for_status.assert_called_once()