
import io
import tarfile
from pathlib import Path
from unittest.mock import Mock

import pytest

import orchestrator.graph as review_graph
import integrations.pr_review_service as pr_review_service
from integrations.pr_review_service import PRReviewService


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


def _mock_review_client(changed_files, source_files):
    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Review changed modules",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {"ref": "feature/review", "sha": "head456"},
    }
    github_client.get_pull_request_files.return_value = changed_files
    github_client.get_file_content.side_effect = (
        lambda _owner, _repo, filename, _ref: source_files[filename]
    )
    github_client.download_repository_archive.side_effect = (
        lambda _owner, _repo, _ref, destination: _write_repository_archive(
            destination, source_files
        )
    )
    return github_client


def _review_result(findings, statuses=None, errors=None, warnings=None):
    if statuses is None:
        statuses = {agent: "SUCCESS" for agent in review_graph.AGENT_NAMES}
    return {
        "all_findings": findings,
        "errors": errors or {},
        "summary": {
            "agent_statuses": statuses,
            "partial_agents": sum(
                status == "PARTIAL" for status in statuses.values()
            ),
            "warnings": warnings or [],
        },
    }


def test_prepare_pull_request():
    github_client = Mock()

    github_client.get_pull_request.return_value = {
        "title": "Add login feature",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {
            "ref": "main",
            "sha": "base123",
        },
        "head": {
            "ref": "feature/login",
            "sha": "head456",
        },
    }

    github_client.get_pull_request_files.return_value = [
        {
            "filename": "main.py",
            "status": "modified",
            "additions": 2,
            "deletions": 0,
            "patch": """@@ -1,2 +1,4 @@
 def login():
+    username = "admin"
+    password = "secret"
     return True
""",
        },
        {
            "filename": "README.md",
            "status": "modified",
            "additions": 1,
            "deletions": 0,
            "patch": "+Updated documentation",
        },
    ]
    source_code = 'def login():\n    return True\n'
    github_client.get_file_content.return_value = source_code

    service = PRReviewService(github_client)

    result = service.prepare_pull_request(
        "test-owner",
        "test-repo",
        1,
    )

    assert result["pr_number"] == 1
    assert result["title"] == "Add login feature"
    assert result["author"] == "test-user"

    assert result["base_branch"] == "main"
    assert result["head_branch"] == "feature/login"

    assert result["total_changed_files"] == 2

    # Unsupported and deleted files should not be reviewed.
    assert len(result["python_files"]) == 1

    python_file = result["python_files"][0]

    assert python_file["filename"] == "main.py"
    assert python_file["code"] == source_code
    assert python_file["changed_lines"] == [2, 3]
    assert python_file["changed_ranges"] == [(2, 3)]

    assert python_file["base_sha"] == "base123"
    assert python_file["head_sha"] == "head456"

    github_client.get_pull_request.assert_called_once()
    github_client.get_pull_request_files.assert_called_once()
    github_client.get_file_content.assert_called_once_with(
        "test-owner",
        "test-repo",
        "main.py",
        "head456",
    )


def test_prepare_pull_request_without_python_files():
    github_client = Mock()

    github_client.get_pull_request.return_value = {
        "title": "Update documentation",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {
            "ref": "main",
            "sha": "base123",
        },
        "head": {
            "ref": "feature/docs",
            "sha": "head456",
        },
    }

    github_client.get_pull_request_files.return_value = [
        {
            "filename": "README.md",
            "status": "modified",
            "additions": 5,
            "deletions": 0,
        },
        {
            "filename": "config.json",
            "status": "added",
            "additions": 3,
            "deletions": 0,
        },
    ]

    service = PRReviewService(github_client)

    result = service.prepare_pull_request(
        "test-owner",
        "test-repo",
        2,
    )

    assert result["total_changed_files"] == 2
    assert result["python_files"] == []


def test_prepare_pull_request_does_not_fetch_deleted_python_file():
    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Remove old module",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {"ref": "feature/remove-module", "sha": "head456"},
    }
    github_client.get_pull_request_files.return_value = [
        {
            "filename": "old_module.py",
            "status": "removed",
            "additions": 0,
            "deletions": 10,
            "patch": "@@ -1,2 +0,0 @@\n-old code\n",
        },
    ]

    result = PRReviewService(github_client).prepare_pull_request(
        "test-owner", "test-repo", 3
    )

    assert len(result["python_files"]) == 1
    deleted_file = result["python_files"][0]
    assert deleted_file["filename"] == "old_module.py"
    assert deleted_file["status"] == "removed"
    assert deleted_file["head_sha"] == "head456"
    assert "code" not in deleted_file
    github_client.get_file_content.assert_not_called()


def test_prepare_pull_request_propagates_source_retrieval_errors():
    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Update module",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {"ref": "feature/update-module", "sha": "head456"},
    }
    github_client.get_pull_request_files.return_value = [
        {"filename": "module.py", "status": "modified", "patch": ""}
    ]
    github_client.get_file_content.side_effect = RuntimeError("GitHub API unavailable")

    with pytest.raises(RuntimeError, match="GitHub API unavailable"):
        PRReviewService(github_client).prepare_pull_request(
            "test-owner", "test-repo", 4
        )

    github_client.get_file_content.assert_called_once_with(
        "test-owner", "test-repo", "module.py", "head456"
    )


def test_review_pull_request_uses_pr_source_and_full_head_snapshot(
    monkeypatch,
):
    target_filename = "app/controllers/users_controller.py"
    target_code = (
        "from app.repositories.users_repository import get_user\n\n"
        "def show(uid):\n"
        "    return get_user(uid)\n"
    )
    repository_files = {
        target_filename: target_code,
        "app/__init__.py": "",
        "app/controllers/__init__.py": "",
        "app/repositories/__init__.py": "",
        "app/repositories/users_repository.py": (
            "def get_user(uid):\n    return None\n"
        ),
    }

    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Route controller through repository",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {
            "ref": "feature/repository",
            "sha": "head456",
            "repo": {
                "name": "fork-repo",
                "owner": {"login": "fork-owner"},
            },
        },
    }
    github_client.get_pull_request_files.return_value = [
        {
            "filename": target_filename,
            "status": "modified",
            "additions": 1,
            "deletions": 1,
            "patch": (
                "@@ -1 +1 @@\n"
                "-from app.services.users_service import get_user\n"
                "+from app.repositories.users_repository import get_user\n"
            ),
        }
    ]
    github_client.get_file_content.return_value = target_code
    snapshot_args = {}

    def download_archive(owner, repo, ref, destination):
        snapshot_args.update(owner=owner, repo=repo, ref=ref)
        _write_repository_archive(destination, repository_files)

    github_client.download_repository_archive.side_effect = download_archive

    observed = {}

    def capture_code_review(self, code, filename="input.py", changed_lines=None):
        observed["code_reviewer"] = (code, filename, changed_lines)
        return {"findings": []}

    def capture_security_review(
        self, code, filename="input.py", changed_lines=None
    ):
        observed["security_agent"] = (code, filename, changed_lines)
        return {"findings": []}

    real_style_analyze = review_graph.StyleAgent.analyze

    def capture_style_review(self, file_path):
        path = Path(file_path)
        observed["style_path"] = path
        observed["style_code"] = path.read_text(encoding="utf-8")
        return real_style_analyze(self, file_path)

    real_architecture_review = review_graph.ArchitectureAgent.review

    def capture_architecture_review(
        self, file_path, code=None, changed_lines=None
    ):
        observed["architecture_root"] = self.repo_root
        observed["architecture_context_file_exists"] = (
            self.repo_root / "app/repositories/users_repository.py"
        ).is_file()
        observed["architecture_changed_lines"] = changed_lines
        return real_architecture_review(self, file_path, code, changed_lines)

    monkeypatch.setattr(review_graph.CodeReviewer, "review", capture_code_review)
    monkeypatch.setattr(review_graph.SecurityAgent, "review", capture_security_review)
    monkeypatch.setattr(review_graph.StyleAgent, "analyze", capture_style_review)
    monkeypatch.setattr(
        review_graph.ArchitectureAgent, "review", capture_architecture_review
    )

    result = PRReviewService(github_client).review_pull_request(
        "test-owner",
        "test-repo",
        5,
        use_llm=False,
    )

    assert snapshot_args == {
        "owner": "fork-owner",
        "repo": "fork-repo",
        "ref": "head456",
    }
    github_client.get_file_content.assert_called_once_with(
        "fork-owner",
        "fork-repo",
        target_filename,
        "head456",
    )
    assert observed["code_reviewer"] == (
        target_code,
        target_filename,
        frozenset({1}),
    )
    assert observed["security_agent"] == (
        target_code,
        target_filename,
        frozenset({1}),
    )
    assert observed["style_code"] == target_code
    assert observed["style_path"].is_file() is False
    assert observed["architecture_context_file_exists"] is True
    assert observed["architecture_changed_lines"] == frozenset({1})

    architecture_report = result["file_reviews"][target_filename][
        "architecture_report"
    ]
    skipped_layer = next(
        finding for finding in architecture_report["findings"]
        if finding["title"] == "Layer Skipped"
    )
    assert skipped_layer["related_files"] == [
        "app/repositories/users_repository.py"
    ]
    assert not observed["architecture_root"].exists()


def test_review_pull_request_cleans_temporary_snapshot_after_error():
    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Update module",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {"ref": "feature/update", "sha": "head456"},
    }
    github_client.get_pull_request_files.return_value = [
        {"filename": "module.py", "status": "modified", "patch": ""}
    ]
    github_client.get_file_content.return_value = "value = 1\n"
    temporary_roots = []

    def fail_download(_owner, _repo, _ref, destination):
        temporary_roots.append(destination.parent)
        raise RuntimeError("archive download failed")

    github_client.download_repository_archive.side_effect = fail_download

    with pytest.raises(RuntimeError, match="archive download failed"):
        PRReviewService(github_client).review_pull_request(
            "test-owner", "test-repo", 6
        )

    assert len(temporary_roots) == 1
    assert not temporary_roots[0].exists()


def test_review_pull_request_rejects_archive_path_traversal():
    github_client = Mock()
    github_client.get_pull_request.return_value = {
        "title": "Update module",
        "state": "open",
        "user": {"login": "test-user"},
        "base": {"ref": "main", "sha": "base123"},
        "head": {"ref": "feature/update", "sha": "head456"},
    }
    github_client.get_pull_request_files.return_value = [
        {"filename": "module.py", "status": "modified", "patch": ""}
    ]
    github_client.get_file_content.return_value = "value = 1\n"

    def write_unsafe_archive(_owner, _repo, _ref, destination):
        with tarfile.open(destination, mode="w:gz") as archive:
            member = tarfile.TarInfo("test-repo-head456/../../outside.py")
            contents = b"value = 1\n"
            member.size = len(contents)
            archive.addfile(member, io.BytesIO(contents))

    github_client.download_repository_archive.side_effect = write_unsafe_archive

    with pytest.raises(ValueError, match="Unsafe repository archive path"):
        PRReviewService(github_client).review_pull_request(
            "test-owner", "test-repo", 7
        )


def test_review_pull_request_consolidates_findings_and_agent_statuses(monkeypatch):
    source_files = {
        "a.py": "value = 1\n",
        "b.py": "value = 2\n",
        "clean.py": "value = 3\n",
    }
    changed_files = [
        {
            "filename": filename,
            "status": "modified",
            "patch": "@@ -1 +1 @@\n-value = 0\n+value = 1\n",
        }
        for filename in source_files
    ]
    first_findings = [
        {
            "id": "security-a",
            "reported_by": "security_agent",
            "file": "a.py",
            "line": 3,
            "title": "SQL injection vulnerability detected",
            "message": "SQL injection vulnerability detected",
            "severity": "HIGH",
            "confidence": 0.9,
            "cwe": "CWE-89",
        },
        {
            "id": "reviewer-a",
            "reported_by": "code_reviewer",
            "file": "a.py",
            "line": 3,
            "title": "SQL injection vulnerability detected",
            "message": "SQL injection vulnerability detected",
            "severity": "HIGH",
            "confidence": 85,
            "cwe": "CWE-89",
        },
        {
            "id": "style-a",
            "reported_by": "style_agent",
            "file": "temporary-snapshot/a.py",
            "line": 3,
            "title": "SQL injection vulnerability detected",
            "message": "SQL injection vulnerability detected",
            "severity": "HIGH",
        },
        {
            "id": "medium-a",
            "reported_by": "style_agent",
            "file": "a.py",
            "line": 4,
            "title": "Missing required function documentation",
            "message": "Missing required function documentation",
            "severity": "MEDIUM",
        },
    ]
    second_findings = [
        {
            "id": "security-b",
            "reported_by": "security_agent",
            "file": "b.py",
            "line": 3,
            "title": "SQL injection vulnerability detected",
            "message": "SQL injection vulnerability detected",
            "severity": "HIGH",
            "confidence": 0.9,
            "cwe": "CWE-89",
        },
        {
            "id": "critical-b",
            "reported_by": "security_agent",
            "file": "b.py",
            "line": 9,
            "title": "Remote code execution vulnerability",
            "message": "Remote code execution vulnerability",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "cwe": "CWE-78",
        },
    ]
    second_statuses = {
        "code_reviewer": "SUCCESS",
        "security_agent": "FAILED",
        "style_agent": "PARTIAL",
        "architecture_agent": "SUCCESS",
    }
    file_results = {
        "a.py": _review_result(first_findings),
        "b.py": _review_result(
            second_findings,
            statuses=second_statuses,
            errors={
                "security_agent": "RuntimeError: scanner failed",
                "style_agent": "PartialReviewError: bounded source",
            },
            warnings=["one file warning"],
        ),
        "clean.py": _review_result([]),
    }
    github_client = _mock_review_client(changed_files, source_files)

    def fake_run_review(repo_root, file_path, **kwargs):
        assert kwargs["source_code"] == source_files[file_path]
        assert kwargs["changed_lines"] == [1]
        return file_results[file_path]

    monkeypatch.setattr(pr_review_service, "run_review", fake_run_review)

    result = PRReviewService(github_client).review_pull_request(
        "test-owner", "test-repo", 8
    )

    findings = result["all_findings"]
    assert len(findings) == 4
    assert findings[0]["severity"] == "CRITICAL"
    assert result["summary"]["findings_by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 1,
    }
    assert {finding["file"] for finding in findings} == {"a.py", "b.py"}
    assert all(finding["line"] in {3, 4, 9} for finding in findings)

    same_file_duplicate = next(
        finding for finding in findings
        if finding["file"] == "a.py" and finding["line"] == 3
    )
    assert set(same_file_duplicate["reported_by"]) == {
        "security_agent",
        "code_reviewer",
        "style_agent",
    }
    assert sum(finding["file"] == "b.py" for finding in findings) == 2
    assert result["file_reviews"]["a.py"] is file_results["a.py"]
    assert result["file_reviews"]["b.py"] is file_results["b.py"]

    summary = result["summary"]
    assert summary["agent_statuses"] == {
        "code_reviewer": "SUCCESS",
        "security_agent": "FAILED",
        "style_agent": "PARTIAL",
        "architecture_agent": "SUCCESS",
    }
    assert summary["agent_execution_counts"]["security_agent"] == {
        "SUCCESS": 2,
        "PARTIAL": 0,
        "FAILED": 1,
    }
    assert summary["successful_agents"] == 10
    assert summary["partial_agents"] == 1
    assert summary["failed_agents"] == 1
    assert summary["agent_runs"] == 12
    assert result["reviewed_files"] == 3
    assert result["failed_files"] == 0
    assert result["file_reviews"]["clean.py"]["all_findings"] == []
    assert result["errors"]["b.py"]["security_agent"] == (
        "RuntimeError: scanner failed"
    )
    assert summary["warnings"] == ["b.py: one file warning"]


def test_review_pull_request_publishes_inline_and_summary_findings(monkeypatch):
    filename = "src/module.py"
    source_code = "first = 1\nsecond = 2\nthird = 3\n"
    changed_files = [
        {
            "filename": filename,
            "status": "modified",
            "patch": "@@ -1,2 +1,2 @@\n first = 1\n-second = 2\n+second = 4\n",
        }
    ]
    findings = [
        {
            "id": "inline",
            "reported_by": ["code_reviewer", "security_agent"],
            "file": filename,
            "line": 2,
            "title": "Unsafe value",
            "message": "The changed line uses an unsafe value.",
            "severity": "HIGH",
            "recommendation": "Validate the value before use.",
        },
        {
            "id": "unchanged",
            "reported_by": "style_agent",
            "file": filename,
            "line": 1,
            "title": "Existing style issue",
            "message": "This issue is on an unchanged line.",
            "severity": "MEDIUM",
        },
        {
            "id": "unlocated",
            "reported_by": "architecture_agent",
            "file": filename,
            "line": None,
            "title": "Unlocated architecture finding",
            "message": "This finding has no valid line number.",
            "severity": "LOW",
        },
    ]
    github_client = _mock_review_client(changed_files, {filename: source_code})
    monkeypatch.setattr(
        pr_review_service,
        "run_review",
        lambda *_args, **_kwargs: _review_result(findings),
    )

    result = PRReviewService(github_client).review_pull_request(
        "test-owner", "test-repo", 11
    )

    github_client.submit_pull_request_review.assert_called_once()
    call = github_client.submit_pull_request_review.call_args
    assert call.args[:4] == ("test-owner", "test-repo", 11, "head456")
    body = call.args[4]
    comments = call.args[5]
    assert len(comments) == 1
    assert comments[0] == {
        "path": filename,
        "line": 2,
        "side": "RIGHT",
        "body": (
            "**[HIGH] Unsafe value**\n\n"
            "**Agent:** Code Reviewer, Security Agent\n\n"
            "The changed line uses an unsafe value.\n\n"
            "**Suggested fix:**\n\nValidate the value before use."
        ),
    }
    assert "2 could not be attached to a changed line" in body
    assert "This issue is on an unchanged line." in body
    assert "This finding has no valid line number." in body
    assert result["github_review"] == {
        "status": "published",
        "inline_comments": 1,
        "summary_findings": 2,
    }


def test_review_pull_request_keeps_summary_only_findings_out_of_inline_comments(
    monkeypatch,
):
    filename = "module.py"
    source_code = "value = 1\n"
    github_client = _mock_review_client(
        [{"filename": filename, "status": "modified", "patch": ""}],
        {filename: source_code},
    )
    findings = [{
        "id": "no-diff-line",
        "reported_by": "security_agent",
        "file": filename,
        "line": 1,
        "title": "Unanchored security issue",
        "message": "The diff did not provide an attachable line.",
        "severity": "HIGH",
        "recommendation": "Review the changed file.",
    }]
    monkeypatch.setattr(
        pr_review_service,
        "run_review",
        lambda *_args, **_kwargs: _review_result(findings),
    )

    PRReviewService(github_client).review_pull_request(
        "test-owner", "test-repo", 12
    )

    call = github_client.submit_pull_request_review.call_args
    assert call.args[5] == []
    assert "Unanchored security issue" in call.args[4]
    assert "Review the changed file." in call.args[4]


def test_review_pull_request_skips_publishing_when_there_are_no_findings(
    monkeypatch,
):
    filename = "clean.py"
    source_code = "value = 1\n"
    github_client = _mock_review_client(
        [{"filename": filename, "status": "modified", "patch": "@@ -1 +1 @@\n-value = 0\n+value = 1\n"}],
        {filename: source_code},
    )
    monkeypatch.setattr(
        pr_review_service,
        "run_review",
        lambda *_args, **_kwargs: _review_result([]),
    )

    result = PRReviewService(github_client).review_pull_request(
        "test-owner", "test-repo", 13
    )

    github_client.submit_pull_request_review.assert_not_called()
    assert result["github_review"] == {
        "status": "skipped",
        "reason": "no_findings",
        "inline_comments": 0,
        "summary_findings": 0,
    }


def test_review_pull_request_propagates_github_review_submission_failure(
    monkeypatch,
):
    filename = "module.py"
    source_code = "value = 1\n"
    github_client = _mock_review_client(
        [{"filename": filename, "status": "modified", "patch": "@@ -1 +1 @@\n-value = 0\n+value = 1\n"}],
        {filename: source_code},
    )
    github_client.submit_pull_request_review.side_effect = RuntimeError(
        "GitHub API unavailable"
    )
    finding = {
        "id": "finding",
        "reported_by": "security_agent",
        "file": filename,
        "line": 1,
        "title": "Unsafe value",
        "message": "Potentially unsafe value.",
        "severity": "HIGH",
    }
    monkeypatch.setattr(
        pr_review_service,
        "run_review",
        lambda *_args, **_kwargs: _review_result([finding]),
    )

    with pytest.raises(RuntimeError, match="GitHub API unavailable"):
        PRReviewService(github_client).review_pull_request(
            "test-owner", "test-repo", 14
        )


def test_review_pull_request_rejects_changed_head_before_publishing():
    github_client = _mock_review_client([], {})

    with pytest.raises(ValueError, match="head changed"):
        PRReviewService(github_client).review_pull_request(
            "test-owner",
            "test-repo",
            15,
            expected_head_sha="old456",
        )

    github_client.download_repository_archive.assert_not_called()
    github_client.submit_pull_request_review.assert_not_called()


def test_review_pull_request_returns_empty_summary_for_empty_or_deleted_pr():
    cases = [
        ([], 0),
        (
            [
                {
                    "filename": "old.py",
                    "status": "removed",
                    "patch": "@@ -1 +0,0 @@\n-value = 1\n",
                }
            ],
            1,
        ),
    ]

    for changed_files, total_python_files in cases:
        github_client = _mock_review_client(changed_files, {})
        result = PRReviewService(github_client).review_pull_request(
            "test-owner", "test-repo", 9
        )

        assert result["file_reviews"] == {}
        assert result["all_findings"] == []
        assert result["errors"] == {}
        assert result["reviewed_files"] == 0
        assert result["failed_files"] == 0
        assert result["summary"]["total_files"] == total_python_files
        assert result["summary"]["reviewable_files"] == 0
        assert result["summary"]["agent_statuses"] == {
            agent: "NOT_RUN" for agent in review_graph.AGENT_NAMES
        }
        assert result["summary"]["agent_runs"] == 0
        github_client.download_repository_archive.assert_not_called()
        github_client.get_file_content.assert_not_called()


def test_review_pull_request_records_and_continues_after_file_review_failure(
    monkeypatch,
):
    source_files = {
        "good.py": "value = 1\n",
        "failed.py": "value = 2\n",
    }
    changed_files = [
        {
            "filename": filename,
            "status": "modified",
            "patch": "@@ -1 +1 @@\n-value = 0\n+value = 1\n",
        }
        for filename in source_files
    ]
    github_client = _mock_review_client(changed_files, source_files)
    successful_result = _review_result([{
        "id": "good-finding",
        "reported_by": "security_agent",
        "file": "good.py",
        "line": 1,
        "title": "Potential command injection vulnerability",
        "message": "Potential command injection vulnerability",
        "severity": "HIGH",
    }])

    def fail_second_file(repo_root, file_path, **_kwargs):
        if file_path == "failed.py":
            raise OSError("review process failed")
        return successful_result

    monkeypatch.setattr(pr_review_service, "run_review", fail_second_file)

    result = PRReviewService(github_client).review_pull_request(
        "test-owner", "test-repo", 10
    )

    assert result["reviewed_files"] == 1
    assert result["failed_files"] == 1
    assert result["file_reviews"]["good.py"] is successful_result
    assert result["file_reviews"]["failed.py"]["error"] == "review process failed"
    assert result["errors"]["failed.py"]["file"] == "review process failed"
    assert result["summary"]["agent_statuses"] == {
        agent: "FAILED" for agent in review_graph.AGENT_NAMES
    }
    assert result["summary"]["successful_agents"] == 4
    assert result["summary"]["failed_agents"] == 4
    assert result["summary"]["agent_runs"] == 8
    assert len(result["all_findings"]) == 1
