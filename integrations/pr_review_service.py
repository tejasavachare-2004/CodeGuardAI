
import shutil
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from integrations.github_client import GitHubClient
from integrations.diff_parser import (
    extract_changed_lines,
    get_changed_ranges,
)
from orchestrator.deduplicator import deduplicate_findings
from orchestrator.graph import (
    AGENT_NAMES,
    _normalize_finding,
    _status_counts,
    run_review,
)
from orchestrator.ranker import rank_findings
from core.language_detection import detect_language, is_binary_file


def _is_deleted(status) -> bool:
    return isinstance(status, str) and status.lower() in {"deleted", "removed"}


def _extract_repository_archive(archive_path: Path, destination: Path) -> None:
    """Extract a GitHub tarball without allowing archive paths to escape the snapshot."""
    root = destination.resolve()
    with tarfile.open(archive_path, mode="r:gz") as archive:
        members = archive.getmembers()
        member_parts = []
        roots = set()

        for member in members:
            if "\\" in member.name or member.name.startswith("/"):
                raise ValueError(f"Unsafe repository archive path: {member.name}")
            parts = member.name.rstrip("/").split("/")
            if (
                not parts
                or any(part in {"", ".", ".."} or ":" in part for part in parts)
            ):
                raise ValueError(f"Unsafe repository archive path: {member.name}")
            member_parts.append(parts)
            roots.add(parts[0])

        if len(roots) != 1:
            raise ValueError("Repository archive must contain one root directory")

        archive_root = next(iter(roots))
        for member, parts in zip(members, member_parts):
            if parts[0] != archive_root:
                raise ValueError(f"Unsafe repository archive path: {member.name}")
            relative_parts = parts[1:]
            if not relative_parts:
                continue

            target = root.joinpath(*relative_parts).resolve()
            if not target.is_relative_to(root):
                raise ValueError(f"Unsafe repository archive path: {member.name}")

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError(f"Could not read repository archive file: {member.name}")
                with source, target.open("xb") as target_file:
                    shutil.copyfileobj(source, target_file)
            else:
                raise ValueError(
                    f"Unsupported repository archive entry: {member.name}"
                )


def _failed_file_review(exc: Exception) -> dict:
    errors = {
        agent: f"FileReviewError: {type(exc).__name__}: {exc}"
        for agent in AGENT_NAMES
    }
    statuses = {agent: "FAILED" for agent in AGENT_NAMES}
    return {
        "error": str(exc),
        "errors": errors,
        "summary": {
            "agent_statuses": statuses,
            **_status_counts(statuses),
            "warnings": [],
        },
    }


def _consolidate_pr_reviews(prepared: dict, reviewable_files: list[dict]) -> dict:
    file_reviews = prepared["file_reviews"]
    all_findings = []
    errors = {}
    warnings = []
    status_priority = {"SUCCESS": 0, "PARTIAL": 1, "FAILED": 2}
    agent_statuses = {agent: "NOT_RUN" for agent in AGENT_NAMES}
    agent_execution_counts = {
        agent: {"SUCCESS": 0, "PARTIAL": 0, "FAILED": 0}
        for agent in AGENT_NAMES
    }
    successful_agents = 0
    partial_agents = 0
    failed_agents = 0
    partial_files = 0

    for filename, result in file_reviews.items():
        if not isinstance(result, dict):
            warnings.append(f"{filename}: file review result is not an object.")
            result = {}

        summary = result.get("summary", {})
        if not isinstance(summary, dict):
            warnings.append(f"{filename}: review summary is not an object.")
            summary = {}

        reported_statuses = summary.get("agent_statuses")
        if not isinstance(reported_statuses, dict):
            warnings.append(f"{filename}: agent statuses are missing or invalid.")
            reported_statuses = {}

        file_statuses = {}
        for agent in AGENT_NAMES:
            status = reported_statuses.get(agent)
            if status not in status_priority:
                warnings.append(
                    f"{filename}: invalid status for {agent}; counted as FAILED."
                )
                status = "FAILED"
            file_statuses[agent] = status
            agent_execution_counts[agent][status] += 1
            current_status = agent_statuses[agent]
            if (
                current_status == "NOT_RUN"
                or status_priority[status] > status_priority[current_status]
            ):
                agent_statuses[agent] = status

        file_counts = _status_counts(file_statuses)
        successful_agents += file_counts["successful_agents"]
        partial_agents += file_counts["partial_agents"]
        failed_agents += file_counts["failed_agents"]
        if any(status == "PARTIAL" for status in file_statuses.values()):
            partial_files += 1

        file_errors = result.get("errors")
        if "error" in result:
            errors[filename] = {
                "file": result["error"],
                "agents": file_errors if isinstance(file_errors, dict) else {},
            }
        elif isinstance(file_errors, dict) and file_errors:
            errors[filename] = file_errors

        file_warnings = summary.get("warnings", [])
        if isinstance(file_warnings, list):
            warnings.extend(f"{filename}: {warning}" for warning in file_warnings)
        elif file_warnings:
            warnings.append(f"{filename}: review warnings are not a list.")

        findings = result.get("all_findings", [])
        if not isinstance(findings, list):
            warnings.append(f"{filename}: findings are not a list.")
            continue

        for finding in findings:
            if not isinstance(finding, dict):
                warnings.append(
                    f"{filename}: finding is not an object; omitted from PR results."
                )
                continue

            if finding.get("file") != filename:
                reporter = finding.get("reported_by")
                if isinstance(reporter, list):
                    primary_reporter = reporter[0] if reporter else "unknown"
                else:
                    primary_reporter = reporter or finding.get("agent") or "unknown"
                finding = _normalize_finding(
                    primary_reporter,
                    {**finding, "file": filename},
                )
                if isinstance(reporter, list):
                    finding["reported_by"] = reporter

            all_findings.append(finding)

    all_findings = deduplicate_findings(all_findings)
    all_findings = rank_findings(all_findings)

    findings_by_severity = {}
    for finding in all_findings:
        severity = str(finding.get("severity", "UNKNOWN")).upper()
        findings_by_severity[severity] = findings_by_severity.get(severity, 0) + 1

    reviewed_files = sum(
        1 for result in file_reviews.values()
        if isinstance(result, dict) and "error" not in result
    )
    failed_files = sum(
        1 for result in file_reviews.values()
        if isinstance(result, dict) and "error" in result
    )
    prepared.update({
        "all_findings": all_findings,
        "errors": errors,
        "reviewed_files": reviewed_files,
        "failed_files": failed_files,
        "summary": {
            "total_files": len(prepared["python_files"]),
            "reviewable_files": len(reviewable_files),
            "reviewed_files": reviewed_files,
            "failed_files": failed_files,
            "partial_files": partial_files,
            "total_findings": len(all_findings),
            "findings_by_severity": findings_by_severity,
            "agent_statuses": agent_statuses,
            "agent_execution_counts": agent_execution_counts,
            "successful_agents": successful_agents,
            "partial_agents": partial_agents,
            "failed_agents": failed_agents,
            "agent_runs": len(file_reviews) * len(AGENT_NAMES),
            "warnings": warnings,
        },
    })
    return prepared


def _finding_agents(finding: dict) -> list[str]:
    reported_by = finding.get("reported_by")
    if isinstance(reported_by, list):
        names = reported_by
    elif isinstance(reported_by, str):
        names = [reported_by]
    else:
        names = [finding.get("agent", "unknown")]

    display_names = {
        "code_reviewer": "Code Reviewer",
        "security_agent": "Security Agent",
        "style_agent": "Style Agent",
        "architecture_agent": "Architecture Agent",
    }
    return [
        display_names.get(str(name), str(name))
        for name in names
        if name is not None
    ]


def _format_github_finding(finding: dict, include_location: bool) -> str:
    severity = str(finding.get("severity") or "UNKNOWN").upper()
    agents = ", ".join(_finding_agents(finding)) or "Unknown agent"
    title = finding.get("title") or "Code review finding"
    description = (
        finding.get("description")
        or finding.get("message")
        or title
    )
    parts = [f"**[{severity}] {title}**", f"**Agent:** {agents}"]

    if include_location:
        file_path = finding.get("file") or "unknown file"
        line = finding.get("line")
        location = f"`{file_path}`"
        if isinstance(line, int) and not isinstance(line, bool):
            location += f":{line}"
        parts.append(f"**Location:** {location}")

    parts.append(str(description))
    recommendation = finding.get("recommendation") or finding.get("suggested_fix")
    if recommendation:
        parts.extend(["**Suggested fix:**", str(recommendation)])
    return "\n\n".join(parts)


def _publish_pr_review(
    github_client: GitHubClient,
    owner: str,
    repo: str,
    prepared: dict,
) -> None:
    findings = prepared["all_findings"]
    if not findings:
        prepared["github_review"] = {
            "status": "skipped",
            "reason": "no_findings",
            "inline_comments": 0,
            "summary_findings": 0,
        }
        return

    python_files = {
        file["filename"]: file
        for file in prepared["python_files"]
    }
    comments = []
    summary_findings = []

    for finding in findings:
        filename = finding.get("file")
        line = finding.get("line")
        python_file = python_files.get(filename) if isinstance(filename, str) else None
        changed_lines = python_file.get("changed_lines", []) if python_file else []
        if (
            python_file is not None
            and not _is_deleted(python_file.get("status"))
            and isinstance(line, int)
            and not isinstance(line, bool)
            and line > 0
            and line in changed_lines
        ):
            comments.append({
                "path": filename,
                "line": line,
                "side": "RIGHT",
                "body": _format_github_finding(finding, include_location=False),
            })
        else:
            summary_findings.append(finding)

    if summary_findings:
        body = (
            f"CodeGuard AI found {len(findings)} finding(s); "
            f"{len(summary_findings)} could not be attached to a changed line "
            "in the PR diff and are listed here.\n\n"
            + "\n\n---\n\n".join(
                _format_github_finding(finding, include_location=True)
                for finding in summary_findings
            )
        )
    else:
        body = f"CodeGuard AI review completed with {len(findings)} finding(s) attached inline."

    github_client.submit_pull_request_review(
        owner,
        repo,
        prepared["pr_number"],
        prepared["head_sha"],
        body,
        comments,
    )
    prepared["github_review"] = {
        "status": "published",
        "inline_comments": len(comments),
        "summary_findings": len(summary_findings),
    }


class PRReviewService:

    def __init__(self, github_client: GitHubClient):
        self.github_client = github_client

    def prepare_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
    ) -> dict:

        # Fetch Pull Request information.
        pr_data = self.github_client.get_pull_request(
            owner,
            repo,
            pr_number,
        )

        # Fetch all changed files.
        changed_files = self.github_client.get_pull_request_files(
            owner,
            repo,
            pr_number,
        )

        base_sha = pr_data["base"]["sha"]
        head_sha = pr_data["head"]["sha"]
        head_repository = pr_data["head"].get("repo") or {}
        head_owner = (head_repository.get("owner") or {}).get("login", owner)
        head_repo = head_repository.get("name", repo)
        python_files = []
        supported_files = []
        unsupported_files = []

        for file in changed_files:

            filename = file.get("filename", "")

            detected = detect_language(filename)
            if detected is None:
                unsupported_files.append({
                    "filename": filename,
                    "reason": "unsupported_extension",
                })
                continue

            patch = file.get("patch", "")

            changed_lines = extract_changed_lines(patch)
            changed_ranges = get_changed_ranges(patch)

            review_file = {
                "filename": filename,
                "language": detected.display_name,
                "language_key": detected.language,
                "status": file.get("status"),
                "additions": file.get("additions", 0),
                "deletions": file.get("deletions", 0),
                "patch": patch,
                "changed_lines": changed_lines,
                "changed_ranges": changed_ranges,
                "base_sha": base_sha,
                "head_sha": head_sha,
            }

            status = file.get("status")
            if not _is_deleted(status):
                code = self.github_client.get_file_content(
                    head_owner, head_repo, filename, head_sha
                )
                if not isinstance(code, str):
                    unsupported_files.append({
                        "filename": filename,
                        "reason": "binary_or_non_text",
                    })
                    continue
                if "\x00" in code:
                    unsupported_files.append({
                        "filename": filename,
                        "reason": "binary_file",
                    })
                    continue
                review_file["code"] = code

            supported_files.append(review_file)
            python_files.append(review_file)

        return {
            "pr_number": pr_number,
            "title": pr_data["title"],
            "state": pr_data["state"],
            "author": pr_data["user"]["login"],
            "base_branch": pr_data["base"]["ref"],
            "head_branch": pr_data["head"]["ref"],
            "base_sha": pr_data["base"]["sha"],
            "head_sha": pr_data["head"]["sha"],
            "source_repository": {
                "owner": head_owner,
                "repo": head_repo,
            },
            "total_changed_files": len(changed_files),
            "python_files": python_files,
            "supported_files": supported_files,
            "unsupported_files": unsupported_files,
        }

    def review_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        model: str | None = None,
        use_llm: bool = False,
        expected_head_sha: str | None = None,
    ) -> dict:
        """Review changed supported-language files against a temporary PR snapshot."""
        prepared = self.prepare_pull_request(owner, repo, pr_number)
        if expected_head_sha and prepared["head_sha"] != expected_head_sha:
            raise ValueError(
                "Pull request head changed before the requested commit could be reviewed"
            )
        reviewable_files = [
            file for file in prepared["python_files"]
            if not _is_deleted(file.get("status"))
        ]
        prepared["file_reviews"] = {}

        if not reviewable_files:
            result = _consolidate_pr_reviews(prepared, reviewable_files)
            _publish_pr_review(self.github_client, owner, repo, result)
            return result

        with TemporaryDirectory(prefix="codeguard-pr-") as temporary_directory:
            temporary_root = Path(temporary_directory)
            archive_path = temporary_root / "repository.tar.gz"
            snapshot_root = temporary_root / "repository"
            snapshot_root.mkdir()

            self.github_client.download_repository_archive(
                prepared["source_repository"]["owner"],
                prepared["source_repository"]["repo"],
                prepared["head_sha"],
                archive_path,
            )
            _extract_repository_archive(archive_path, snapshot_root)

            for file in reviewable_files:
                filename = file["filename"]
                try:
                    target = (snapshot_root / Path(filename)).resolve()
                    if not target.is_relative_to(snapshot_root.resolve()):
                        raise ValueError(f"File is outside the PR snapshot: {filename}")
                    if not target.is_file():
                        raise FileNotFoundError(
                            f"File is missing from the PR snapshot at "
                            f"{prepared['head_sha']}: {filename}"
                        )
                    if is_binary_file(target):
                        raise ValueError(f"Binary files cannot be reviewed: {filename}")

                    source_code = file["code"]
                    snapshot_code = target.read_text(encoding="utf-8")
                    if snapshot_code != source_code:
                        raise ValueError(
                            f"PR source does not match the repository snapshot at "
                            f"{prepared['head_sha']}: {filename}"
                        )

                    prepared["file_reviews"][filename] = run_review(
                        repo_root=str(snapshot_root),
                        file_path=filename,
                        model=model,
                        use_llm=use_llm,
                        changed_lines=file["changed_lines"],
                        source_code=source_code,
                    )
                except Exception as exc:  # noqa: BLE001 - record per-file failures
                    prepared["file_reviews"][filename] = _failed_file_review(exc)

        result = _consolidate_pr_reviews(prepared, reviewable_files)
        _publish_pr_review(self.github_client, owner, repo, result)
        return result
