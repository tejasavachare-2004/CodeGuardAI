
import base64
import httpx
from pathlib import Path
from urllib.parse import quote


class GitHubClient:
    BASE_URL = "https://api.github.com"

    def __init__(self, token: str):
        if not token:
            raise ValueError("GitHub token is required")

        self.headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        self.timeout = 30.0

    def get_pull_request(self, owner: str, repo: str, pr_number: int):
        """Fetch Pull Request metadata."""

        url = (
            f"{self.BASE_URL}/repos/{owner}/{repo}"
            f"/pulls/{pr_number}"
        )

        response = httpx.get(
            url,
            headers=self.headers,
            timeout=self.timeout,
        )

        response.raise_for_status()

        return response.json()

    def get_pull_request_files(
        self,
        owner: str,
        repo: str,
        pr_number: int,
    ):
        """Fetch all changed files in a Pull Request."""

        files = []
        page = 1

        while True:
            url = (
                f"{self.BASE_URL}/repos/{owner}/{repo}"
                f"/pulls/{pr_number}/files"
            )

            response = httpx.get(
                url,
                headers=self.headers,
                params={
                    "per_page": 100,
                    "page": page,
                },
                timeout=self.timeout,
            )

            response.raise_for_status()

            page_files = response.json()

            if not page_files:
                break

            files.extend(page_files)
            page += 1

        return files

    def submit_pull_request_review(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        commit_id: str,
        body: str,
        comments: list[dict],
        event: str = "COMMENT",
    ) -> dict:
        """Submit a review and its inline comments for a Pull Request."""
        url = (
            f"{self.BASE_URL}/repos/{owner}/{repo}"
            f"/pulls/{pr_number}/reviews"
        )
        response = httpx.post(
            url,
            headers=self.headers,
            json={
                "commit_id": commit_id,
                "body": body,
                "event": event,
                "comments": comments,
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def get_file_content(
        self,
        owner: str,
        repo: str,
        file_path: str,
        ref: str,
    ) -> str:
        """Fetch file contents from a specific branch or commit."""
        encoded_path = quote(file_path, safe="/")
        url = (
            f"{self.BASE_URL}/repos/{owner}/{repo}"
            f"/contents/{encoded_path}"
        )

        response = httpx.get(
            url,
            headers=self.headers,
            params={"ref": ref},
            timeout=self.timeout,
        )
        response.raise_for_status()

        file_data = response.json()
        if not isinstance(file_data, dict):
            raise ValueError("Expected a file object from the GitHub Contents API")
        if file_data.get("type") != "file":
            raise ValueError(f"Expected a file, got: {file_data.get('type')}")
        if file_data.get("encoding") != "base64":
            raise ValueError(
                f"Unsupported file encoding: {file_data.get('encoding')}"
            )

        content = base64.b64decode(file_data["content"])
        return content.decode("utf-8")

    def download_repository_archive(
        self,
        owner: str,
        repo: str,
        ref: str,
        destination: Path,
    ) -> None:
        """Stream a repository tarball for a specific branch or commit."""
        encoded_ref = quote(ref, safe="")
        url = f"{self.BASE_URL}/repos/{owner}/{repo}/tarball/{encoded_ref}"

        with httpx.stream(
            "GET",
            url,
            headers=self.headers,
            timeout=self.timeout,
            follow_redirects=True,
        ) as response:
            response.raise_for_status()
            with destination.open("wb") as archive_file:
                for chunk in response.iter_bytes():
                    archive_file.write(chunk)