import hashlib
import hmac
import json
import logging
import os
import threading

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from integrations.github_client import GitHubClient
from integrations.pr_review_service import PRReviewService

logger = logging.getLogger("codeguard.webhook")
app = FastAPI()
_review_lock = threading.Lock()
_reviews_in_progress: set[tuple[str, str, int, str]] = set()
_completed_reviews: set[tuple[str, str, int, str]] = set()


def _verify_signature(secret: str, body: bytes, signature: str | None) -> bool:
    if not signature:
        return False

    try:
        supplied_signature = signature.encode("ascii")
    except UnicodeEncodeError:
        return False

    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    expected_signature = f"sha256={digest}".encode("ascii")
    return hmac.compare_digest(expected_signature, supplied_signature)


def _extract_pull_request(payload: dict) -> tuple[str, str, int, str]:
    repository = payload.get("repository")
    if not isinstance(repository, dict):
        raise HTTPException(status_code=400, detail="Invalid repository information")

    owner_data = repository.get("owner")
    owner = owner_data.get("login") if isinstance(owner_data, dict) else None
    repo = repository.get("name")

    pull_request = payload.get("pull_request")
    number = payload.get("number")
    if number is None and isinstance(pull_request, dict):
        number = pull_request.get("number")
    head = pull_request.get("head") if isinstance(pull_request, dict) else None
    head_sha = head.get("sha") if isinstance(head, dict) else None

    if (
        not isinstance(owner, str)
        or not owner.strip()
        or "/" in owner
        or "\\" in owner
        or not isinstance(repo, str)
        or not repo.strip()
        or "/" in repo
        or "\\" in repo
    ):
        raise HTTPException(status_code=400, detail="Invalid repository information")

    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise HTTPException(status_code=400, detail="Invalid pull request number")

    if not isinstance(head_sha, str) or not head_sha.strip():
        raise HTTPException(status_code=400, detail="Invalid pull request head commit")

    return owner.strip(), repo.strip(), number, head_sha.strip()


def _run_pull_request_review(
    owner: str,
    repo: str,
    pr_number: int,
    head_sha: str,
    token: str,
) -> None:
    review_key = (owner.casefold(), repo.casefold(), pr_number, head_sha)
    with _review_lock:
        if review_key in _reviews_in_progress or review_key in _completed_reviews:
            logger.info(
                "Skipping duplicate PR review for %s/%s#%d at %s",
                owner,
                repo,
                pr_number,
                head_sha,
            )
            return
        _reviews_in_progress.add(review_key)

    try:
        github_client = GitHubClient(token)
        review_service = PRReviewService(github_client)
        review_service.review_pull_request(
            owner,
            repo,
            pr_number,
            expected_head_sha=head_sha,
        )
    except Exception as exc:  # noqa: BLE001 - background failures need a safe log
        with _review_lock:
            _reviews_in_progress.discard(review_key)
        logger.error(
            "PR review failed for %s/%s#%d (%s)",
            owner,
            repo,
            pr_number,
            type(exc).__name__,
        )
    else:
        with _review_lock:
            _reviews_in_progress.discard(review_key)
            _completed_reviews.add(review_key)


@app.post("/webhooks/github")
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
):
    signature = request.headers.get("X-Hub-Signature-256")
    if not signature:
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    secret = os.getenv("GITHUB_WEBHOOK_SECRET")
    if not secret or not secret.strip():
        logger.error("GitHub webhook secret is not configured.")
        raise HTTPException(
            status_code=503,
            detail="GitHub webhook receiver is not configured",
        )

    body = await request.body()
    if not _verify_signature(secret, body, signature):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    event = request.headers.get("X-GitHub-Event")
    if event != "pull_request":
        return JSONResponse(
            status_code=200,
            content={"status": "ignored", "reason": "unsupported_event"},
        )

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from None
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid webhook payload")

    if payload.get("action") not in {"opened", "synchronize"}:
        return JSONResponse(
            status_code=200,
            content={"status": "ignored", "reason": "unsupported_action"},
        )

    owner, repo, pr_number, head_sha = _extract_pull_request(payload)

    token = os.getenv("GITHUB_TOKEN")
    if not token or not token.strip():
        logger.error("GitHub API token is not configured.")
        raise HTTPException(
            status_code=503,
            detail="GitHub review service is not configured",
        )

    background_tasks.add_task(
        _run_pull_request_review,
        owner,
        repo,
        pr_number,
        head_sha,
        token,
    )
    return JSONResponse(
        status_code=202,
        content={
            "status": "queued",
            "owner": owner,
            "repo": repo,
            "pull_request": pr_number,
        },
    )
