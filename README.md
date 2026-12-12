# CodeGuard AI

**AI-Powered Multi-Agent Code Review System with GitHub Pull Request Integration**

CodeGuard AI is an intelligent Python code review system that combines static analysis, AST-based inspection, and Large Language Models (LLMs) to identify bugs, security vulnerabilities, code quality issues, and architectural problems.

It uses **LangGraph** to orchestrate multiple specialized review agents and integrates with GitHub Pull Requests to automatically analyze changed Python files and publish review comments.

---

## Features

### Multi-Agent Code Review

CodeGuard AI uses four specialized agents:

| Agent | Responsibility |
|---|---|
| Code Reviewer | Detects bugs, suspicious code patterns, and security-related issues using AST analysis and an LLM. |
| Security Agent | Identifies security vulnerabilities, unsafe patterns, and potential attack scenarios. |
| Style Agent | Reviews code quality, formatting, naming, and maintainability. |
| Architecture Agent | Analyzes project structure, dependencies, coupling, layering, and architectural issues. |

### LangGraph Orchestration

The agents are connected through a sequential LangGraph workflow:

```text
START
  |
  v
Code Reviewer
  |
  v
Security Agent
  |
  v
Style Agent
  |
  v
Architecture Agent
  |
  v
Combine Findings
  |
  v
END
```

The orchestrator normalizes findings, removes duplicates, ranks issues, tracks agent execution status, and generates consolidated reports.

### AI-Powered Analysis

- Uses Qwen2.5-Coder through Ollama.
- Supports local LLM execution.
- Uses structured outputs with Pydantic.
- Validates LLM findings against actual source-code evidence.
- Includes deterministic AST-based checks.
- Supports configurable model names and Ollama server URLs.

The Code Reviewer always uses its LLM. The Security and Architecture agents support disabling their LLM analysis through the `use_llm` option.

### GitHub Pull Request Integration

CodeGuard AI can automatically review GitHub Pull Requests.

The integration supports:

- GitHub Pull Request metadata retrieval.
- Changed-file and diff retrieval.
- Added and modified line extraction.
- Source-code retrieval at the exact PR head commit.
- Repository snapshot downloading and validation.
- Reuse of the existing four-agent review pipeline.
- Consolidated PR-level findings.
- Inline comments on eligible changed lines.
- Summary comments for findings that cannot be attached to changed lines.
- Webhook signature verification.
- Duplicate webhook delivery protection.

Currently, PR review is limited to Python files.

---

## Architecture

```text
                  GitHub Pull Request
                           |
                           v
                   GitHub Webhook
                           |
                           v
                   FastAPI Receiver
                           |
                           v
                 Signature Verification
                           |
                           v
                 GitHub Integration Layer
                           |
               +-----------+-----------+
               |                       |
               v                       v
          PR Metadata             Changed Files
               |                       |
               +-----------+-----------+
                           |
                           v
                    Diff Parser
                           |
                           v
                PR Review Service
                           |
                           v
                Repository Snapshot
                           |
                           v
                  LangGraph Pipeline
                           |
          +----------------+----------------+
          |                |                |
          v                v                v
     Code Reviewer    Security Agent    Style Agent
          |                |                |
          +----------------+----------------+
                           |
                           v
                   Architecture Agent
                           |
                           v
                   Findings Aggregation
                           |
                           v
                  GitHub Review Publisher
                           |
                           v
                 Inline PR Review Comments
```

---

## Technology Stack

| Category | Technologies |
|---|---|
| Language | Python 3.11 |
| AI / LLM | Qwen2.5-Coder, Ollama, LangChain |
| Agent Orchestration | LangGraph |
| Static Analysis | Python AST |
| Data Validation | Pydantic |
| Backend API | FastAPI |
| GitHub Integration | GitHub REST API, HTTPX |
| Testing | Pytest, FastAPI TestClient |

---

## Project Structure


CodeGuardAI/
|
+-- agents/
|   +-- code_reviewer.py
|   +-- security_agent.py
|   +-- style_agent.py
|   +-- architecture_agent.py
|   +-- source_context.py
|   +-- __init__.py
|
+-- orchestrator/
|   +-- graph.py
|   +-- deduplicator.py
|   +-- ranker.py
|   +-- report_generator.py
|   +-- __init__.py
|
+-- integrations/
|   +-- github_client.py
|   +-- diff_parser.py
|   +-- pr_review_service.py
|   +-- __init__.py
|
+-- app/
|   +-- main.py
|   +-- __init__.py
|
+-- tests/
|   +-- test_architecture.py
|   +-- test_clean.py
|   +-- test_deduplicator.py
|   +-- test_diff_parser.py
|   +-- test_github_client.py
|   +-- test_large_file_handling.py
|   +-- test_normalization.py
|   +-- test_pr_end_to_end.py
|   +-- test_pr_review_service.py
|   +-- test_ranker.py
|   +-- test_report_generator.py
|   +-- test_repository_review.py
|   +-- test_webhook.py
|
+-- run_repository.py
+-- requirements.txt
+-- .env.example
+-- pytest.ini
+-- README.md

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/tejasavachare-2004/CodeGuardAI.git
cd CodeGuardAI
```

### 2. Create a virtual environment

Using Conda:

```bash
conda create -n codeguard python=3.11 -y
conda activate codeguard
```

Alternatively, using Python venv:

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Install and configure Ollama

Install Ollama from:

https://ollama.com/

Pull the default model:

```bash
ollama pull qwen2.5-coder:3b
```

Verify the model:

```bash
ollama list
```

Ensure the Ollama service is running at:

```text
http://localhost:11434
```

The Code Reviewer always calls Ollama, including when `use_llm=False` is passed to the review pipeline. Keep Ollama running and make sure the selected model is available before starting a review.

---

## Usage

### 1. Review a Local Repository

Run:

```bash
python run_repository.py
```

The script reviews Python files in the current repository and generates:

```text
repository_review.json
repository_review.md
```

The reports contain consolidated findings, severity counts, agent statuses, and per-file review information.

### 2. Configure the Review Pipeline

The review functions support configurable parameters:

```python
from orchestrator.graph import run_review

result = run_review(
    repo_root=".",
    file_path="example.py",
    model="qwen2.5-coder:3b",
    base_url="http://localhost:11434",
    use_llm=False,
)
```

`use_llm=False` disables LLM analysis in the Security and Architecture agents. The Code Reviewer still uses Ollama.

### 3. Start the FastAPI Webhook Server

```bash
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Set `GITHUB_TOKEN` and `GITHUB_WEBHOOK_SECRET` in the process environment first, as described in the GitHub setup section.

The webhook endpoint is:

```text
POST /webhooks/github
```

---

## GitHub Pull Request Setup

### 1. Create a GitHub Personal Access Token

Create a fine-grained GitHub Personal Access Token:

1. In GitHub, open **Settings > Developer settings > Personal access tokens > Fine-grained tokens**.
2. Select **Generate new token**, choose the repository owner, and restrict repository access to the repository CodeGuard AI will review.
3. Grant **Contents: Read-only** and **Pull requests: Read and write** repository permissions.
4. Choose an appropriate expiration, generate the token, and copy it to a secure location. GitHub only displays the token at creation time.

The token is used to read PR metadata, changed files, file contents, and repository archives, and to submit PR reviews. Do not put it in a webhook URL or commit it to source control.

### 2. Configure Environment Variables

The project-root `.env.example` contains placeholders. You may copy it to `.env` as a private reference and replace the values:

```powershell
Copy-Item .env.example .env
```

Generate a strong webhook secret, for example:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

`app/main.py` reads `GITHUB_TOKEN` and `GITHUB_WEBHOOK_SECRET` from the process environment; it does **not** load `.env` automatically. Editing `.env` alone will not configure the application. Set the values in the shell or your process manager before starting Uvicorn. For example, in PowerShell:

```powershell
$env:GITHUB_TOKEN = "your_github_personal_access_token"
$env:GITHUB_WEBHOOK_SECRET = "replace_with_a_secure_random_secret"
```

In macOS/Linux shells:

```bash
export GITHUB_TOKEN="your_github_personal_access_token"
export GITHUB_WEBHOOK_SECRET="replace_with_a_secure_random_secret"
```

Do not commit `.env` or expose its values. `.gitignore` ignores `.env` while allowing `.env.example` to be tracked.

### 3. Configure the GitHub Webhook

In your GitHub repository:

1. Open **Settings > Webhooks > Add webhook**.
2. Set the Payload URL to `https://<public-host>/webhooks/github`.
3. Select `application/json`.
4. Set the webhook secret to the same value as `GITHUB_WEBHOOK_SECRET`.
5. Select **Let me select individual events**, then enable **Pull requests**.
6. Save the webhook and use GitHub's **Recent Deliveries** page to inspect delivery status.

The server processes only:

- `opened`
- `synchronize`

Other Pull Request actions and unrelated events are ignored.
GitHub must be able to reach this endpoint over public HTTPS; a local-only `localhost` URL is not sufficient. Terminate TLS at a trusted reverse proxy or hosting platform and forward requests to the Uvicorn process.

### 4. Start the FastAPI Webhook Server

After setting both environment variables, start the application from the project root:

```bash
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Uvicorn does not provide a public HTTPS endpoint by itself. Configure the public HTTPS host, DNS, firewall, and TLS termination separately. Keep the token and webhook secret in the hosting platform's secret/environment configuration rather than in source control.

### 5. Pull Request Review Workflow

When a supported webhook arrives:

1. The receiver validates the GitHub HMAC SHA-256 signature.
2. The PR metadata and head commit are identified.
3. Duplicate review deliveries are checked.
4. The PR review is queued.
5. Changed Python files and source code are retrieved.
6. A repository snapshot at the PR head commit is downloaded.
7. The existing four-agent pipeline reviews the changed files.
8. Findings are consolidated and ranked.
9. Eligible findings are published as inline comments.
10. Remaining findings are included in the general review body.

---

## Testing

Run the complete test suite:

```bash
python -m pytest -q
```

Run the GitHub integration tests:

```bash
python -m pytest tests/test_github_client.py tests/test_pr_review_service.py tests/test_webhook.py tests/test_pr_end_to_end.py -v
```

These automated tests mock GitHub API calls and do not require a live GitHub repository or Ollama server.

The tests cover:

- Agent behavior and orchestration.
- Finding normalization and deduplication.
- Severity ranking.
- Changed-line extraction.
- GitHub API interactions.
- PR source retrieval and snapshot validation.
- Webhook signature verification.
- Duplicate webhook handling.
- PR review comment publishing.
- End-to-end webhook-to-review integration.

For a live integration smoke test, configure the token, webhook secret, public HTTPS URL, and Ollama service first. Open or synchronize a test PR that changes a Python file, then check **Settings > Webhooks > Recent Deliveries** for a successful delivery and confirm that the resulting GitHub review contains inline comments only on changed lines, with other findings in the review body. This smoke test contacts GitHub and Ollama; it is separate from the mocked automated tests.

---

## Deployment Preparation

Before enabling the webhook for a repository:

- Use Python 3.11 and install the dependencies from `requirements.txt`.
- Keep Ollama running with `qwen2.5-coder:3b` available at `http://localhost:11434` on the application host. Direct Python review calls accept a custom Ollama URL; the webhook uses the default URL. The Code Reviewer always uses Ollama; `use_llm=False` only disables LLM analysis in the Security and Architecture agents.
- Configure `GITHUB_TOKEN` and `GITHUB_WEBHOOK_SECRET` in the process environment or hosting secret manager.
- Expose `/webhooks/github` through a publicly reachable HTTPS endpoint and verify TLS, DNS, firewall, and GitHub delivery settings.
- Start with a single application process if relying on the built-in in-memory webhook deduplication.
- Monitor the application and Ollama resources; reviews run synchronously inside FastAPI's in-process background task after the webhook response.

This repository does not include production process supervision, a durable job queue, persistent review state, or deployment infrastructure. Plan for those separately if review delivery must survive restarts or scale across multiple application workers.

---

## Security Considerations

- GitHub webhook signatures are verified using HMAC SHA-256.
- Signature comparisons use constant-time comparison.
- GitHub API requests use token-based authentication.
- Repository archives are validated before extraction.
- PR source code is checked against the downloaded repository snapshot.
- Inline comments are restricted to eligible changed lines.
- Secrets should be stored in environment variables, never committed to source control.

---

## Current Limitations

- Only Python files are reviewed in PR integration.
- FastAPI `BackgroundTasks` runs in-process; it is not a durable queue and work can be lost if the process stops.
- Webhook deduplication is stored in memory. It does not persist across restarts and is not shared across multiple worker processes or instances.
- GitHub requires a publicly reachable HTTPS endpoint for webhook delivery.
- The Code Reviewer always uses Ollama; passing `use_llm=False` does not disable every LLM.
- Inline comments are published only on changed lines from the PR diff. Findings that cannot be attached to a changed line are included in the general PR review body.
- A durable background job queue and persistent deduplication store are not yet implemented.
- Local LLM execution requires Ollama and the configured model to be available.
- Production deployment requires additional operational configuration, monitoring, and resource management.

---

## Future Improvements

- Support additional programming languages.
- Add persistent review history.
- Introduce a durable background job queue.
- Add configurable review policies.
- Improve CI/CD integration.
- Add a dashboard for review results and agent execution status.
- Support configurable LLM providers.

---

## Author

**Tejas Avachare**

GitHub: https://github.com/tejasavachare-2004

---

*CodeGuard AI — Intelligent, evidence-grounded code reviews powered by multi-agent AI.*
