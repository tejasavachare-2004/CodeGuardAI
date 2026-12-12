from unittest.mock import Mock, patch

import pytest

from core import gemini_client


@pytest.fixture(autouse=True)
def clear_gemini_cache():
    gemini_client.get_gemini_client.cache_clear()
    yield
    gemini_client.get_gemini_client.cache_clear()


def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        gemini_client.get_gemini_client()


def test_gemini_client_uses_environment_model(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")

    with patch.object(gemini_client, "ChatGoogleGenerativeAI") as constructor:
        gemini_client.get_gemini_client()

    constructor.assert_called_once_with(
        model="gemini-test-model",
        google_api_key="test-key",
        max_retries=2,
    )


def test_gemini_client_uses_default_model(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    with patch.object(gemini_client, "ChatGoogleGenerativeAI") as constructor:
        gemini_client.get_gemini_client()

    constructor.assert_called_once_with(
        model="gemini-3.8-flash",
        google_api_key="test-key",
        max_retries=2,
    )


def test_structured_output_and_agent_initialization(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    llm = Mock()
    structured = Mock()
    llm.with_structured_output.return_value = structured

    from agents.code_reviewer import CodeReviewer
    with patch("agents.code_reviewer.get_gemini_client", return_value=llm):
        reviewer = CodeReviewer()

    llm.with_structured_output.assert_called_once()
    assert reviewer._chain is not None


def test_client_failure_is_not_silently_replaced(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    with patch.object(
        gemini_client,
        "ChatGoogleGenerativeAI",
        side_effect=RuntimeError("Gemini unavailable"),
    ):
        with pytest.raises(RuntimeError, match="Gemini unavailable"):
            gemini_client.get_gemini_client()
