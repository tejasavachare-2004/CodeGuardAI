
import os
from functools import lru_cache

from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI

load_dotenv()

DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"


@lru_cache(maxsize=8)
def get_gemini_client(model: str | None = None):
    """Create and return the shared Gemini chat model."""

    api_key = os.getenv("GEMINI_API_KEY", "").strip()

    if not api_key:
        raise ValueError(
            "GEMINI_API_KEY is missing. Add it to your project .env file."
        )

    configured_model = (model or os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)).strip()
    if not configured_model:
        configured_model = DEFAULT_GEMINI_MODEL

    return ChatGoogleGenerativeAI(
        model=configured_model,
        google_api_key=api_key,
        max_retries=2,
    )
