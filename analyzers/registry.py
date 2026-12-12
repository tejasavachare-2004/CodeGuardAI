"""Registry of supported language analyzers."""

from __future__ import annotations

from analyzers.base import BaseAnalyzer
from analyzers.language_analyzers import (
    CCppAnalyzer,
    ConfigurationAnalyzer,
    GoAnalyzer,
    JavaAnalyzer,
    JavaScriptTypeScriptAnalyzer,
    PHPAnalyzer,
    PythonAnalyzer,
    RubyAnalyzer,
    SQLAnalyzer,
    ShellAnalyzer,
    WebAnalyzer,
)


ANALYZER_REGISTRY: dict[str, BaseAnalyzer] = {
    "python": PythonAnalyzer(),
    "javascript": JavaScriptTypeScriptAnalyzer(),
    "typescript": JavaScriptTypeScriptAnalyzer(),
    "java": JavaAnalyzer(),
    "c": CCppAnalyzer(),
    "cpp": CCppAnalyzer(),
    "go": GoAnalyzer(),
    "php": PHPAnalyzer(),
    "ruby": RubyAnalyzer(),
    "html": WebAnalyzer(),
    "css": WebAnalyzer(),
    "json": ConfigurationAnalyzer(),
    "yaml": ConfigurationAnalyzer(),
    "sql": SQLAnalyzer(),
    "shell": ShellAnalyzer(),
}


def get_analyzer(language: str) -> BaseAnalyzer | None:
    return ANALYZER_REGISTRY.get(language.lower())
