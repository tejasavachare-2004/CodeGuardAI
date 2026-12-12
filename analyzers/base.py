"""Common interface for language analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class AnalyzerResult:
    findings: list[dict] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    analyzed: bool = True


class BaseAnalyzer(ABC):
    """Return normalized findings for one supported language."""

    @abstractmethod
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        raise NotImplementedError
