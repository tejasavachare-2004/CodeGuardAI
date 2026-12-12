"""Language detection and repository file filtering for CodeGuardAI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class DetectedLanguage:
    language: str
    category: str
    display_name: str


EXTENSION_MAP = {
    ".py": DetectedLanguage("python", "source", "Python"),
    ".pyw": DetectedLanguage("python", "source", "Python"),
    ".js": DetectedLanguage("javascript", "source", "JavaScript"),
    ".jsx": DetectedLanguage("javascript", "source", "JavaScript"),
    ".mjs": DetectedLanguage("javascript", "source", "JavaScript"),
    ".cjs": DetectedLanguage("javascript", "source", "JavaScript"),
    ".ts": DetectedLanguage("typescript", "source", "TypeScript"),
    ".tsx": DetectedLanguage("typescript", "source", "TypeScript"),
    ".mts": DetectedLanguage("typescript", "source", "TypeScript"),
    ".cts": DetectedLanguage("typescript", "source", "TypeScript"),
    ".java": DetectedLanguage("java", "source", "Java"),
    ".c": DetectedLanguage("c", "source", "C"),
    ".h": DetectedLanguage("c", "source", "C"),
    ".cc": DetectedLanguage("cpp", "source", "C++"),
    ".cpp": DetectedLanguage("cpp", "source", "C++"),
    ".cxx": DetectedLanguage("cpp", "source", "C++"),
    ".c++": DetectedLanguage("cpp", "source", "C++"),
    ".hpp": DetectedLanguage("cpp", "source", "C++"),
    ".hh": DetectedLanguage("cpp", "source", "C++"),
    ".hxx": DetectedLanguage("cpp", "source", "C++"),
    ".go": DetectedLanguage("go", "source", "Go"),
    ".php": DetectedLanguage("php", "source", "PHP"),
    ".phtml": DetectedLanguage("php", "source", "PHP"),
    ".rb": DetectedLanguage("ruby", "source", "Ruby"),
    ".html": DetectedLanguage("html", "web", "HTML"),
    ".htm": DetectedLanguage("html", "web", "HTML"),
    ".css": DetectedLanguage("css", "web", "CSS"),
    ".scss": DetectedLanguage("css", "web", "CSS"),
    ".sass": DetectedLanguage("css", "web", "CSS"),
    ".less": DetectedLanguage("css", "web", "CSS"),
    ".json": DetectedLanguage("json", "configuration", "JSON"),
    ".jsonc": DetectedLanguage("json", "configuration", "JSON"),
    ".yaml": DetectedLanguage("yaml", "configuration", "YAML"),
    ".yml": DetectedLanguage("yaml", "configuration", "YAML"),
    ".sql": DetectedLanguage("sql", "database", "SQL"),
    ".sh": DetectedLanguage("shell", "source", "Shell"),
    ".bash": DetectedLanguage("shell", "source", "Shell"),
    ".zsh": DetectedLanguage("shell", "source", "Shell"),
    ".ksh": DetectedLanguage("shell", "source", "Shell"),
}

SKIP_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "out",
    "coverage",
}

GENERATED_FILE_MARKERS = (
    ".min.js",
    ".min.css",
    ".generated.",
    ".pb.go",
)

GENERATED_FILENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "composer.lock",
    "gemfile.lock",
    "poetry.lock",
}


def detect_language(path: str | Path) -> DetectedLanguage | None:
    """Detect a supported language from a filename or path."""
    return EXTENSION_MAP.get(Path(str(path)).suffix.lower())


def is_skipped_directory(path: str | Path) -> bool:
    parts = {part.lower() for part in Path(str(path)).parts}
    return bool(parts & {directory.lower() for directory in SKIP_DIRECTORIES})


def is_generated_file(path: str | Path) -> bool:
    name = Path(str(path)).name.lower()
    lowered = str(path).lower().replace("\\", "/")
    return (
        name in GENERATED_FILENAMES
        or name.endswith((".min.js", ".min.css"))
        or ".generated." in name
        or name.endswith(".pb.go")
        or "/generated/" in lowered
    )


def is_binary_file(path: str | Path, data: bytes | None = None) -> bool:
    if data is None:
        try:
            data = Path(path).read_bytes()
        except OSError:
            return True
    if b"\x00" in data:
        return True
    sample = data[:8192]
    if not sample:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    text_bytes = sum(byte in b"\n\r\t\f\b" or 32 <= byte <= 126 for byte in sample)
    return text_bytes / len(sample) < 0.85


def iter_source_files(root: str | Path) -> tuple[list[tuple[Path, DetectedLanguage]], list[dict], list[dict]]:
    """Return supported files, unsupported files, and skipped files."""
    root_path = Path(root).resolve()
    supported: list[tuple[Path, DetectedLanguage]] = []
    unsupported: list[dict] = []
    skipped: list[dict] = []

    for path in sorted(root_path.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root_path).as_posix()
        if is_skipped_directory(relative):
            skipped.append({"file": relative, "reason": "ignored_directory"})
            continue
        if is_generated_file(relative):
            skipped.append({"file": relative, "reason": "generated_file"})
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            skipped.append({"file": relative, "reason": f"unreadable: {exc}"})
            continue
        if is_binary_file(relative, data):
            skipped.append({"file": relative, "reason": "binary_file"})
            continue
        detected = detect_language(relative)
        if detected is None:
            unsupported.append({"file": relative, "reason": "unsupported_extension"})
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append({"file": relative, "reason": "binary_file"})
            continue
        if not text.strip():
            skipped.append({"file": relative, "reason": "empty_file"})
            continue
        supported.append((path, detected))
    return supported, unsupported, skipped
