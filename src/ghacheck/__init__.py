"""ghacheck — Zero-dependency security & hygiene linter for GitHub Actions workflows."""

from __future__ import annotations

from .core import Finding, Severity, check_file, check_paths, check_text, discover_workflows

__version__ = "0.1.0"
__all__ = [
    "Finding",
    "Severity",
    "__version__",
    "check_file",
    "check_paths",
    "check_text",
    "discover_workflows",
]
