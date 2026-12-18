"""Utility functions for the Proxy Pilot package.

Lightweight, pure helpers for filename sanitization, function extraction
via AST, and providing canonical example flows for simulation.
"""

import ast
import re
from typing import Any, Dict, List


def extract_functions(code: str) -> List[str]:
    """Extract the names of all top-level functions defined in Python source.

    Used by the tester to discover and execute any embedded ``test_*``
    helper functions that ship with a generated addon.

    Args:
        code: Complete Python source of an addon (as string).

    Returns:
        List of function names in order of appearance. Returns empty list
        on parse errors or empty input.
    """
    if not code or not isinstance(code, str):
        return []

    functions: List[str] = []
    try:
        tree = ast.parse(code)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.append(node.name)
    except SyntaxError:
        # Invalid Python - no functions can be extracted
        pass
    return functions


def sanitize_filename(desc: str) -> str:
    """Convert a natural-language description into a safe filename.

    Removes dangerous characters, collapses whitespace, truncates to a
    reasonable length, and guarantees a non-empty result. Used by the
    CLI when ``--output`` is not supplied.

    Args:
        desc: Plain-English request (e.g. "log all JWT tokens...").

    Returns:
        A kebab-cased string suitable for ``{name}.py``.
    """
    if not desc or not isinstance(desc, str):
        return "custom_addon"

    # Keep only safe characters
    cleaned = re.sub(r"[^a-zA-Z0-9\s-]", "", desc.strip().lower())
    # Collapse runs of whitespace or hyphens into a single hyphen
    cleaned = re.sub(r"[\s-]+", "-", cleaned)
    # Truncate while preserving meaning
    if len(cleaned) > 48:
        cleaned = cleaned[:48]
    cleaned = cleaned.strip("-")

    return cleaned if cleaned else "generated_addon"


def load_example_flows() -> List[Dict[str, Any]]:
    """Return a small, deterministic set of example flows for simulation.

    The flows cover common security-testing scenarios (JWT extraction,
    analytics blocking, header manipulation) and are consumed by
    ``AddonTester.run_simulation``.

    Returns:
        List of dicts that can be turned into real ``http.HTTPFlow``
        objects via ``tflow.treq`` / ``tflow.tresp``.
    """
    return [
        {
            "request": {
                "method": "GET",
                "url": "https://api.example.com/v1/profile",
                "pretty_host": "api.example.com",
                "headers": {
                    "Authorization": (
                        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
                        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
                    ),
                    "User-Agent": "Test-Agent/1.0",
                },
            },
            "response": {
                "status_code": 200,
                "headers": {
                    "Set-Cookie": "session=abc123; HttpOnly; Secure",
                    "Content-Type": "application/json",
                },
            },
        },
        {
            "request": {
                "method": "GET",
                "url": "https://google-analytics.com/collect?v=1&t=event",
                "pretty_host": "google-analytics.com",
                "headers": {
                    "User-Agent": "AnalyticsBot",
                },
            },
            "response": {"status_code": 204},
        },
        {
            "request": {
                "method": "POST",
                "url": "https://example.com/api/submit",
                "pretty_host": "example.com",
                "headers": {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": "fake-token",
                },
            },
            "response": {
                "status_code": 201,
                "headers": {"X-Content-Type-Options": "nosniff"},
            },
        },
    ]
