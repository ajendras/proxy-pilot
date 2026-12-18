"""Pydantic models for Proxy Pilot data structures.

Defines the core dataclasses used across generation, validation,
testing and CLI reporting. All models use secure defaults and
provide clear validation.
"""

from pydantic import BaseModel, Field
from typing import List, Optional


class Addon(BaseModel):
    """Represents a complete, self-contained mitmproxy addon.

    Includes the generated source, original request, and any embedded
    test function names.
    """

    code: str
    description: str
    tests: List[str] = Field(default_factory=list)


class ValidationResult(BaseModel):
    """Outcome of static analysis, security linting and structural checks."""

    passed: bool
    issues: List[str] = Field(default_factory=list)


class TestReport(BaseModel):
    """Result of simulation testing against realistic HTTP flows.

    Captures pass/fail status, concrete issues, a human-readable summary,
    and per-flow execution details.
    """

    passed: bool
    issues: List[str] = Field(default_factory=list)
    summary: Optional[str] = None
    details: List[str] = Field(default_factory=list)
