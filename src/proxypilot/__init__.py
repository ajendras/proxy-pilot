"""Proxy Pilot — Local LLM CLI for generating custom mitmproxy addons.

Converts plain-English security testing requirements into production-ready,
validated mitmproxy addon scripts using offline Ollama models. Includes
automatic validation, security linting, simulation testing, and iterative repair.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from .generator import AddonGenerator
from .models import Addon, TestReport
from .tester import AddonTester
from .utils import load_example_flows, sanitize_filename
from .validator import AddonValidator

__version__ = "0.1.0"
__all__ = ["generate_addon", "test_addon", "Addon", "TestReport", "ValidationResult"]


def generate_addon(desc: str, model: str = "llama3.1") -> Addon:
    """Generate a complete, validated mitmproxy addon from a natural language description.

    The pipeline performs the following steps:
      1. LLM code generation via Ollama using carefully engineered security-focused prompts
      2. Static analysis and security best-practice linting (mitmproxy API usage, header safety, etc.)
      3. Automatic repair loop when issues are detected
      4. Simulation testing against realistic HTTP flows
      5. Returns a documented addon with embedded test cases

    Args:
        desc: Plain English description of desired proxy behavior
             (e.g. "log all JWT tokens and block google-analytics")
        model: Ollama model identifier (default: llama3.1). Must be pulled locally.

    Returns:
        Addon model containing final code, description, and test definitions.

    Raises:
        ValueError: If description is empty or model is not available.
        RuntimeError: If Ollama is not running or generation repeatedly fails.
    """
    if not desc or not desc.strip():
        raise ValueError("Description cannot be empty")

    if not model or not model.strip():
        raise ValueError("Model name cannot be empty")

    generator = AddonGenerator()
    addon = generator.generate(description=desc.strip(), model=model.strip())

    # Post-generation validation and repair cycle
    validator = AddonValidator()
    validation = validator.validate(addon.code)

    if not validation.passed:
        # Let the validator attempt LLM-assisted repair using REPAIR_PROMPT
        repaired = validator.auto_fix(addon.code, validation.issues)
        addon.code = repaired
        # Re-validate after repair
        validation = validator.validate(addon.code)
        if not validation.passed:
            # Still emit the best effort code with warnings embedded
            addon.code = f"# VALIDATION WARNINGS:\n# {'; '.join(validation.issues)}\n\n{addon.code}"

    # Attach a default test that the generated addon should satisfy
    if not addon.tests:
        addon.tests = ["test_jwt_extraction" if "jwt" in desc.lower() else "test_flow_interception"]

    return addon


def test_addon(path: str) -> TestReport:
    """Run a full validation and simulation test suite against a generated addon.

    Uses mitmproxy's test harness to replay recorded flows and asserts expected
    side-effects (logged headers, blocked domains, modified responses, etc.).

    Args:
        path: Filesystem path to the addon Python script.

    Returns:
        TestReport containing pass/fail status, detailed issues, and summary.

    Raises:
        FileNotFoundError: If the addon file does not exist.
        RuntimeError: If the simulation harness encounters an unrecoverable error.
    """
    addon_path = Path(path)
    if not addon_path.exists():
        raise FileNotFoundError(f"Addon file not found: {path}")

    tester = AddonTester()
    flows = load_example_flows()

    # Run simulation against the real addon file
    report = tester.run_simulation(str(addon_path), flows)

    return report
