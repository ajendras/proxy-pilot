"""Security validation, static analysis, and LLM-powered auto-repair for mitmproxy addons.

Provides deterministic rule-based linting via security_linter plus an AST visitor,
and uses the local LLM for iterative repair when issues are found.
"""

from __future__ import annotations

import ast
import re
from typing import List

import ollama

from .models import ValidationResult
from .prompts import REPAIR_PROMPT, SYSTEM_PROMPT


class AddonValidator:
    """Validates generated addon code for syntax, API correctness, and security.

    Offers both a fast rule-based linter and an LLM-assisted repair loop.
    """

    def validate(self, code: str) -> ValidationResult:
        """Run full validation pipeline on addon source.

        Performs syntax checking, AST-based structural validation, and
        security/best-practice linting.

        Args:
            code: Complete Python source of the addon.

        Returns:
            ValidationResult with passed flag and list of human-readable issues.
        """
        if not isinstance(code, str) or not code.strip():
            return ValidationResult(
                passed=False,
                issues=["Provided code must be a non-empty string."],
            )

        issues: List[str] = []

        # 1. Syntax validation
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            issues.append(f"SyntaxError: {exc}")
            return ValidationResult(passed=False, issues=issues)

        # 2. AST-based structural checks
        visitor = _MitmproxyASTVisitor()
        visitor.visit(tree)
        issues.extend(visitor.issues)

        # 3. Rule-based security and API linter
        issues.extend(self.security_linter(code))

        # 4. Structural mitmproxy requirements
        if not re.search(r"addons\s*=\s*\[", code, re.IGNORECASE):
            issues.append("Missing required 'addons = [ClassName()]' registration at module level.")

        if "from mitmproxy" not in code and "import mitmproxy" not in code:
            issues.append("Missing mitmproxy import. Expected: from mitmproxy import http, ctx")

        # Deduplicate while preserving order
        seen = set()
        unique_issues = []
        for issue in issues:
            if issue not in seen:
                seen.add(issue)
                unique_issues.append(issue)

        passed = len(unique_issues) == 0
        return ValidationResult(passed=passed, issues=unique_issues[:8])

    def security_linter(self, code: str) -> List[str]:
        """Fast, deterministic security and best-practice linter.

        Scans for dangerous patterns, missing error handling, and common
        mitmproxy API misuses.
        """
        issues: List[str] = []
        lower = code.lower()

        # Dangerous execution primitives
        dangerous = ["exec(", "eval(", "os.system(", "subprocess.", "__import__("]
        for pattern in dangerous:
            if pattern in lower:
                issues.append(f"Unsafe execution primitive detected: {pattern.strip('(')}")

        # Logging of potentially sensitive values
        sensitive_patterns = [
            r"log\.(info|warn|error).*?(password|secret|token|key|cookie|auth)",
            r"print.*?(password|secret|jwt)",
        ]
        for pat in sensitive_patterns:
            if re.search(pat, code, re.IGNORECASE):
                issues.append("Potential leakage of sensitive data via logging/print statements.")

        # Prefer ctx.log over raw print
        if re.search(r"\bprint\s*\(", code):
            issues.append("Use ctx.log.info() instead of raw print() statements.")

        # Missing error handling around common risky operations
        if ("headers" in lower or "jwt" in lower or "cookie" in lower) and "try:" not in lower:
            issues.append("Consider wrapping header/token parsing in try/except for robustness.")

        # Flow handling correctness
        if "flow.kill" in lower and "ctx.log" not in lower:
            issues.append("When using flow.kill(), also log the action with ctx.log.info() for auditability.")

        if re.search(r"def (request|response)\s*\(", code) and "http\.HTTPFlow" not in code:
            issues.append("Type hint HTTPFlow from mitmproxy.http is strongly recommended.")

        # Basic XSS / injection red flags
        if "innerHTML" in code or ".script" in lower and "escape" not in lower:
            issues.append("Potential XSS handling detected without obvious escaping.")

        return issues

    def auto_fix(self, code: str, errors: list[str]) -> str:
        """Attempt to repair the addon using the local LLM with a repair-focused prompt.

        Args:
            code: The original (problematic) addon source.
            errors: List of issues returned by validate().

        Returns:
            Repaired source code. Falls back to the original (with a header comment)
            if the LLM call fails or returns unusable output.
        """
        if not errors:
            return code

        repair_prompt = REPAIR_PROMPT.format(
            code=code,
            issues="\n".join(f"• {err}" for err in errors),
        )
        full_prompt = f"{SYSTEM_PROMPT}\n\n=== REPAIR TASK ===\n{repair_prompt}"

        try:
            response_text = self._call_ollama(full_prompt, model="llama3.1")
            repaired_code = self._extract_code(response_text)

            if repaired_code and len(repaired_code) > 150 and "addons =" in repaired_code.lower():
                return repaired_code

            # LLM did not return usable code
            fallback = (
                "# AUTO-REPAIR PARTIALLY FAILED - LLM response was malformed\n"
                f"# Original issues: {errors}\n\n"
            )
            return fallback + code
        except Exception as exc:  # noqa: BLE001 - we want to always return something usable
            fallback = (
                f"# AUTO-REPAIR FAILED: {exc}\n"
                f"# Original validation issues: {errors}\n\n"
            )
            return fallback + code

    def _call_ollama(self, prompt: str, model: str = "llama3.1") -> str:
        """Internal Ollama client used for repair operations."""
        try:
            resp = ollama.generate(
                model=model,
                prompt=prompt,
                options={"temperature": 0.1},  # lower temperature for repair
            )
            return resp.get("response", "")
        except Exception as exc:
            raise RuntimeError(f"Repair call to Ollama failed: {exc}") from exc

    def _extract_code(self, text: str) -> str:
        """Extract the first Python code block from an LLM response."""
        if not text:
            return ""

        matches = re.findall(r"```(?:python)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
        if matches:
            return matches[0].strip()

        # Fallback: if the response already looks like an addon, return it
        if "from mitmproxy" in text and "addons =" in text.lower():
            return text.strip()

        return ""


class _MitmproxyASTVisitor(ast.NodeVisitor):
    """AST visitor that checks for common mitmproxy addon structural mistakes."""

    def __init__(self) -> None:
        self.issues: List[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.name in {"request", "response", "http_connect", "websocket_message"}:
            args = [a.arg for a in node.args.args]
            if len(args) < 2 or args[0] != "self" or args[1] != "flow":
                self.issues.append(
                    f"Handler '{node.name}' should have signature (self, flow: http.HTTPFlow)"
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "mitmproxy":
            for name in node.names:
                if name.name == "http" and name.asname is None:
                    self.issues.append("Prefer 'from mitmproxy.http import HTTPFlow' for type hints")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Look for print() calls
        if isinstance(node.func, ast.Name) and node.func.id == "print":
            self.issues.append("print() detected; prefer ctx.log.info() inside addons")
        self.generic_visit(node)


if __name__ == "__main__":
    # Quick self-test
    validator = AddonValidator()
    test_code = "from mitmproxy import http\nclass Test: pass\naddons = [Test()]"
    result = validator.validate(test_code)
    print("Validation passed:", result.passed)
    print("Issues:", result.issues)
