"""Tests for AddonValidator.

Focuses on security_linter rules, AST-based structural checks, validate()
pipeline, and the LLM-assisted auto_fix repair loop (with mocking).
"""

import pytest
from unittest.mock import patch, MagicMock

from proxypilot.validator import AddonValidator, _MitmproxyASTVisitor
from proxypilot.models import ValidationResult


def test_security_linter_dangerous_primitives() -> None:
    """Detects exec, eval, os.system, subprocess, etc."""
    validator = AddonValidator()
    bad_code = """
import os
exec("print(1)")
eval("1+1")
os.system("ls")
import subprocess
subprocess.call(["ls"])
"""
    issues = validator.security_linter(bad_code)
    assert any("exec" in i.lower() for i in issues)
    assert any("eval" in i.lower() for i in issues)
    assert any("system" in i.lower() for i in issues)
    assert any("subprocess" in i.lower() for i in issues)


def test_security_linter_sensitive_logging() -> None:
    """Warns on logging of passwords, tokens, secrets."""
    validator = AddonValidator()
    code = """
from mitmproxy import ctx
ctx.log.info("password is " + password)
ctx.log.warn(f"token={token}")
print("secret key here")
"""
    issues = validator.security_linter(code)
    assert any("sensitive data" in i.lower() for i in issues)
    assert any("print" in i.lower() for i in issues)


def test_security_linter_recommends_try_except_for_headers() -> None:
    """Suggests error handling around header/token parsing."""
    validator = AddonValidator()
    code = """
auth = flow.request.headers.get("authorization")
jwt = auth.split(".")[1]
"""
    issues = validator.security_linter(code)
    assert any("try/except" in i for i in issues)


def test_security_linter_flow_kill_without_log() -> None:
    """flow.kill() should be accompanied by a log statement."""
    validator = AddonValidator()
    code = "if blocked: flow.kill()"
    issues = validator.security_linter(code)
    assert any("flow.kill()" in i for i in issues)


def test_security_linter_httpflow_type_hint() -> None:
    """Warns when request/response handlers lack proper type hints."""
    validator = AddonValidator()
    code = "def request(flow): pass"
    issues = validator.security_linter(code)
    assert any("Type hint HTTPFlow" in i for i in issues)


def test_mitmproxy_ast_visitor_handler_signature() -> None:
    """AST visitor flags incorrect request/response signatures."""
    visitor = _MitmproxyASTVisitor()
    code = """
class Bad:
    def request(flow):
        pass
    def response(self, flow, extra):
        pass
"""
    tree = compile(code, "<test>", "exec")
    visitor.visit(tree)
    assert any("should have signature" in i for i in visitor.issues)


def test_mitmproxy_ast_visitor_print_detection() -> None:
    """AST visitor catches raw print() calls."""
    visitor = _MitmproxyASTVisitor()
    code = "print('debug info')"
    tree = compile(code, "<test>", "exec")
    visitor.visit(tree)
    assert any("print()" in i for i in visitor.issues)


def test_validate_passing_addon() -> None:
    """A correct minimal addon should pass validation."""
    validator = AddonValidator()
    good_code = '''from mitmproxy import http
from mitmproxy import ctx

class GoodAddon:
    """A well-formed addon."""

    def request(self, flow: http.HTTPFlow) -> None:
        ctx.log.info("[GOOD] Request seen")
        try:
            auth = flow.request.headers.get("authorization")
        except Exception:
            pass

addons = [GoodAddon()]
'''
    result: ValidationResult = validator.validate(good_code)
    assert result.passed is True
    assert len(result.issues) == 0


def test_validate_failing_addon() -> None:
    """Multiple issues are collected and reported."""
    validator = AddonValidator()
    bad_code = "print('hi')\ndef request(flow): pass"
    result: ValidationResult = validator.validate(bad_code)
    assert result.passed is False
    assert any("print" in i for i in result.issues)
    assert any("addons" in i.lower() for i in result.issues)
    assert any("mitmproxy import" in i.lower() for i in result.issues)


@patch("proxypilot.validator.ollama.generate")
def test_auto_fix_successful_repair(mock_generate: MagicMock) -> None:
    """auto_fix uses REPAIR_PROMPT and returns repaired code when valid."""
    repaired_code = '''from mitmproxy import http
from mitmproxy import ctx

class FixedAddon:
    """Repaired version."""

    def request(self, flow: http.HTTPFlow) -> None:
        ctx.log.info("[FIXED] Request")
        try:
            auth = flow.request.headers.get("authorization")
        except Exception:
            ctx.log.debug("Header error")

addons = [FixedAddon()]
'''

    mock_generate.return_value = {"response": f"```python\n{repaired_code}\n```"}

    validator = AddonValidator()
    original = "bad code here"
    fixed = validator.auto_fix(original, ["missing import", "no error handling"])

    assert "class FixedAddon" in fixed
    assert "addons = [FixedAddon()]" in fixed


@patch("proxypilot.validator.ollama.generate")
def test_auto_fix_fallback_on_bad_llm_output(mock_generate: MagicMock) -> None:
    """If LLM returns garbage, original code is returned with warning header."""
    mock_generate.return_value = {"response": "NOT VALID CODE AT ALL"}

    validator = AddonValidator()
    original = "original_code_here"
    fixed = validator.auto_fix(original, ["some issue"])

    assert "# AUTO-REPAIR PARTIALLY FAILED" in fixed
    assert original in fixed


def test_validate_empty_code() -> None:
    """Non-string or empty input is rejected."""
    validator = AddonValidator()
    result = validator.validate("")
    assert result.passed is False
    assert "non-empty string" in result.issues[0]

    result = validator.validate(123)  # type: ignore
    assert result.passed is False


def test_validate_syntax_error() -> None:
    """Syntax errors are reported immediately."""
    validator = AddonValidator()
    result = validator.validate("def invalid(syntax::")
    assert result.passed is False
    assert any("SyntaxError" in i for i in result.issues)


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
