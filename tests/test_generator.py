"""Tests for the AddonGenerator.

Covers prompt construction, Ollama mocking, code extraction, error handling,
and verification that returned Addon objects match expected structure.
"""

import pytest
from unittest.mock import patch, MagicMock

from proxypilot.generator import AddonGenerator
from proxypilot.models import Addon
from proxypilot.prompts import SYSTEM_PROMPT


def test_build_prompt_includes_system_and_user_request() -> None:
    """Prompt must embed the full SYSTEM_PROMPT and the user description."""
    generator = AddonGenerator()
    description = "log every JWT token seen in headers"
    prompt = generator._build_prompt(description)

    assert SYSTEM_PROMPT in prompt
    assert f"USER REQUEST: {description}" in prompt
    assert "Respond with ONLY a complete, runnable Python addon" in prompt


def test_extract_code_python_fence() -> None:
    """Code extraction should pull content from ```python blocks."""
    generator = AddonGenerator()
    response = (
        "Here is your addon:\n"
        "```python\n"
        "from mitmproxy import http\n"
        "class Logger: pass\n"
        "addons = [Logger()]\n"
        "```\n"
        "Extra text that should be ignored."
    )
    code = generator._extract_code(response)
    assert "from mitmproxy import http" in code
    assert "class Logger: pass" in code
    assert "addons = [Logger()]" in code
    assert "Extra text" not in code


def test_extract_code_fallback_any_fence() -> None:
    """Should fall back to any code fence if no python tag is present."""
    generator = AddonGenerator()
    response = "```\nfrom mitmproxy import http\naddons = [Demo()]\n```"
    code = generator._extract_code(response)
    assert "from mitmproxy import http" in code
    assert "addons = [Demo()]" in code


def test_extract_code_entire_response_as_code() -> None:
    """If response looks like valid addon code, the whole text is returned."""
    generator = AddonGenerator()
    response = (
        "from mitmproxy import http\n"
        "from mitmproxy import ctx\n\n"
        "class DemoAddon:\n"
        "    def request(self, flow: http.HTTPFlow) -> None:\n"
        "        ctx.log.info('demo')\n\n"
        "addons = [DemoAddon()]"
    )
    code = generator._extract_code(response)
    assert "class DemoAddon" in code
    assert "addons = [DemoAddon()]" in code


def test_extract_code_returns_empty_on_no_code() -> None:
    """Non-code responses should yield empty string."""
    generator = AddonGenerator()
    assert generator._extract_code("Just some plain text.") == ""
    assert generator._extract_code("") == ""


@patch("proxypilot.generator.ollama.generate")
def test_generate_happy_path(mock_generate: MagicMock) -> None:
    """Successful generation returns a populated Addon model."""
    mock_generate.return_value = {
        "response": """```python
from mitmproxy import http
from mitmproxy import ctx

class AuthLogger:
    \"\"\"Logs Authorization and Set-Cookie headers.\"\"\"

    def request(self, flow: http.HTTPFlow) -> None:
        ctx.log.info("[AUTH] Request logged")
    def response(self, flow: http.HTTPFlow) -> None:
        ctx.log.info("[COOKIE] Response logged")

addons = [AuthLogger()]
```"""
    }

    generator = AddonGenerator()
    addon = generator.generate(
        description="log authorization and cookies", model="llama3.1"
    )

    assert isinstance(addon, Addon)
    assert addon.description == "log authorization and cookies"
    assert "from mitmproxy import http" in addon.code
    assert "class AuthLogger" in addon.code
    assert "addons = [AuthLogger()]" in addon.code
    assert len(addon.tests) == 0  # tests populated later


@patch("proxypilot.generator.ollama.generate")
def test_generate_appends_addons_registration_if_missing(mock_generate: MagicMock) -> None:
    """Generator ensures addons list is present."""
    mock_generate.return_value = {
        "response": """```python
from mitmproxy import http
from mitmproxy import ctx

class Minimal:
    def request(self, flow): pass
```"""
    }

    generator = AddonGenerator()
    addon = generator.generate("minimal addon")

    assert "addons = [Minimal()]" in addon.code


@patch("proxypilot.generator.ollama.generate")
def test_generate_raises_on_empty_description(mock_generate: MagicMock) -> None:
    """Empty description is rejected early."""
    generator = AddonGenerator()
    with pytest.raises(ValueError, match="Description cannot be empty"):
        generator.generate("")


@patch("proxypilot.generator.ollama.generate")
def test_generate_raises_on_empty_model(mock_generate: MagicMock) -> None:
    generator = AddonGenerator()
    with pytest.raises(ValueError, match="Model name cannot be empty"):
        generator.generate("some desc", model="   ")


@patch("proxypilot.generator.ollama.generate")
def test_generate_raises_on_short_code(mock_generate: MagicMock) -> None:
    """Very short or empty LLM output raises RuntimeError."""
    mock_generate.return_value = {"response": "too short"}
    generator = AddonGenerator()
    with pytest.raises(RuntimeError, match="LLM did not return usable code"):
        generator.generate("anything")


def test_call_ollama_model_not_found_error() -> None:
    """Proper error message when Ollama reports model not found."""
    generator = AddonGenerator()

    with patch("proxypilot.generator.ollama.generate") as mock_gen:
        mock_gen.side_effect = Exception("model 'badmodel' not found")
        with pytest.raises(RuntimeError) as exc_info:
            generator._call_ollama("prompt", "badmodel")
        assert "Pull it first with: ollama pull badmodel" in str(exc_info.value)


def test_call_ollama_connection_error() -> None:
    """Connection failures give actionable advice."""
    generator = AddonGenerator()

    with patch("proxypilot.generator.ollama.generate") as mock_gen:
        mock_gen.side_effect = Exception("Connection refused")
        with pytest.raises(RuntimeError) as exc_info:
            generator._call_ollama("prompt", "llama3.1")
        assert "Make sure the Ollama server is running" in str(exc_info.value)


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
