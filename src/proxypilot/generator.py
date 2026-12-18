"""Core LLM-driven addon generation engine.

Handles prompt construction, Ollama interaction, code extraction, and returns
a populated Addon model. All operations are offline-first and include
comprehensive error handling.
"""

from __future__ import annotations

import re
from typing import Any

import ollama

from .models import Addon
from .prompts import SYSTEM_PROMPT


class AddonGenerator:
    """Generates mitmproxy addon scripts from natural language using a local LLM."""

    def generate(self, description: str, model: str = "llama3.1") -> Addon:
        """Generate a complete mitmproxy addon from a plain-English description.

        The generated code is wrapped in an Addon Pydantic model. No validation
        or repair is performed here (handled by AddonValidator).

        Args:
            description: Natural language description of desired proxy behavior.
            model: Name of the Ollama model to use (must be pulled locally).

        Returns:
            Addon instance containing the generated code, original description,
            and placeholder test list.

        Raises:
            ValueError: If description or model is empty.
            RuntimeError: If Ollama is unreachable or the model is unavailable.
        """
        if not description or not description.strip():
            raise ValueError("Description cannot be empty. Please provide a clear request.")

        if not model or not model.strip():
            raise ValueError("Model name cannot be empty. Example: 'llama3.1' or 'mistral'.")

        prompt = self._build_prompt(description.strip())
        raw_response = self._call_ollama(prompt, model.strip())

        code = self._extract_code(raw_response)

        if not code or len(code) < 50:
            raise RuntimeError(
                "LLM did not return usable code. "
                "Check that the model is capable of code generation and try again."
            )

        # Ensure minimal structure is present; if not, we still return the best effort
        if "addons =" not in code:
            code = f"{code}\n\n# Auto-appended registration\naddons = [MyAddon()]"

        return Addon(
            code=code,
            description=description,
            tests=[],
        )

    def _build_prompt(self, description: str) -> str:
        """Combine system instructions with the user request."""
        return f"{SYSTEM_PROMPT}\n\nUSER REQUEST: {description}\n\nRespond with ONLY a complete, runnable Python addon wrapped in a single ```python code block. No extra text."

    def _call_ollama(self, prompt: str, model: str) -> str:
        """Call the local Ollama instance and return the generated text.

        Raises helpful errors for common failure modes (service not running,
        model not found, network issues).
        """
        try:
            response = ollama.generate(
                model=model,
                prompt=prompt,
                options={"temperature": 0.2, "top_p": 0.9},
            )
            return response.get("response", "")
        except ImportError as exc:
            raise RuntimeError(
                "The 'ollama' Python package is required but not installed. "
                "Run: pip install ollama"
            ) from exc
        except ollama.ResponseError as exc:
            msg = str(exc).lower()
            if "not found" in msg or "pull" in msg:
                raise RuntimeError(
                    f"Model '{model}' is not available locally. "
                    f"Pull it first with: ollama pull {model}"
                ) from exc
            raise RuntimeError(f"Ollama responded with an error: {exc}") from exc
        except Exception as exc:
            raise RuntimeError(
                "Could not connect to Ollama. Make sure the Ollama server is running.\n"
                "Start it with: ollama serve\n\n"
                f"Original error: {exc}"
            ) from exc

    def _extract_code(self, text: str) -> str:
        """Extract Python source from an LLM response that may contain markdown fences."""
        if not text:
            return ""

        # Primary: explicit python block
        match = re.search(r"```python\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
        if match:
            return match.group(1).strip()

        # Fallback: any code block
        match = re.search(r"```\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
        if match:
            candidate = match.group(1).strip()
            if "from mitmproxy" in candidate or "addons =" in candidate.lower():
                return candidate

        # Last resort: assume the entire response is code (common with well-behaved models)
        if "from mitmproxy" in text or "addons =" in text.lower():
            return text.strip()

        return ""


if __name__ == "__main__":
    # Quick smoke test when run directly
    gen = AddonGenerator()
    addon = gen.generate("log every request url", "llama3.1")
    print("Generated addon of length:", len(addon.code))
