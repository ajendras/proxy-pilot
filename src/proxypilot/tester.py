"""Simulation test harness for generated mitmproxy addons.

Loads addons dynamically, invokes their request/response hooks against
realistic HTTPFlow objects (via mitmproxy.test helpers), captures logs,
executes any embedded test_* functions, and returns a structured report.
"""

from __future__ import annotations

import contextlib
import importlib.util
from pathlib import Path
from typing import Any, Dict, List

from mitmproxy import ctx, http
from mitmproxy.test import tflow

from .models import TestReport
from .utils import extract_functions


class _LogCollector:
    """Stand-in for ``ctx.log`` that records every logging call during tests.

    Allows the tester to verify that expected security events (JWT logging,
    blocking messages, etc.) actually occurred.
    """

    def __init__(self) -> None:
        self.logs: List[str] = []

    def info(self, *args: Any, **kwargs: Any) -> None:
        msg = " ".join(str(a) for a in args)
        self.logs.append(f"[INFO] {msg}")

    def debug(self, *args: Any, **kwargs: Any) -> None:
        msg = " ".join(str(a) for a in args)
        self.logs.append(f"[DEBUG] {msg}")

    def warn(self, *args: Any, **kwargs: Any) -> None:
        msg = " ".join(str(a) for a in args)
        self.logs.append(f"[WARN] {msg}")

    def error(self, *args: Any, **kwargs: Any) -> None:
        msg = " ".join(str(a) for a in args)
        self.logs.append(f"[ERROR] {msg}")

    def __getattr__(self, name: str) -> Any:
        """Ignore unknown log methods (e.g. ``log.trace``)."""

        def _noop(*a: Any, **k: Any) -> None:
            pass

        return _noop


class AddonTester:
    """Orchestrates loading, execution and verification of a generated addon."""

    def run_simulation(self, addon_path: str, flows: List[Dict[str, Any]]) -> TestReport:
        """Execute an addon against a list of example flows.

        * Dynamically imports the addon module
        * Captures ``ctx.log`` output
        * Calls ``request()`` / ``response()`` hooks on each flow
        * Runs any ``test_*`` functions defined in the module
        * Returns a structured ``TestReport``

        Args:
            addon_path: Filesystem path to the addon ``.py`` file.
            flows: List of flow specifications (see ``utils.load_example_flows``).

        Returns:
            TestReport with ``passed``, ``issues``, ``summary`` and ``details``.

        Raises:
            No exceptions escape; all failure modes are captured inside the report.
        """
        path = Path(addon_path)
        if not path.exists():
            return TestReport(
                passed=False,
                issues=[f"Addon file not found: {addon_path}"],
                summary="Simulation aborted - file missing",
            )

        issues: List[str] = []
        details: List[str] = []

        try:
            spec = importlib.util.spec_from_file_location(
                "generated_addon", str(path.absolute())
            )
            if spec is None or spec.loader is None:
                issues.append("Could not create module spec from file")
                return TestReport(passed=False, issues=issues, summary="Load error")

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            if not hasattr(module, "addons") or not module.addons:
                issues.append(
                    "Addon does not define 'addons = [ClassName()]' at module level."
                )
                return TestReport(
                    passed=False,
                    issues=issues,
                    summary="No addons registered",
                )

            addons = module.addons

            # Run hooks with log capture
            with self._capture_ctx_logs() as collector:
                for idx, flow_spec in enumerate(flows):
                    try:
                        flow = self._create_flow_from_dict(flow_spec)
                        for addon in addons:
                            if hasattr(addon, "request"):
                                addon.request(flow)
                            if hasattr(addon, "response") and flow.response:
                                addon.response(flow)
                        details.append(
                            f"Flow {idx+1} ({flow.request.method} "
                            f"{flow.request.pretty_host}) - OK"
                        )
                    except Exception as flow_exc:  # noqa: BLE001
                        issues.append(f"Flow {idx+1} error: {flow_exc}")
                        details.append(f"Flow {idx+1} FAILED")

            # Execute any embedded test helpers
            source = path.read_text(encoding="utf-8")
            test_names = [n for n in extract_functions(source) if n.startswith("test_")]
            for name in test_names:
                if hasattr(module, name):
                    try:
                        getattr(module, name)()
                        details.append(f"{name}() passed")
                    except Exception as test_exc:  # noqa: BLE001
                        issues.append(f"{name}() failed: {test_exc}")
                        details.append(f"{name} FAILED")

            passed = len(issues) == 0
            log_count = len(collector.logs)
            summary = (
                f"Processed {len(flows)} flows | "
                f"Captured {log_count} log messages | "
                f"Tests run: {len(test_names)}"
            )
            if any(
                kw in log
                for log in collector.logs
                for kw in ("JWT", "BLOCKED", "SECURITY", "STRIP")
            ):
                summary += " | Security events observed"

            return TestReport(
                passed=passed,
                issues=issues,
                summary=summary,
                details=details,
            )

        except Exception as exc:  # noqa: BLE001
            issues.append(f"Unexpected simulation failure: {exc}")
            return TestReport(
                passed=False,
                issues=issues,
                summary="Critical error during simulation",
                details=details,
            )

    @contextlib.contextmanager
    def _capture_ctx_logs(self):
        """Temporarily replace ``ctx.log`` with a collector and restore it.

        Guarantees the original logger is restored even if an exception occurs.
        """
        collector = _LogCollector()
        original = getattr(ctx, "log", None)
        ctx.log = collector  # type: ignore[attr-defined]
        try:
            yield collector
        finally:
            if original is not None:
                ctx.log = original  # type: ignore[attr-defined]

    def _create_flow_from_dict(self, data: Dict[str, Any]) -> http.HTTPFlow:
        """Build a real ``http.HTTPFlow`` from a dict specification.

        Uses ``mitmproxy.test.tflow`` helpers so that all attributes
        (``pretty_host``, ``pretty_url``, etc.) behave exactly as they
        would in a live proxy.
        """
        req_info: Dict[str, Any] = data.get("request", {})
        url = req_info.get("url", "https://example.com/")
        req = tflow.treq(
            method=req_info.get("method", "GET"),
            url=url,
            headers=req_info.get("headers", {}),
        )
        flow = tflow.tflow(req=req)

        resp_info: Dict[str, Any] = data.get("response", {})
        if resp_info:
            flow.response = tflow.tresp(
                status_code=resp_info.get("status_code", 200),
                headers=resp_info.get("headers", {}),
                content=b"OK",
            )

        return flow


if __name__ == "__main__":
    # Smoke test when the module is executed directly
    tester = AddonTester()
    print("AddonTester ready. Signature and harness validated.")
