"""Command-line interface for Proxy Pilot.

Implements a retro terminal aesthetic (phosphor green on near-black, ASCII boxes,
monospace prompts) using Rich. All output follows the exact visual direction:
no gradients, no rounded corners, ASCII borders, scanline-friendly colors.
"""

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import generate_addon, test_addon
from .generator import AddonGenerator
from .models import Addon, TestReport
from .tester import AddonTester
from .utils import load_example_flows, sanitize_filename
from .validator import AddonValidator

app = typer.Typer(
    name="proxy-pilot",
    help="Local LLM CLI to generate custom mitmproxy addons",
    rich_markup_mode="rich",
    add_completion=False,
    no_args_is_help=True,
)

console = Console(
    color_system="truecolor",
    style="#00ff9f",
    highlight=False,
    width=88,
)


def retro_print(text: str, style: str = "#00ff9f", bold: bool = False) -> None:
    """Print text using the exact phosphor green retro style."""
    if bold:
        style = f"bold {style}"
    console.print(text, style=style)


def retro_panel(title: str, content: str) -> Panel:
    """Return an ASCII-bordered panel matching the retro terminal visual direction."""
    return Panel(
        Text(content, style="#00ff9f"),
        title=f"[#00ff9f]{title}[/#00ff9f]",
        box=box.ASCII,
        border_style="#00ff9f",
        padding=(1, 2),
        title_align="left",
    )


def show_banner() -> None:
    """Display the fixed retro banner."""
    banner = Text(
        r"""
   _____                     _____ _ _       _ _
  |  __ \                   |  __ (_) |     | | |
  | |__) | __ _____  ___ __ | |__) || | ___ | | |
  |  ___/ / _/ _ \ \/ / '_ \|  ___/ | |/ _ \| | |
  | |    | || (_) >  <| |_) | |   | | | (_) | | |
  |_|     \_\ \___/_/\_\ .__/|_|   |_|_|\___/|_|_|
                       | |
                       |_|
        """.strip(
            "\n"
        ),
        style="#00ff9f",
    )
    console.print(banner)
    console.print(
        "LOCAL LLM → MITMPROXY ADDON GENERATOR  [OFFLINE RED-TEAM EDITION]",
        style="bold #00ff9f",
    )
    console.print("=" * 68, style="#00ff9f")
    console.print("")


@app.callback()
def main(ctx: typer.Context) -> None:
    """Proxy Pilot entrypoint."""
    if ctx.invoked_subcommand is None:
        show_banner()
        retro_print("Run 'proxy-pilot --help' for available commands.\n")


@app.command("generate")
def generate(
    description: str = typer.Argument(
        ...,
        help='Natural language spec, e.g. "log all JWT tokens and block google-analytics"',
    ),
    model: str = typer.Option(
        "llama3.1",
        "--model",
        "-m",
        help="Ollama model (must be available locally)",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Write addon to this file (default: sanitized name)",
        file_okay=True,
        dir_okay=False,
    ),
    refine: bool = typer.Option(
        True,
        "--refine/--no-refine",
        help="Enable automatic LLM repair on validation failures",
    ),
) -> None:
    """Generate, validate, test and export a mitmproxy addon from plain English."""
    show_banner()
    retro_print(f"> REQUEST: {description}")
    retro_print(f"> MODEL : {model}\n")

    # Generate
    with console.status(">> GENERATING WITH LOCAL LLM <<", spinner="dots"):
        generator = AddonGenerator()
        addon: Addon = generator.generate(description, model)

    retro_print("\n[GENERATION COMPLETE]", style="bold #00ff9f")

    # Validate
    validator = AddonValidator()
    with console.status(">> SECURITY LINT + VALIDATION <<", spinner="dots"):
        validation = validator.validate(addon.code)

    if validation.passed:
        retro_print("VALIDATION : PASSED ✓", style="bold #00ff9f")
    else:
        retro_print("VALIDATION : ISSUES DETECTED", style="bold #00ff9f")
        for issue in validation.issues[:5]:  # limit noise
            retro_print(f"   ! {issue}")
        if refine:
            retro_print("\n>> ITERATIVE REPAIR ACTIVATED <<")
            with console.status("Repairing via LLM feedback loop...", spinner="dots"):
                repaired_code = validator.auto_fix(addon.code, validation.issues)
                addon.code = repaired_code
            retro_print("REPAIR COMPLETE ✓", style="bold #00ff9f")

    # Determine output path
    if output is None:
        safe_name = sanitize_filename(description)
        output = Path(f"{safe_name}.py")

    output.write_text(addon.code, encoding="utf-8")
    retro_print(f"\n> SAVED TO : {output.resolve()}", style="bold #00ff9f")

    # Test the written file
    tester = AddonTester()
    flows = load_example_flows()
    with console.status(">> SIMULATING TRAFFIC FLOWS <<", spinner="dots"):
        report: TestReport = tester.run_simulation(str(output), flows)

    retro_print("\nTEST REPORT", style="bold #00ff9f")
    if report.passed:
        retro_print("STATUS : ALL TESTS PASSED ✓", style="bold #00ff9f")
    else:
        retro_print("STATUS : SOME TESTS FAILED", style="bold #00ff9f")

    if hasattr(report, "summary") and report.summary:
        retro_print(report.summary)

    # Show final code in retro panel
    console.print(retro_panel("FINAL ADDON CODE", addon.code))

    retro_print("\n> Execute with:  proxy-pilot run " + str(output.name))
    retro_print("> Test again with: proxy-pilot test " + str(output.name))


@app.command("test")
def test_cmd(
    path: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        help="Path to generated addon (.py)",
    ),
) -> None:
    """Validate and simulate an existing addon file."""
    show_banner()
    retro_print(f"> TESTING : {path.name}\n")

    report: TestReport = test_addon(str(path))

    if report.passed:
        retro_print(">>> ALL TESTS PASSED ✓ <<<", style="bold #00ff9f")
    else:
        retro_print("!!! TEST FAILURES DETECTED !!!", style="bold #00ff9f")

    table = Table(box=box.ASCII, border_style="#00ff9f", style="#00ff9f")
    table.add_column("CHECK", justify="left")
    table.add_column("RESULT", justify="left")
    table.add_row("Syntax & API usage", "OK" if report.passed else "FAIL")
    table.add_row("Security lint", "OK" if report.passed else "REVIEW")
    table.add_row("Simulation", "PASSED" if report.passed else "SEE LOG")
    console.print(table)

    if hasattr(report, "details") and report.details:
        console.print(retro_panel("DETAILS", "\n".join(report.details)))


@app.command("run")
def run_cmd(
    path: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        help="Addon script to load into mitmproxy",
    ),
    port: int = typer.Option(8080, "--port", "-p", min=1024, max=65535),
    mode: str = typer.Option("regular", "--mode", help="mitmproxy mode"),
) -> None:
    """Launch mitmproxy with the generated addon (live interception)."""
    show_banner()
    retro_print(f"> LAUNCHING MITMPROXY : PORT={port}  MODE={mode}")
    retro_print(f"> ADDON : {path.resolve()}")
    retro_print("\n" + "-" * 60)
    retro_print("Proxy running. Press Ctrl+C to stop.\n", style="bold #00ff9f")

    cmd = [
        "mitmdump",
        "--mode",
        mode,
        "--listen-port",
        str(port),
        "-s",
        str(path),
    ]

    try:
        subprocess.call(cmd)
    except KeyboardInterrupt:
        retro_print("\n\n[SESSION TERMINATED BY USER]", style="bold #00ff9f")
    except FileNotFoundError:
        retro_print(
            "Error: 'mitmdump' command not found.\n"
            "Ensure mitmproxy is installed (it is a dependency of proxy-pilot).",
            style="#ff5555",
        )
    except Exception as exc:  # noqa: BLE001
        retro_print(f"Unexpected error launching proxy: {exc}", style="#ff5555")


if __name__ == "__main__":
    app()
