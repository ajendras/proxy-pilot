<!-- header:start -->
<div align="center">

<img src="./assets/banner.svg" alt="Proxy Pilot" width="100%">

<a href="#-quick-start"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1000&color=00ff9f&center=true&vCenter=true&width=640&lines=Describe+your+MITM+logic+in+English;Local+LLMs+build%2C+validate+and+fix+it;Run+instantly+with+mitmproxy" alt="Describe your MITM logic in English · Local LLMs build, validate and fix it · Run instantly with mitmproxy"></a>

<a href="LICENSE"><img src="https://img.shields.io/github/license/ajendras/proxy-pilot?style=for-the-badge&color=0c0c0c" alt="License"></a>
<img src="https://img.shields.io/badge/Python-0c0c0c?style=for-the-badge&logo=python&logoColor=white" alt="Python">
<a href="https://github.com/ajendras/proxy-pilot/stargazers"><img src="https://img.shields.io/github/stars/ajendras/proxy-pilot?style=for-the-badge&logo=github&color=00ff9f" alt="Stars"></a>
<a href="https://github.com/ajendras/proxy-pilot/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ajendras/proxy-pilot/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
<img src="https://img.shields.io/github/last-commit/ajendras/proxy-pilot?style=for-the-badge&color=0c0c0c" alt="Last commit">
<a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-22c55e?style=for-the-badge" alt="PRs welcome"></a>

**Local LLM CLI to generate custom mitmproxy addons from plain English for traffic inspection and web security testing**

[✨ Features](#-features) • [⚡ Quick start](#-quick-start) • [🧰 Usage](#-usage) • [🧩 Architecture](#-architecture) • [📍 Roadmap](#-roadmap) • [🤝 Contributing](#-contributing)

</div>
<!-- header:end -->

## ✨ Why Proxy Pilot?

Security engineers and pentesters spend hours writing one-off mitmproxy addons for app-specific traffic rules or vulnerability checks. Proxy Pilot fills the gap with a local-LLM pipeline that produces ready-to-run, tested addons from natural language. Built for offline red-teamers, bug-bounty hunters and backend developers who need fast, private proxy customizations without boilerplate.

- **Zero boilerplate** — turn a sentence like "log all JWT tokens and block google-analytics" into a complete, documented addon
- **Fully offline & private** — runs 100% locally with Ollama; no data leaves your machine
- **Auto-validation + repair** — syntax, security linting, and iterative LLM fixes based on simulation failures
- **Instant execution** — generate, test, then launch directly inside a live mitmproxy session

## 🎬 Demo

<p align="center"><img src="./assets/demo.svg" alt="Proxy Pilot demo" width="760"></p>

## 🚀 Features

<table>
<tr>
<td>🗣️ <b>Natural Language</b><br>Convert plain-English descriptions into complete mitmproxy addon scripts</td>
<td>🔒 <b>Local-first LLMs</b><br>Works offline with Ollama; nothing leaves your machine</td>
<td>✅ <b>Auto Validation</b><br>Syntax, security best-practice and runtime simulation checks</td>
</tr>
<tr>
<td>🔁 <b>Iterative Repair</b><br>LLM automatically debugs and refines code from test failures</td>
<td>🛡️ <b>Security Templates</b><br>One-line starters for XSS, auth bypass, header stripping and more</td>
<td>▶️ <b>Instant Execution</b><br>Launch generated addon directly inside a mitmproxy session</td>
</tr>
<tr>
<td>📤 <b>Clean Exports</b><br>Outputs documented, modifiable Python with embedded tests</td>
<td>📊 <b>Traffic Reports</b><br>Built-in logging and summary commands for captured flows</td>
</tr>
</table>

## 📦 Installation

**Requirements**
- Python 3.10+
- [Ollama](https://ollama.com) running with a model pulled (`ollama pull llama3.1`)
- mitmproxy >= 10 (installed automatically)

```bash
pip install proxy-pilot
```

Verify installation:

```bash
proxy-pilot --help
```

## ⚡ Quick start

```bash
proxy-pilot generate "log all JWT tokens and block google-analytics"
```

This creates `log-all-jwt-tokens-and-block-google-analytics.py`, runs validation + simulation, and prints a retro terminal report. The generated file can be used immediately:

```bash
proxy-pilot run log-all-jwt-tokens-and-block-google-analytics.py
```

Or via the Python API (matches the public interface in `src/proxypilot/__init__.py`):

```python
from proxypilot import generate_addon, test_addon

addon = generate_addon(
    "log all JWT tokens and block google-analytics",
    model="llama3.1"
)
print(addon.code)

report = test_addon("log-all-jwt-tokens-and-block-google-analytics.py")
print(report.summary)
```

## 🧰 Usage

### CLI generation with custom options

```bash
proxy-pilot generate \
  "strip tracking cookies and enforce security headers" \
  --model llama3.1 \
  --output hardened-headers.py \
  --refine
```

### Test an existing addon

```bash
proxy-pilot test examples/auth-logger.py
```

The command runs `test_addon()` (from `__init__.py`), which uses `AddonTester.run_simulation()` against flows from `utils.load_example_flows()` and reports security events.

### Launch inside mitmproxy

```bash
proxy-pilot run hardened-headers.py --port 8082 --mode regular
```

This calls `mitmdump -s hardened-headers.py` with the chosen port and mode.

<details><summary>Advanced: Python pipeline with manual validation</summary>

```python
from proxypilot.generator import AddonGenerator
from proxypilot.validator import AddonValidator
from proxypilot.tester import AddonTester
from proxypilot.utils import load_example_flows

generator = AddonGenerator()
addon = generator.generate("extract Authorization and Set-Cookie headers")

validator = AddonValidator()
result = validator.validate(addon.code)

if not result.passed:
    fixed = validator.auto_fix(addon.code, result.issues)
    addon.code = fixed

tester = AddonTester()
report = tester.run_simulation("auth-logger.py", load_example_flows())
print(report.passed, report.summary)
```
</details>

<details><summary>Advanced: Custom flows and embedded test execution</summary>

The `AddonTester` automatically discovers any `test_*` functions (via `utils.extract_functions()`) and runs them during simulation. You can extend the example flows in `utils.load_example_flows()` or pass your own list of dicts to `run_simulation()`.
</details>

## 🔧 Configuration

<table>
<tr><th>Option</th><th>Default</th><th>Description</th></tr>
<tr><td><code>--model</code> / <code>-m</code></td><td><code>llama3.1</code></td><td>Ollama model (must be pulled locally); used by <code>generate_addon()</code> and <code>AddonGenerator.generate()</code></td></tr>
<tr><td><code>--output</code> / <code>-o</code></td><td><code>None</code> (auto-generated via <code>sanitize_filename()</code>)</td><td>Output path for the generated addon</td></tr>
<tr><td><code>--refine/--no-refine</code></td><td><code>True</code></td><td>Enable LLM-powered repair loop using <code>REPAIR_PROMPT</code> when <code>validate()</code> fails</td></tr>
<tr><td><code>--port</code> / <code>-p</code></td><td><code>8080</code></td><td>Listen port passed to <code>mitmdump</code> in <code>run_cmd()</code></td></tr>
<tr><td><code>--mode</code></td><td><code>regular</code></td><td>mitmproxy mode passed to <code>run_cmd()</code></td></tr>
</table>

## 🧩 Architecture

```mermaid
flowchart TD
    CLI[cli.py<br/>Typer commands: generate/test/run] --> GEN[generator.py<br/>AddonGenerator.generate()]
    GEN --> OLL1[Ollama<br/>SYSTEM_PROMPT + description]
    OLL1 --> CODE[Extracted code + Addon model]
    CODE --> VAL[validator.py<br/>AddonValidator.validate()]
    VAL --> LINT[security_linter() + _MitmproxyASTVisitor]
    LINT -->|issues| REPAIR[auto_fix() → REPAIR_PROMPT → Ollama]
    VAL --> TEST[tester.py<br/>AddonTester.run_simulation()]
    TEST --> FLOWS[utils.load_example_flows() + tflow helpers]
    TEST --> REPORT[TestReport]
    REPORT --> OUTPUT[Validated .py with tests]
    OUTPUT --> RUN[run_cmd() → mitmdump -s]
```

The pipeline in `generate_addon()` (exposed from `__init__.py`) chains `AddonGenerator`, `AddonValidator` (with deterministic linting + optional LLM repair), and `AddonTester`. All prompts live in `prompts.py`; data structures are Pydantic models in `models.py`. Everything stays offline and uses mitmproxy's own test harness for realistic simulation.

## 📁 Project structure

```text
src/proxypilot/
├── __init__.py          # Public API: generate_addon(), test_addon() + pipeline orchestration
├── cli.py               # Typer CLI with retro_print(), retro_panel(), generate/test/run commands
├── generator.py         # AddonGenerator, _build_prompt(), _call_ollama(), _extract_code()
├── validator.py         # AddonValidator, security_linter(), auto_fix(), _MitmproxyASTVisitor
├── tester.py            # AddonTester, _LogCollector, run_simulation(), _create_flow_from_dict()
├── models.py            # Addon, ValidationResult, TestReport Pydantic models
├── prompts.py           # SYSTEM_PROMPT (with few-shot examples), VALIDATION_PROMPT, REPAIR_PROMPT
├── utils.py             # sanitize_filename(), extract_functions(), load_example_flows()
└── ...

tests/
├── test_generator.py    # Tests prompt building, code extraction, mocked Ollama paths
└── test_validator.py    # Tests security_linter, AST visitor, auto_fix repair loop

examples/
└── auth-logger.py       # Runnable example generated by ProxyPilot (JWT + cookie logging)
```

## 🧪 Testing

```bash
pytest
```

Runs all tests defined in `tests/test_generator.py` and `tests/test_validator.py` (configured via `pyproject.toml`). Covers prompt construction, code extraction, security lint rules, AST structural checks, mocked Ollama responses, validation/repair cycles, and full simulation with `AddonTester`.

## 📍 Roadmap
<!-- roadmap:start -->
- [x] **v0.1.0** — first release: Natural Language, Local-first LLMs, Auto Validation, Iterative Repair
- [ ] Support importing HAR files to auto-suggest natural-language descriptions
- [ ] Add --burp flag to output Java Burp extension stubs instead of Python
- [ ] Ship curated library of 25 verified security addons (XSS, SSRF, etc)
- [ ] Support additional LLM backends: LM Studio, GPT4All and local OpenAI compatible servers
- [ ] Interactive TUI mode (Textual) for multi-turn prompt refinement
- [ ] Auto-generate pytest-style test cases from the original natural language request
- [ ] Add token-usage and latency analytics per generated addon
- [ ] Plugin system for user-defined validators and post-processors
- [ ] ZAP proxy script export target
- [ ] Docker image bundling mitmproxy + popular Ollama models
- [ ] Publish verified addons to a public repository with one-command install
- [ ] VSCode extension that lets you edit and run addons inside the editor

> 🤖 This roadmap is worked through continuously — ideas and PRs welcome!
<!-- roadmap:end -->

## 🤝 Contributing

We welcome PRs! Please read [CONTRIBUTING.md](https://github.com/ajendras/proxy-pilot/blob/main/CONTRIBUTING.md) and follow our [CODE_OF_CONDUCT.md](https://github.com/ajendras/proxy-pilot/blob/main/CODE_OF_CONDUCT.md). Good-first-issue ideas include new few-shot examples in `prompts.py`, additional lint rules, or improved retro terminal output. Open a PR against the `main` branch — every contribution helps red-team tooling stay sharp.

## 📄 License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

<!-- footer:start -->
<div align="center">

### ⭐ Star history

<a href="https://star-history.com/#ajendras/proxy-pilot&Date"><img src="https://api.star-history.com/svg?repos=ajendras/proxy-pilot&type=Date" alt="Star history" width="600"></a>

If **Proxy Pilot** saves you time, a ⭐ helps others find it.

Made with ❤️ by [Ajendra](https://ajendra.info)

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0c0c0c,100:00ff9f&height=120&section=footer" width="100%" alt="">

</div>
<!-- footer:end -->
