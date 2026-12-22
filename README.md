# ULTRON Nightwatch

**A bounded, passive security research and reporting toolkit built with Python.**

ULTRON Nightwatch is a command-line security research tool designed to support responsible security workflows through scope validation, limited public metadata collection, evidence integrity checks, AI-assisted analysis, risk assessment, and professional report generation.

**Version:** 0.1.0
**Status:** Early Development
**Language:** Python 3.10+

---

## Features

- **Scope Validation:** Validates configured targets against an explicit local allowlist.
- **Passive Metadata Collection:** Collects a limited set of public metadata over HTTPS.
- **Request Controls:** Applies request limits, delays, timeouts, and runtime budgets.
- **Redirect Protection:** Disables automatic HTTP redirects.
- **Evidence Integrity:** Generates SHA-256 hashes for collected response excerpts.
- **AI-Assisted Analysis:** Supports structured analysis of collected evidence.
- **AI Output Validation:** Validates AI observations and evidence references.
- **Evidence Correlation:** Connects observations with collected evidence.
- **Finding Validation:** Applies validation rules before findings are reported.
- **Risk Assessment:** Calculates risk scores and executive summaries.
- **Report Generation:** Produces JSON and Markdown reports.
- **Historical Comparison:** Compares current reports with previous results.
- **Tool Inventory:** Identifies selected security tools installed locally.

## Architecture

```mermaid
flowchart TD
    CLI[nightwatch.py: CLI and menu] --> S[scope.py: allowlist and validation]
    S --> A{Authorization confirmed?}
    A -- No --> X[Stop: no requests]
    A -- Yes --> C[collector.py: bounded metadata collection]
    C --> AI[ai_analysis.py: optional Groq analysis]
    AI --> R[reporting.py: checks and reports]
    R --> O[JSON and Markdown]
```

## Sample report

[examples/sample_report.md](examples/sample_report.md) is generated from made-up data. To rebuild it:

```bash
python examples/generate_sample.py
```

A report separates **observations** (what was captured) from interpretations. Neither is a **confirmed finding**; that needs human verification.

## Technology Stack

- Python
- Requests
- PyYAML
- python-dotenv
- Groq API integration (optional AI analysis)
- Python unittest

## Installation

Clone the repository:

```bash
git clone https://github.com/omchaturvedi0412/ultron-nightwatch.git
cd ultron-nightwatch
```

Create a virtual environment:

```bash
python -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -e .
```

## Usage

Display available commands:

```bash
python nightwatch.py --help
```

Check installed security tools:

```bash
python nightwatch.py tools
```

Inspect scan options:

```bash
python nightwatch.py scan --help
```

Review the configuration before any collection:

```bash
cat config/scope.yml
```

Only use explicitly authorized targets and methods.

## Configuration

Nightwatch uses `config/scope.yml` for:

- Program identification
- Target configuration
- Excluded hosts
- Passive collection mode
- Request limits
- Timeout and delay settings
- Runtime budgets
- Permission restrictions
- Security tool permissions

The application also uses a local allowlist.

**Important:** Configuration is a technical safeguard, not proof of authorization. Always independently verify written permission and the current program scope.

## Testing

Run the regression tests:

```bash
python -m unittest discover -s tests -v
```

Compile-check:

```bash
python -m py_compile *.py tests/*.py
```

## Security and Limitations

ULTRON Nightwatch is designed as a passive research and reporting assistant.

- It does not establish authorization.
- AI-generated observations require human verification.
- HTTP responses alone do not prove vulnerabilities.
- Risk scores are prioritization aids.
- Metadata collection may be incomplete.
- Evidence hashes provide integrity checks, not proof of authenticity.
- Tool inventory does not authorize active security testing.
- Human review is required before reporting any vulnerability.

Never use this project for unauthorized testing, destructive activities, brute force, denial of service, or unauthorized data extraction.

## Roadmap

- Improve evidence provenance.
- Expand regression test coverage.
- Improve structured logging.
- Improve report formatting.
- Improve documentation and packaging.

## Disclaimer

This project is intended for educational purposes and authorized security research only.

Users are responsible for obtaining appropriate authorization and complying with applicable laws, program policies, and testing restrictions.

## License

No license has been added yet. All rights remain with the copyright holder.
