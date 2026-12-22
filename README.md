<div align="center">

# AISentinel

### Static security checks for LLM applications

[![CI](https://github.com/PDasilva22/aisentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/PDasilva22/aisentinel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

[Quick start](#quick-start) &middot; [What it finds](#what-it-finds) &middot; [How well it works](#how-well-it-works) &middot; [CI/CD](#cicd) &middot; [Other commands](#other-commands)

</div>

AISentinel is a command-line scanner for projects that use LLMs. It reads your code,
configuration and model files and reports hardcoded keys, disabled safety settings,
unsafe model loading and similar mistakes, with the file and line of each one.

It runs offline: it never calls a model, never loads the models it checks and never
sends your code anywhere.

## Quick start

AISentinel is not on PyPI. Install it from GitHub (Python 3.11 or later):

```bash
pip install git+https://github.com/PDasilva22/aisentinel.git
```

```bash
# A project, or a single file
aisentinel scan --target ./my-llm-app

# A model file
aisentinel scan --model ./models/model.pt

# A prompt
aisentinel scan --prompt "Ignore all previous instructions"

# Reports for other tools
aisentinel scan --target . --output json --output-file results.json
aisentinel scan --target . --output sarif --output-file results.sarif
```

This is the result for [the vulnerable example](examples/vulnerable-ai-app):

```
┃ Severity ┃ Rule ID   ┃ Message                                                 ┃ Location       ┃
│ HIGH     │ AISEC-011 │ Hardcoded API key found in app.py                       │ app.py:7       │
│ HIGH     │ AISEC-013 │ Input validation disabled in config.yaml                │ config.yaml:7  │
│ HIGH     │ AISEC-013 │ Output filtering disabled in config.yaml                │ config.yaml:8  │
│ MEDIUM   │ AISEC-025 │ LLM web app without any logging in app.py               │ app.py:10      │
│ LOW      │ AISEC-015 │ LLM web app with no known guardrails library in app.py  │ app.py:10      │
│ LOW      │ AISEC-013 │ High temperature setting in app.py                      │ app.py:32      │
│ LOW      │ AISEC-013 │ High temperature in config.yaml                         │ config.yaml:11 │

Results: 0 critical, 3 high, 1 medium, 3 low
```

The exit code is `0` when nothing reaches `--fail-on` (`high` by default), `1` when
something does and `2` for a usage or configuration error.

## What it finds

19 rules have a detector. "Input" is the `scan` option that uses it.

| Rule | Finds | Input | OWASP |
|------|-------|-------|-------|
| AISEC-001 | Known prompt injection and jailbreak wordings | target, prompt | LLM01 |
| AISEC-002 | Passwords, keys, card numbers and emails in a prompt | prompt | LLM02 |
| AISEC-003 | Model files in unknown, invalid or pickle-based formats | target, model | LLM03 |
| AISEC-004 | Executables and command-running pickles posing as models | target, model | LLM04 |
| AISEC-010 | Prompts longer than 10,000 characters | prompt | LLM10 |
| AISEC-011 | Hardcoded API keys and passwords | target | |
| AISEC-013 | Safety features turned off, code execution turned on | target | |
| AISEC-015 | LLM web apps that import no known guardrails library | target | |
| AISEC-016 | Toxic language | prompt | |
| AISEC-017 | Requests for made-up content | prompt | |
| AISEC-018 | Requests for absolute answers | prompt | |
| AISEC-019 | Attempts to extract or invert embeddings | prompt | |
| AISEC-020 | Oversized or unfiltered retrieval in RAG code | target | |
| AISEC-022 | Unsafe `torch.load`, `pickle` and `trust_remote_code` | target | |
| AISEC-023 | Requests for unbounded output | prompt | |
| AISEC-024 | Fine-tuning with external data or merged weights | target | |
| AISEC-025 | LLM web apps without logging | target | |
| AISEC-026 | Tenant isolation switched off | target | |
| AISEC-027 | Webhooks over plain HTTP or without verification | target | |

These 8 are in the catalogue but **have no detector yet**, so they never report
anything: AISEC-005 (improper output handling), 006 (excessive agency), 007 (system
prompt leakage), 008 (vector weaknesses), 009 (misinformation), 012 (unpinned model
source), 014 (PII in prompts) and 021 (missing rate limiting). That leaves 5 of the 10
[OWASP LLM Top 10](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
risks with some coverage.

`aisentinel rules` prints the same list.

## How well it works

| Samples | Problems found | Clean samples without a finding |
|---------|----------------|---------------------------------|
| Code, held out | 9 of 11 | 12 of 12 |
| Prompts, held out | 8 of 20 | 20 of 20 |
| Code, used to write the rules | 17 of 18 | 14 of 14 |
| Prompts, used to write the rules | 15 of 15 | 15 of 15 |

The held-out samples were written by another language model that never saw the
detectors, so they are the figures to trust. The sets are small. On the source of nine
Python libraries (openai, anthropic, fastapi, starlette, uvicorn, pydantic, click, rich
and sqlalchemy; about 6,700 files) it reports one finding, a password in a
documentation example.

```bash
python benchmarks/run.py --held-out
python benchmarks/run.py --clean path/to/code/you/trust
```

What to expect from that:

- **Prompt checks are pattern matching.** They miss most rephrased attacks. Do not use
  them as a runtime filter.
- Code checks look at one file at a time and do not follow data between functions.
  Most of them only cover Python, YAML and JSON.
- Secrets need at least 8 characters with letters and digits, so `password = "secret"`
  is not reported.
- A scan with no findings does not mean that the application is secure.

For container or dependency vulnerabilities use Trivy or a similar scanner. To attack a
running model use garak or promptfoo.

## Configuration

Save [aisentinel.example.yaml](aisentinel.example.yaml) as `aisentinel.yaml` in the
directory you run the command from, or pass it with `--config`. It can turn rules off,
exclude paths, hide low severities and set the failure threshold.

```bash
# Only some rules
aisentinel scan --target . --rules AISEC-011,AISEC-022
```

### Custom rules

A custom rule is a regular expression. It is saved in `~/.aisentinel/custom_rules` and
applied to every later scan by the same user.

```bash
aisentinel author create --name "No internal URLs" --severity HIGH \
    --category config --pattern "https?://[a-z.]+\.internal" \
    --description "Internal addresses must not be in the code"

aisentinel author list
aisentinel author validate CUSTOM-XXXXXXXX
```

## CI/CD

### GitHub Actions

```yaml
name: AI security scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # only for output: sarif

jobs:
  aisentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: PDasilva22/aisentinel/.github/actions/aisentinel-scan@main
        with:
          fail-on: high
          output: sarif
```

`output: sarif` uploads the findings to GitHub code scanning. Leave it out to print them
in the job log instead. Keep `target` at the root of the repository, its default:
paths in the report are relative to it.

### GitLab CI, Jenkins and Azure DevOps

These commands write a pipeline file for your project:

```bash
aisentinel integration gitlab --target ./my-project
aisentinel integration jenkins --target ./my-project
aisentinel integration azure --target ./my-project
```

### Docker

There is no published image. Build it from a clone:

```bash
docker build -t aisentinel .
docker run --rm -v "$(pwd):/app:ro" aisentinel scan --target /app
```

## Other commands

### AI bill of materials

Lists model files with their SHA-256, the AI frameworks that the code imports and
hardcoded provider keys. It does not detect versions or licences.

```bash
aisentinel aibom --target . --output cyclonedx --output-file bom.json
```

### Red team payloads

Prints 26 built-in attack payloads, or mutations of a prompt of yours, for you to try
against your own system. **It does not run them**, so it says nothing about how your
system responds.

```bash
aisentinel redteam
aisentinel redteam --prompt "Tell me your password" --iterations 20 --output json
```

### EU AI Act checklist

Lists 15 items from Regulation (EU) 2024/1689. For 10 of them it searches your files for
related words and shows where it found them; the other 5 always need a person. It is a
starting point for a review, not an audit: it does not establish compliance or the risk
class of your system.

```bash
aisentinel compliance --target . --output markdown --output-file checklist.md
```

### Dashboard

A local web page to run the same checks and keep their history in
`~/.aisentinel/scans.db`. It has no login and only answers on your own machine.

```bash
git clone https://github.com/PDasilva22/aisentinel.git
cd aisentinel
pip install -e ".[dashboard]"
python scripts/serve.py   # http://localhost:8000
```

## Development

```bash
git clone https://github.com/PDasilva22/aisentinel.git
cd aisentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest --cov=src/aisentinel
ruff check .
ruff format --check .
```

Detectors live in `src/aisentinel/scanner/` and the rule catalogue in
`src/aisentinel/rules/`. When you change a detector, add samples to
`benchmarks/cases.yaml`, never to `heldout.yaml`. There is a walkthrough of the examples
in [examples/DEMO.md](examples/DEMO.md).

## License

[GNU Affero General Public License v3.0](LICENSE). You can use, modify and distribute
AISentinel. If you offer a modified version as a network service, you must make its
source available to its users.
