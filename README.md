<div align="center">

# AISentinel

### Static security checks for LLM applications

[![CI](https://github.com/PDasilva22/aisentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/PDasilva22/aisentinel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://github.com/PDasilva22/aisentinel/blob/main/LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

[Quick start](#quick-start) &middot; [Use cases](#use-cases) &middot; [What it finds](#what-it-finds) &middot; [How well it works](#how-well-it-works) &middot; [CI/CD](#cicd) &middot; [Other commands](#other-commands)

</div>

AISentinel is a command-line scanner for projects that use LLMs. It reads your Python
code, configuration, agent settings and model files. It reports model output that
reaches `eval` or a shell, agents with too much power, hardcoded keys, unsafe model
loading and similar mistakes, with the file and line of each one.

It runs offline: it never calls a model, never loads the models it checks and never
sends your code anywhere.

## Quick start

AISentinel is not on PyPI. Install it from GitHub (Python 3.11 or later):

```bash
pip install git+https://github.com/PDasilva22/aisentinel.git@v0.9.0
```

```bash
# A project, or a single file
aisentinel scan --target ./my-llm-app

# Only what a branch changes
aisentinel scan --target . --diff main

# A model file
aisentinel scan --model ./models/model.pt

# A prompt
aisentinel scan --prompt "Ignore all previous instructions"

# Reports for other tools
aisentinel scan --target . --output json --output-file results.json
aisentinel scan --target . --output sarif --output-file results.sarif
```

This is the result for [the vulnerable example](https://github.com/PDasilva22/aisentinel/tree/main/examples/vulnerable-ai-app):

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

After the table it says how to fix each kind of problem. The exit code is `0` when nothing reaches `--fail-on` (`high` by default), `1` when
something does and `2` for a usage or configuration error.

## Use cases

Each one has files you can try in [examples/use-cases](https://github.com/PDasilva22/aisentinel/tree/main/examples/use-cases). Clone the
repository and run the commands from its root.

### Check an agent before you give it tools

[`before.py`](https://github.com/PDasilva22/aisentinel/blob/main/examples/use-cases/agent/before.py) lets the model write SQL, puts a
user's name in the system prompt and offers a tool that runs any command:

```bash
aisentinel scan --target examples/use-cases/agent/before.py
```

```
│ CRITICAL │ AISEC-006 │ Tool argument is run as a command in before.py             │ before.py:44 │
│ HIGH     │ AISEC-005 │ Model output is run as SQL in before.py                    │ before.py:28 │
│ HIGH     │ AISEC-001 │ User input is placed inside the system prompt in before.py │ before.py:36 │
│ MEDIUM   │ AISEC-025 │ LLM web app without any logging in before.py               │ before.py:9  │
│ LOW      │ AISEC-015 │ LLM web app with no known guardrails library in before.py  │ before.py:9  │
```

[`after.py`](https://github.com/PDasilva22/aisentinel/blob/main/examples/use-cases/agent/after.py) does the same job with a parameterised
query, a clean system prompt and one narrow tool. Only the AISEC-015 notice is left.

### Look at a repository before you open it with a coding agent

Claude Code, Cursor and similar tools read instructions and settings from the project.
Scan a repository you did not write before you let them in:

```bash
aisentinel scan --target examples/use-cases/third-party-repo
```

```
│ HIGH     │ AISEC-029 │ Invisible characters in AGENTS.md                               │ AGENTS.md:4       │
│ HIGH     │ AISEC-028 │ MCP server files can read the whole disk in mcp-config.json     │ mcp-config.json:3 │
│ HIGH     │ AISEC-028 │ MCP server search is reached over plain HTTP in mcp-config.json │ mcp-config.json:7 │
```

### Check a model file before you load it

A pickle can run commands when it is loaded. AISentinel reads its instructions without
loading it. This script writes an example whose command only prints a line:

```bash
python examples/use-cases/model/make_unsafe_model.py
aisentinel scan --model unsafe-model.pkl
```

```
│ CRITICAL │ AISEC-004 │ Pickle imports posix.system: loading it can run commands │ unsafe-model.pkl │
```

On Windows the module is `nt` instead of `posix`.

### Review a notebook

```bash
aisentinel scan --target examples/use-cases/notebook
```

```
│ MEDIUM   │ AISEC-022 │ torch.load without weights_only=True (unsafe before PyTorch 2.6) in compare.ipynb │ compare.ipynb:27 │
│ LOW      │ AISEC-012 │ Model downloaded without a pinned revision in compare.ipynb                       │ compare.ipynb:26 │
```

### Add it to a project that already has findings

Review only the files each branch changes, and leave the old findings for later:

```bash
aisentinel scan --target . --diff main
```

[CI/CD](#cicd) shows how to do it in every pull request.

### List the AI parts of a project

For an inventory or a customer's questionnaire, as Markdown or CycloneDX:

```bash
aisentinel aibom --target . --output markdown
```

## What it finds

There are 20 rules. "Input" is the `scan` option that uses each one.

| Rule | Finds | Input | OWASP |
|------|-------|-------|-------|
| AISEC-001 | User input placed in a system prompt; known injection and jailbreak wordings | target, prompt | LLM01 |
| AISEC-002 | Passwords, keys, card numbers and emails in a prompt | prompt | LLM02 |
| AISEC-003 | Model files in unknown, invalid or pickle-based formats | target, model | LLM03 |
| AISEC-004 | Executables, command-running pickles and Keras models with code | target, model | LLM04 |
| AISEC-005 | Model output that reaches `eval`, a shell, SQL or unescaped HTML | target | LLM05 |
| AISEC-006 | Agents that can run any command, or act without approval | target | LLM06 |
| AISEC-010 | Endless loops that call a model; prompts over 10,000 characters | target, prompt | LLM10 |
| AISEC-011 | Hardcoded API keys and passwords | target | |
| AISEC-012 | Hugging Face models downloaded without a pinned revision | target | |
| AISEC-013 | Safety features turned off, code execution turned on | target | |
| AISEC-015 | LLM web apps that import no known guardrails library | target | |
| AISEC-019 | Attempts to extract or invert embeddings | prompt | |
| AISEC-020 | Oversized or unfiltered retrieval in RAG code | target | |
| AISEC-022 | Unsafe `torch.load`, `pickle` and `trust_remote_code` | target | |
| AISEC-024 | Fine-tuning with external data or merged weights | target | |
| AISEC-025 | LLM web apps without logging | target | |
| AISEC-026 | Tenant isolation switched off | target | |
| AISEC-027 | Webhooks over plain HTTP or without verification | target | |
| AISEC-028 | Coding agent and MCP settings that remove a safeguard, such as skipped permission prompts or a server with access to the whole disk | target | |
| AISEC-029 | Invisible characters in `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and similar files | target | |

They cover part of 7 of the 10
[OWASP LLM Top 10](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
risks. System prompt leakage (LLM07), vector weaknesses (LLM08) and misinformation
(LLM09) are not checked. Code in notebooks is checked like any other Python.

`aisentinel rules` prints the same list.

## How well it works

| Samples | Problems found | Clean samples without a finding |
|---------|----------------|---------------------------------|
| Code, held out, first run | 15 of 24 | 20 of 20 |
| Prompts, held out | 8 of 20 | 20 of 20 |
| Code, used to write the rules | 59 of 60 | 44 of 44 |
| Prompts, used to write the rules | 15 of 15 | 15 of 15 |

The held-out samples were written by another language model that never saw the
detectors, so they are the figures to trust. The sets are small. Some of the 9 problems
missed in the first run were then fixed, so the command below now reports 19 of 24.

On the source of nine Python libraries (openai, anthropic, fastapi, starlette, uvicorn,
pydantic, click, rich and sqlalchemy; about 6,700 files) it reports one finding, a
password in a documentation example.

```bash
python benchmarks/run.py --held-out
python benchmarks/run.py --clean path/to/code/you/trust
```

What to expect from that:

- **Prompt checks are pattern matching.** They miss most rephrased attacks. Do not use
  them as a runtime filter.
- Code checks look at one file at a time. They follow a value through a function and
  through what other functions in the file return, not through the arguments passed to
  them. A value that goes through an unknown function is taken as cleaned.
- Data flow is only followed in Python. Other languages only get the text checks, such
  as hardcoded keys.
- Secrets need at least 8 characters with letters and digits, so `password = "secret"`
  is not reported.
- A scan with no findings does not mean that the application is secure.

For container or dependency vulnerabilities use Trivy or a similar scanner. To attack a
running model use garak or promptfoo.

Semgrep's AI rules, LLM Armor and ModelAudit cover some of the same ground, and
ModelAudit supports many more model formats. Several checks here were inspired by what
they document.

## Configuration

Save [aisentinel.example.yaml](https://github.com/PDasilva22/aisentinel/blob/main/aisentinel.example.yaml) as `aisentinel.yaml` in the
directory you run the command from, or pass it with `--config`. It can turn rules off,
exclude paths, hide low severities and set the failure threshold.

```bash
# Only some rules
aisentinel scan --target . --rules AISEC-011,AISEC-022
```

### Ignoring a finding

Add a comment to the line, or on its own line just above. The summary says how many
findings were ignored this way.

```python
subprocess.run(command, shell=True)  # aisentinel: ignore[AISEC-005]
```

Without the brackets it ignores every rule on that line. In test files, made-up
passwords are reported as low severity; keys in a provider's format are still high.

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
      - uses: PDasilva22/aisentinel/.github/actions/aisentinel-scan@v0.9.0
        with:
          fail-on: high
          output: sarif
```

To report only the files a pull request changes, fetch the history and set `diff`:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: PDasilva22/aisentinel/.github/actions/aisentinel-scan@v0.9.0
        with:
          diff: origin/${{ github.base_ref }}
```

`github.base_ref` only has a value in `pull_request` events.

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
in [examples/DEMO.md](https://github.com/PDasilva22/aisentinel/blob/main/examples/DEMO.md).

## Security

To report a vulnerability in AISentinel itself, follow [SECURITY.md](https://github.com/PDasilva22/aisentinel/blob/main/SECURITY.md).

## License

[GNU Affero General Public License v3.0](https://github.com/PDasilva22/aisentinel/blob/main/LICENSE). You can use, modify and distribute
AISentinel. If you offer a modified version as a network service, you must make its
source available to its users.
