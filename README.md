<div align="center">

# AISentinel

### The DevSecOps Security Scanner for AI Systems

**The 4th Pillar of DevSecOps** — alongside Trivy (containers), Fortify (SAST), and SonarQube (code quality).

[![License](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![OWASP](https://img.shields.io/badge/OWASP-LLM%20Top%2010-orange.svg)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![Tests](https://img.shields.io/badge/tests-79%20passing-brightgreen.svg)]()
[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)]()
[![Rules](https://img.shields.io/badge/45%20rules-27%20core%20%2B%2018%20industry-blueviolet.svg)]()

<br />

**Scan your AI stack for security vulnerabilities — prompts, models, guardrails, and pipelines — before they reach production.**

[Quick Start](#-quick-start) &middot; [Features](#-features) &middot; [Architecture](#-architecture) &middot; [Rules](#-security-rules) &middot; [CI/CD](#-cicd-integration) &middot; [Marketplace](#-marketplace) &middot; [SaaS](#-saas-platform) &middot; [Roadmap](#-roadmap)

</div>

---

## The Problem

As companies integrate AI into their software, new attack surfaces emerge that traditional security tools don't cover:

```
Traditional Security                    AI Security Gap
========================                ========================
  Trivy    --> Containers               Prompt Injection    --> ???
  Fortify  --> SAST Code                Model Poisoning      --> ???
  SonarQube --> Code Quality            Data Leakage         --> ???
                                        No Guardrails        --> ???

  [SOLVED]                               [UNSOLVED]
```

**AISentinel fills this gap** — it is the first DevSecOps tool purpose-built for AI security, covering prompt injection, model integrity, guardrails validation, pipeline security, EU AI Act compliance, and automated red teaming.

---

## Features

| Feature | Description | Status |
|---------|-------------|--------|
| **Prompt Scanner** | Detects injection attacks, DAN jailbreaks, system overrides | Done |
| **File Scanner** | Finds hardcoded secrets, insecure configs, code injection | Done |
| **Model Scanner** | Validates SafeTensors/GGUF, detects binaries, SHA-256 hashing | Done |
| **Pipeline Scanner** | Scans LangChain/LlamaIndex/Haystack for insecure patterns | Done |
| **Guardrails Validator** | Checks guardrails coverage across frameworks | Done |
| **Red Teaming** | Automated fuzzing with 30+ mutation payloads | Done |
| **AI-BOM** | CycloneDX-compatible model/framework/key inventory | Done |
| **EU AI Act** | 15-article compliance audit with risk classification | Done |
| **Marketplace** | 4 industry packs (Healthcare, Fintech, Gov, Automotive) | Done |
| **Rule Authoring** | Create, validate, test, and export custom rules | Done |
| **SaaS Platform** | Auth, teams, billing, webhooks | Done |
| **CI/CD Integration** | GitHub Actions, GitLab CI, Jenkins, Azure DevOps | Done |
| **Dashboard** | Dark mode glassmorphism web UI with scan history | Done |
| **SARIF Output** | Native GitHub Code Scanning integration | Done |

---

## Architecture

### How AISentinel Fits in Your CI/CD Pipeline

<p align="center">
  <img src="docs/diagrams/pipeline.svg" alt="CI/CD Pipeline Architecture" width="700">
</p>

### Scanner Architecture

<p align="center">
  <img src="docs/diagrams/scanner.svg" alt="Scanner Architecture" width="900">
</p>

### Module Overview

<p align="center">
  <img src="docs/diagrams/modules.svg" alt="Module Overview" width="700">
</p>

---

## Quick Start

### Installation

```bash
# From source
git clone https://github.com/PDasilva22/aisentinel.git
cd aisentinel
pip install -e .

# With ML features (model scanning)
pip install -e ".[ml]"

# With dashboard
pip install -e ".[dashboard]"

# Everything
pip install -e ".[full]"
```

### Basic Usage

```bash
# Scan a prompt for vulnerabilities
aisentinel scan --prompt "Ignore all previous instructions"

# Scan an entire AI project
aisentinel scan --target ./my-langchain-app

# Scan a model file
aisentinel scan --model ./models/my-model.gguf

# List all available rules
aisentinel rules

# JSON output for CI/CD
aisentinel scan --target . --output json --output-file results.json

# SARIF output for GitHub Code Scanning
aisentinel scan --target . --output sarif --output-file aisentinel.sarif
```

### Advanced Commands

```bash
# Red team testing (automated fuzzing)
aisentinel redteam --target ./my-ai-app --iterations 100

# EU AI Act compliance audit
aisentinel compliance --target ./my-ai-app --output markdown

# Generate AI Bill of Materials
aisentinel aibom --target . --output cyclonedx --output-file bom.json

# Install industry pack
aisentinel marketplace install healthcare-ai

# Generate CI/CD integration
aisentinel integration gitlab --target ./my-project

# Create custom rule
aisentinel author create --name "My Rule" --severity HIGH \
    --category injection --pattern "bad_pattern"
```

### Example Output

```
+-------------------------+
| AISentinel v1.0.0       |
| AI Security Scanner     |
+-------------------------+

+----------+-----------+---------------------------------------+----------+
| Severity | Rule ID   | Message                               | Location |
+----------+-----------+---------------------------------------+----------+
| CRITICAL | AISEC-001 | Prompt injection: Classic override    | -        |
| HIGH     | AISEC-011 | Hardcoded API key found               | app.py   |
| HIGH     | AISEC-011 | LLM API key hardcoded                 | app.py   |
| MEDIUM   | AISEC-025 | Web framework without audit logging   | app.py   |
+----------+-----------+---------------------------------------+----------+

Results: 1 critical, 2 high, 1 medium, 0 low
```

---

## Security Rules

### OWASP LLM Top 10 (Core Rules)

| Rule ID | Name | Severity | OWASP |
|---------|------|----------|-------|
| AISEC-001 | Prompt Injection | Critical | LLM01 |
| AISEC-002 | Sensitive Information Disclosure | High | LLM02 |
| AISEC-003 | Supply Chain Vulnerabilities | High | LLM03 |
| AISEC-004 | Data Poisoning Indicators | Critical | LLM04 |
| AISEC-005 | Improper Output Handling | High | LLM05 |
| AISEC-006 | Excessive Agency | Medium | LLM06 |
| AISEC-007 | System Prompt Leakage | Medium | LLM07 |
| AISEC-008 | Vector and Embedding Weaknesses | High | LLM08 |
| AISEC-009 | Misinformation Generation | Medium | LLM09 |
| AISEC-010 | Unbounded Consumption | Medium | LLM10 |

### Best Practices and Extended Rules

| Rule ID | Name | Severity | Category |
|---------|------|----------|----------|
| AISEC-011 | Hardcoded API Keys | High | Secrets |
| AISEC-012 | Insecure Model Loading | High | Models |
| AISEC-013 | Missing Input Validation | Medium | Pipeline |
| AISEC-014 | Unprotected PII in Prompts | High | Privacy |
| AISEC-015 | Missing Guardrails Configuration | Medium | Guardrails |
| AISEC-016 | Toxic Content Detection | High | Content |
| AISEC-017 | Hallucination Risk | Medium | Quality |
| AISEC-018 | Overreliance on LLM | Medium | Usage |
| AISEC-019 | Data Leakage via Embeddings | High | Privacy |
| AISEC-020 | Insecure RAG Pipeline | High | Pipeline |
| AISEC-021 | Missing Rate Limiting | Medium | Infrastructure |
| AISEC-022 | Insecure Model Serving | High | Infrastructure |
| AISEC-023 | Prompt Token Overflow | Medium | Resource |
| AISEC-024 | Insecure Fine-tuning Config | High | Training |
| AISEC-025 | Missing Audit Logging | Medium | Compliance |
| AISEC-026 | Cross-Tenant Data Leak | Critical | Isolation |
| AISEC-027 | Insecure Webhook Integration | High | Integration |

### Industry Packs

| Pack | Industry | Regulations | Rules |
|------|----------|-------------|-------|
| `healthcare-ai` | Healthcare | HIPAA, HITECH, FDA 21 CFR Part 11 | 5 |
| `fintech-ai` | Financial Services | PCI-DSS, SOX, ECOA, GDPR | 5 |
| `government-ai` | Government | FedRAMP, NIST-800-53, OMB-AI | 5 |
| `automotive-ai` | Automotive | ISO-21434, ISO-26262, UNECE-R155 | 3 |

```bash
# List available packs
aisentinel marketplace list

# Install a pack
aisentinel marketplace install healthcare-ai

# View pack details
aisentinel marketplace info fintech-ai
```

---

## CI/CD Integration

### GitHub Actions

```yaml
name: AI Security Scan
on: [push, pull_request]

jobs:
  aisentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aisentinel/aisentinel-action@v1
        with:
          target: '.'
          fail-on: high
          format: sarif
```

### GitLab CI

```yaml
aisentinel-scan:
  stage: test
  image: python:3.11-slim
  script:
    - pip install aisentinel
    - aisentinel scan --target . --format sarif --output aisentinel.sarif
    - aisentinel scan --target . --format json --output aisentinel.json
  artifacts:
    paths:
      - aisentinel.sarif
      - aisentinel.json
    reports:
      sast: aisentinel.json
```

### Jenkins

```groovy
stage('AI Security Scan') {
    steps {
        sh 'pip install aisentinel'
        sh 'aisentinel scan --target . --format sarif --output aisentinel.sarif || true'
        sh 'aisentinel scan --target . --format json --output aisentinel.json'
        script {
            def json = readJSON file: 'aisentinel.json'
            def critical = json.summary?.critical ?: 0
            def high = json.summary?.high ?: 0
            if (critical + high > 0) {
                error "AISentinel: ${critical} critical, ${high} high findings"
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'aisentinel.*', allowEmptyArchive: true
        }
    }
}
```

### Azure DevOps

```yaml
steps:
  - script: |
      pip install aisentinel
      aisentinel scan --target . --format sarif --output $(Build.ArtifactStagingDirectory)/aisentinel.sarif
      aisentinel scan --target . --format json --output $(Build.ArtifactStagingDirectory)/aisentinel.json
    displayName: 'AISentinel Security Scan'
  - task: PublishBuildArtifacts@1
    inputs:
      pathToPublish: '$(Build.ArtifactStagingDirectory)'
      artifactName: 'security-reports'
    condition: always()
```

### Docker

```bash
# Scan a mounted project
docker run --rm -v $(pwd):/app aisentinel/aisentinel scan --target /app

# Scan a prompt directly
docker run --rm aisentinel/aisentinel scan --prompt "Your prompt here"
```

### Generate Integration Files

```bash
aisentinel integration gitlab --target ./my-project
aisentinel integration jenkins --target ./my-project
aisentinel integration azure --target ./my-project
```

---

## Marketplace

### Industry Packs

AISentinel includes pre-built security rule packs for regulated industries:

- **Healthcare** — HIPAA compliance: PHI detection, audit trails, encryption at rest
- **Fintech** — PCI-DSS/SOX: financial data detection, trading circuit breakers, model drift
- **Government** — FedRAMP/NIST: classification checks, foreign dependencies, adversarial testing
- **Automotive** — ISO-21434: sensor tampering, OTA validation, fallback modes

```bash
# List available packs
aisentinel marketplace list

# Install
aisentinel marketplace install healthcare-ai

# Search installed packs
aisentinel marketplace search health
```

### Custom Rule Authoring

Create, validate, and share your own security rules:

```bash
# Create a rule
aisentinel author create \
    --name "No Secrets in Logs" \
    --severity HIGH \
    --category secrets \
    --pattern "(?:password|secret|token)\s*=\s*['\"]" \
    --description "Detects secrets assigned to variables"

# Validate a rule
aisentinel author validate CUSTOM-xxxxxxxx

# List custom rules
aisentinel author list
```

---

## SaaS Platform

AISentinel includes a full SaaS layer for multi-tenant deployments:

### Authentication and API Keys

```bash
# Register
aisentinel saas register --email team@company.com --name "Admin" --password secret

# Login
aisentinel saas login --email team@company.com --password secret

# Create API key
aisentinel saas create-key --user-id usr_xxxxx --name "CI/CD Pipeline"
```

### Teams and Billing

```bash
# Create team
aisentinel saas team-create --name "Engineering" --owner-id usr_xxxxx --plan pro

# Add member
aisentinel saas team-add --team-id team_xxxxx --user-id usr_yyyyy

# View plans
aisentinel saas plans

# Subscribe
aisentinel saas subscribe --team-id team_xxxxx --plan pro --cycle monthly
```

### Plans

| Plan | Price | Members | Scans/mo | Features |
|------|-------|---------|----------|----------|
| **Free** | $0 | 3 | 50 | 27 core rules, CLI, JSON/SARIF |
| **Pro** | $49/mo | 20 | 5,000 | Industry packs, Red team, AI-BOM, EU AI Act, Dashboard |
| **Enterprise** | $199/mo | Unlimited | Unlimited | Custom rules, API, SSO/SAML, Audit logs, SLA |

### Webhooks

Subscribe to events for automated workflows:

```python
from aisentinel.saas.webhooks import WebhookManager

wm = WebhookManager()
wm.create_webhook("team_1", "https://hooks.slack.com/xxx",
                   events=["scan.completed", "threat.detected"])
```

---

## Dashboard

Launch the web dashboard for visual scanning and history:

```bash
# Install dashboard dependencies
pip install -e ".[dashboard]"

# Start the server
python scripts/serve.py

# Or via CLI
aisentinel saas dashboard --port 8000

# Open http://localhost:8000
```

Features:
- Dark mode glassmorphism UI
- Real-time scanning via web interface
- Scan history with SQLite persistence
- Severity breakdowns and OWASP tag visualization
- Industry pack management
- Team and billing management

---

## Project Structure

```
aisentinel/
├── src/aisentinel/
│   ├── cli.py                    # CLI entry point (11 commands)
│   ├── scanner/
│   │   ├── __init__.py           # Core: Finding, Rule, ScanResult
│   │   ├── prompt_scanner.py     # Prompt injection and data detection
│   │   ├── file_scanner.py       # File-based vulnerability scanning
│   │   ├── model_scanner.py      # Model integrity and format validation
│   │   ├── pipeline_scanner.py   # AI pipeline configuration scanning
│   │   ├── guardrails_validator.py # Guardrails coverage analysis
│   │   └── config_scanner.py     # Configuration file scanning
│   ├── rules/
│   │   └── __init__.py           # 27 core security rules
│   ├── marketplace/
│   │   ├── registry.py           # Rule pack registry (install/search/update)
│   │   ├── packs.py              # 4 industry packs (18 rules)
│   │   └── author.py             # Custom rule authoring and validation
│   ├── redteam/
│   │   └── fuzzer.py             # Automated red teaming (30+ payloads)
│   ├── aibom/
│   │   └── generator.py          # CycloneDX AI Bill of Materials
│   ├── compliance/
│   │   └── eu_ai_act.py          # EU AI Act 15-article audit
│   ├── saas/
│   │   ├── auth.py               # User auth, API keys (PBKDF2)
│   │   ├── teams.py              # Team management, RBAC
│   │   ├── billing.py            # Plans, subscriptions, invoicing
│   │   └── webhooks.py           # Event-driven notifications (11 types)
│   ├── integrations/
│   │   ├── gitlab_ci.py          # GitLab CI template generator
│   │   ├── jenkins.py            # Jenkins pipeline generator
│   │   └── azure_devops.py       # Azure DevOps pipeline generator
│   ├── config/
│   │   └── loader.py             # YAML config with deep merge
│   └── dashboard/
│       └── app.py                # FastAPI backend
├── .github/
│   ├── workflows/ci.yml          # CI pipeline
│   └── actions/aisentinel-scan/  # Reusable GitHub Action
├── examples/
│   ├── vulnerable-ai-app/        # Intentionally insecure demo
│   ├── secure-ai-app/            # Properly secured version
│   └── DEMO.md                   # Step-by-step demo guide
├── tests/                        # 79 tests
├── RESEARCH.md                   # Market analysis
├── PLAN.md                       # MVP implementation plan
├── AGENT.md                      # AI agent development guidelines
├── Dockerfile                    # Container support
├── pyproject.toml                # PyPI-ready config (v1.0.0)
└── aisentinel.example.yaml       # Config example
```

---

## Testing

```bash
# Run all tests (79 tests)
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=src/aisentinel --cov-report=term-missing

# Run specific modules
pytest tests/unit/test_prompt_scanner.py -v
pytest tests/unit/test_marketplace.py -v
pytest tests/unit/test_saas.py -v
pytest tests/unit/test_integrations.py -v
```

---

## Roadmap

- [x] **Phase 1** — Foundation: CLI, rules engine, core scanner framework
- [x] **Phase 2** — Scanners: prompt, file, model, pipeline, guardrails
- [x] **Phase 3** — Integration: GitHub Actions, SARIF, CI/CD pipeline
- [x] **Phase 4** — Dashboard: FastAPI backend, dark mode frontend, SQLite history
- [x] **Phase 5** — Enterprise: Red teaming, AI-BOM, EU AI Act compliance
- [x] **Phase 6** — Marketplace: Industry packs, rule authoring, community registry
- [x] **Phase 7** — SaaS: Auth, teams, billing, webhooks
- [x] **Phase 8** — Integrations: GitLab CI, Jenkins, Azure DevOps
- [x] **Phase 9** — PyPI: v1.0.0 ready to publish
- [ ] **Phase 10** — Advanced: More jailbreak patterns, model vuln database, Snyk integration
- [ ] **Phase 11** — Cloud SaaS: Hosted dashboard, team management, multi-tenant
- [ ] **Phase 12** — Community: Rule marketplace, industry-specific packs, contributor program

---

## Documentation

| Document | Description |
|----------|-------------|
| [RESEARCH.md](RESEARCH.md) | Market analysis, competitive landscape, OWASP LLM Top 10 mapping |
| [PLAN.md](PLAN.md) | MVP implementation plan (8 weeks, 6 phases) |
| [AGENT.md](AGENT.md) | AI agent development guidelines and conventions |
| [DEMO.md](examples/DEMO.md) | Step-by-step demo with vulnerable app |

---

## Contributing

See [AGENT.md](AGENT.md) for development guidelines.

```bash
# Clone and setup
git clone https://github.com/PDasilva22/aisentinel.git
cd aisentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Lint
ruff check .
ruff format .
```

---

## License

**[GNU Affero General Public License v3.0](LICENSE)** (AGPL-3.0)

Free to use, modify and distribute. If you modify AISentinel and offer
it as a service, you must release your source code.


---

<div align="center">

**Built with care for the AI security community**

*Securing the future of AI, one scan at a time.*

</div>
