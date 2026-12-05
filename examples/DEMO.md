# AISentinel Vulnerability Demo

## Setup

1. Install AISentinel:
```bash
pip install aisentinel
```

## Vulnerable App Scan

1. Navigate to vulnerable-ai-app:
```bash
cd examples/vulnerable-ai-app
```

2. Run AISentinel scan:
```bash
aisentinel scan --target .
```

## Expected Findings

AISentinel should detect:
- Hardcoded API keys
- Prompt injection risks
- Insecure model configuration
- Container security vulnerabilities
- Exposed secrets

## Comparison

Compare findings between vulnerable and secure implementations:
```bash
aisentinel scan --target ../vulnerable-ai-app
aisentinel scan --target ../secure-ai-app
```

## Best Practices

Review the secure implementation to understand:
- Input sanitization
- Secure configuration
- Ethical AI design