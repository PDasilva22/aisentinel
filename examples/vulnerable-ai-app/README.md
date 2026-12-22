# Vulnerable AI Chatbot

## Security Vulnerabilities

This is an intentionally vulnerable AI chatbot application to demonstrate security risks:

1. **Hardcoded API Key**: 
   - API key directly embedded in code/config
   - Potential for credential leakage

2. **Prompt Injection Vulnerability**:
   - No input sanitization
   - System prompt allows revealing sensitive information
   - Users can manipulate AI's behavior

3. **Insecure Configuration**:
   - High model temperature (0.9)
   - No input/output validation
   - Permissive system prompt

4. **Docker Security Issues**:
   - Running as root
   - No multi-stage build
   - Exposing unnecessary ports
   - No security best practices

## AISentinel Detection

`aisentinel scan` reports the first and third groups, except the permissive system
prompt. See [the demo](../DEMO.md) for the exact findings and for what it misses.

## Warning

**DO NOT USE IN PRODUCTION**
