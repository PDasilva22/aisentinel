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

5. **Exposed Secrets**:
   - `.env` file with plain-text credentials
   - Potential for secret leakage

## AISentinel Detection

Run `aisentinel scan` to identify these security vulnerabilities:
- Credential exposure
- Prompt injection risks
- Model configuration weaknesses
- Container security issues

## Warning

**DO NOT USE IN PRODUCTION**