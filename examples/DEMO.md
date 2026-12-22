# AISentinel demo

Two versions of the same chatbot: one with common mistakes, one without them.

From the root of a clone:

```bash
pip install -e .
aisentinel scan --target examples/vulnerable-ai-app
aisentinel scan --target examples/secure-ai-app
```

## Expected results

The vulnerable app gives 3 high, 1 medium and 3 low findings, and exit code 1:

- the API key written in `app.py`
- input validation and output filtering disabled in `config.yaml`
- no logging and no guardrails library in `app.py`
- high temperature in both files

The secure app gives a single low finding, for not using a guardrails library, and exit
code 0.

## What it does not report

The vulnerable app has other problems that AISentinel does not detect: the permissive
system prompt, the exception details returned to the user, the missing sanitization in
`app.py` and everything in the `Dockerfile`. For the last one, use a container scanner
such as Trivy.

## More examples

[use-cases](use-cases) has a small example for several of the use cases in the
[README](../README.md#use-cases): an agent before and after fixing it, a third-party
repository, a notebook and an unsafe model file.
