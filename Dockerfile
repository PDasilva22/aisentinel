FROM python:3.11-slim

LABEL description="AISentinel - Static security checks for LLM applications"

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN pip install --no-cache-dir . && useradd --create-home scanner

USER scanner
WORKDIR /app

ENTRYPOINT ["aisentinel"]
CMD ["--help"]
