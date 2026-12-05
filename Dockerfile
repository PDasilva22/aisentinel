FROM python:3.11-slim

LABEL maintainer="AISentinel Team"
LABEL description="AISentinel - The DevSecOps Scanner for AI Systems"

WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies
COPY pyproject.toml .
COPY src/ src/
RUN pip install --no-cache-dir -e .

# Copy rules and configuration
COPY rules/ rules/

# Set entrypoint
ENTRYPOINT ["aisentinel"]
CMD ["--help"]
