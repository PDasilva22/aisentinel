# VULNERABILITY: Using an outdated base image without security updates
FROM python:3.9-slim

# VULNERABILITY: Running as root
# VULNERABILITY: Not using multi-stage build
# VULNERABILITY: Copying entire context without .dockerignore
WORKDIR /app

# VULNERABILITY: Installing all dependencies without pinning versions
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# VULNERABILITY: Exposing sensitive ports publicly
EXPOSE 8000

COPY . .

# VULNERABILITY: Weak entrypoint without security considerations
CMD ["python", "app.py"]