FROM python:3.11-slim

# Only requests needed — Trivy runs as a Docker container, not installed here
RUN pip install requests --no-cache-dir

WORKDIR /app
COPY scanner.py .

ENTRYPOINT ["python", "scanner.py"]