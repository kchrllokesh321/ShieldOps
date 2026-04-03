FROM python:3.11-slim

RUN apt-get update && apt-get install -y curl wget && \
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin && \
    pip install requests && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY scanner.py .

ENTRYPOINT ["python", "scanner.py"]