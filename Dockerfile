FROM python:3.11-slim

# Install Trivy via direct binary download — no apt-key needed
RUN apt-get update && \
    apt-get install -y curl wget ca-certificates && \
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin && \
    pip install requests --no-cache-dir && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY scanner.py .

ENTRYPOINT ["python", "scanner.py"]